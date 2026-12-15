// Package modes_test runs the console's handlers in each authorization mode
// against a real kube-apiserver with the bases under config installed: the
// CRDs, the holos ClusterRoles, the console's and controller's RBAC, and the
// admission policies. The console's ServiceAccount is impersonated, as is
// each person, whom the holos-authenticator Backend would impersonate as
// oidc:<email> with groups oidc:<role>: in place of the Backend, the
// person's client factory impersonates them directly.
//
// The tests need the kube-apiserver, etcd and kubectl binaries
// setup-envtest provisions, named by KUBEBUILDER_ASSETS. Without it they
// skip.
package modes_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/holos-run/secrets-manager/console/authz"
	"github.com/holos-run/secrets-manager/console/kubeclient"
	"github.com/holos-run/secrets-manager/console/organizations"
	"github.com/holos-run/secrets-manager/console/projects"
	"github.com/holos-run/secrets-manager/console/resolver"
	"github.com/holos-run/secrets-manager/console/rpc"
	"github.com/holos-run/secrets-manager/console/secrets"
)

const (
	domain      = "holos.run"
	consoleUser = "system:serviceaccount:secrets-manager:secrets-manager-console"
	paramNS     = "secrets-manager"
	paramName   = "secrets-manager-policy"
	// editRole stands in for the cluster's edit ClusterRole.
	editRole = "test-edit"
)

var (
	// testEnv is nil when KUBEBUILDER_ASSETS is unset.
	testEnv     *envtest.Environment
	adminConfig *rest.Config
	// admin is a member of system:masters.
	admin kubernetes.Interface

	testResolver = &resolver.Resolver{NamespacePrefix: "holos-", OrganizationPrefix: "org-", ProjectPrefix: "prj-", MetadataDomain: domain}

	names atomic.Int64
)

func TestMain(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		fmt.Fprintln(os.Stderr, "KUBEBUILDER_ASSETS is not set: skipping the envtest tests; run make test-go")
		return m.Run()
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	testEnv = &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := testEnv.Start()
	if err != nil {
		fmt.Fprintf(os.Stderr, "starting envtest: %v\n", err)
		return 1
	}
	defer func() {
		if err := testEnv.Stop(); err != nil {
			fmt.Fprintf(os.Stderr, "stopping envtest: %v\n", err)
		}
	}()
	adminConfig = cfg
	admin, err = kubernetes.NewForConfig(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "building client: %v\n", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := install(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "installing config: %v\n", err)
		return 1
	}
	return m.Run()
}

// install applies the bases the way the distribution does and waits until
// the API server enforces every policy.
func install(ctx context.Context) error {
	if _, err := admin.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: paramNS}}, metav1.CreateOptions{}); err != nil {
		return err
	}
	dyn, err := dynamic.NewForConfig(adminConfig)
	if err != nil {
		return err
	}
	for _, dir := range []string{"rbac", "deploy", "policy"} {
		objs, err := kustomize(filepath.Join("..", "..", "config", dir))
		if err != nil {
			return err
		}
		for _, obj := range objs {
			gvr, namespaced, err := resourceOf(obj)
			if err != nil {
				return err
			}
			var ri dynamic.ResourceInterface = dyn.Resource(gvr)
			if namespaced {
				ri = dyn.Resource(gvr).Namespace(obj.GetNamespace())
			}
			if _, err := ri.Create(ctx, obj, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
				return fmt.Errorf("%s: creating %s %s: %w", dir, obj.GetKind(), obj.GetName(), err)
			}
		}
	}
	// alice may create organizations and projects, as the distribution binds
	// the creator roles to the people who may.
	for _, role := range []string{"holos-namespace-creator", "holos-org-creator"} {
		_, err := admin.RbacV1().ClusterRoleBindings().Create(ctx, &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "test-" + role},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role},
			Subjects:   []rbacv1.Subject{userSubject(alice)},
		}, metav1.CreateOptions{})
		if err != nil {
			return err
		}
	}
	// The cluster's edit role, which envtest leaves empty: its rules are
	// aggregated by the controller manager, which envtest does not run.
	_, err = admin.RbacV1().ClusterRoles().Create(ctx, &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{Name: editRole},
		Rules: []rbacv1.PolicyRule{{
			APIGroups: []string{""},
			Resources: []string{"secrets"},
			Verbs:     []string{"get", "list", "watch", "create", "update", "patch", "delete"},
		}},
	}, metav1.CreateOptions{})
	if err != nil {
		return err
	}
	return waitForPolicies(ctx)
}

// resourceOf maps the kinds the bases hold to their resources.
func resourceOf(obj *unstructured.Unstructured) (gvr schema.GroupVersionResource, namespaced bool, err error) {
	gv := obj.GroupVersionKind().GroupVersion()
	resources := map[string]struct {
		resource   string
		namespaced bool
	}{
		"ClusterRole":                      {"clusterroles", false},
		"ClusterRoleBinding":               {"clusterrolebindings", false},
		"Role":                             {"roles", true},
		"RoleBinding":                      {"rolebindings", true},
		"ServiceAccount":                   {"serviceaccounts", true},
		"ConfigMap":                        {"configmaps", true},
		"Service":                          {"services", true},
		"Deployment":                       {"deployments", true},
		"PodDisruptionBudget":              {"poddisruptionbudgets", true},
		"ValidatingAdmissionPolicy":        {"validatingadmissionpolicies", false},
		"ValidatingAdmissionPolicyBinding": {"validatingadmissionpolicybindings", false},
	}
	r, ok := resources[obj.GetKind()]
	if !ok {
		return schema.GroupVersionResource{}, false, fmt.Errorf("unknown kind %s", obj.GetKind())
	}
	return gv.WithResource(r.resource), r.namespaced, nil
}

// waitForPolicies returns once the API server enforces every policy install
// created, and has loaded their param: a sentinel policy created after them
// all is enforced only once they all are, and a Secret write in a project
// Namespace that the secret policy refuses shows the param is loaded.
func waitForPolicies(ctx context.Context) error {
	policy := &admissionregistrationv1.ValidatingAdmissionPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "test-sentinel"},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicySpec{
			FailurePolicy: ptr.To(admissionregistrationv1.Fail),
			MatchConstraints: &admissionregistrationv1.MatchResources{
				ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{{
					RuleWithOperations: admissionregistrationv1.RuleWithOperations{
						Operations: []admissionregistrationv1.OperationType{admissionregistrationv1.Create},
						Rule: admissionregistrationv1.Rule{
							APIGroups:   []string{""},
							APIVersions: []string{"v1"},
							Resources:   []string{"configmaps"},
						},
					},
				}},
			},
			Validations: []admissionregistrationv1.Validation{{Expression: "object.metadata.name != 'test-sentinel'"}},
		},
	}
	binding := &admissionregistrationv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "test-sentinel"},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName:        "test-sentinel",
			ValidationActions: []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny},
		},
	}
	vap := admin.AdmissionregistrationV1()
	if _, err := vap.ValidatingAdmissionPolicies().Create(ctx, policy, metav1.CreateOptions{}); err != nil {
		return err
	}
	if _, err := vap.ValidatingAdmissionPolicyBindings().Create(ctx, binding, metav1.CreateOptions{}); err != nil {
		return err
	}
	err := wait.PollUntilContextCancel(ctx, 100*time.Millisecond, true, func(ctx context.Context) (bool, error) {
		cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "test-sentinel"}}
		_, err := admin.CoreV1().ConfigMaps("default").Create(ctx, cm, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
		return err != nil && strings.Contains(err.Error(), "test-sentinel"), nil
	})
	if err != nil {
		return fmt.Errorf("waiting for the sentinel policy: %w", err)
	}

	probe := projectNamespace("param-probe", "", nil)
	if _, err := consoleClient().CoreV1().Namespaces().Create(ctx, probe, metav1.CreateOptions{}); err != nil {
		return err
	}
	return wait.PollUntilContextCancel(ctx, 100*time.Millisecond, true, func(ctx context.Context) (bool, error) {
		s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
			Name:        "probe",
			Annotations: map[string]string{domain + "/share-users": "[]"},
		}}
		_, err := admin.CoreV1().Secrets(probe.Name).Create(ctx, s, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
		return err != nil && strings.Contains(err.Error(), "share annotations"), nil
	})
}

// kustomize builds a directory with the kubectl setup-envtest provisions.
func kustomize(dir string) ([]*unstructured.Unstructured, error) {
	kubectl := filepath.Join(os.Getenv("KUBEBUILDER_ASSETS"), "kubectl")
	var stdout, stderr bytes.Buffer
	cmd := exec.Command(kubectl, "kustomize", dir)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("kubectl kustomize %s: %w: %s", dir, err, stderr.String())
	}
	var objs []*unstructured.Unstructured
	dec := utilyaml.NewYAMLOrJSONDecoder(&stdout, 4096)
	for {
		obj := &unstructured.Unstructured{}
		if err := dec.Decode(&obj.Object); err != nil {
			if errors.Is(err, io.EOF) {
				return objs, nil
			}
			return nil, err
		}
		if len(obj.Object) > 0 {
			objs = append(objs, obj)
		}
	}
}

// requireEnv skips a test that needs the API server when there is none.
func requireEnv(t *testing.T) {
	t.Helper()
	if testEnv == nil {
		t.Skip("KUBEBUILDER_ASSETS is not set; run make test-go")
	}
}

// impersonating returns a config that impersonates a user and groups.
func impersonating(user string, groups ...string) *rest.Config {
	cfg := rest.CopyConfig(adminConfig)
	cfg.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: append([]string{"system:authenticated"}, groups...)}
	return cfg
}

// consoleClient returns a client of the console's ServiceAccount.
func consoleClient() kubernetes.Interface {
	cfg := impersonating(consoleUser, "system:serviceaccounts", "system:serviceaccounts:secrets-manager")
	return kubernetes.NewForConfigOrDie(cfg)
}

// guard records every request the console's ServiceAccount makes in the
// kubernetes mode that it must not, and fails it. In that mode the
// ServiceAccount only lists Namespaces, to find organizations and projects,
// and never touches a Secret or writes anything; and it lists them only as
// the first call of a request, as a list RPC does, after a review as the
// person allowed them to delete a Namespace, as DeleteOrganization does
// before it counts the organization's projects, or after the API server
// told the person a Namespace they create already exists, as a create sent
// again does to find the one they created. Anything else would tell a
// person what the API server would not.
type guard struct {
	mu      sync.Mutex
	refused []string
}

func (g *guard) RoundTrip(next http.RoundTripper) http.RoundTripper {
	return roundTripper(func(r *http.Request) (*http.Response, error) {
		calls := callsFromContext(r.Context())
		listing := r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces"
		if listing && (calls == nil || calls.mayList()) {
			calls.record(false)
			return next.RoundTrip(r)
		}
		g.mu.Lock()
		g.refused = append(g.refused, r.Method+" "+r.URL.Path)
		g.mu.Unlock()
		return nil, fmt.Errorf("the console's ServiceAccount made %s %s in the kubernetes mode", r.Method, r.URL.Path)
	})
}

func (g *guard) check(t *testing.T) {
	t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, r := range g.refused {
		t.Errorf("the console's ServiceAccount made %s in the kubernetes mode", r)
	}
}

// calls is what one request has called as the person so far: whether it
// made any call, and whether the person was told what may let the
// ServiceAccount list Namespaces: that a review allowed them to delete a
// Namespace, or that a Namespace they create already exists.
type calls struct {
	mu        sync.Mutex
	made      bool
	mayListOn bool
}

type callsKey struct{}

func callsFromContext(ctx context.Context) *calls {
	c, _ := ctx.Value(callsKey{}).(*calls)
	return c
}

func (c *calls) mayList() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.made || c.mayListOn
}

func (c *calls) record(mayList bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.made = true
	c.mayListOn = c.mayListOn || mayList
}

// recordPerson records the calls a person's client makes in its request's
// calls, and whether a review it asked allowed deleting a Namespace, or a
// Namespace it created already exists.
func recordPerson(next http.RoundTripper) http.RoundTripper {
	return roundTripper(func(r *http.Request) (*http.Response, error) {
		resp, err := next.RoundTrip(r)
		calls := callsFromContext(r.Context())
		if err != nil || calls == nil {
			calls.record(false)
			return resp, err
		}
		mayList := r.Method == http.MethodPost && r.URL.Path == "/api/v1/namespaces" && resp.StatusCode == http.StatusConflict
		if strings.HasSuffix(r.URL.Path, "/selfsubjectaccessreviews") && resp.StatusCode == http.StatusCreated {
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				return nil, err
			}
			resp.Body = io.NopCloser(bytes.NewReader(body))
			var review authorizationv1.SelfSubjectAccessReview
			if err := json.Unmarshal(body, &review); err != nil {
				return nil, fmt.Errorf("decoding a review: %w", err)
			}
			a := review.Spec.ResourceAttributes
			mayList = review.Status.Allowed && a != nil && a.Verb == "delete" && a.Resource == "namespaces"
		}
		calls.record(mayList)
		return resp, nil
	})
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// people is the person's client factory of the tests: it impersonates the
// person as the holos-authenticator Backend does, as oidc:<lowercased email>
// with groups oidc:<lowercased role>.
type people struct{}

func (people) Clientset(ctx context.Context) (kubernetes.Interface, error) {
	cfg, err := personConfig(ctx)
	if err != nil {
		return nil, err
	}
	return kubernetes.NewForConfig(cfg)
}

func (people) Dynamic(ctx context.Context) (dynamic.Interface, error) {
	cfg, err := personConfig(ctx)
	if err != nil {
		return nil, err
	}
	return dynamic.NewForConfig(cfg)
}

// personConfig returns the config of the person of a request.
func personConfig(ctx context.Context) (*rest.Config, error) {
	claims := rpc.ClaimsFromContext(ctx)
	if claims == nil {
		return nil, kubeclient.ErrNoToken
	}
	var groups []string
	for _, role := range claims.Roles {
		groups = append(groups, "oidc:"+strings.ToLower(role))
	}
	cfg := impersonating("oidc:"+strings.ToLower(claims.Email), groups...)
	// JSON, so recordPerson can read the reviews.
	cfg.ContentType = "application/json"
	cfg.Wrap(recordPerson)
	return cfg, nil
}

// console is the console's three services in one mode.
type console struct {
	secrets       *secrets.Handler
	projects      *projects.Handler
	organizations *organizations.Handler
	// guard is the ServiceAccount's guard in the kubernetes mode.
	guard *guard
	// shadow asks RBAC beside each decision in the shadow mode.
	shadow *authz.Shadow
	// authorizer is the handlers' Authorizer, nil in the annotations mode.
	authorizer *authz.Authorizer
}

// testCreateWait is how long a create waits for the controller in the
// tests, which mostly run without one: a create that waits answers pending
// after it.
const testCreateWait = 300 * time.Millisecond

// newConsole builds the handlers as console.Server does, in mode.
func newConsole(t *testing.T, mode authz.Mode) *console {
	t.Helper()
	return newConsoleWith(t, mode, people{})
}

// newConsoleWith builds the handlers in mode with a person's client factory.
func newConsoleWith(t *testing.T, mode authz.Mode, clients kubeclient.Factory) *console {
	t.Helper()
	c := &console{}
	cfg := impersonating(consoleUser, "system:serviceaccounts", "system:serviceaccounts:secrets-manager")
	var a *authz.Authorizer
	if mode != authz.ModeAnnotations {
		reviews := authz.NewReviewer()
		c.shadow = authz.NewShadow(reviews)
		a = &authz.Authorizer{
			Modes: authz.StaticModes(mode), Clients: clients, Reviews: reviews, Shadow: c.shadow,
			SubjectPrefix: "oidc:", CreateWait: testCreateWait,
		}
		c.authorizer = a
		t.Cleanup(c.shadow.Wait)
	}
	if mode == authz.ModeKubernetes {
		c.guard = &guard{}
		cfg.Wrap(c.guard.RoundTrip)
		t.Cleanup(func() { c.guard.check(t) })
	}
	sa := kubernetes.NewForConfigOrDie(cfg)
	orgsK8s := organizations.NewK8sClient(sa, testResolver)
	projectsK8s := projects.NewK8sClient(sa, testResolver)
	c.organizations = organizations.NewHandler(orgsK8s, projectsK8s, false, nil, []string{"owner"}).WithAuthorizer(a)
	c.projects = projects.NewHandler(projectsK8s, organizations.NewOrgGrantResolver(orgsK8s)).WithAuthorizer(a)
	c.secrets = secrets.NewProjectScopedHandler(secrets.NewK8sClient(sa, testResolver), projects.NewProjectGrantResolver(projectsK8s)).WithAuthorizer(a)
	return c
}

// as returns the context of a request by a person, which records the calls
// the request makes for the guard: use it for one request.
func as(email string, roles ...string) context.Context {
	ctx := context.WithValue(context.Background(), callsKey{}, &calls{})
	return rpc.ContextWithClaims(ctx, &rpc.Claims{
		Sub:           "sub-" + email,
		Email:         email,
		EmailVerified: true,
		Roles:         roles,
	})
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// uniqueName returns a name no other test uses.
func uniqueName(prefix string) string {
	return fmt.Sprintf("%s%d", prefix, names.Add(1))
}

func typesParam() types.NamespacedName {
	return types.NamespacedName{Namespace: paramNS, Name: paramName}
}
