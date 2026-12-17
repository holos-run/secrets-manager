// Package config_test checks the kustomize bases under config against a real
// kube-apiserver: it installs the CRDs, the ClusterRoles, the ServiceAccounts
// and their RBAC, and the admission policies, then makes requests as people
// and as the console and controller ServiceAccounts, impersonating each.
//
// The tests need the kube-apiserver, etcd and kubectl binaries setup-envtest
// provisions, named by KUBEBUILDER_ASSETS; make test-go sets it. Without it
// the envtest tests skip.
package config_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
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
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	secretsv1alpha1 "github.com/holos-run/secrets-manager/api/secrets/v1alpha1"
	"github.com/holos-run/secrets-manager/controller"
)

const (
	// installNamespace holds the ServiceAccounts and the policy param.
	installNamespace = "secrets-manager"
	domain           = "holos.run"

	consoleUser    = "system:serviceaccount:secrets-manager:secrets-manager-console"
	controllerUser = "system:serviceaccount:secrets-manager:secrets-manager-controller"

	// alice may create organizations. bob may create Namespaces, but not
	// organizations.
	alice = "oidc:alice@example.com"
	bob   = "oidc:bob@example.com"
	carol = "oidc:carol@example.com"

	// automationUser, dave and robot may create Namespaces: a
	// ServiceAccount, a person of another authenticator, whose name has
	// another prefix than the param's subjectPrefix, and a user a client
	// certificate names.
	automationUser = "system:serviceaccount:example:automation"
	dave           = "keycloak:dave@example.com"
	robot          = "robot"

	managedByLabel    = "app.kubernetes.io/managed-by"
	resourceTypeLabel = domain + "/resource-type"
	organizationLabel = domain + "/organization"
	projectLabel      = domain + "/project"
	creatorAnnotation = domain + "/creator"
)

var (
	scheme = runtime.NewScheme()

	// testEnv is nil when KUBEBUILDER_ASSETS is unset.
	testEnv *envtest.Environment
	// adminConfig is a member of system:masters.
	adminConfig *rest.Config
	admin       client.Client

	// names numbers the organizations and projects the tests create, so each
	// test has its own.
	names atomic.Int64
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(secretsv1alpha1.AddToScheme(scheme))
}

func TestMain(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		fmt.Fprintln(os.Stderr, "KUBEBUILDER_ASSETS is not set: skipping the envtest tests; run make test-go")
		return m.Run()
	}

	testEnv = &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("crd", "bases")},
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
	admin, err = client.New(cfg, client.Options{Scheme: scheme})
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

// install applies the bases the way the distribution does, then grants the
// people of the tests what the distribution would, and waits until the API
// server enforces every policy.
func install(ctx context.Context) error {
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: installNamespace}}
	if err := admin.Create(ctx, ns); err != nil {
		return err
	}
	// deploy renders the console in the annotations mode, whose rules the
	// shadow mode keeps, and the kubernetes directory adds a ClusterRole of
	// its own; apply them too, so every base is known to build and be
	// accepted by the API server.
	for _, dir := range []string{"rbac", "deploy", "deploy/console/shadow", "deploy/console/kubernetes", "policy"} {
		objs, err := kustomize(dir)
		if err != nil {
			return err
		}
		for _, obj := range objs {
			if err := admin.Create(ctx, obj); err != nil && !apierrors.IsAlreadyExists(err) {
				return fmt.Errorf("%s: creating %s %s: %w", dir, obj.GetKind(), obj.GetName(), err)
			}
		}
	}

	for _, b := range []struct{ user, role string }{
		{alice, "holos-org-creator"},
		{alice, "holos-namespace-creator"},
		{bob, "holos-namespace-creator"},
		{automationUser, "holos-namespace-creator"},
		{dave, "holos-namespace-creator"},
		{robot, "holos-namespace-creator"},
	} {
		crb := &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: b.role + "-" + strings.TrimPrefix(b.user, "oidc:")},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: b.role},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: b.user}},
		}
		if err := grantErr(ctx, crb); err != nil {
			return err
		}
	}
	return waitForPolicies(ctx)
}

// waitForPolicies returns once the API server enforces every policy install
// created. The admission plugin loads policies and bindings from informers,
// one for each kind, and rebuilds from both at once, so a sentinel policy and
// binding created after all the others is enforced only once all of them are.
// The param informer starts with the first policy, so wait for a request
// that needs the param to be admitted as well.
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
			Validations: []admissionregistrationv1.Validation{{
				Expression: "object.metadata.name != 'test-sentinel'",
			}},
		},
	}
	binding := &admissionregistrationv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "test-sentinel"},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName:        "test-sentinel",
			ValidationActions: []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny},
		},
	}
	if err := admin.Create(ctx, policy); err != nil {
		return err
	}
	if err := admin.Create(ctx, binding); err != nil {
		return err
	}

	err := wait.PollUntilContextCancel(ctx, 100*time.Millisecond, true, func(ctx context.Context) (bool, error) {
		cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "test-sentinel"}}
		err := admin.Create(ctx, cm, client.DryRunAll)
		return err != nil && strings.Contains(err.Error(), "test-sentinel"), nil
	})
	if err != nil {
		return fmt.Errorf("waiting for the sentinel policy: %w", err)
	}
	alices, err := impersonate(alice)
	if err != nil {
		return err
	}
	err = wait.PollUntilContextCancel(ctx, 100*time.Millisecond, true, func(ctx context.Context) (bool, error) {
		return alices.Create(ctx, organizationNamespace("param-probe", alice), client.DryRunAll) == nil, nil
	})
	if err != nil {
		return fmt.Errorf("waiting for the policy param: %w", err)
	}
	return nil
}

// kustomize builds a directory under config with the kubectl that
// setup-envtest provisions beside kube-apiserver.
func kustomize(dir string) ([]*unstructured.Unstructured, error) {
	kubectl := filepath.Join(os.Getenv("KUBEBUILDER_ASSETS"), "kubectl")
	var stdout, stderr bytes.Buffer
	cmd := exec.Command(kubectl, "kustomize", dir)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("kubectl kustomize %s: %w: %s", dir, err, stderr.String())
	}
	return decode(&stdout)
}

// decode reads a stream of YAML documents into objects.
func decode(r io.Reader) ([]*unstructured.Unstructured, error) {
	var objs []*unstructured.Unstructured
	dec := utilyaml.NewYAMLOrJSONDecoder(r, 4096)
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

// as returns a client that impersonates a person, or a ServiceAccount when
// user is a ServiceAccount user name.
func as(t *testing.T, user string, groups ...string) client.Client {
	t.Helper()
	c, err := impersonate(user, groups...)
	if err != nil {
		t.Fatalf("building client for %s: %v", user, err)
	}
	return c
}

// impersonate returns a client that impersonates user, in groups and in the
// groups the API server would add: the groups userGroups returns.
func impersonate(user string, groups ...string) (client.Client, error) {
	cfg := rest.CopyConfig(adminConfig)
	cfg.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: userGroups(user, groups...)}
	return client.New(cfg, client.Options{Scheme: scheme})
}

// userGroups returns the groups a client from as(user, groups...) has, in
// the order the API server sees them.
func userGroups(user string, groups ...string) []string {
	groups = append(slices.Clone(groups), "system:authenticated")
	if sa, ok := strings.CutPrefix(user, "system:serviceaccount:"); ok {
		ns, _, _ := strings.Cut(sa, ":")
		groups = append(groups, "system:serviceaccounts", "system:serviceaccounts:"+ns)
	}
	return groups
}

// requireAllowed fails the test if the request was refused.
func requireAllowed(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("want allowed, got: %v", err)
	}
}

// requireDeniedByOneOf fails the test unless one of the named admission
// policies refused the request, with a message containing message, if any.
// The API server reports the first policy that refuses a request, and
// evaluates the policies in no set order.
func requireDeniedByOneOf(t *testing.T, err error, policies []string, message string) {
	t.Helper()
	if err == nil {
		t.Fatalf("want denied by one of %v, got allowed", policies)
	}
	if !apierrors.IsForbidden(err) && !apierrors.IsInvalid(err) {
		t.Fatalf("want denied by one of %v, got: %v", policies, err)
	}
	if !slices.ContainsFunc(policies, func(p string) bool {
		return strings.Contains(err.Error(), fmt.Sprintf("ValidatingAdmissionPolicy '%s'", p))
	}) {
		t.Fatalf("want denied by one of %v, got: %v", policies, err)
	}
	if !strings.Contains(err.Error(), message) {
		t.Fatalf("want denied with %q, got: %v", message, err)
	}
}

// requireDenied fails the test unless the named admission policy refused
// the request with a message containing message, so a test cannot pass on a
// refusal by another validation of the same policy.
func requireDenied(t *testing.T, err error, policy, message string) {
	t.Helper()
	if err == nil {
		t.Fatalf("want denied by %s (%q), got allowed", policy, message)
	}
	if !apierrors.IsForbidden(err) && !apierrors.IsInvalid(err) {
		t.Fatalf("want denied by %s (%q), got: %v", policy, message, err)
	}
	if want := fmt.Sprintf("ValidatingAdmissionPolicy '%s'", policy); !strings.Contains(err.Error(), want) {
		t.Fatalf("want denied by %s (%q), got: %v", policy, message, err)
	}
	if message == "" || !strings.Contains(err.Error(), message) {
		t.Fatalf("want denied by %s with %q, got: %v", policy, message, err)
	}
}

func objectKey(namespace, name string) client.ObjectKey {
	return client.ObjectKey{Namespace: namespace, Name: name}
}

// uniqueName returns a name no other test uses.
func uniqueName(prefix string) string {
	return fmt.Sprintf("%s%d", prefix, names.Add(1))
}

func organizationNamespace(org, creator string) *corev1.Namespace {
	return &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: "holos-org-" + org,
			Labels: map[string]string{
				managedByLabel:    domain,
				resourceTypeLabel: "organization",
				organizationLabel: org,
			},
			Annotations: map[string]string{creatorAnnotation: creator},
		},
	}
}

func projectNamespace(project, org, creator string) *corev1.Namespace {
	ns := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: "holos-prj-" + project,
			Labels: map[string]string{
				managedByLabel:    domain,
				resourceTypeLabel: "project",
				projectLabel:      project,
			},
			Annotations: map[string]string{creatorAnnotation: creator},
		},
	}
	if org != "" {
		ns.Labels[organizationLabel] = org
	}
	return ns
}

// bind binds a ClusterRole to a user in a namespace as the cluster admin, as
// the controller does for the creator of an organization or project, and
// returns once the binding is in force.
func bind(t *testing.T, namespace, user, clusterRole string) {
	t.Helper()
	grant(t, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: clusterRole + "-" + strings.TrimPrefix(user, "oidc:")},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: clusterRole},
		Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: user}},
	})
}

// grant creates a RoleBinding or ClusterRoleBinding of one user as the
// cluster admin, and returns once the API server's authorizer applies it.
func grant(t *testing.T, binding client.Object) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := grantErr(ctx, binding); err != nil {
		t.Fatal(err)
	}
}

// grantErr creates a RoleBinding or ClusterRoleBinding of one user as the
// cluster admin, and returns once the API server's authorizer applies it.
//
// The RBAC authorizer, which also answers the authorizer checks of the
// admission policies and the escalation check of a RoleBinding, reads
// bindings and roles from informers. A binding is in force a moment after
// its create returns, and under load a request sent right after it is
// refused. So grantErr asks, by SubjectAccessReview, the first verb and
// resource of each rule of the bound role that the user was refused before
// the create, and polls until the authorizer allows every one. A rule the
// user held already needs no wait.
func grantErr(ctx context.Context, binding client.Object) error {
	var (
		namespace string
		ref       rbacv1.RoleRef
		subjects  []rbacv1.Subject
	)
	switch b := binding.(type) {
	case *rbacv1.RoleBinding:
		namespace, ref, subjects = b.Namespace, b.RoleRef, b.Subjects
	case *rbacv1.ClusterRoleBinding:
		ref, subjects = b.RoleRef, b.Subjects
	default:
		return fmt.Errorf("grant: want a RoleBinding or ClusterRoleBinding, got %T", binding)
	}
	if len(subjects) != 1 || (subjects[0].Kind != rbacv1.UserKind && subjects[0].Kind != rbacv1.ServiceAccountKind) {
		return fmt.Errorf("grant: want one User or ServiceAccount subject, got %+v", subjects)
	}
	user := subjects[0].Name
	if subjects[0].Kind == rbacv1.ServiceAccountKind {
		user = "system:serviceaccount:" + subjects[0].Namespace + ":" + subjects[0].Name
	}

	var rules []rbacv1.PolicyRule
	switch ref.Kind {
	case "Role":
		role := &rbacv1.Role{}
		if err := admin.Get(ctx, objectKey(namespace, ref.Name), role); err != nil {
			return fmt.Errorf("grant: reading Role %s/%s: %w", namespace, ref.Name, err)
		}
		rules = role.Rules
	case "ClusterRole":
		role := &rbacv1.ClusterRole{}
		if err := admin.Get(ctx, objectKey("", ref.Name), role); err != nil {
			return fmt.Errorf("grant: reading ClusterRole %s: %w", ref.Name, err)
		}
		rules = role.Rules
	default:
		return fmt.Errorf("grant: unknown role kind %q", ref.Kind)
	}

	var refused []authorizationv1.SubjectAccessReviewSpec
	for _, rule := range rules {
		spec := ruleReview(namespace, user, rule)
		allowed, err := reviewAllowed(ctx, spec)
		if err != nil {
			return err
		}
		if !allowed {
			refused = append(refused, spec)
		}
	}

	if err := admin.Create(ctx, binding); err != nil {
		return fmt.Errorf("grant: binding %s %s to %s in %q: %w", ref.Kind, ref.Name, user, namespace, err)
	}

	err := wait.PollUntilContextCancel(ctx, 50*time.Millisecond, true, func(ctx context.Context) (bool, error) {
		for len(refused) > 0 {
			allowed, err := reviewAllowed(ctx, refused[0])
			if err != nil || !allowed {
				return false, err
			}
			refused = refused[1:]
		}
		return true, nil
	})
	if err != nil {
		return fmt.Errorf("grant: waiting for %s %s of %s in %q to be in force: %w", ref.Kind, ref.Name, user, namespace, err)
	}
	return nil
}

// ruleReview returns the review that asks whether user may make the first
// request rule allows, in namespace, or cluster wide for "".
func ruleReview(namespace, user string, rule rbacv1.PolicyRule) authorizationv1.SubjectAccessReviewSpec {
	spec := authorizationv1.SubjectAccessReviewSpec{User: user, Groups: userGroups(user)}
	verb := rule.Verbs[0]
	if len(rule.NonResourceURLs) > 0 {
		spec.NonResourceAttributes = &authorizationv1.NonResourceAttributes{Path: rule.NonResourceURLs[0], Verb: verb}
		return spec
	}
	resource, subresource, _ := strings.Cut(rule.Resources[0], "/")
	attrs := &authorizationv1.ResourceAttributes{
		Namespace:   namespace,
		Verb:        verb,
		Group:       rule.APIGroups[0],
		Resource:    resource,
		Subresource: subresource,
	}
	if len(rule.ResourceNames) > 0 {
		attrs.Name = rule.ResourceNames[0]
	}
	spec.ResourceAttributes = attrs
	return spec
}

// reviewAllowed asks the API server's authorizer spec.
func reviewAllowed(ctx context.Context, spec authorizationv1.SubjectAccessReviewSpec) (bool, error) {
	review := &authorizationv1.SubjectAccessReview{Spec: spec}
	if err := admin.Create(ctx, review); err != nil {
		return false, fmt.Errorf("grant: asking a SubjectAccessReview: %w", err)
	}
	return review.Status.Allowed, nil
}

// fixture is an organization and a project in it, both created by alice, who
// owns both.
type fixture struct {
	org, orgNamespace, project, projectNamespace string
}

// newFixture creates an organization and a project as alice, and binds her
// owner of each as the controller would.
func newFixture(t *testing.T) fixture {
	t.Helper()
	return newNamedFixture(t, uniqueName("acme"), uniqueName("api"))
}

// newNamedFixture is newFixture with the names of the organization and the
// project.
func newNamedFixture(t *testing.T, org, project string) fixture {
	t.Helper()
	ctx := context.Background()
	f := fixture{org: org, project: project}

	orgNS := organizationNamespace(f.org, alice)
	requireAllowed(t, as(t, alice).Create(ctx, orgNS))
	f.orgNamespace = orgNS.Name
	bind(t, f.orgNamespace, alice, "holos-org-owner")

	projectNS := projectNamespace(f.project, f.org, alice)
	requireAllowed(t, as(t, alice).Create(ctx, projectNS))
	f.projectNamespace = projectNS.Name
	bind(t, f.projectNamespace, alice, "holos-project-owner")
	bindConsole(t, f.projectNamespace)
	return f
}

// bindConsole binds the console its rights on the Secrets of a project as
// the cluster admin, as the controller does (ConsoleSecretsReconciler), and
// returns once the binding is in force.
func bindConsole(t *testing.T, namespace string) {
	t.Helper()
	ns, name, _ := strings.Cut(strings.TrimPrefix(consoleUser, "system:serviceaccount:"), ":")
	grant(t, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: controller.ConsoleSecretsRole},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: controller.ConsoleSecretsRole},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: ns, Name: name}},
	})
}
