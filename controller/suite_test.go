package controller

// The tests run each reconciler against a real kube-apiserver with the
// bases under config installed: the CRDs, the ClusterRoles, the ServiceAccounts
// and their RBAC, and the admission policies. The reconcilers read from the
// controller's own cache and write as the controller's ServiceAccount,
// impersonated, so the controller fence and its RBAC hold for every write, as
// in a cluster. People are impersonated too. There is no garbage collector in
// envtest, so the objects of a deleted owner stay, as they may for a while in
// a cluster.
//
// The tests need the kube-apiserver, etcd and kubectl binaries setup-envtest
// provisions, named by KUBEBUILDER_ASSETS; make test-go sets it. Without it
// they skip.

import (
	"bytes"
	"context"
	"encoding/json"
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
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/wait"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	"github.com/holos-run/secrets-manager/console/resolver"
)

const (
	domain = "holos.run"

	alice = "oidc:alice@example.com"
	bob   = "oidc:bob@example.com"
	carol = "oidc:carol@example.com"
	robot = "system:serviceaccount:default:robot"

	consoleUser = "system:serviceaccount:secrets-manager:secrets-manager-console"
)

var (
	// testEnv is nil when KUBEBUILDER_ASSETS is unset.
	testEnv     *envtest.Environment
	adminConfig *rest.Config
	// admin is a member of system:masters.
	admin client.Client
	// mgr is the controller's manager, impersonating its ServiceAccount, with
	// its cache started and no reconcilers.
	mgr manager.Manager

	testConfig = Config{
		Resolver:       &resolver.Resolver{NamespacePrefix: "holos-", OrganizationPrefix: "org-", ProjectPrefix: "prj-", MetadataDomain: domain},
		SubjectPrefix:  DefaultSubjectPrefix,
		ControllerUser: DefaultControllerUser,
		ConsoleUser:    DefaultConsoleUser,
		Param:          DefaultParam,
	}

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
	ctrl.SetLogger(zap.New(zap.WriteTo(io.Discard)))

	testEnv = &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "config", "crd", "bases")},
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
	admin, err = client.New(cfg, client.Options{Scheme: NewScheme()})
	if err != nil {
		fmt.Fprintf(os.Stderr, "building client: %v\n", err)
		return 1
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	installCtx, installCancel := context.WithTimeout(ctx, 2*time.Minute)
	defer installCancel()
	if err := install(installCtx); err != nil {
		fmt.Fprintf(os.Stderr, "installing config: %v\n", err)
		return 1
	}

	mgr, err = NewManager(controllerConfig(), Options{
		Config:                 testConfig,
		MetricsBindAddress:     "0",
		HealthProbeBindAddress: "0",
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "building the manager: %v\n", err)
		return 1
	}
	done := make(chan error, 1)
	go func() { done <- mgr.Start(ctx) }()
	if !mgr.GetCache().WaitForCacheSync(installCtx) {
		fmt.Fprintln(os.Stderr, "waiting for the cache to sync")
		return 1
	}
	code := m.Run()
	cancel()
	if err := <-done; err != nil {
		fmt.Fprintf(os.Stderr, "running the manager: %v\n", err)
		return 1
	}
	return code
}

// controllerConfig returns a config that impersonates the controller's
// ServiceAccount.
func controllerConfig() *rest.Config {
	cfg := rest.CopyConfig(adminConfig)
	cfg.Impersonate = rest.ImpersonationConfig{UserName: DefaultControllerUser, Groups: userGroups(DefaultControllerUser)}
	return cfg
}

// install applies the bases the way the distribution does, in the kubernetes
// mode, grants alice and the robot ServiceAccount what the distribution would
// grant organization creators, and waits until the API server enforces every
// policy.
func install(ctx context.Context) error {
	if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: DefaultParam.Namespace}}); err != nil {
		return err
	}
	for _, dir := range []string{"rbac", "deploy", "policy"} {
		objs, err := kustomize(filepath.Join("..", "config", dir))
		if err != nil {
			return err
		}
		for _, obj := range objs {
			if obj.GetKind() == "ConfigMap" && obj.GetName() == DefaultParam.Name {
				obj.SetAnnotations(map[string]string{testConfig.ModeAnnotation(): string(ModeKubernetes)})
			}
			if err := admin.Create(ctx, obj); err != nil && !apierrors.IsAlreadyExists(err) {
				return fmt.Errorf("%s: creating %s %s: %w", dir, obj.GetKind(), obj.GetName(), err)
			}
		}
	}
	for _, user := range []string{alice, robot} {
		for _, role := range []string{"holos-org-creator", "holos-namespace-creator"} {
			subject := rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: user}
			if user == robot {
				subject = rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: "default", Name: "robot"}
			}
			crb := &rbacv1.ClusterRoleBinding{
				ObjectMeta: metav1.ObjectMeta{Name: role + "-" + strings.NewReplacer(":", "-", "@", "-").Replace(user)},
				RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role},
				Subjects:   []rbacv1.Subject{subject},
			}
			if err := admin.Create(ctx, crb); err != nil {
				return err
			}
		}
	}
	return waitForPolicies(ctx)
}

// waitForPolicies returns once the API server enforces every policy install
// created: the admission plugin loads policies and bindings together, so a
// sentinel created after them all is enforced only once they all are. Then it
// waits for a request that needs the param to be admitted.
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
	return waitForParam(ctx)
}

// waitForParam returns once the API server admits a request that needs the
// policy param.
func waitForParam(ctx context.Context) error {
	alices, err := impersonate(alice)
	if err != nil {
		return err
	}
	return wait.PollUntilContextCancel(ctx, 100*time.Millisecond, true, func(ctx context.Context) (bool, error) {
		return alices.Create(ctx, organizationNamespace("param-probe", alice), client.DryRunAll) == nil, nil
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

// as returns a client that impersonates a user.
func as(t *testing.T, user string) client.Client {
	t.Helper()
	c, err := impersonate(user)
	if err != nil {
		t.Fatalf("building client for %s: %v", user, err)
	}
	return c
}

func impersonate(user string) (client.Client, error) {
	return impersonateGroups(user, userGroups(user))
}

// asMember returns a client that impersonates a user who is a member of
// groups, besides system:authenticated.
func asMember(t *testing.T, user string, groups ...string) client.Client {
	t.Helper()
	c, err := impersonateGroups(user, append(userGroups(user), groups...))
	if err != nil {
		t.Fatalf("building client for %s: %v", user, err)
	}
	return c
}

func impersonateGroups(user string, groups []string) (client.Client, error) {
	cfg := rest.CopyConfig(adminConfig)
	cfg.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: groups}
	return client.New(cfg, client.Options{Scheme: NewScheme()})
}

// userGroups returns the groups the API server gives an impersonated user, in
// its order.
func userGroups(user string) []string {
	groups := []string{"system:authenticated"}
	if sa, ok := strings.CutPrefix(user, "system:serviceaccount:"); ok {
		ns, _, _ := strings.Cut(sa, ":")
		groups = append(groups, "system:serviceaccounts", "system:serviceaccounts:"+ns)
	}
	return groups
}

// creatorGroups returns the creator-groups annotation of an object a user
// creates.
func creatorGroups(t *testing.T, user string) string {
	t.Helper()
	b, err := json.Marshal(userGroups(user))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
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

// synced waits until the controller's cache holds obj at its resource version.
func synced(t *testing.T, obj client.Object) {
	t.Helper()
	key := client.ObjectKeyFromObject(obj)
	cached, ok := obj.DeepCopyObject().(client.Object)
	if !ok {
		t.Fatalf("%T is not a client.Object", obj)
	}
	err := wait.PollUntilContextTimeout(context.Background(), 20*time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
		if err := mgr.GetClient().Get(ctx, key, cached); err != nil {
			return false, client.IgnoreNotFound(err)
		}
		return cached.GetResourceVersion() == obj.GetResourceVersion(), nil
	})
	if err != nil {
		t.Fatalf("waiting for the cache to hold %T %s at %s: %v", obj, key, obj.GetResourceVersion(), err)
	}
}

// gone waits until the controller's cache no longer holds obj.
func gone(t *testing.T, obj client.Object) {
	t.Helper()
	cached, _ := obj.DeepCopyObject().(client.Object)
	err := wait.PollUntilContextTimeout(context.Background(), 20*time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
		err := mgr.GetClient().Get(ctx, client.ObjectKeyFromObject(obj), cached)
		return apierrors.IsNotFound(err), client.IgnoreNotFound(err)
	})
	if err != nil {
		t.Fatalf("waiting for the cache to drop %T %s: %v", obj, client.ObjectKeyFromObject(obj), err)
	}
}

// nextSecond waits until the second after obj was created, so an object
// created next has a later creation time: creation times have a resolution
// of one second.
func nextSecond(obj client.Object) {
	time.Sleep(time.Until(obj.GetCreationTimestamp().Add(time.Second)))
}

// setMode sets the authorization mode of the param and waits for the cache
// to see it. It restores the kubernetes mode when the test ends.
func setMode(t *testing.T, mode Mode) {
	t.Helper()
	update := func(mode Mode) {
		var cm corev1.ConfigMap
		must(t, admin.Get(context.Background(), DefaultParam, &cm))
		cm.Annotations[testConfig.ModeAnnotation()] = string(mode)
		must(t, admin.Update(context.Background(), &cm))
		synced(t, &cm)
	}
	update(mode)
	t.Cleanup(func() { update(ModeKubernetes) })
}

// withoutParam deletes the policy param and waits for the cache to drop it.
// When the test ends it restores the param, and waits for the policies to
// admit requests with it.
func withoutParam(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	var cm corev1.ConfigMap
	must(t, admin.Get(ctx, DefaultParam, &cm))
	must(t, admin.Delete(ctx, &cm))
	gone(t, &cm)
	t.Cleanup(func() {
		restored := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   cm.Namespace,
				Name:        cm.Name,
				Labels:      cm.Labels,
				Annotations: cm.Annotations,
			},
			Data: cm.Data,
		}
		must(t, admin.Create(ctx, restored))
		synced(t, restored)
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		must(t, waitForParam(ctx))
	})
}

func organizationNamespace(org, creator string) *corev1.Namespace {
	return &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: "holos-org-" + org,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": domain,
				domain + "/resource-type":      "organization",
				domain + "/organization":       org,
			},
			Annotations: map[string]string{domain + "/creator": creator},
		},
	}
}

func projectNamespace(project, org, creator string) *corev1.Namespace {
	return &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: "holos-prj-" + project,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": domain,
				domain + "/resource-type":      "project",
				domain + "/organization":       org,
				domain + "/project":            project,
			},
			Annotations: map[string]string{domain + "/creator": creator},
		},
	}
}

// bind binds a ClusterRole to a user in a namespace as the cluster admin.
func bind(t *testing.T, namespace, user, clusterRole string) *rbacv1.RoleBinding {
	t.Helper()
	rb := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: uniqueName("test-")},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: clusterRole},
		Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: user}},
	}
	must(t, admin.Create(context.Background(), rb))
	return rb
}

// fixture is an organization and a project in it, both created by alice, who
// is bound owner of both by the cluster admin.
type fixture struct {
	org, orgNamespace, project, projectNamespace string
	projectOwner                                 *rbacv1.RoleBinding
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	ctx := context.Background()
	f := fixture{org: uniqueName("acme"), project: uniqueName("api")}

	org := organizationNamespace(f.org, alice)
	must(t, as(t, alice).Create(ctx, org))
	f.orgNamespace = org.Name
	bind(t, f.orgNamespace, alice, "holos-org-owner")

	project := projectNamespace(f.project, f.org, alice)
	must(t, as(t, alice).Create(ctx, project))
	f.projectNamespace = project.Name
	f.projectOwner = bind(t, f.projectNamespace, alice, "holos-project-owner")
	synced(t, project)
	return f
}

// newSecret creates a holos Secret in a namespace as a user, and waits for the
// cache to hold its metadata.
func newSecret(t *testing.T, user, namespace, name string) *metav1.PartialObjectMetadata {
	t.Helper()
	s := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   namespace,
			Name:        name,
			Labels:      map[string]string{"app.kubernetes.io/managed-by": domain},
			Annotations: map[string]string{domain + "/creator": user},
		},
		StringData: map[string]string{"password": "example-not-a-secret"},
	}
	must(t, as(t, user).Create(context.Background(), s))
	m := SecretMetadata()
	m.ObjectMeta = s.ObjectMeta
	synced(t, m)
	must(t, mgr.GetClient().Get(context.Background(), client.ObjectKeyFromObject(m), m))
	return m
}

// request returns the reconcile request of an object.
func request(obj client.Object) ctrl.Request {
	return ctrl.Request{NamespacedName: client.ObjectKeyFromObject(obj)}
}

// recorder discards Events.
func recorder() events.EventRecorder { return &events.FakeRecorder{} }

// hasSubject reports whether a RoleBinding binds exactly the one subject.
func hasSubject(rb *rbacv1.RoleBinding, kind, name string) bool {
	return len(rb.Subjects) == 1 && rb.Subjects[0].Kind == kind && rb.Subjects[0].Name == name
}

// bindingsTo returns the RoleBindings to a role in a namespace.
func bindingsTo(t *testing.T, namespace, kind, role string) []rbacv1.RoleBinding {
	t.Helper()
	var list rbacv1.RoleBindingList
	must(t, admin.List(context.Background(), &list, client.InNamespace(namespace)))
	return slices.DeleteFunc(list.Items, func(rb rbacv1.RoleBinding) bool {
		return rb.RoleRef.Kind != kind || rb.RoleRef.Name != role
	})
}
