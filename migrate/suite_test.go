package migrate

// The envtest tests run the conversion against a real kube-apiserver with
// the bases under config installed: the CRDs, the ClusterRoles, the
// ServiceAccounts and their RBAC, and the admission policies. The reconcilers
// read from the controller's own cache and write as the controller's
// ServiceAccount, impersonated, so the controller fence and its RBAC hold for
// every write, as in a cluster. The console's ServiceAccount, impersonated,
// writes the share annotations, as only it may. There is no garbage
// collector in envtest.
//
// The tests need the kube-apiserver, etcd and kubectl binaries setup-envtest
// provisions, named by KUBEBUILDER_ASSETS; make test-go sets it. Without it
// they skip.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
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

	"github.com/holos-run/secrets-manager/console/secrets"
	"github.com/holos-run/secrets-manager/controller"
)

const (
	alice = "oidc:alice@example.com"
	carol = "oidc:carol@example.com"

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
	admin, err = client.New(cfg, client.Options{Scheme: controller.NewScheme()})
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

	mgr, err = controller.NewManager(impersonating(controller.DefaultControllerUser), controller.Options{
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

// impersonating returns a config that impersonates a user.
func impersonating(user string) *rest.Config {
	cfg := rest.CopyConfig(adminConfig)
	cfg.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: userGroups(user)}
	return cfg
}

// install applies the bases the way the distribution does, in the shadow
// mode, grants alice what the distribution would grant organization
// creators, and waits until the API server enforces every policy.
func install(ctx context.Context) error {
	if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: controller.DefaultParam.Namespace}}); err != nil {
		return err
	}
	for _, dir := range []string{"rbac", "deploy", "policy"} {
		objs, err := kustomize(filepath.Join("..", "config", dir))
		if err != nil {
			return err
		}
		for _, obj := range objs {
			if obj.GetKind() == "ConfigMap" && obj.GetName() == controller.DefaultParam.Name {
				obj.SetAnnotations(map[string]string{testConfig.ModeAnnotation(): string(controller.ModeShadow)})
			}
			if err := admin.Create(ctx, obj); err != nil && !apierrors.IsAlreadyExists(err) {
				return fmt.Errorf("%s: creating %s %s: %w", dir, obj.GetKind(), obj.GetName(), err)
			}
		}
	}
	for _, role := range []string{"holos-org-creator", "holos-namespace-creator"} {
		crb := &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: role + "-alice"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: alice}},
		}
		if err := admin.Create(ctx, crb); err != nil {
			return err
		}
	}
	return waitForPolicies(ctx)
}

// waitForPolicies returns once the API server enforces every policy install
// created, and admits a request that needs the param.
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
	alices, err := impersonate(alice)
	if err != nil {
		return err
	}
	return wait.PollUntilContextCancel(ctx, 100*time.Millisecond, true, func(ctx context.Context) (bool, error) {
		probe := organizationNamespace("param-probe", nil)
		probe.Annotations = map[string]string{testConfig.CreatorAnnotation(): alice}
		return alices.Create(ctx, probe, client.DryRunAll) == nil, nil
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
	return client.New(impersonating(user), client.Options{Scheme: controller.NewScheme()})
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

// setMode sets the authorization mode of the param and waits for the cache
// to see it. It restores the shadow mode when the test ends.
func setMode(t *testing.T, mode controller.Mode) {
	t.Helper()
	update := func(mode controller.Mode) {
		var cm corev1.ConfigMap
		must(t, admin.Get(context.Background(), controller.DefaultParam, &cm))
		cm.Annotations[testConfig.ModeAnnotation()] = string(mode)
		must(t, admin.Update(context.Background(), &cm))
		synced(t, &cm)
	}
	update(mode)
	t.Cleanup(func() { update(controller.ModeShadow) })
}

// shares returns the share annotations of user and role grants.
func shares(t *testing.T, users, roles []secrets.AnnotationGrant) map[string]string {
	t.Helper()
	a := map[string]string{}
	if users != nil {
		a[domain+"/share-users"] = grantsJSON(t, users...)
	}
	if roles != nil {
		a[domain+"/share-roles"] = grantsJSON(t, roles...)
	}
	return a
}

func organizationNamespace(org string, annotations map[string]string) *corev1.Namespace {
	return &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: "holos-org-" + org,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": domain,
				domain + "/resource-type":      "organization",
				domain + "/organization":       org,
			},
			Annotations: annotations,
		},
	}
}

func projectNamespace(project, org string, annotations map[string]string) *corev1.Namespace {
	return &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: "holos-prj-" + project,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": domain,
				domain + "/resource-type":      "project",
				domain + "/organization":       org,
				domain + "/project":            project,
			},
			Annotations: annotations,
		},
	}
}

// newNamespace creates a Namespace as the console, as it does in the
// annotations and shadow modes, and waits for the cache to hold it.
func newNamespace(t *testing.T, ns *corev1.Namespace) *corev1.Namespace {
	t.Helper()
	must(t, as(t, consoleUser).Create(context.Background(), ns))
	synced(t, ns)
	if ns.Labels[domain+"/resource-type"] == "project" {
		bindConsole(t, ns.Name)
	}
	return ns
}

// bindConsole binds the console its rights on the Secrets of a project, as
// the controller does (controller.ConsoleSecretsReconciler), and returns
// once the authorizer lets the console patch a Secret there.
func bindConsole(t *testing.T, namespace string) {
	t.Helper()
	ctx := context.Background()
	ns, name, _ := strings.Cut(strings.TrimPrefix(consoleUser, "system:serviceaccount:"), ":")
	must(t, admin.Create(ctx, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: controller.ConsoleSecretsRole},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: controller.ConsoleSecretsRole},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: ns, Name: name}},
	}))
	console := as(t, consoleUser)
	err := wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 30*time.Second, true, func(ctx context.Context) (bool, error) {
		review := &authorizationv1.SelfSubjectAccessReview{Spec: authorizationv1.SelfSubjectAccessReviewSpec{
			ResourceAttributes: &authorizationv1.ResourceAttributes{Namespace: namespace, Verb: "patch", Version: "v1", Resource: "secrets"},
		}}
		if err := console.Create(ctx, review); err != nil {
			return false, err
		}
		return review.Status.Allowed, nil
	})
	must(t, err)
}

// newSecret creates a holos Secret with share annotations as the console,
// and waits for the cache to hold its metadata.
func newSecret(t *testing.T, namespace, name string, annotations map[string]string) *metav1.PartialObjectMetadata {
	t.Helper()
	s := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   namespace,
			Name:        name,
			Labels:      map[string]string{"app.kubernetes.io/managed-by": domain},
			Annotations: annotations,
		},
		StringData: map[string]string{"password": "example-not-a-secret"},
	}
	must(t, as(t, consoleUser).Create(context.Background(), s))
	m := controller.SecretMetadata()
	m.ObjectMeta = s.ObjectMeta
	synced(t, m)
	must(t, mgr.GetClient().Get(context.Background(), client.ObjectKeyFromObject(m), m))
	return m
}

// request returns the reconcile request of a Namespace.
func request(namespace string) ctrl.Request {
	return ctrl.Request{NamespacedName: client.ObjectKey{Name: namespace}}
}

// recorder discards Events.
func recorder() events.EventRecorder { return &events.FakeRecorder{} }
