package modes_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"

	"github.com/holos-run/secrets-manager/console/authz"
	"github.com/holos-run/secrets-manager/console/secrets"
	"github.com/holos-run/secrets-manager/controller"
)

// The people of a fixture. Each holds the same access through the share
// annotations, which decide in the annotations and shadow modes, and through
// RoleBindings, which decide in the kubernetes mode, as the migration would
// convert them; erin and dave show where the two models differ.
const (
	// alice owns the organization and the project, and every Secret.
	alice = "alice@example.com"
	// bob is an editor of the organization and the project.
	bob = "bob@example.com"
	// carol is a viewer of the organization and the project.
	carol = "carol@example.com"
	// dave owns the db Secret alone: in RBAC its per-secret editor Role.
	dave = "dave@example.com"
	// erin holds the cluster's edit role in the project (editRole, as envtest
	// runs no aggregation controller), and no holos role.
	erin = "erin@example.com"
	// frank is a member of the Platform role, a viewer of the project.
	frank = "frank@example.com"
	// gina holds nothing.
	gina = "gina@example.com"

	platform = "Platform"
)

// fixture is an organization and a project of it with two Secrets, db and
// api.
type fixture struct {
	org, project     string
	orgNS, projectNS string
}

func grants(t *testing.T, gs ...secrets.AnnotationGrant) string {
	t.Helper()
	b, err := json.Marshal(gs)
	must(t, err)
	return string(b)
}

func organizationNamespace(org string, annotations map[string]string) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: testResolver.OrgNamespace(org),
		Labels: map[string]string{
			"app.kubernetes.io/managed-by": domain,
			domain + "/resource-type":      "organization",
			domain + "/organization":       org,
		},
		Annotations: annotations,
	}}
}

func projectNamespace(project, org string, annotations map[string]string) *corev1.Namespace {
	labels := map[string]string{
		"app.kubernetes.io/managed-by": domain,
		domain + "/resource-type":      "project",
		domain + "/project":            project,
	}
	if org != "" {
		labels[domain+"/organization"] = org
	}
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name:        testResolver.ProjectNamespace(project),
		Labels:      labels,
		Annotations: annotations,
	}}
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	requireEnv(t)
	ctx := context.Background()
	f := &fixture{org: uniqueName("o"), project: uniqueName("p")}
	f.orgNS = testResolver.OrgNamespace(f.org)
	f.projectNS = testResolver.ProjectNamespace(f.project)
	sa := consoleClient()

	people := []secrets.AnnotationGrant{
		{Principal: alice, Role: "owner"},
		{Principal: bob, Role: "editor"},
		{Principal: carol, Role: "viewer"},
	}
	_, err := sa.CoreV1().Namespaces().Create(ctx, organizationNamespace(f.org, map[string]string{
		domain + "/share-users": grants(t, people...),
		domain + "/share-roles": "[]",
	}), metav1.CreateOptions{})
	must(t, err)
	_, err = sa.CoreV1().Namespaces().Create(ctx, projectNamespace(f.project, f.org, map[string]string{
		domain + "/share-users": grants(t, people...),
		domain + "/share-roles": grants(t, secrets.AnnotationGrant{Principal: platform, Role: "viewer"}),
	}), metav1.CreateOptions{})
	must(t, err)
	bindConsole(t, f.projectNS)

	for _, s := range []struct {
		name  string
		users []secrets.AnnotationGrant
	}{
		{"db", []secrets.AnnotationGrant{{Principal: alice, Role: "owner"}, {Principal: dave, Role: "owner"}}},
		{"api", []secrets.AnnotationGrant{{Principal: alice, Role: "owner"}}},
	} {
		_, err := sa.CoreV1().Secrets(f.projectNS).Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:   s.name,
				Labels: map[string]string{"app.kubernetes.io/managed-by": domain},
				Annotations: map[string]string{
					domain + "/share-users": grants(t, s.users...),
					domain + "/share-roles": "[]",
				},
			},
			Data: map[string][]byte{"password": []byte("example-" + s.name)},
		}, metav1.CreateOptions{})
		must(t, err)
	}

	user := userSubject
	bind(t, f.orgNS, "ClusterRole", "holos-org-owner", user(alice))
	bind(t, f.orgNS, "ClusterRole", "holos-org-editor", user(bob))
	bind(t, f.orgNS, "ClusterRole", "holos-org-viewer", user(carol))
	bind(t, f.projectNS, "ClusterRole", "holos-project-owner", user(alice))
	bind(t, f.projectNS, "ClusterRole", "holos-project-editor", user(bob))
	bind(t, f.projectNS, "ClusterRole", "holos-project-viewer", user(carol))
	bind(t, f.projectNS, "ClusterRole", "holos-project-viewer",
		rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "oidc:platform"})
	bind(t, f.projectNS, "ClusterRole", editRole, user(erin))

	// The per-secret editor Role of db, as the controller writes it.
	_, err = admin.RbacV1().Roles(f.projectNS).Create(ctx, &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Name: "holos-secret-db-editor"},
		Rules: []rbacv1.PolicyRule{{
			APIGroups:     []string{""},
			Resources:     []string{"secrets"},
			ResourceNames: []string{"db"},
			Verbs:         []string{"get", "update", "patch"},
		}},
	}, metav1.CreateOptions{})
	must(t, err)
	bind(t, f.projectNS, "Role", "holos-secret-db-editor", user(dave))
	return f
}

// bindConsole binds the console its rights on the Secrets of a project, as
// the controller does (controller.ConsoleSecretsReconciler), and returns
// once the authorizer lets the console create a Secret there.
func bindConsole(t *testing.T, namespace string) {
	t.Helper()
	ctx := context.Background()
	ns, name, _ := strings.Cut(strings.TrimPrefix(consoleUser, "system:serviceaccount:"), ":")
	bind(t, namespace, "ClusterRole", controller.ConsoleSecretsRole,
		rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: ns, Name: name})
	err := wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 30*time.Second, true, func(ctx context.Context) (bool, error) {
		review, err := consoleClient().AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, &authorizationv1.SelfSubjectAccessReview{
			Spec: authorizationv1.SelfSubjectAccessReviewSpec{ResourceAttributes: &authorizationv1.ResourceAttributes{
				Namespace: namespace, Verb: "create", Version: "v1", Resource: "secrets",
			}},
		}, metav1.CreateOptions{})
		return err == nil && review.Status.Allowed, err
	})
	must(t, err)
}

// bind binds a role to a subject in a Namespace, as an administrator.
func bind(t *testing.T, namespace, kind, role string, subject rbacv1.Subject) {
	t.Helper()
	_, err := admin.RbacV1().RoleBindings(namespace).Create(context.Background(), &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{GenerateName: "test-"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: kind, Name: role},
		Subjects:   []rbacv1.Subject{subject},
	}, metav1.CreateOptions{})
	must(t, err)
}

// userSubject is the RBAC subject the Backend makes of a person.
func userSubject(email string) rbacv1.Subject {
	return rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "oidc:" + email}
}

func grantOf(principal, role string) secrets.AnnotationGrant {
	return secrets.AnnotationGrant{Principal: principal, Role: role}
}

// plainSecret is a Secret the console does not manage.
func plainSecret(name string) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Data:       map[string][]byte{"k": []byte("example")},
	}
}

// waitAllowed waits until the API server's RBAC authorizer, which reads
// RoleBindings from an informer, allows a person a request.
func waitAllowed(ctx context.Context, person string, attrs authorizationv1.ResourceAttributes) error {
	cs, err := kubernetes.NewForConfig(impersonating("oidc:" + person))
	if err != nil {
		return err
	}
	return wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
		return authz.Allowed(ctx, cs, attrs)
	})
}
