package secrets

import (
	"context"
	"errors"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/holos-run/secrets-manager/console/authz"
	"github.com/holos-run/secrets-manager/console/bindings"
	"github.com/holos-run/secrets-manager/console/resolver"
	"github.com/holos-run/secrets-manager/console/rpc"
	"github.com/holos-run/secrets-manager/console/sharing"
	consolev1 "github.com/holos-run/secrets-manager/gen/holos/console/v1"
)

// TestGrantWriter checks what becomes of each grant of a new Secret in the
// kubernetes mode, with the API server's answers to the RoleBinding writes
// faked: a missing Role leaves a grant pending, a refusal fails it alone,
// and one that starts later is a ScheduledGrant.
func TestGrantWriter(t *testing.T) {
	r := &resolver.Resolver{NamespacePrefix: "holos-", ProjectPrefix: "prj-", MetadataDomain: "holos.run"}
	ns := r.ProjectNamespace("api")
	now := time.Unix(1_800_000_000, 0)
	cs := fake.NewClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: ns,
		Annotations: map[string]string{
			r.DefaultShareRolesAnnotation():   `[{"principal":"Platform","role":"viewer"}]`,
			r.DefaultSharingSinceAnnotation(): now.Add(-time.Hour).UTC().Format(time.RFC3339),
		},
	}})
	// The Role of carol's grant is never made; erin may not be bound; an
	// admission policy refuses jack's.
	cs.PrependReactor("create", "rolebindings", func(action k8stesting.Action) (bool, runtime.Object, error) {
		rb := action.(k8stesting.CreateAction).GetObject()
		switch {
		case hasSubject(rb, "oidc:carol@example.com"):
			return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "rbac.authorization.k8s.io", Resource: "roles"}, "holos-secret-x-viewer")
		case hasSubject(rb, "oidc:erin@example.com"):
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "rbac.authorization.k8s.io", Resource: "rolebindings"}, "x", errors.New("cannot create rolebindings"))
		case hasSubject(rb, "oidc:jack@example.com"):
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "rbac.authorization.k8s.io", Resource: "rolebindings"}, "x",
				errors.New("ValidatingAdmissionPolicy 'p' with binding 'p' denied request: not in "+ns))
		}
		return false, nil, nil
	})

	// harry's binding is there with another expiry; the binding of ivy's
	// name binds another subject.
	owner := bindings.SecretOwnerReference("db", "uid-db", false)
	viewer := bindings.SecretRoleName("db", bindings.SecretViewer)
	for _, existing := range []struct{ principal, subject, expires string }{
		{"harry@example.com", "oidc:harry@example.com", "2030-01-01T00:00:00Z"},
		{"ivy@example.com", "oidc:someone@example.com", ""},
	} {
		name := bindings.SecretBindingName(viewer, rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "oidc:" + existing.principal})
		rb := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, OwnerReferences: []metav1.OwnerReference{owner}},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: viewer},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: existing.subject}},
		}
		if existing.expires != "" {
			rb.Annotations = map[string]string{r.ExpiresAnnotation(): existing.expires}
		}
		if _, err := cs.RbacV1().RoleBindings(ns).Create(context.Background(), rb, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}

	// frank's grant starts later: a ScheduledGrant, which names the person.
	cs.PrependReactor("create", "selfsubjectreviews", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, &authenticationv1.SelfSubjectReview{Status: authenticationv1.SelfSubjectReviewStatus{
			UserInfo: authenticationv1.UserInfo{Username: "oidc:alice@example.com", Groups: []string{"system:authenticated"}},
		}}, nil
	})
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{sharing.ScheduledGrants: "ScheduledGrantList"})

	h := NewProjectScopedHandler(NewK8sClient(cs, r), nil).WithAuthorizer(&authz.Authorizer{SubjectPrefix: "oidc:"})
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Namespace: ns, Name: "db", UID: "uid-db", CreationTimestamp: metav1.NewTime(now),
	}}
	g := h.newGrantWriter(cs, dyn, &rpc.Claims{Email: "alice@example.com"}, secret, "api", now, false)
	users, roles := g.plan(context.Background(), []*consolev1.ShareGrant{
		{Principal: "Alice@example.com", Role: consolev1.Role_ROLE_OWNER},
		{Principal: "bob@example.com", Role: consolev1.Role_ROLE_OWNER},
		{Principal: "carol@example.com", Role: consolev1.Role_ROLE_VIEWER},
		{Principal: "dave@example.com", Role: consolev1.Role_ROLE_VIEWER, Exp: ptr.To(now.Unix() - 1)},
		{Principal: "erin@example.com", Role: consolev1.Role_ROLE_EDITOR},
		{Principal: "frank@example.com", Role: consolev1.Role_ROLE_VIEWER, Nbf: ptr.To(now.Unix() + 60)},
		{Principal: "gina example.com", Role: consolev1.Role_ROLE_VIEWER},
		{Principal: "harry@example.com", Role: consolev1.Role_ROLE_VIEWER},
		{Principal: "ivy@example.com", Role: consolev1.Role_ROLE_VIEWER},
		{Principal: "jack@example.com", Role: consolev1.Role_ROLE_VIEWER},
	}, []*consolev1.ShareGrant{
		{Principal: "Platform", Role: consolev1.Role_ROLE_VIEWER},
		{Principal: "Ops", Role: consolev1.Role_ROLE_EDITOR, Exp: ptr.To(now.Unix() + 3600)},
	})
	pending := g.write(context.Background(), 200*time.Millisecond)
	if !pending {
		t.Error("pending = false, want carol's grant pending")
	}

	want := []struct {
		state consolev1.GrantState
		msg   string
	}{
		{consolev1.GrantState_GRANT_STATE_SKIPPED, msgCreator},
		{consolev1.GrantState_GRANT_STATE_WRITTEN, sharing.MsgAsEditor},
		{consolev1.GrantState_GRANT_STATE_PENDING, sharing.MsgRoleWait},
		{consolev1.GrantState_GRANT_STATE_SKIPPED, sharing.MsgExpired},
		{consolev1.GrantState_GRANT_STATE_FAILED, "permission denied: requires project owner"},
		{consolev1.GrantState_GRANT_STATE_WRITTEN, ""},
		{consolev1.GrantState_GRANT_STATE_FAILED, "white space or a control character in the principal, which no person's name has"},
		{consolev1.GrantState_GRANT_STATE_FAILED, "a binding of this role to harry@example.com already exists with another expiry"},
		{consolev1.GrantState_GRANT_STATE_FAILED, "a RoleBinding of the name of the grant to ivy@example.com already exists, and binds another role or other subjects"},
		{consolev1.GrantState_GRANT_STATE_FAILED, `rolebindings.rbac.authorization.k8s.io "x" is forbidden: ValidatingAdmissionPolicy 'p' with binding 'p' denied request: not in project "api"`},
		{consolev1.GrantState_GRANT_STATE_SKIPPED, msgDefault},
		{consolev1.GrantState_GRANT_STATE_WRITTEN, ""},
	}
	got := append(users, roles...)
	for i, w := range want {
		if got[i].State != w.state || got[i].Message != w.msg {
			t.Errorf("%s: %s %q, want %s %q", got[i].Grant.Principal, got[i].State, got[i].Message, w.state, w.msg)
		}
	}

	list, err := cs.RbacV1().RoleBindings(ns).List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 4 {
		t.Fatalf("%d RoleBindings, want harry's and ivy's, and bob's and Ops's written", len(list.Items))
	}
	scheduled, err := dyn.Resource(sharing.ScheduledGrants).Namespace(ns).List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(scheduled.Items) != 1 || len(scheduled.Items[0].GetOwnerReferences()) != 1 {
		t.Errorf("ScheduledGrants = %v, want frank's, owned by the Secret", scheduled.Items)
	}
	for _, rb := range list.Items {
		if len(rb.OwnerReferences) != 1 || rb.OwnerReferences[0].UID != "uid-db" {
			t.Errorf("%s: owners %v, want the Secret", rb.Name, rb.OwnerReferences)
		}
		if rb.Subjects[0].Name == "oidc:ops" && rb.Annotations["holos.run/expires"] != time.Unix(now.Unix()+3600, 0).UTC().Format(time.RFC3339) {
			t.Errorf("Ops's binding annotations = %v, want its expiry", rb.Annotations)
		}
	}
}

// TestGrantWriterDefaults checks that a grant of a new Secret identical to
// a default grant of its project is skipped only when the controller applies
// the project's default sharing to the Secret: it was created after the
// project's default-sharing-since time, and not before the request.
func TestGrantWriterDefaults(t *testing.T) {
	r := &resolver.Resolver{NamespacePrefix: "holos-", ProjectPrefix: "prj-", MetadataDomain: "holos.run"}
	ns := r.ProjectNamespace("api")
	now := time.Unix(1_800_000_000, 0)
	tests := []struct {
		name  string
		since string
		retry bool
		want  consolev1.GrantState
	}{
		{name: "new Secret", since: now.Add(-time.Minute).UTC().Format(time.RFC3339), want: consolev1.GrantState_GRANT_STATE_SKIPPED},
		{name: "project stamped in the Secret's second", since: now.UTC().Format(time.RFC3339), want: consolev1.GrantState_GRANT_STATE_WRITTEN},
		{name: "project not stamped", want: consolev1.GrantState_GRANT_STATE_WRITTEN},
		{name: "sent again", since: now.Add(-time.Minute).UTC().Format(time.RFC3339), retry: true, want: consolev1.GrantState_GRANT_STATE_WRITTEN},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			annotations := map[string]string{r.DefaultShareUsersAnnotation(): `[{"principal":"bob@example.com","role":"viewer"}]`}
			if tt.since != "" {
				annotations[r.DefaultSharingSinceAnnotation()] = tt.since
			}
			cs := fake.NewClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns, Annotations: annotations}})
			h := NewProjectScopedHandler(NewK8sClient(cs, r), nil).WithAuthorizer(&authz.Authorizer{SubjectPrefix: "oidc:"})
			secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
				Namespace: ns, Name: "db", UID: "uid-db", CreationTimestamp: metav1.NewTime(now),
			}}
			g := h.newGrantWriter(cs, nil, &rpc.Claims{Email: "alice@example.com"}, secret, "api", now, tt.retry)
			users, _ := g.plan(context.Background(), []*consolev1.ShareGrant{{Principal: "Bob@example.com", Role: consolev1.Role_ROLE_VIEWER}}, nil)
			g.write(context.Background(), time.Second)
			if got := users[0].State; got != tt.want {
				t.Errorf("bob's grant = %s %q, want %s", got, users[0].Message, tt.want)
			}
		})
	}
}

func hasSubject(obj runtime.Object, name string) bool {
	rb, ok := obj.(*rbacv1.RoleBinding)
	return ok && len(rb.Subjects) == 1 && rb.Subjects[0].Name == name
}

// TestOwnSecret checks which Secret of the name of a create the person sends
// again is the one the create made: any other answers the create's
// AlreadyExists, whatever reading it as the person answers.
func TestOwnSecret(t *testing.T) {
	r := &resolver.Resolver{NamespacePrefix: "holos-", ProjectPrefix: "prj-", MetadataDomain: "holos.run"}
	ns := r.ProjectNamespace("api")
	gr := schema.GroupResource{Resource: "secrets"}
	exists := apierrors.NewAlreadyExists(gr, "db")
	mine := map[string]string{r.CreatorAnnotation(): "oidc:alice@example.com"}
	data := map[string][]byte{"k": []byte("v")}
	secret := func(labels, annotations map[string]string, data map[string][]byte) *corev1.Secret {
		return &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "db", Labels: labels, Annotations: annotations},
			Data:       data,
		}
	}
	managed := map[string]string{r.ManagedByLabel(): r.ManagedByValue()}

	tests := []struct {
		name   string
		secret *corev1.Secret
		getErr error
		want   error // nil for the Secret
	}{
		{name: "mine", secret: secret(managed, mine, data)},
		{name: "another creator", secret: secret(managed, map[string]string{r.CreatorAnnotation(): "oidc:bob@example.com"}, data), want: exists},
		{name: "other data", secret: secret(managed, mine, map[string][]byte{"k": []byte("w")}), want: exists},
		{name: "not managed", secret: secret(nil, mine, data), want: exists},
		{name: "deleted since", want: exists},
		{name: "forbidden", getErr: apierrors.NewForbidden(gr, "db", errors.New("cannot get")), want: exists},
		{name: "unavailable", getErr: apierrors.NewServiceUnavailable("busy")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cs := fake.NewClientset()
			if tt.secret != nil {
				if _, err := cs.CoreV1().Secrets(ns).Create(context.Background(), tt.secret, metav1.CreateOptions{}); err != nil {
					t.Fatal(err)
				}
			}
			if tt.getErr != nil {
				cs.PrependReactor("get", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
					return true, nil, tt.getErr
				})
			}
			k8s := NewK8sClient(cs, r)
			h := NewProjectScopedHandler(k8s, nil)
			got, err := h.ownSecret(context.Background(), k8s, "api", "db", mine, data, exists)
			switch {
			case tt.getErr != nil && tt.want == nil:
				if !errors.Is(err, tt.getErr) {
					t.Errorf("err = %v, want the error of the Get", err)
				}
			case tt.want != nil:
				if !errors.Is(err, tt.want) {
					t.Errorf("err = %v, want the AlreadyExists of the create", err)
				}
			case err != nil || got == nil:
				t.Errorf("ownSecret = %v, %v; want the Secret", got, err)
			}
		})
	}
}
