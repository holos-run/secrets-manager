package authz

import (
	"context"
	"errors"
	"testing"

	authorizationv1 "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/holos-run/secrets-manager/console/rbac"
)

// reviewer returns a clientset whose SelfSubjectAccessReviews allow exactly
// the attributes allow returns true for, and the reviews it was asked.
func reviewer(allow func(authorizationv1.ResourceAttributes) bool) (*fake.Clientset, *[]authorizationv1.ResourceAttributes) {
	if allow == nil {
		allow = grants()
	}
	cs := fake.NewClientset()
	var asked []authorizationv1.ResourceAttributes
	cs.PrependReactor("create", "selfsubjectaccessreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
		review := action.(k8stesting.CreateAction).GetObject().(*authorizationv1.SelfSubjectAccessReview)
		a := *review.Spec.ResourceAttributes
		asked = append(asked, a)
		review = review.DeepCopy()
		review.Status.Allowed = allow(a)
		return true, review, nil
	})
	return cs, &asked
}

// grants allows the attributes of the listed questions.
func grants(questions ...authorizationv1.ResourceAttributes) func(authorizationv1.ResourceAttributes) bool {
	return func(a authorizationv1.ResourceAttributes) bool {
		for _, q := range questions {
			if q == a {
				return true
			}
		}
		return false
	}
}

func TestProjectRole(t *testing.T) {
	const ns = "holos-prj-example"
	tests := []struct {
		name  string
		grant []authorizationv1.ResourceAttributes
		want  rbac.Role
	}{
		{name: "none", want: rbac.RoleUnspecified},
		{name: "not a member with edit", grant: []authorizationv1.ResourceAttributes{Secret("create", ns, ""), Project("update", ns)}, want: rbac.RoleUnspecified},
		{name: "viewer", grant: []authorizationv1.ResourceAttributes{Project("get", ns)}, want: rbac.RoleViewer},
		{name: "editor", grant: []authorizationv1.ResourceAttributes{Project("get", ns), Secret("create", ns, "")}, want: rbac.RoleEditor},
		{name: "owner", grant: []authorizationv1.ResourceAttributes{Project("get", ns), Secret("create", ns, ""), Project("update", ns)}, want: rbac.RoleOwner},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cs, _ := reviewer(grants(tt.grant...))
			got, err := ProjectRole(context.Background(), cs, ns)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("ProjectRole() = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestOrganizationRole(t *testing.T) {
	const ns = "holos-org-example"
	tests := []struct {
		name  string
		grant []authorizationv1.ResourceAttributes
		want  rbac.Role
	}{
		{name: "none", want: rbac.RoleUnspecified},
		{name: "viewer", grant: []authorizationv1.ResourceAttributes{Organization("get", ns)}, want: rbac.RoleViewer},
		{name: "editor", grant: []authorizationv1.ResourceAttributes{Organization("get", ns), Namespace("update", ns)}, want: rbac.RoleEditor},
		{name: "owner", grant: []authorizationv1.ResourceAttributes{Organization("get", ns), Namespace("update", ns), Project("create", ns)}, want: rbac.RoleOwner},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cs, _ := reviewer(grants(tt.grant...))
			got, err := OrganizationRole(context.Background(), cs, ns)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("OrganizationRole() = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestAllowed(t *testing.T) {
	ns := "holos-prj-example"
	cs, asked := reviewer(grants(Secret("get", ns, "a")))
	ok, err := Allowed(context.Background(), cs, Secret("get", ns, "b"), Secret("get", ns, "a"))
	if err != nil || ok {
		t.Fatalf("Allowed() = %v, %v; want false", ok, err)
	}
	if len(*asked) != 1 {
		t.Errorf("asked %d reviews, want to stop at the first denied", len(*asked))
	}

	failing := fake.NewClientset()
	failing.PrependReactor("create", "selfsubjectaccessreviews", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("unreachable")
	})
	if _, err := Allowed(context.Background(), failing, Secret("get", ns, "a")); err == nil {
		t.Error("Allowed() succeeded on an error")
	}
	if _, err := ProjectRole(context.Background(), failing, ns); err == nil {
		t.Error("ProjectRole() succeeded on an error")
	}
}

func TestProjectRoles(t *testing.T) {
	namespaces := []string{"holos-prj-a", "holos-prj-b", "holos-prj-c"}
	cs, _ := reviewer(grants(
		Project("get", "holos-prj-a"), Project("update", "holos-prj-a"),
		Project("get", "holos-prj-c"),
	))
	got, err := ProjectRoles(context.Background(), cs, namespaces)
	if err != nil {
		t.Fatal(err)
	}
	want := []rbac.Role{rbac.RoleOwner, rbac.RoleUnspecified, rbac.RoleViewer}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%s: %s, want %s", namespaces[i], got[i], want[i])
		}
	}
}

func failReview(k8stesting.Action) (bool, runtime.Object, error) {
	return true, nil, errors.New("unreachable")
}
