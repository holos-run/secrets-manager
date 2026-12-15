package config_test

import (
	"context"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	controllerRBACPolicy = "holos-secrets-manager-controller-rbac"
	provenancePolicy     = "holos-secrets-manager-rolebinding-provenance"
)

func secretRole(namespace, name string, resourceNames []string, verbs ...string) *rbacv1.Role {
	return &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Rules: []rbacv1.PolicyRule{{
			APIGroups:     []string{""},
			Resources:     []string{"secrets"},
			ResourceNames: resourceNames,
			Verbs:         verbs,
		}},
	}
}

func roleBinding(namespace, kind, role, user string) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: uniqueName("binding")},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: kind, Name: role},
		Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: user}},
	}
}

func TestControllerRBAC(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()

	t.Run("per-secret role in a project", func(t *testing.T) {
		f := newFixture(t)
		r := secretRole(f.projectNamespace, "holos-secret-0123abcd-editor", []string{"example"}, "get", "update", "patch")
		requireAllowed(t, as(t, controllerUser).Create(ctx, r))
	})

	t.Run("role outside holos namespaces denied", func(t *testing.T) {
		r := secretRole("default", "holos-secret-0123abcd-viewer", []string{"example"}, "get")
		requireDenied(t, as(t, controllerUser).Create(ctx, r), controllerRBACPolicy, "only in organization and project Namespaces")
	})

	t.Run("role on two secrets denied", func(t *testing.T) {
		f := newFixture(t)
		r := secretRole(f.projectNamespace, "holos-secret-0123abcd-viewer", []string{"one", "two"}, "get")
		requireDenied(t, as(t, controllerUser).Create(ctx, r), controllerRBACPolicy, "writes only per-secret Roles")
	})

	t.Run("role on every secret denied", func(t *testing.T) {
		f := newFixture(t)
		r := secretRole(f.projectNamespace, "holos-secret-0123abcd-viewer", nil, "get")
		requireDenied(t, as(t, controllerUser).Create(ctx, r), controllerRBACPolicy, "writes only per-secret Roles")
	})

	t.Run("role with list denied", func(t *testing.T) {
		f := newFixture(t)
		r := secretRole(f.projectNamespace, "holos-secret-0123abcd-viewer", []string{"example"}, "get", "list")
		requireDenied(t, as(t, controllerUser).Create(ctx, r), controllerRBACPolicy, "writes only per-secret Roles")
	})

	t.Run("role with another name denied", func(t *testing.T) {
		f := newFixture(t)
		r := secretRole(f.projectNamespace, "example", []string{"example"}, "get")
		requireDenied(t, as(t, controllerUser).Create(ctx, r), controllerRBACPolicy, "writes only per-secret Roles")
	})

	t.Run("binding to a holos role in a project", func(t *testing.T) {
		f := newFixture(t)
		rb := roleBinding(f.projectNamespace, "ClusterRole", "holos-project-viewer", carol)
		requireAllowed(t, as(t, controllerUser).Create(ctx, rb))
		requireAllowed(t, as(t, controllerUser).Delete(ctx, rb))
	})

	t.Run("binding outside holos namespaces denied", func(t *testing.T) {
		rb := roleBinding("default", "ClusterRole", "holos-project-viewer", carol)
		requireDenied(t, as(t, controllerUser).Create(ctx, rb), controllerRBACPolicy, "only in organization and project Namespaces")
	})

	t.Run("binding to another role denied", func(t *testing.T) {
		f := newFixture(t)
		requireAllowed(t, admin.Create(ctx, secretRole(f.projectNamespace, "example", []string{"example"}, "get")))
		rb := roleBinding(f.projectNamespace, "Role", "example", carol)
		requireDenied(t, as(t, controllerUser).Create(ctx, rb), controllerRBACPolicy, "only RoleBindings to a holos ClusterRole")
	})

	t.Run("delete of another binding denied", func(t *testing.T) {
		f := newFixture(t)
		requireAllowed(t, admin.Create(ctx, secretRole(f.projectNamespace, "example", []string{"example"}, "get")))
		rb := roleBinding(f.projectNamespace, "Role", "example", carol)
		requireAllowed(t, admin.Create(ctx, rb))
		requireDenied(t, as(t, controllerUser).Delete(ctx, rb), controllerRBACPolicy, "only RoleBindings to a holos ClusterRole")
	})
}

func TestRoleBindingProvenance(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()

	t.Run("owner shares the project", func(t *testing.T) {
		f := newFixture(t)
		requireAllowed(t, as(t, alice).Create(ctx, roleBinding(f.projectNamespace, "ClusterRole", "holos-project-viewer", carol)))
	})

	t.Run("owner shares what they do not hold", func(t *testing.T) {
		f := newFixture(t)
		err := as(t, alice).Create(ctx, roleBinding(f.projectNamespace, "ClusterRole", "cluster-admin", carol))
		if err == nil {
			t.Fatal("want the escalation check to refuse a binding to cluster-admin")
		}
	})

	t.Run("granted-by denied for a person", func(t *testing.T) {
		f := newFixture(t)
		rb := roleBinding(f.projectNamespace, "ClusterRole", "holos-project-viewer", carol)
		rb.Annotations = map[string]string{domain + "/granted-by": bob}
		requireDenied(t, as(t, alice).Create(ctx, rb), provenancePolicy, "granted-by and source annotations")
	})

	t.Run("source denied for a person", func(t *testing.T) {
		f := newFixture(t)
		rb := roleBinding(f.projectNamespace, "ClusterRole", "holos-project-viewer", carol)
		rb.Annotations = map[string]string{domain + "/source": "migration"}
		requireDenied(t, as(t, alice).Create(ctx, rb), provenancePolicy, "granted-by and source annotations")
	})

	t.Run("provenance allowed for the controller", func(t *testing.T) {
		f := newFixture(t)
		rb := roleBinding(f.projectNamespace, "ClusterRole", "holos-project-viewer", carol)
		rb.Annotations = map[string]string{domain + "/granted-by": alice, domain + "/source": "creator"}
		requireAllowed(t, as(t, controllerUser).Create(ctx, rb))
	})
}
