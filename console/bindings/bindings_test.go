package bindings

import (
	"context"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestSecretRoleName(t *testing.T) {
	for _, name := range []string{"db", "a.b.c", "x"} {
		for _, tier := range []string{SecretViewer, SecretEditor} {
			got := SecretRoleName(name, tier)
			if !SecretRoleNamePattern.MatchString(got) {
				t.Errorf("SecretRoleName(%q, %q) = %q does not match %s", name, tier, got, SecretRoleNamePattern)
			}
		}
	}
	// The name is part of the API between the controller, the migration and
	// the console: it must never change.
	if got, want := SecretRoleName("db", SecretViewer), "holos-secret-7bdc25d1694ef984782a16f6f1710c1c-viewer"; got != want {
		t.Errorf("SecretRoleName(db, viewer) = %q, want %q", got, want)
	}
}

func TestSecretTier(t *testing.T) {
	for role, want := range map[string]string{
		"viewer": SecretViewer, "Editor": SecretEditor, "OWNER": SecretEditor, "admin": "", "": "",
	} {
		if got := SecretTier(role); got != want {
			t.Errorf("SecretTier(%q) = %q, want %q", role, got, want)
		}
	}
}

func TestSubject(t *testing.T) {
	got, err := Subject("oidc:", rbacv1.UserKind, "Alice@Example.com")
	if err != nil {
		t.Fatal(err)
	}
	want := rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "oidc:alice@example.com"}
	if got != want {
		t.Errorf("Subject = %+v, want %+v", got, want)
	}
	for _, principal := range []string{"", "alice @example.com", "bob\n"} {
		if _, err := Subject("oidc:", rbacv1.UserKind, principal); err == nil {
			t.Errorf("Subject(%q) = nil error", principal)
		}
	}
	if _, err := Subject("system:", rbacv1.GroupKind, "masters"); err == nil {
		t.Error("Subject of a system: group = nil error")
	}
}

func TestWrite(t *testing.T) {
	ctx := context.Background()
	owner := SecretOwnerReference("db", "uid-1", false)
	binding := func(subject string, owners ...metav1.OwnerReference) *rbacv1.RoleBinding {
		return &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "b", OwnerReferences: owners},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: SecretRoleName("db", SecretViewer)},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: subject}},
		}
	}

	cs := fake.NewClientset()
	if err := Write(ctx, cs, binding("oidc:a", owner)); err != nil {
		t.Fatalf("first write: %v", err)
	}
	if err := Write(ctx, cs, binding("oidc:a", owner)); err != nil {
		t.Errorf("writing the same binding again: %v", err)
	}
	if err := Write(ctx, cs, binding("oidc:b", owner)); !apierrors.IsAlreadyExists(err) {
		t.Errorf("writing another subject under the name: err = %v, want AlreadyExists", err)
	}
	if err := Write(ctx, cs, binding("oidc:a", SecretOwnerReference("db", "uid-2", false))); !apierrors.IsAlreadyExists(err) {
		t.Errorf("writing for another Secret under the name: err = %v, want AlreadyExists", err)
	}
}
