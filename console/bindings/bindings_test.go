package bindings

import (
	"context"
	"errors"
	"testing"
	"time"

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
	const expires = "holos.run/expires"
	owner := SecretOwnerReference("db", "uid-1", false)
	binding := func(subject string, owner metav1.OwnerReference, exp string) *rbacv1.RoleBinding {
		rb := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "b", OwnerReferences: []metav1.OwnerReference{owner}},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: SecretRoleName("db", SecretViewer)},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: subject}},
		}
		if exp != "" {
			rb.Annotations = map[string]string{expires: exp}
		}
		return rb
	}
	const t1, t2 = "2030-01-01T00:00:00Z", "2031-01-01T00:00:00Z"

	tests := []struct {
		name     string
		existing *rbacv1.RoleBinding
		write    *rbacv1.RoleBinding
		// check reports whether the error of Write is the one wanted.
		check func(error) bool
	}{
		{
			name:  "new",
			write: binding("oidc:a", owner, ""),
			check: func(err error) bool { return err == nil },
		},
		{
			name:     "the same again",
			existing: binding("oidc:a", owner, ""),
			write:    binding("oidc:a", owner, ""),
			check:    func(err error) bool { return err == nil },
		},
		{
			name:     "the same expiry again",
			existing: binding("oidc:a", owner, t1),
			write:    binding("oidc:a", owner, t1),
			check:    func(err error) bool { return err == nil },
		},
		{
			name:     "another expiry",
			existing: binding("oidc:a", owner, t1),
			write:    binding("oidc:a", owner, t2),
			check:    func(err error) bool { return errors.Is(err, ErrOtherExpiry) },
		},
		{
			name:     "an expiry where there is none",
			existing: binding("oidc:a", owner, ""),
			write:    binding("oidc:a", owner, t1),
			check:    func(err error) bool { return errors.Is(err, ErrOtherExpiry) },
		},
		{
			name:     "no expiry where there is one",
			existing: binding("oidc:a", owner, t1),
			write:    binding("oidc:a", owner, ""),
			check:    func(err error) bool { return errors.Is(err, ErrOtherExpiry) },
		},
		{
			name:     "another subject",
			existing: binding("oidc:b", owner, ""),
			write:    binding("oidc:a", owner, ""),
			check:    func(err error) bool { return errors.Is(err, ErrOtherBinding) },
		},
		{
			name:     "another owner",
			existing: binding("oidc:a", SecretOwnerReference("other", "uid-3", false), ""),
			write:    binding("oidc:a", owner, ""),
			check:    func(err error) bool { return errors.Is(err, ErrOtherBinding) },
		},
		{
			name:     "an earlier Secret of the name",
			existing: binding("oidc:a", SecretOwnerReference("db", "uid-2", false), ""),
			write:    binding("oidc:a", owner, ""),
			check:    apierrors.IsAlreadyExists,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cs := fake.NewClientset()
			if tt.existing != nil {
				if _, err := cs.RbacV1().RoleBindings("ns").Create(context.Background(), tt.existing, metav1.CreateOptions{}); err != nil {
					t.Fatal(err)
				}
			}
			if err := Write(context.Background(), cs, tt.write, expires); !tt.check(err) {
				t.Errorf("Write: unexpected error %v", err)
			}
		})
	}
}

func TestGrantNames(t *testing.T) {
	alice := rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "oidc:alice@example.com"}
	ops := rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "oidc:ops"}
	exp := time.Unix(1900000000, 0)
	// The names are part of the API between the migration and the console,
	// which write the same grant under the same name: they must never
	// change.
	for _, tt := range []struct {
		name, got, want string
	}{
		{"binding", GrantBindingName("holos-project-viewer", alice), "migration-holos-project-viewer-05c2ff584ef33a8db40f8d286bd94d6d"},
		{"scheduled with expiry", ScheduledGrantName("holos-org-owner", alice, time.Unix(1800000000, 0), &exp), "migration-holos-org-owner-58c46985f1ded93b63f7a7efb0225d5a"},
		{"scheduled", ScheduledGrantName("holos-project-editor", ops, time.Unix(1800000000, 0), nil), "migration-holos-project-editor-398fe610e558ce0a9022bf141352ed5d"},
	} {
		if tt.got != tt.want {
			t.Errorf("%s: name = %q, want %q", tt.name, tt.got, tt.want)
		}
	}
}
