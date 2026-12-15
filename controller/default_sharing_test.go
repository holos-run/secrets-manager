package controller

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clocktesting "k8s.io/utils/clock/testing"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/holos-run/secrets-manager/console/secrets"
)

func TestDefaultSharing(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	clk := clocktesting.NewFakePassiveClock(now)
	roles := &SecretRoleReconciler{Config: testConfig, Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Recorder: recorder()}
	r := &DefaultSharingReconciler{Config: testConfig, Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Recorder: recorder(), Clock: clk}

	// setDefaults sets the default sharing of a project as its owner, alice.
	setDefaults := func(t *testing.T, namespace string, users, groups []secrets.AnnotationGrant) {
		t.Helper()
		var ns corev1.Namespace
		must(t, admin.Get(ctx, client.ObjectKey{Name: namespace}, &ns))
		u, err := json.Marshal(users)
		must(t, err)
		g, err := json.Marshal(groups)
		must(t, err)
		ns.Annotations[domain+"/default-share-users"] = string(u)
		ns.Annotations[domain+"/default-share-roles"] = string(g)
		must(t, as(t, alice).Update(ctx, &ns))
		synced(t, &ns)
	}

	// newSharedSecret creates a Secret as alice, and reconciles its Roles and
	// then its default sharing.
	newSharedSecret := func(t *testing.T, namespace string) *metav1.PartialObjectMetadata {
		t.Helper()
		secret := newSecret(t, alice, namespace, "db")
		if _, err := roles.Reconcile(ctx, request(secret)); err != nil {
			t.Fatalf("reconcile roles: %v", err)
		}
		var viewer rbacv1.Role
		must(t, admin.Get(ctx, client.ObjectKey{Namespace: namespace, Name: SecretRoleName("db", SecretViewer)}, &viewer))
		synced(t, &viewer)
		if _, err := r.Reconcile(ctx, request(secret)); err != nil {
			t.Fatalf("reconcile default sharing: %v", err)
		}
		return secret
	}

	requireBinding := func(t *testing.T, secret *metav1.PartialObjectMetadata, tier, kind, name string) *rbacv1.RoleBinding {
		t.Helper()
		role := SecretRoleName(secret.Name, tier)
		for _, rb := range bindingsTo(t, secret.Namespace, "Role", role) {
			if !hasSubject(&rb, kind, name) {
				continue
			}
			if got := rb.Annotations[domain+"/granted-by"]; got != alice {
				t.Errorf("granted-by: got %q, want %q", got, alice)
			}
			if got := rb.Annotations[domain+"/source"]; got != SourceDefaultSharing {
				t.Errorf("source: got %q, want %q", got, SourceDefaultSharing)
			}
			if owner := secretOwner(rb.OwnerReferences, secret.Name); owner == nil || owner.UID != secret.UID {
				t.Errorf("want the binding owned by the Secret, got %+v", rb.OwnerReferences)
			}
			return &rb
		}
		t.Fatalf("want %s bound to %s %s", role, kind, name)
		return nil
	}

	requireUnbound := func(t *testing.T, secret *metav1.PartialObjectMetadata, name string) {
		t.Helper()
		for _, tier := range []string{SecretViewer, SecretEditor} {
			for _, rb := range bindingsTo(t, secret.Namespace, "Role", SecretRoleName(secret.Name, tier)) {
				for _, s := range rb.Subjects {
					if s.Name == name {
						t.Errorf("want %s not bound, got %s", name, rb.Name)
					}
				}
			}
		}
	}

	t.Run("binds the default grants of the project", func(t *testing.T) {
		f := newFixture(t)
		future, past := now.Add(time.Hour).Unix(), now.Add(-time.Hour).Unix()
		setDefaults(t, f.projectNamespace,
			[]secrets.AnnotationGrant{
				{Principal: "carol@example.com", Role: "viewer"},
				{Principal: "dave@example.com", Role: "owner", Exp: &future},
				{Principal: "erin@example.com", Role: "editor", Exp: &past},
				{Principal: "frank@example.com", Role: "viewer", Nbf: &future},
			},
			[]secrets.AnnotationGrant{{Principal: "dev-team", Role: "editor"}})
		secret := newSharedSecret(t, f.projectNamespace)

		requireBinding(t, secret, SecretViewer, rbacv1.UserKind, "oidc:carol@example.com")
		dave := requireBinding(t, secret, SecretEditor, rbacv1.UserKind, "oidc:dave@example.com")
		if want := time.Unix(future, 0).UTC().Format(time.RFC3339); dave.Annotations[domain+"/expires"] != want {
			t.Errorf("expires: got %q, want %q", dave.Annotations[domain+"/expires"], want)
		}
		requireBinding(t, secret, SecretEditor, rbacv1.GroupKind, "oidc:dev-team")
		requireUnbound(t, secret, "oidc:erin@example.com")
		requireUnbound(t, secret, "oidc:frank@example.com")

		var viewer rbacv1.Role
		must(t, admin.Get(ctx, client.ObjectKey{Namespace: secret.Namespace, Name: SecretRoleName("db", SecretViewer)}, &viewer))
		if got := viewer.Annotations[domain+"/default-sharing"]; got != string(secret.UID) {
			t.Errorf("want the viewer Role marked with the Secret's UID, got %q", got)
		}
	})

	t.Run("applies the default grants once", func(t *testing.T) {
		f := newFixture(t)
		setDefaults(t, f.projectNamespace, []secrets.AnnotationGrant{{Principal: "carol@example.com", Role: "viewer"}}, nil)
		secret := newSharedSecret(t, f.projectNamespace)
		rb := requireBinding(t, secret, SecretViewer, rbacv1.UserKind, "oidc:carol@example.com")
		must(t, as(t, alice).Delete(ctx, rb))

		var viewer rbacv1.Role
		must(t, admin.Get(ctx, client.ObjectKey{Namespace: secret.Namespace, Name: SecretRoleName("db", SecretViewer)}, &viewer))
		synced(t, &viewer)
		if _, err := r.Reconcile(ctx, request(secret)); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		err := admin.Get(ctx, client.ObjectKeyFromObject(rb), &rbacv1.RoleBinding{})
		if !apierrors.IsNotFound(err) {
			t.Errorf("want the deleted grant not written again, got %v", err)
		}
	})

	t.Run("replaces a binding of the name written for an earlier Secret", func(t *testing.T) {
		f := newFixture(t)
		setDefaults(t, f.projectNamespace, []secrets.AnnotationGrant{{Principal: "carol@example.com", Role: "viewer"}}, nil)
		secret := newSecret(t, alice, f.projectNamespace, "db")
		if _, err := roles.Reconcile(ctx, request(secret)); err != nil {
			t.Fatalf("reconcile roles: %v", err)
		}
		var viewer rbacv1.Role
		must(t, admin.Get(ctx, client.ObjectKey{Namespace: secret.Namespace, Name: SecretRoleName("db", SecretViewer)}, &viewer))
		synced(t, &viewer)

		// The default grant of an earlier Secret of the same name, which the
		// garbage collector has not deleted yet.
		subject := rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: carol}
		earlier := secret.DeepCopy()
		earlier.UID = "00000000-0000-0000-0000-000000000001"
		stale := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:       secret.Namespace,
				Name:            secretBindingName(viewer.Name, subject),
				OwnerReferences: []metav1.OwnerReference{secretOwnerReference(earlier, false)},
			},
			RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: viewer.Name},
			Subjects: []rbacv1.Subject{subject},
		}
		must(t, admin.Create(ctx, stale))

		if _, err := r.Reconcile(ctx, request(secret)); err == nil {
			t.Fatal("want an error while the binding of the earlier Secret is there")
		}
		if err := admin.Get(ctx, client.ObjectKeyFromObject(stale), &rbacv1.RoleBinding{}); !apierrors.IsNotFound(err) {
			t.Fatalf("want the binding of the earlier Secret deleted, got %v", err)
		}
		must(t, admin.Get(ctx, client.ObjectKeyFromObject(&viewer), &viewer))
		if got := viewer.Annotations[domain+"/default-sharing"]; got != "" {
			t.Fatalf("want the viewer Role not marked before the grant is written, got %q", got)
		}

		if _, err := r.Reconcile(ctx, request(secret)); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		requireBinding(t, secret, SecretViewer, rbacv1.UserKind, carol)
		must(t, admin.Get(ctx, client.ObjectKeyFromObject(&viewer), &viewer))
		if got := viewer.Annotations[domain+"/default-sharing"]; got != string(secret.UID) {
			t.Errorf("want the viewer Role marked with the Secret's UID, got %q", got)
		}
	})

	t.Run("marks the Secret without binding in the shadow mode", func(t *testing.T) {
		setMode(t, ModeShadow)
		f := newFixture(t)
		setDefaults(t, f.projectNamespace, []secrets.AnnotationGrant{{Principal: "carol@example.com", Role: "viewer"}}, nil)
		secret := newSharedSecret(t, f.projectNamespace)
		requireUnbound(t, secret, "oidc:carol@example.com")

		var viewer rbacv1.Role
		must(t, admin.Get(ctx, client.ObjectKey{Namespace: secret.Namespace, Name: SecretRoleName("db", SecretViewer)}, &viewer))
		if got := viewer.Annotations[domain+"/default-sharing"]; got != string(secret.UID) {
			t.Errorf("want the viewer Role marked with the Secret's UID, got %q", got)
		}
	})
}
