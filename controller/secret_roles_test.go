package controller

import (
	"context"
	"errors"
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/holos-run/secrets-manager/console/bindings"
)

func TestSecretRoleName(t *testing.T) {
	for _, name := range []string{"db", "a.b.c", "x" + string(make([]byte, 252))} {
		for _, tier := range []string{bindings.SecretViewer, bindings.SecretEditor} {
			got := bindings.SecretRoleName(name, tier)
			if !bindings.SecretRoleNamePattern.MatchString(got) {
				t.Errorf("bindings.SecretRoleName(%q, %q) = %q does not match %s", name, tier, got, bindings.SecretRoleNamePattern)
			}
		}
	}
	if bindings.SecretRoleName("db", bindings.SecretViewer) == bindings.SecretRoleName("db2", bindings.SecretViewer) {
		t.Error("two Secrets share a Role name")
	}
}

func TestSecretRoles(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()
	r := &SecretRoleReconciler{Config: testConfig, Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Recorder: recorder()}

	reconcile := func(t *testing.T, secret client.Object) {
		t.Helper()
		if _, err := r.Reconcile(ctx, request(secret)); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
	}

	requireRole := func(t *testing.T, secret *metav1.PartialObjectMetadata, tier string, verbs ...string) *rbacv1.Role {
		t.Helper()
		var role rbacv1.Role
		must(t, admin.Get(ctx, client.ObjectKey{Namespace: secret.Namespace, Name: bindings.SecretRoleName(secret.Name, tier)}, &role))
		want := []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, ResourceNames: []string{secret.Name}, Verbs: verbs}}
		if !slices.EqualFunc(role.Rules, want, func(a, b rbacv1.PolicyRule) bool {
			return slices.Equal(a.APIGroups, b.APIGroups) && slices.Equal(a.Resources, b.Resources) &&
				slices.Equal(a.ResourceNames, b.ResourceNames) && slices.Equal(a.Verbs, b.Verbs)
		}) {
			t.Errorf("%s rules: got %+v, want %+v", role.Name, role.Rules, want)
		}
		if got := role.Annotations[domain+"/secret"]; got != secret.Name {
			t.Errorf("%s secret annotation: got %q, want %q", role.Name, got, secret.Name)
		}
		owner := secretOwner(role.OwnerReferences, secret.Name)
		if owner == nil || owner.UID != secret.UID || owner.Controller == nil || !*owner.Controller ||
			owner.BlockOwnerDeletion == nil || *owner.BlockOwnerDeletion {
			t.Errorf("%s owner: got %+v, want controller Secret %s %s without blockOwnerDeletion", role.Name, role.OwnerReferences, secret.Name, secret.UID)
		}
		return &role
	}

	share := func(t *testing.T, namespace, role, user string) *rbacv1.RoleBinding {
		t.Helper()
		rb := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: uniqueName("share-")},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: role},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: user}},
		}
		must(t, as(t, alice).Create(ctx, rb))
		synced(t, rb)
		return rb
	}

	t.Run("writes the viewer and editor Roles of a Secret", func(t *testing.T) {
		f := newFixture(t)
		secret := newSecret(t, alice, f.projectNamespace, "db")
		reconcile(t, secret)
		requireRole(t, secret, bindings.SecretViewer, "get")
		requireRole(t, secret, bindings.SecretEditor, "get", "update", "patch")

		// The Roles grant what they say: carol bound to the viewer Role may
		// get the Secret.
		share(t, f.projectNamespace, bindings.SecretRoleName("db", bindings.SecretViewer), carol)
		var s corev1.Secret
		must(t, as(t, carol).Get(ctx, client.ObjectKey{Namespace: f.projectNamespace, Name: "db"}, &s))
	})

	t.Run("restores a changed Role", func(t *testing.T) {
		f := newFixture(t)
		secret := newSecret(t, alice, f.projectNamespace, "db")
		reconcile(t, secret)
		role := requireRole(t, secret, bindings.SecretViewer, "get")
		role.OwnerReferences = nil
		role.Rules[0].Verbs = []string{"get", "update"}
		must(t, admin.Update(ctx, role))
		synced(t, role)
		reconcile(t, secret)
		requireRole(t, secret, bindings.SecretViewer, "get")
	})

	t.Run("owns the RoleBindings to its Roles", func(t *testing.T) {
		f := newFixture(t)
		secret := newSecret(t, alice, f.projectNamespace, "db")
		reconcile(t, secret)
		nextSecond(secret)
		rb := share(t, f.projectNamespace, bindings.SecretRoleName("db", bindings.SecretEditor), carol)
		reconcile(t, secret)

		must(t, admin.Get(ctx, client.ObjectKeyFromObject(rb), rb))
		owner := secretOwner(rb.OwnerReferences, "db")
		if owner == nil || owner.UID != secret.UID || owner.BlockOwnerDeletion == nil || *owner.BlockOwnerDeletion {
			t.Fatalf("want the binding owned by Secret %s without blockOwnerDeletion, got %+v", secret.UID, rb.OwnerReferences)
		}
	})

	t.Run("a recreated Secret does not inherit the grants of the old one", func(t *testing.T) {
		f := newFixture(t)
		old := newSecret(t, alice, f.projectNamespace, "db")
		reconcile(t, old)
		nextSecond(old)
		owned := share(t, f.projectNamespace, bindings.SecretRoleName("db", bindings.SecretViewer), carol)
		reconcile(t, old)

		must(t, as(t, alice).Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: f.projectNamespace, Name: "db"}}))
		gone(t, old)
		// A binding written while there is no Secret, before the new one.
		orphan := share(t, f.projectNamespace, bindings.SecretRoleName("db", bindings.SecretEditor), bob)
		nextSecond(orphan)

		// There is no garbage collector in envtest: the old Roles and the
		// owned binding are still there, as they may be for a while in a
		// cluster.
		secret := newSecret(t, alice, f.projectNamespace, "db")
		// A binding of the same second as the Secret may be older than it,
		// so only one of a later second is a share of this Secret.
		nextSecond(secret)
		later := share(t, f.projectNamespace, bindings.SecretRoleName("db", bindings.SecretViewer), bob)
		reconcile(t, secret)

		requireRole(t, secret, bindings.SecretViewer, "get")
		requireRole(t, secret, bindings.SecretEditor, "get", "update", "patch")
		for _, rb := range []*rbacv1.RoleBinding{owned, orphan} {
			err := admin.Get(ctx, client.ObjectKeyFromObject(rb), &rbacv1.RoleBinding{})
			if !apierrors.IsNotFound(err) {
				t.Errorf("want RoleBinding %s of the old Secret deleted, got %v", rb.Name, err)
			}
		}
		must(t, admin.Get(ctx, client.ObjectKeyFromObject(later), later))
		if owner := secretOwner(later.OwnerReferences, "db"); owner == nil || owner.UID != secret.UID {
			t.Errorf("want the binding written since the Secret owned by it, got %+v", later.OwnerReferences)
		}
	})

	t.Run("deletes an ownerless binding of the same second as the Secret", func(t *testing.T) {
		f := newFixture(t)
		// Creation times have a resolution of one second. Try until the
		// binding and the Secret share one.
		for range 5 {
			name := uniqueName("db")
			orphan := &rbacv1.RoleBinding{
				ObjectMeta: metav1.ObjectMeta{Namespace: f.projectNamespace, Name: uniqueName("share-")},
				RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: bindings.SecretRoleName(name, bindings.SecretViewer)},
				Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: bob}},
			}
			must(t, admin.Create(ctx, orphan))
			secret := newSecret(t, alice, f.projectNamespace, name)
			synced(t, orphan)
			if !orphan.CreationTimestamp.Equal(&secret.CreationTimestamp) {
				continue
			}
			reconcile(t, secret)
			err := admin.Get(ctx, client.ObjectKeyFromObject(orphan), &rbacv1.RoleBinding{})
			if !apierrors.IsNotFound(err) {
				t.Errorf("want the binding of the same second deleted, got %v", err)
			}
			return
		}
		t.Skip("could not create a binding and a Secret in the same second")
	})

	t.Run("keeps the Roles of the earlier Secret until its bindings are deleted", func(t *testing.T) {
		f := newFixture(t)
		old := newSecret(t, alice, f.projectNamespace, "db")
		reconcile(t, old)
		nextSecond(old)
		owned := share(t, f.projectNamespace, bindings.SecretRoleName("db", bindings.SecretViewer), carol)
		reconcile(t, old)
		must(t, admin.Get(ctx, client.ObjectKeyFromObject(owned), owned))
		synced(t, owned)

		must(t, as(t, alice).Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: f.projectNamespace, Name: "db"}}))
		gone(t, old)
		secret := newSecret(t, alice, f.projectNamespace, "db")

		refused := &SecretRoleReconciler{Config: testConfig, Client: refuseBindingDeletes{mgr.GetClient()}, APIReader: mgr.GetAPIReader(), Recorder: recorder()}
		if _, err := refused.Reconcile(ctx, request(secret)); err == nil {
			t.Fatal("want an error when the binding of the earlier Secret cannot be deleted")
		}
		for _, tier := range []string{bindings.SecretViewer, bindings.SecretEditor} {
			var role rbacv1.Role
			must(t, admin.Get(ctx, client.ObjectKey{Namespace: f.projectNamespace, Name: bindings.SecretRoleName("db", tier)}, &role))
			if owner := secretOwner(role.OwnerReferences, "db"); owner == nil || owner.UID != old.UID {
				t.Errorf("want %s owned by the earlier Secret while its bindings remain, got %+v", role.Name, role.OwnerReferences)
			}
		}

		reconcile(t, secret)
		requireRole(t, secret, bindings.SecretViewer, "get")
		if err := admin.Get(ctx, client.ObjectKeyFromObject(owned), &rbacv1.RoleBinding{}); !apierrors.IsNotFound(err) {
			t.Errorf("want the binding of the earlier Secret deleted, got %v", err)
		}
	})

	t.Run("ignores a Secret without the managed-by label", func(t *testing.T) {
		f := newFixture(t)
		s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: f.projectNamespace, Name: "plain"}}
		must(t, as(t, alice).Create(ctx, s))
		reconcile(t, s)
		if got := bindingsTo(t, f.projectNamespace, "Role", bindings.SecretRoleName("plain", bindings.SecretViewer)); len(got) != 0 {
			t.Errorf("want no bindings, got %v", got)
		}
		err := admin.Get(ctx, client.ObjectKey{Namespace: f.projectNamespace, Name: bindings.SecretRoleName("plain", bindings.SecretViewer)}, &rbacv1.Role{})
		if !apierrors.IsNotFound(err) {
			t.Errorf("want no Role, got %v", err)
		}
	})

	t.Run("ignores a Secret outside a project", func(t *testing.T) {
		f := newFixture(t)
		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
			Namespace: f.orgNamespace,
			Name:      "db",
			Labels:    map[string]string{"app.kubernetes.io/managed-by": domain},
		}}
		must(t, admin.Create(ctx, secret))
		m := SecretMetadata()
		m.ObjectMeta = secret.ObjectMeta
		synced(t, m)
		reconcile(t, secret)
		err := admin.Get(ctx, client.ObjectKey{Namespace: f.orgNamespace, Name: bindings.SecretRoleName("db", bindings.SecretViewer)}, &rbacv1.Role{})
		if !apierrors.IsNotFound(err) {
			t.Errorf("want no Role, got %v", err)
		}
	})

	t.Run("does nothing in the annotations mode", func(t *testing.T) {
		setMode(t, ModeAnnotations)
		f := newFixture(t)
		secret := newSecret(t, alice, f.projectNamespace, "db")
		reconcile(t, secret)
		err := admin.Get(ctx, client.ObjectKey{Namespace: f.projectNamespace, Name: bindings.SecretRoleName("db", bindings.SecretViewer)}, &rbacv1.Role{})
		if !apierrors.IsNotFound(err) {
			t.Errorf("want no Role, got %v", err)
		}
	})
}

// refuseBindingDeletes is a client that refuses to delete RoleBindings.
type refuseBindingDeletes struct{ client.Client }

func (c refuseBindingDeletes) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	if _, ok := obj.(*rbacv1.RoleBinding); ok {
		return errors.New("refused")
	}
	return c.Client.Delete(ctx, obj, opts...)
}
