package controller

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	clocktesting "k8s.io/utils/clock/testing"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/holos-run/secrets-manager/console/bindings"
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

	// reconcileSharing reconciles the Roles of a Secret, and then its
	// default sharing.
	reconcileSharing := func(t *testing.T, secret client.Object) {
		t.Helper()
		if _, err := roles.Reconcile(ctx, request(secret)); err != nil {
			t.Fatalf("reconcile roles: %v", err)
		}
		var viewer rbacv1.Role
		must(t, admin.Get(ctx, client.ObjectKey{Namespace: secret.GetNamespace(), Name: bindings.SecretRoleName(secret.GetName(), bindings.SecretViewer)}, &viewer))
		synced(t, &viewer)
		if _, err := r.Reconcile(ctx, request(secret)); err != nil {
			t.Fatalf("reconcile default sharing: %v", err)
		}
	}

	// newSharedSecret stamps the project a minute ago, creates a Secret as
	// alice, and reconciles its Roles and then its default sharing.
	newSharedSecret := func(t *testing.T, namespace string) *metav1.PartialObjectMetadata {
		t.Helper()
		stamp(t, namespace, now.Add(-time.Minute))
		secret := newSecret(t, alice, namespace, "db")
		reconcileSharing(t, secret)
		return secret
	}

	// labelled creates a Secret without the managed-by label as alice, then
	// labels it.
	labelled := func(t *testing.T, namespace string) *corev1.Secret {
		t.Helper()
		s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
			Namespace:   namespace,
			Name:        "db",
			Annotations: map[string]string{domain + "/creator": alice},
		}}
		must(t, as(t, alice).Create(ctx, s))
		s.Labels = map[string]string{"app.kubernetes.io/managed-by": domain}
		must(t, as(t, alice).Update(ctx, s))
		m := SecretMetadata()
		m.ObjectMeta = s.ObjectMeta
		synced(t, m)
		return s
	}

	requireMarked := func(t *testing.T, secret client.Object) {
		t.Helper()
		var viewer rbacv1.Role
		must(t, admin.Get(ctx, client.ObjectKey{Namespace: secret.GetNamespace(), Name: bindings.SecretRoleName(secret.GetName(), bindings.SecretViewer)}, &viewer))
		if got := viewer.Annotations[domain+"/default-sharing"]; got != string(secret.GetUID()) {
			t.Errorf("want the viewer Role marked with the Secret's UID, got %q", got)
		}
	}

	requireBinding := func(t *testing.T, secret *metav1.PartialObjectMetadata, tier, kind, name string) *rbacv1.RoleBinding {
		t.Helper()
		role := bindings.SecretRoleName(secret.Name, tier)
		for _, rb := range bindingsTo(t, secret.Namespace, "Role", role) {
			if !hasSubject(&rb, kind, name) {
				continue
			}
			if got := rb.Annotations[domain+"/granted-by"]; got != DefaultControllerUser {
				t.Errorf("granted-by: got %q, want %q", got, DefaultControllerUser)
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
		for _, tier := range []string{bindings.SecretViewer, bindings.SecretEditor} {
			for _, rb := range bindingsTo(t, secret.Namespace, "Role", bindings.SecretRoleName(secret.Name, tier)) {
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
				{Principal: "Grace@Example.com", Role: "viewer"},
			},
			[]secrets.AnnotationGrant{{Principal: "dev-team", Role: "editor"}})
		secret := newSharedSecret(t, f.projectNamespace)

		requireBinding(t, secret, bindings.SecretViewer, rbacv1.UserKind, "oidc:carol@example.com")
		dave := requireBinding(t, secret, bindings.SecretEditor, rbacv1.UserKind, "oidc:dave@example.com")
		if want := time.Unix(future, 0).UTC().Format(time.RFC3339); dave.Annotations[domain+"/expires"] != want {
			t.Errorf("expires: got %q, want %q", dave.Annotations[domain+"/expires"], want)
		}
		requireBinding(t, secret, bindings.SecretEditor, rbacv1.GroupKind, "oidc:dev-team")
		// Lowercased, as the authenticator names people.
		requireBinding(t, secret, bindings.SecretViewer, rbacv1.UserKind, "oidc:grace@example.com")
		requireUnbound(t, secret, "oidc:erin@example.com")
		requireUnbound(t, secret, "oidc:frank@example.com")

		var viewer rbacv1.Role
		must(t, admin.Get(ctx, client.ObjectKey{Namespace: secret.Namespace, Name: bindings.SecretRoleName("db", bindings.SecretViewer)}, &viewer))
		if got := viewer.Annotations[domain+"/default-sharing"]; got != string(secret.UID) {
			t.Errorf("want the viewer Role marked with the Secret's UID, got %q", got)
		}
	})

	t.Run("applies the default grants once", func(t *testing.T) {
		f := newFixture(t)
		setDefaults(t, f.projectNamespace, []secrets.AnnotationGrant{{Principal: "carol@example.com", Role: "viewer"}}, nil)
		secret := newSharedSecret(t, f.projectNamespace)
		rb := requireBinding(t, secret, bindings.SecretViewer, rbacv1.UserKind, "oidc:carol@example.com")
		must(t, as(t, alice).Delete(ctx, rb))

		var viewer rbacv1.Role
		must(t, admin.Get(ctx, client.ObjectKey{Namespace: secret.Namespace, Name: bindings.SecretRoleName("db", bindings.SecretViewer)}, &viewer))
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
		stamp(t, f.projectNamespace, now.Add(-time.Minute))
		secret := newSecret(t, alice, f.projectNamespace, "db")
		if _, err := roles.Reconcile(ctx, request(secret)); err != nil {
			t.Fatalf("reconcile roles: %v", err)
		}
		var viewer rbacv1.Role
		must(t, admin.Get(ctx, client.ObjectKey{Namespace: secret.Namespace, Name: bindings.SecretRoleName("db", bindings.SecretViewer)}, &viewer))
		synced(t, &viewer)

		// The default grant of an earlier Secret of the same name, which the
		// garbage collector has not deleted yet.
		subject := rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: carol}
		earlier := secret.DeepCopy()
		earlier.UID = "00000000-0000-0000-0000-000000000001"
		stale := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:       secret.Namespace,
				Name:            bindings.SecretBindingName(viewer.Name, subject),
				OwnerReferences: []metav1.OwnerReference{bindings.SecretOwnerReference(earlier.Name, earlier.UID, false)},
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
		requireBinding(t, secret, bindings.SecretViewer, rbacv1.UserKind, carol)
		must(t, admin.Get(ctx, client.ObjectKeyFromObject(&viewer), &viewer))
		if got := viewer.Annotations[domain+"/default-sharing"]; got != string(secret.UID) {
			t.Errorf("want the viewer Role marked with the Secret's UID, got %q", got)
		}
	})

	// expiringBinding returns the binding of the viewer Role of a Secret to
	// carol, owned by the Secret, that expires at.
	expiringBinding := func(secret *metav1.PartialObjectMetadata, at time.Time, annotations map[string]string) *rbacv1.RoleBinding {
		subject := rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: carol}
		role := bindings.SecretRoleName(secret.Name, bindings.SecretViewer)
		rb := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:       secret.Namespace,
				Name:            bindings.SecretBindingName(role, subject),
				Annotations:     map[string]string{domain + "/expires": at.UTC().Format(time.RFC3339)},
				OwnerReferences: []metav1.OwnerReference{bindings.SecretOwnerReference(secret.Name, secret.UID, false)},
			},
			RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: role},
			Subjects: []rbacv1.Subject{subject},
		}
		for k, v := range annotations {
			rb.Annotations[k] = v
		}
		return rb
	}

	// withRoles creates a Secret as alice in a stamped project whose default
	// sharing grants carol viewer, and reconciles its Roles.
	withRoles := func(t *testing.T) *metav1.PartialObjectMetadata {
		t.Helper()
		f := newFixture(t)
		setDefaults(t, f.projectNamespace, []secrets.AnnotationGrant{{Principal: "carol@example.com", Role: "viewer"}}, nil)
		stamp(t, f.projectNamespace, now.Add(-time.Minute))
		secret := newSecret(t, alice, f.projectNamespace, "db")
		if _, err := roles.Reconcile(ctx, request(secret)); err != nil {
			t.Fatalf("reconcile roles: %v", err)
		}
		var viewer rbacv1.Role
		must(t, admin.Get(ctx, client.ObjectKey{Namespace: secret.Namespace, Name: bindings.SecretRoleName("db", bindings.SecretViewer)}, &viewer))
		synced(t, &viewer)
		return secret
	}

	t.Run("leaves a person's grant of the default's role and subject with another expiry", func(t *testing.T) {
		secret := withRoles(t)
		// alice, the project's owner, granted carol viewer for an hour.
		mine := expiringBinding(secret, now.Add(time.Hour), nil)
		must(t, as(t, alice).Create(ctx, mine))

		rec := events.NewFakeRecorder(10)
		withEvents := *r
		withEvents.Recorder = rec
		if _, err := withEvents.Reconcile(ctx, request(secret)); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		select {
		case e := <-rec.Events:
			if !strings.Contains(e, "DefaultSharingNotApplied") {
				t.Errorf("event %q, want DefaultSharingNotApplied", e)
			}
		default:
			t.Error("want a warning Event of the default grant not applied")
		}
		var got rbacv1.RoleBinding
		must(t, admin.Get(ctx, client.ObjectKeyFromObject(mine), &got))
		if got.UID != mine.UID || got.Annotations[domain+"/expires"] != mine.Annotations[domain+"/expires"] {
			t.Errorf("want alice's binding left as it is, got %v", got.Annotations)
		}
		requireMarked(t, secret)
	})

	t.Run("writes again its own binding of the default with another expiry", func(t *testing.T) {
		secret := withRoles(t)
		// Written on an earlier attempt, when the default grant expired.
		earlier := expiringBinding(secret, now.Add(time.Hour), map[string]string{
			domain + "/granted-by": DefaultControllerUser,
			domain + "/source":     SourceDefaultSharing,
		})
		must(t, mgr.GetClient().Create(ctx, earlier))

		if _, err := r.Reconcile(ctx, request(secret)); err == nil {
			t.Fatal("want an error while the binding of the earlier attempt is there")
		}
		if _, err := r.Reconcile(ctx, request(secret)); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		rb := requireBinding(t, secret, bindings.SecretViewer, rbacv1.UserKind, carol)
		if got, ok := rb.Annotations[domain+"/expires"]; ok {
			t.Errorf("want the default grant written without an expiry, got %q", got)
		}
		requireMarked(t, secret)
	})

	t.Run("does not apply to a Secret created before the project was stamped", func(t *testing.T) {
		f := newFixture(t)
		setDefaults(t, f.projectNamespace, []secrets.AnnotationGrant{{Principal: "carol@example.com", Role: "viewer"}}, nil)
		// An existing Secret a person labels once the controller runs.
		secret := labelled(t, f.projectNamespace)
		stamp(t, f.projectNamespace, time.Now().Add(time.Minute))
		reconcileSharing(t, secret)
		requireUnbound(t, secretMetadataOf(secret), carol)
		requireMarked(t, secret)
	})

	t.Run("applies to a Secret created after the stamp and labelled later", func(t *testing.T) {
		f := newFixture(t)
		setDefaults(t, f.projectNamespace, []secrets.AnnotationGrant{{Principal: "carol@example.com", Role: "viewer"}}, nil)
		stamp(t, f.projectNamespace, now.Add(-time.Minute))
		secret := labelled(t, f.projectNamespace)
		reconcileSharing(t, secret)
		requireBinding(t, secretMetadataOf(secret), bindings.SecretViewer, rbacv1.UserKind, carol)
		requireMarked(t, secret)
	})

	t.Run("waits for the project to be stamped", func(t *testing.T) {
		f := newFixture(t)
		setDefaults(t, f.projectNamespace, []secrets.AnnotationGrant{{Principal: "carol@example.com", Role: "viewer"}}, nil)
		secret := newSecret(t, alice, f.projectNamespace, "db")
		reconcileSharing(t, secret)
		requireUnbound(t, secret, carol)
		var viewer rbacv1.Role
		must(t, admin.Get(ctx, client.ObjectKey{Namespace: secret.Namespace, Name: bindings.SecretRoleName("db", bindings.SecretViewer)}, &viewer))
		if got := viewer.Annotations[domain+"/default-sharing"]; got != "" {
			t.Fatalf("want the viewer Role not marked before the project is stamped, got %q", got)
		}

		stamp(t, f.projectNamespace, now.Add(-time.Minute))
		reconcileSharing(t, secret)
		requireBinding(t, secret, bindings.SecretViewer, rbacv1.UserKind, carol)
		requireMarked(t, secret)
	})

	t.Run("marks the Secret without binding in the shadow mode", func(t *testing.T) {
		setMode(t, ModeShadow)
		f := newFixture(t)
		setDefaults(t, f.projectNamespace, []secrets.AnnotationGrant{{Principal: "carol@example.com", Role: "viewer"}}, nil)
		secret := newSharedSecret(t, f.projectNamespace)
		requireUnbound(t, secret, "oidc:carol@example.com")

		var viewer rbacv1.Role
		must(t, admin.Get(ctx, client.ObjectKey{Namespace: secret.Namespace, Name: bindings.SecretRoleName("db", bindings.SecretViewer)}, &viewer))
		if got := viewer.Annotations[domain+"/default-sharing"]; got != string(secret.UID) {
			t.Errorf("want the viewer Role marked with the Secret's UID, got %q", got)
		}
	})
}

func TestDefaultSharingSince(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	clk := clocktesting.NewFakePassiveClock(now)
	r := &DefaultSharingSinceReconciler{Config: testConfig, Client: mgr.GetClient(), Clock: clk}

	reconcile := func(t *testing.T, name string, at time.Time) *corev1.Namespace {
		t.Helper()
		var ns corev1.Namespace
		must(t, admin.Get(ctx, client.ObjectKey{Name: name}, &ns))
		synced(t, &ns)
		clk.SetTime(at)
		if _, err := r.Reconcile(ctx, request(&ns)); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		must(t, admin.Get(ctx, client.ObjectKey{Name: name}, &ns))
		return &ns
	}

	t.Run("stamps a project once", func(t *testing.T) {
		f := newFixture(t)
		ns := reconcile(t, f.projectNamespace, now)
		want := now.UTC().Format(time.RFC3339)
		if got := ns.Annotations[domain+"/default-sharing-since"]; got != want {
			t.Fatalf("default-sharing-since: got %q, want %q", got, want)
		}
		ns = reconcile(t, f.projectNamespace, now.Add(time.Hour))
		if got := ns.Annotations[domain+"/default-sharing-since"]; got != want {
			t.Errorf("want the stamp kept at %q, got %q", want, got)
		}
	})

	t.Run("stamps a project in the shadow mode", func(t *testing.T) {
		setMode(t, ModeShadow)
		f := newFixture(t)
		ns := reconcile(t, f.projectNamespace, now)
		if _, ok := ns.Annotations[domain+"/default-sharing-since"]; !ok {
			t.Errorf("want the project stamped, got %v", ns.Annotations)
		}
	})

	t.Run("does not stamp an organization", func(t *testing.T) {
		f := newFixture(t)
		ns := reconcile(t, f.orgNamespace, now)
		if _, ok := ns.Annotations[domain+"/default-sharing-since"]; ok {
			t.Errorf("want the organization unstamped, got %v", ns.Annotations)
		}
	})

	t.Run("does nothing in the annotations mode", func(t *testing.T) {
		setMode(t, ModeAnnotations)
		f := newFixture(t)
		ns := reconcile(t, f.projectNamespace, now)
		if _, ok := ns.Annotations[domain+"/default-sharing-since"]; ok {
			t.Errorf("want the project unstamped, got %v", ns.Annotations)
		}
	})
}

// stamp stamps a project with the default-sharing-since time at.
func stamp(t *testing.T, namespace string, at time.Time) {
	t.Helper()
	ctx := context.Background()
	r := &DefaultSharingSinceReconciler{Config: testConfig, Client: mgr.GetClient(), Clock: clocktesting.NewFakePassiveClock(at)}
	var ns corev1.Namespace
	must(t, admin.Get(ctx, client.ObjectKey{Name: namespace}, &ns))
	synced(t, &ns)
	if _, err := r.Reconcile(ctx, request(&ns)); err != nil {
		t.Fatalf("stamp: %v", err)
	}
	must(t, admin.Get(ctx, client.ObjectKey{Name: namespace}, &ns))
	synced(t, &ns)
}

// secretMetadataOf returns the metadata of a Secret.
func secretMetadataOf(s *corev1.Secret) *metav1.PartialObjectMetadata {
	m := SecretMetadata()
	m.ObjectMeta = s.ObjectMeta
	return m
}
