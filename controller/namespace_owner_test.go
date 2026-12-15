package controller

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestNamespaceOwner(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()
	r := &NamespaceOwnerReconciler{Config: testConfig, Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Recorder: recorder()}

	reconcile := func(t *testing.T, ns *corev1.Namespace) {
		t.Helper()
		synced(t, ns)
		if _, err := r.Reconcile(ctx, request(ns)); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		must(t, admin.Get(ctx, client.ObjectKeyFromObject(ns), ns))
	}

	requireOwner := func(t *testing.T, namespace, role, user string) {
		t.Helper()
		var rb rbacv1.RoleBinding
		must(t, admin.Get(ctx, client.ObjectKey{Namespace: namespace, Name: creatorBindingName(role)}, &rb))
		if rb.RoleRef.Kind != "ClusterRole" || rb.RoleRef.Name != role || !hasSubject(&rb, rbacv1.UserKind, user) {
			t.Fatalf("want %s bound to %s, got %+v %+v", role, user, rb.RoleRef, rb.Subjects)
		}
		if got := rb.Annotations[domain+"/granted-by"]; got != user {
			t.Errorf("granted-by: got %q, want %q", got, user)
		}
		if got := rb.Annotations[domain+"/source"]; got != SourceCreator {
			t.Errorf("source: got %q, want %q", got, SourceCreator)
		}
	}

	requireNoBinding := func(t *testing.T, namespace, role string) {
		t.Helper()
		var rb rbacv1.RoleBinding
		err := admin.Get(ctx, client.ObjectKey{Namespace: namespace, Name: creatorBindingName(role)}, &rb)
		if !apierrors.IsNotFound(err) {
			t.Fatalf("want no %s binding in %s, got %v", role, namespace, err)
		}
	}

	t.Run("binds the creator of an organization and its project", func(t *testing.T) {
		org := organizationNamespace(uniqueName("acme"), alice)
		must(t, as(t, alice).Create(ctx, org))
		reconcile(t, org)
		requireOwner(t, org.Name, "holos-org-owner", alice)
		if org.Annotations[domain+"/owner-bound"] != "true" {
			t.Errorf("want the organization marked owner-bound, got %v", org.Annotations)
		}

		// The binding makes alice an owner of the organization, so she may
		// create a project in it.
		project := projectNamespace(uniqueName("api"), org.Labels[domain+"/organization"], alice)
		must(t, as(t, alice).Create(ctx, project))
		reconcile(t, project)
		requireOwner(t, project.Name, "holos-project-owner", alice)
	})

	t.Run("binds the creator once", func(t *testing.T) {
		org := organizationNamespace(uniqueName("acme"), alice)
		must(t, as(t, alice).Create(ctx, org))
		reconcile(t, org)

		var rb rbacv1.RoleBinding
		must(t, admin.Get(ctx, client.ObjectKey{Namespace: org.Name, Name: creatorBindingName("holos-org-owner")}, &rb))
		must(t, admin.Delete(ctx, &rb))
		reconcile(t, org)
		requireNoBinding(t, org.Name, "holos-org-owner")
	})

	t.Run("replaces a binding of the name that does not bind the creator", func(t *testing.T) {
		org := organizationNamespace(uniqueName("acme"), alice)
		must(t, as(t, alice).Create(ctx, org))
		taken := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: org.Name, Name: creatorBindingName("holos-org-owner")},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "holos-org-owner"},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: bob}},
		}
		must(t, admin.Create(ctx, taken))

		synced(t, org)
		if _, err := r.Reconcile(ctx, request(org)); err == nil {
			t.Fatal("want an error while a binding of the name binds another user")
		}
		if err := admin.Get(ctx, client.ObjectKeyFromObject(taken), &rbacv1.RoleBinding{}); !apierrors.IsNotFound(err) {
			t.Fatalf("want the binding deleted, got %v", err)
		}
		must(t, admin.Get(ctx, client.ObjectKeyFromObject(org), org))
		if _, ok := org.Annotations[domain+"/owner-bound"]; ok {
			t.Fatalf("want the organization unmarked until the creator is bound, got %v", org.Annotations)
		}

		reconcile(t, org)
		requireOwner(t, org.Name, "holos-org-owner", alice)
		if org.Annotations[domain+"/owner-bound"] != "true" {
			t.Errorf("want the organization marked owner-bound, got %v", org.Annotations)
		}
	})

	t.Run("does not bind a ServiceAccount creator", func(t *testing.T) {
		org := organizationNamespace(uniqueName("acme"), robot)
		must(t, as(t, robot).Create(ctx, org))
		reconcile(t, org)
		requireNoBinding(t, org.Name, "holos-org-owner")
		if org.Annotations[domain+"/owner-bound"] != "true" {
			t.Errorf("want the organization marked owner-bound, got %v", org.Annotations)
		}
	})

	t.Run("does nothing without a creator", func(t *testing.T) {
		// The console creates Namespaces without a creator in the
		// annotations and shadow modes.
		org := organizationNamespace(uniqueName("acme"), "")
		delete(org.Annotations, domain+"/creator")
		must(t, as(t, consoleUser).Create(ctx, org))
		reconcile(t, org)
		requireNoBinding(t, org.Name, "holos-org-owner")
		if _, ok := org.Annotations[domain+"/owner-bound"]; ok {
			t.Errorf("want the organization unmarked, got %v", org.Annotations)
		}
	})

	t.Run("does nothing in the annotations mode", func(t *testing.T) {
		setMode(t, ModeAnnotations)
		org := organizationNamespace(uniqueName("acme"), alice)
		must(t, as(t, alice).Create(ctx, org))
		reconcile(t, org)
		requireNoBinding(t, org.Name, "holos-org-owner")
		if _, ok := org.Annotations[domain+"/owner-bound"]; ok {
			t.Errorf("want the organization unmarked, got %v", org.Annotations)
		}
	})
}
