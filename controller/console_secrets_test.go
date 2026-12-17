package controller

import (
	"context"
	"strings"
	"testing"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestConsoleSecrets(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()
	r := &ConsoleSecretsReconciler{Config: testConfig, Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Recorder: recorder()}
	console := rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: "secrets-manager", Name: "secrets-manager-console"}

	reconcile := func(t *testing.T, ns *corev1.Namespace) error {
		t.Helper()
		synced(t, ns)
		_, err := r.Reconcile(ctx, request(ns))
		return err
	}
	// The console creates organizations and projects without a creator in
	// the annotations and shadow modes, so no owner is bound.
	asConsole := func(t *testing.T, ns *corev1.Namespace) *corev1.Namespace {
		t.Helper()
		delete(ns.Annotations, domain+"/creator")
		must(t, as(t, consoleUser).Create(ctx, ns))
		return ns
	}
	newProject := func(t *testing.T) *corev1.Namespace {
		t.Helper()
		return asConsole(t, projectNamespace(uniqueName("api"), uniqueName("acme"), alice))
	}
	binding := func(t *testing.T, namespace string) (*rbacv1.RoleBinding, error) {
		t.Helper()
		var rb rbacv1.RoleBinding
		err := admin.Get(ctx, client.ObjectKey{Namespace: namespace, Name: ConsoleSecretsRole}, &rb)
		return &rb, err
	}
	requireBound := func(t *testing.T, namespace string) {
		t.Helper()
		rb, err := binding(t, namespace)
		must(t, err)
		if rb.RoleRef.Kind != "ClusterRole" || rb.RoleRef.Name != ConsoleSecretsRole ||
			len(rb.Subjects) != 1 || rb.Subjects[0] != console {
			t.Fatalf("want %s bound to the console, got %+v %+v", ConsoleSecretsRole, rb.RoleRef, rb.Subjects)
		}
		if got := rb.Annotations[domain+"/source"]; got != SourceConsole {
			t.Errorf("source: got %q, want %q", got, SourceConsole)
		}
		if got := rb.Annotations[domain+"/granted-by"]; got != testConfig.ControllerUser {
			t.Errorf("granted-by: got %q, want %q", got, testConfig.ControllerUser)
		}
		// The binding is the console's right on the project's Secrets.
		review := &authorizationv1.SelfSubjectAccessReview{Spec: authorizationv1.SelfSubjectAccessReviewSpec{
			ResourceAttributes: &authorizationv1.ResourceAttributes{Namespace: namespace, Verb: "patch", Version: "v1", Resource: "secrets"},
		}}
		must(t, as(t, consoleUser).Create(ctx, review))
		if !review.Status.Allowed {
			t.Errorf("want the console to patch Secrets in %s", namespace)
		}
	}

	for _, mode := range []Mode{ModeAnnotations, ModeShadow, ModeKubernetes} {
		t.Run("binds the console in a project in the "+string(mode)+" mode", func(t *testing.T) {
			setMode(t, mode)
			ns := newProject(t)
			must(t, reconcile(t, ns))
			requireBound(t, ns.Name)
		})
	}

	t.Run("binds no one in an organization", func(t *testing.T) {
		ns := asConsole(t, organizationNamespace(uniqueName("acme"), alice))
		must(t, reconcile(t, ns))
		if _, err := binding(t, ns.Name); !apierrors.IsNotFound(err) {
			t.Fatalf("want no console binding in an organization, got %v", err)
		}
	})

	t.Run("binds the console again after a delete", func(t *testing.T) {
		ns := newProject(t)
		must(t, reconcile(t, ns))
		rb, err := binding(t, ns.Name)
		must(t, err)
		must(t, admin.Delete(ctx, rb))
		gone(t, rb)
		must(t, reconcile(t, ns))
		requireBound(t, ns.Name)
	})

	t.Run("replaces a binding of its name that binds something else", func(t *testing.T) {
		ns := newProject(t)
		must(t, admin.Create(ctx, &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: ConsoleSecretsRole},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "holos-project-viewer"},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: alice}},
		}))
		rb, err := binding(t, ns.Name)
		must(t, err)
		synced(t, rb)
		if err := reconcile(t, ns); err == nil {
			t.Fatal("want an error after deleting the wrong binding, so the reconcile runs again")
		}
		gone(t, rb)
		must(t, reconcile(t, ns))
		requireBound(t, ns.Name)
	})

	t.Run("binds no one when the console user is not a ServiceAccount", func(t *testing.T) {
		ns := newProject(t)
		r := *r
		r.ConsoleUser = "oidc:console@example.com"
		synced(t, ns)
		if _, err := r.Reconcile(ctx, request(ns)); err != nil {
			t.Fatal(err)
		}
		if _, err := binding(t, ns.Name); !apierrors.IsNotFound(err) {
			t.Fatalf("want no console binding, got %v", err)
		}
	})

	consoleBinding := func(namespace, name string, subject rbacv1.Subject) *rbacv1.RoleBinding {
		return &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: ConsoleSecretsRole},
			Subjects:   []rbacv1.Subject{subject},
		}
	}

	t.Run("the fence holds the controller to the console's binding", func(t *testing.T) {
		project := newProject(t)
		org := asConsole(t, organizationNamespace(uniqueName("acme"), alice))
		controller := as(t, DefaultControllerUser)
		other := rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: "default", Name: "workload"}
		for name, rb := range map[string]*rbacv1.RoleBinding{
			"another name":                          consoleBinding(project.Name, "console", console),
			"an organization":                       consoleBinding(org.Name, ConsoleSecretsRole, console),
			"a ServiceAccount of another Namespace": consoleBinding(project.Name, ConsoleSecretsRole, other),
			"a person": consoleBinding(project.Name, ConsoleSecretsRole,
				rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: alice}),
		} {
			if err := controller.Create(ctx, rb); !apierrors.IsForbidden(err) && !apierrors.IsInvalid(err) {
				t.Errorf("%s: want the controller refused, got %v", name, err)
			}
		}
		must(t, controller.Create(ctx, consoleBinding(project.Name, ConsoleSecretsRole, console)))
	})

	t.Run("a project owner may not bind the console's role", func(t *testing.T) {
		f := newFixture(t)
		rb := consoleBinding(f.projectNamespace, "mine",
			rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: f.projectNamespace, Name: "default"})
		err := as(t, alice).Create(ctx, rb)
		if err == nil || !strings.Contains(err.Error(), "a person may not bind it") {
			t.Errorf("want alice refused by the policy, got %v", err)
		}
	})
}
