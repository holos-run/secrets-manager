package config_test

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const paramName = "secrets-manager-policy"

// paramMissing reports whether err is the refusal of a binding whose param
// is missing.
func paramMissing(err error) bool {
	return (apierrors.IsForbidden(err) || apierrors.IsInvalid(err)) && strings.Contains(err.Error(), "no params found")
}

// withoutParam deletes the policy param, waits until the API server sees it
// gone, and restores it when the test ends. A test that calls it must not be
// parallel: every other test needs the param.
func withoutParam(t *testing.T, probe func() error) {
	t.Helper()
	ctx := context.Background()
	param := &corev1.ConfigMap{}
	if err := admin.Get(ctx, objectKey(installNamespace, paramName), param); err != nil {
		t.Fatal(err)
	}
	if err := admin.Delete(ctx, param); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		restored := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   param.Namespace,
				Name:        param.Name,
				Labels:      param.Labels,
				Annotations: param.Annotations,
			},
			Data: param.Data,
		}
		if err := admin.Create(ctx, restored); err != nil {
			t.Fatalf("restoring the policy param: %v", err)
		}
		poll(t, func() bool { return probe() == nil })
	})
	poll(t, func() bool { return paramMissing(probe()) })
}

func poll(t *testing.T, done func() bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err := wait.PollUntilContextCancel(ctx, 100*time.Millisecond, true, func(context.Context) (bool, error) {
		return done(), nil
	})
	if err != nil {
		t.Fatalf("waiting for the API server: %v", err)
	}
}

// TestMissingParam checks that a missing policy param refuses requests in
// organization and project Namespaces, and on them, and nothing else: the
// rest of the cluster keeps working, and the controller fence stays up.
func TestMissingParam(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()
	f := newFixture(t)
	held := newSecret(f.projectNamespace)
	requireAllowed(t, as(t, alice).Create(ctx, held))
	probe := func() error {
		return as(t, alice).Create(ctx, newSecret(f.projectNamespace), client.DryRunAll)
	}
	withoutParam(t, probe)

	t.Run("secret in a project denied", func(t *testing.T) {
		if err := probe(); !paramMissing(err) {
			t.Fatalf("want denied for the missing param, got: %v", err)
		}
	})

	t.Run("organization denied", func(t *testing.T) {
		err := as(t, alice).Create(ctx, organizationNamespace(uniqueName("org"), alice), client.DryRunAll)
		if !paramMissing(err) {
			t.Fatalf("want denied for the missing param, got: %v", err)
		}
	})

	t.Run("project namespace update denied", func(t *testing.T) {
		ns := &corev1.Namespace{}
		if err := admin.Get(ctx, objectKey("", f.projectNamespace), ns); err != nil {
			t.Fatal(err)
		}
		ns.Annotations[domain+"/display-name"] = "API"
		if err := as(t, alice).Update(ctx, ns, client.DryRunAll); !paramMissing(err) {
			t.Fatalf("want denied for the missing param, got: %v", err)
		}
	})

	for _, namespace := range []string{"default", "kube-system"} {
		t.Run("secret in "+namespace+" allowed", func(t *testing.T) {
			s := newSecret(namespace)
			requireAllowed(t, admin.Create(ctx, s))
			s.Annotations = map[string]string{domain + "/share-users": "[]"}
			requireAllowed(t, admin.Update(ctx, s))
			requireAllowed(t, admin.Delete(ctx, s))
		})

		t.Run("role and binding in "+namespace+" allowed", func(t *testing.T) {
			r := secretRole(namespace, uniqueName("example"), []string{"example"}, "get")
			requireAllowed(t, admin.Create(ctx, r))
			rb := roleBinding(namespace, "Role", r.Name, carol)
			requireAllowed(t, admin.Create(ctx, rb))
			requireAllowed(t, admin.Delete(ctx, rb))
			requireAllowed(t, admin.Delete(ctx, r))
		})
	}

	t.Run("namespace create and update by a cluster admin allowed", func(t *testing.T) {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: uniqueName("unmanaged")}}
		requireAllowed(t, admin.Create(ctx, ns))
		ns.Labels = map[string]string{"example.com/team": "platform"}
		requireAllowed(t, admin.Update(ctx, ns))
		requireAllowed(t, admin.Delete(ctx, ns))
	})

	t.Run("unlabelled namespace still denied for a person", func(t *testing.T) {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: uniqueName("squat")}}
		requireDenied(t, as(t, bob).Create(ctx, ns), namespaceUnmanaged, "needs create unmanagednamespaces")
	})

	t.Run("unlabelled namespace still allowed for a ServiceAccount", func(t *testing.T) {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: uniqueName("automation")}}
		requireAllowed(t, as(t, automationUser).Create(ctx, ns))
	})

	t.Run("unlabelled namespace still denied for a person of another authenticator", func(t *testing.T) {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: uniqueName("squat")}}
		requireDenied(t, as(t, dave).Create(ctx, ns), namespaceUnmanaged, "needs create unmanagednamespaces")
	})

	t.Run("controller fence still up", func(t *testing.T) {
		r := secretRole("default", "holos-secret-0123abcd-viewer", []string{"example"}, "get")
		requireDenied(t, as(t, controllerUser).Create(ctx, r), controllerRBACPolicy, "only in organization and project Namespaces")
		rb := roleBinding("kube-system", "ClusterRole", "holos-project-viewer", carol)
		requireDenied(t, as(t, controllerUser).Create(ctx, rb), controllerRBACPolicy, "only in organization and project Namespaces")
	})

	t.Run("project secret delete allowed", func(t *testing.T) {
		// The namespace controller deletes a Namespace's Secrets before the
		// Namespace; a missing param must not hold an organization or project
		// in deletion.
		requireAllowed(t, as(t, alice).Delete(ctx, held))
	})
}
