package controller

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clocktesting "k8s.io/utils/clock/testing"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestExpiry(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	clk := clocktesting.NewFakePassiveClock(now)
	r := &ExpiryReconciler{Config: testConfig, Client: mgr.GetClient(), Recorder: recorder(), Clock: clk}

	// expiring writes, as the cluster admin, a RoleBinding of a role to
	// carol with an expires annotation, and waits for the cache.
	expiring := func(t *testing.T, namespace, kind, role, expires string) *rbacv1.RoleBinding {
		t.Helper()
		rb := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   namespace,
				Name:        uniqueName("expiring-"),
				Annotations: map[string]string{domain + "/expires": expires},
			},
			RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: kind, Name: role},
			Subjects: []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: carol}},
		}
		must(t, admin.Create(ctx, rb))
		synced(t, rb)
		return rb
	}

	reconcile := func(t *testing.T, rb *rbacv1.RoleBinding, at time.Time) time.Duration {
		t.Helper()
		clk.SetTime(at)
		result, err := r.Reconcile(ctx, request(rb))
		if err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		return result.RequeueAfter
	}

	exists := func(t *testing.T, rb *rbacv1.RoleBinding) bool {
		t.Helper()
		err := admin.Get(ctx, client.ObjectKeyFromObject(rb), &rbacv1.RoleBinding{})
		if err != nil && !apierrors.IsNotFound(err) {
			t.Fatal(err)
		}
		return err == nil
	}

	t.Run("deletes a RoleBinding at expires", func(t *testing.T) {
		f := newFixture(t)
		expires := now.Add(time.Hour)
		rb := expiring(t, f.projectNamespace, "ClusterRole", "holos-project-viewer", expires.Format(time.RFC3339))

		if after := reconcile(t, rb, now); after != time.Hour {
			t.Errorf("want requeue at expires, after 1h, got %v", after)
		}
		if !exists(t, rb) {
			t.Fatal("want the RoleBinding kept before expires")
		}
		reconcile(t, rb, expires)
		if exists(t, rb) {
			t.Fatal("want the RoleBinding deleted at expires")
		}
	})

	t.Run("leaves other RoleBindings", func(t *testing.T) {
		f := newFixture(t)
		past := now.Add(-time.Hour).Format(time.RFC3339)
		must(t, admin.Create(ctx, &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Namespace: f.projectNamespace, Name: "example"}}))
		for name, rb := range map[string]*rbacv1.RoleBinding{
			"not a holos role":         expiring(t, f.projectNamespace, "Role", "example", past),
			"not a holos namespace":    expiring(t, "default", "ClusterRole", "holos-project-viewer", past),
			"not an RFC 3339 time":     expiring(t, f.projectNamespace, "ClusterRole", "holos-project-viewer", "tomorrow"),
			"an organization's, valid": expiring(t, f.orgNamespace, "ClusterRole", "holos-org-viewer", now.Add(time.Hour).Format(time.RFC3339)),
		} {
			reconcile(t, rb, now)
			if !exists(t, rb) {
				t.Errorf("%s: want the RoleBinding kept", name)
			}
		}
	})

	t.Run("deletes a RoleBinding at expires in the annotations mode", func(t *testing.T) {
		setMode(t, ModeAnnotations)
		f := newFixture(t)
		rb := expiring(t, f.projectNamespace, "ClusterRole", "holos-project-viewer", now.Add(-time.Hour).Format(time.RFC3339))
		reconcile(t, rb, now)
		if exists(t, rb) {
			t.Fatal("want the RoleBinding deleted in the annotations mode")
		}
	})

	t.Run("deletes a RoleBinding at expires without the policy param", func(t *testing.T) {
		f := newFixture(t)
		rb := expiring(t, f.projectNamespace, "ClusterRole", "holos-project-viewer", now.Add(-time.Hour).Format(time.RFC3339))
		withoutParam(t)
		reconcile(t, rb, now)
		if exists(t, rb) {
			t.Fatal("want the RoleBinding deleted without the policy param")
		}
	})
}

func TestOverdueBindings(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()
	f := newFixture(t)
	now := time.Now().Truncate(time.Second)
	clk := clocktesting.NewFakePassiveClock(now)
	overdue := &OverdueBindings{Config: testConfig, Reader: mgr.GetClient(), Clock: clk}

	expires := now.Add(time.Hour)
	raw := func(t *testing.T, at time.Time) int {
		t.Helper()
		clk.SetTime(at)
		n, err := overdue.Count(ctx)
		must(t, err)
		return n
	}
	// Other tests leave overdue bindings behind: count from here.
	base := map[time.Time]int{now: raw(t, now), expires: raw(t, expires)}

	rb := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   f.projectNamespace,
			Name:        uniqueName("overdue-"),
			Annotations: map[string]string{domain + "/expires": expires.Format(time.RFC3339)},
		},
		RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "holos-project-viewer"},
		Subjects: []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: carol}},
	}
	must(t, admin.Create(ctx, rb))
	synced(t, rb)

	count := func(t *testing.T, at time.Time) int {
		t.Helper()
		return raw(t, at) - base[at]
	}
	if n := count(t, now); n != 0 {
		t.Errorf("before expires: got %d overdue, want 0", n)
	}
	if n := count(t, expires); n != 1 {
		t.Errorf("at expires: got %d overdue, want 1", n)
	}

	// The collector exports the count as the gauge.
	reg := prometheus.NewPedanticRegistry()
	must(t, reg.Register(overdue))
	want := strings.NewReader(`
# HELP secrets_manager_overdue_bindings RoleBindings of holos roles in organization and project Namespaces still there after the time of their expires annotation.
# TYPE secrets_manager_overdue_bindings gauge
secrets_manager_overdue_bindings ` + strconv.Itoa(base[expires]+1) + `
`)
	if err := testutil.GatherAndCompare(reg, want, OverdueBindingsMetric); err != nil {
		t.Error(err)
	}

	r := &ExpiryReconciler{Config: testConfig, Client: mgr.GetClient(), Recorder: recorder(), Clock: clk}
	if _, err := r.Reconcile(ctx, request(rb)); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	gone(t, rb)
	if n := count(t, expires); n != 0 {
		t.Errorf("once deleted: got %d overdue, want 0", n)
	}
}
