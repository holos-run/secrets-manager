package migrate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clocktesting "k8s.io/utils/clock/testing"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/holos-run/secrets-manager/console/secrets"
	"github.com/holos-run/secrets-manager/controller"
)

func TestApplyReverse(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	r := &Reconciler{Converter: Converter{Config: testConfig}, Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Recorder: recorder(), Clock: clocktesting.NewFakePassiveClock(now)}
	reconcile := func(namespace string) {
		t.Helper()
		if _, err := r.Reconcile(ctx, request(namespace)); err != nil {
			t.Fatal(err)
		}
		settled(t, namespace)
	}
	shareUsers := func(obj client.Object) []secrets.AnnotationGrant {
		t.Helper()
		must(t, admin.Get(ctx, client.ObjectKeyFromObject(obj), obj))
		grants, err := parseGrants(obj.GetAnnotations(), domain+"/share-users")
		must(t, err)
		return grants
	}
	principals := func(grants []secrets.AnnotationGrant) []string {
		var out []string
		for _, g := range grants {
			out = append(out, g.Principal+" "+g.Role)
		}
		slices.Sort(out)
		return out
	}

	// In the shadow mode the conversion writes the grants of the console.
	org := uniqueName("acme")
	orgNS := newNamespace(t, organizationNamespace(org, shares(t,
		[]secrets.AnnotationGrant{{Principal: "alice@example.com", Role: "owner"}, {Principal: "bob@example.com", Role: "viewer"}}, nil)))
	prj := newNamespace(t, projectNamespace(uniqueName("api"), org, nil))
	db := newSecret(t, prj.Name, "db", shares(t, []secrets.AnnotationGrant{{Principal: "erin@example.com", Role: "owner"}}, nil))
	reconcile(orgNS.Name)
	reconcile(prj.Name)

	// In the kubernetes mode, bob's and erin's grants are revoked, and frank
	// is given one by hand.
	setMode(t, controller.ModeKubernetes)
	for _, ns := range []string{orgNS.Name, prj.Name} {
		var list rbacv1.RoleBindingList
		must(t, admin.List(ctx, &list, client.InNamespace(ns)))
		for i := range list.Items {
			if name := list.Items[i].Subjects[0].Name; name == "oidc:bob@example.com" || name == "oidc:erin@example.com" {
				must(t, admin.Delete(ctx, &list.Items[i]))
			}
		}
		settled(t, ns)
	}
	must(t, admin.Create(ctx, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Namespace: orgNS.Name, Name: "frank"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "holos-org-viewer"},
		Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "oidc:frank@example.com"}},
	}))
	settled(t, orgNS.Name)

	in, err := ReadInstall(ctx, admin, controller.DefaultParam)
	must(t, err)
	reader := metadataOnly{admin, t}
	reversals, err := PlanReverse(ctx, reader, in, now)
	must(t, err)

	// A dry run writes nothing.
	if got := principals(shareUsers(orgNS)); !slices.Equal(got, []string{"alice@example.com owner", "bob@example.com viewer"}) {
		t.Fatalf("want the annotations as they were, got %v", got)
	}

	// The console's ServiceAccount writes the annotations, impersonated as
	// the command does it.
	console, err := ConsoleClient(adminConfig, in)
	must(t, err)
	var before corev1.Secret
	must(t, admin.Get(ctx, client.ObjectKey{Namespace: prj.Name, Name: db.Name}, &before))
	must(t, ApplyReverse(ctx, reader, console, admin, in, reversals, now, io.Discard))

	if got, want := principals(shareUsers(orgNS)), []string{"alice@example.com owner", "frank@example.com viewer"}; !slices.Equal(got, want) {
		t.Errorf("organization: got %v, want %v", got, want)
	}
	var after corev1.Secret
	must(t, admin.Get(ctx, client.ObjectKey{Namespace: prj.Name, Name: db.Name}, &after))
	if got := principals(shareUsers(&after)); len(got) != 0 {
		t.Errorf("want erin's grant of db removed, got %v", got)
	}
	if string(after.Data["password"]) != string(before.Data["password"]) {
		t.Error("want the data of the Secret left as it was")
	}
	var cm corev1.ConfigMap
	must(t, admin.Get(ctx, controller.DefaultParam, &cm))
	if got := cm.Annotations[domain+"/authorization-mode"]; got != string(controller.ModeShadow) {
		t.Errorf("want the shadow mode, got %q", got)
	}
	synced(t, &cm)

	// Back in the shadow mode, the conversion does not give bob his grant
	// again.
	reconcile(orgNS.Name)
	if got, want := grantsIn(t, orgNS.Name), []string{
		"holos-org-owner User oidc:alice@example.com",
		"holos-org-viewer User oidc:frank@example.com",
	}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}

	// The reverse of an install that is not in the kubernetes mode leaves
	// the mode as it is.
	in.Mode = controller.ModeKubernetes
	if err := ApplyReverse(ctx, reader, console, admin, in, nil, now, io.Discard); !errors.Is(err, ErrNotKubernetes) {
		t.Errorf("want ErrNotKubernetes, got %v", err)
	}
}

// listHook is a reader that runs hook before each List of the RoleBindings
// of a namespace, as a person with kubectl might between two reads.
type listHook struct {
	client.Reader
	namespace string
	hook      func(n int)
	n         int
}

func (r *listHook) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	o := &client.ListOptions{}
	o.ApplyOptions(opts)
	if _, ok := list.(*rbacv1.RoleBindingList); ok && o.Namespace == r.namespace {
		r.n++
		r.hook(r.n)
	}
	return r.Reader.List(ctx, list, opts...)
}

// TestApplyReverseVerifies changes RBAC and the param while ApplyReverse
// runs, after the plan it was given was read.
func TestApplyReverseVerifies(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	r := &Reconciler{Converter: Converter{Config: testConfig}, Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(),
		Recorder: recorder(), Clock: clocktesting.NewFakePassiveClock(now)}

	// setup converts alice's and bob's grants in the shadow mode, moves to
	// the kubernetes mode, and returns the Namespace and the plan of the
	// reverse, which changes nothing yet.
	setup := func(t *testing.T) (*corev1.Namespace, *Install, []*Reversal) {
		t.Helper()
		orgNS := newNamespace(t, organizationNamespace(uniqueName("acme"), shares(t,
			[]secrets.AnnotationGrant{{Principal: "alice@example.com", Role: "owner"}, {Principal: "bob@example.com", Role: "viewer"}}, nil)))
		if _, err := r.Reconcile(ctx, request(orgNS.Name)); err != nil {
			t.Fatal(err)
		}
		settled(t, orgNS.Name)
		setMode(t, controller.ModeKubernetes)
		in, err := ReadInstall(ctx, admin, controller.DefaultParam)
		must(t, err)
		reversals, err := PlanReverse(ctx, admin, in, now)
		must(t, err)
		return orgNS, in, reversals
	}
	mode := func(t *testing.T) string {
		t.Helper()
		var cm corev1.ConfigMap
		must(t, admin.Get(ctx, controller.DefaultParam, &cm))
		return cm.Annotations[domain+"/authorization-mode"]
	}
	users := func(t *testing.T, ns *corev1.Namespace) []string {
		t.Helper()
		must(t, admin.Get(ctx, client.ObjectKeyFromObject(ns), ns))
		grants, err := parseGrants(ns.Annotations, domain+"/share-users")
		must(t, err)
		var out []string
		for _, g := range grants {
			out = append(out, g.Principal)
		}
		slices.Sort(out)
		return out
	}

	t.Run("does not give back a grant revoked during the run", func(t *testing.T) {
		orgNS, in, reversals := setup(t)
		reader := &listHook{Reader: admin, namespace: orgNS.Name, hook: func(n int) {
			if n > 1 {
				return
			}
			var list rbacv1.RoleBindingList
			must(t, admin.List(ctx, &list, client.InNamespace(orgNS.Name)))
			for i := range list.Items {
				if list.Items[i].Subjects[0].Name == "oidc:bob@example.com" {
					must(t, admin.Delete(ctx, &list.Items[i]))
				}
			}
		}}
		console, err := ConsoleClient(adminConfig, in)
		must(t, err)
		must(t, ApplyReverse(ctx, reader, console, admin, in, reversals, now, io.Discard))
		if got, want := users(t, orgNS), []string{"alice@example.com"}; !slices.Equal(got, want) {
			t.Errorf("got %v, want %v", got, want)
		}
		if got := mode(t); got != string(controller.ModeShadow) {
			t.Errorf("want the shadow mode, got %q", got)
		}
	})

	t.Run("leaves the mode when RBAC keeps changing", func(t *testing.T) {
		orgNS, in, reversals := setup(t)
		reader := &listHook{Reader: admin, namespace: orgNS.Name, hook: func(n int) {
			must(t, admin.Create(ctx, &rbacv1.RoleBinding{
				ObjectMeta: metav1.ObjectMeta{Namespace: orgNS.Name, Name: fmt.Sprintf("frank-%d", n)},
				RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "holos-org-viewer"},
				Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: fmt.Sprintf("oidc:frank-%d@example.com", n)}},
			}))
		}}
		console, err := ConsoleClient(adminConfig, in)
		must(t, err)
		if err := ApplyReverse(ctx, reader, console, admin, in, reversals, now, io.Discard); err == nil {
			t.Error("want an error")
		}
		if got := mode(t); got != string(controller.ModeKubernetes) {
			t.Errorf("want the kubernetes mode left, got %q", got)
		}
	})

	t.Run("leaves the mode when the param changes", func(t *testing.T) {
		orgNS, in, reversals := setup(t)
		reader := &listHook{Reader: admin, namespace: orgNS.Name, hook: func(int) {
			var cm corev1.ConfigMap
			must(t, admin.Get(ctx, controller.DefaultParam, &cm))
			cm.Annotations["example.com/touched"] = time.Now().String()
			must(t, admin.Update(ctx, &cm))
		}}
		console, err := ConsoleClient(adminConfig, in)
		must(t, err)
		if err := ApplyReverse(ctx, reader, console, admin, in, reversals, now, io.Discard); !apierrors.IsConflict(err) {
			t.Errorf("want a conflict, got %v", err)
		}
		if got := mode(t); got != string(controller.ModeKubernetes) {
			t.Errorf("want the kubernetes mode left, got %q", got)
		}
	})
}

// TestApplyReverseConsoleRights runs a reverse whose console may patch the
// Secrets of one project and not of another, as on a cluster that binds the
// console per project and missed one.
func TestApplyReverseConsoleRights(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	r := &Reconciler{Converter: Converter{Config: testConfig}, Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Recorder: recorder(), Clock: clocktesting.NewFakePassiveClock(now)}

	org := uniqueName("acme")
	orgNS := newNamespace(t, organizationNamespace(org, shares(t,
		[]secrets.AnnotationGrant{{Principal: "alice@example.com", Role: "owner"}}, nil)))
	bound := newNamespace(t, projectNamespace(uniqueName("api"), org, nil))
	unbound := newNamespace(t, projectNamespace(uniqueName("web"), org, nil))
	erin := shares(t, []secrets.AnnotationGrant{{Principal: "erin@example.com", Role: "owner"}}, nil)
	newSecret(t, bound.Name, "db", erin)
	newSecret(t, unbound.Name, "db", erin)
	for _, ns := range []string{orgNS.Name, bound.Name, unbound.Name} {
		if _, err := r.Reconcile(ctx, request(ns)); err != nil {
			t.Fatal(err)
		}
		settled(t, ns)
	}

	// In the kubernetes mode erin's grants are revoked, so the reverse
	// changes a Secret in each project.
	setMode(t, controller.ModeKubernetes)
	for _, ns := range []string{bound.Name, unbound.Name} {
		var list rbacv1.RoleBindingList
		must(t, admin.List(ctx, &list, client.InNamespace(ns)))
		for i := range list.Items {
			if list.Items[i].Subjects[0].Name == "oidc:erin@example.com" {
				must(t, admin.Delete(ctx, &list.Items[i]))
			}
		}
		settled(t, ns)
	}

	// A console that may patch Namespaces, and Secrets only in bound.
	sa := uniqueName("limited-console")
	user := "system:serviceaccount:" + controller.DefaultParam.Namespace + ":" + sa
	subjects := []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: sa, Namespace: controller.DefaultParam.Namespace}}
	for _, obj := range []client.Object{
		&rbacv1.ClusterRole{
			ObjectMeta: metav1.ObjectMeta{Name: sa + "-namespaces"},
			Rules:      []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"namespaces"}, Verbs: []string{"patch"}}},
		},
		&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: sa + "-namespaces"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: sa + "-namespaces"},
			Subjects:   subjects,
		},
		&rbacv1.ClusterRole{
			ObjectMeta: metav1.ObjectMeta{Name: sa + "-secrets"},
			Rules:      []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"patch"}}},
		},
		&rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: bound.Name, Name: sa + "-secrets"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: sa + "-secrets"},
			Subjects:   subjects,
		},
	} {
		must(t, admin.Create(ctx, obj))
		t.Cleanup(func() { _ = admin.Delete(context.Background(), obj) })
	}

	in, err := ReadInstall(ctx, admin, controller.DefaultParam)
	must(t, err)
	in.ConsoleUser = user
	reader := metadataOnly{admin, t}
	reversals, err := PlanReverse(ctx, reader, in, now)
	must(t, err)
	console, err := ConsoleClient(adminConfig, in)
	must(t, err)

	unboundSecret := "Secret " + unbound.Name + "/db"
	denials, err := CheckConsoleRights(ctx, console, reversals)
	must(t, err)
	var denied []string
	for _, d := range denials {
		if strings.Contains(d.Object, bound.Name) || strings.Contains(d.Object, unbound.Name) || strings.Contains(d.Object, orgNS.Name) {
			denied = append(denied, d.Object)
		}
	}
	if !slices.Equal(denied, []string{unboundSecret}) {
		t.Fatalf("want only %s denied, got %v", unboundSecret, denied)
	}

	// The dry run names it.
	var out strings.Builder
	must(t, WriteConsoleRights(ctx, &out, console, in, reversals))
	if !strings.Contains(out.String(), unboundSecret+": patch secrets in namespace "+unbound.Name+" is denied") {
		t.Errorf("want the dry run to name %s, got:\n%s", unboundSecret, out.String())
	}

	// The reverse writes nothing, and leaves the mode as it is.
	err = ApplyReverse(ctx, reader, console, admin, in, reversals, now, io.Discard)
	if !errors.Is(err, ErrConsoleRights) {
		t.Fatalf("want ErrConsoleRights, got %v", err)
	}
	if !strings.Contains(err.Error(), unboundSecret) {
		t.Errorf("want the error to name %s, got %v", unboundSecret, err)
	}
	for _, ns := range []string{bound.Name, unbound.Name} {
		var s corev1.Secret
		must(t, admin.Get(ctx, client.ObjectKey{Namespace: ns, Name: "db"}, &s))
		grants, err := parseGrants(s.Annotations, domain+"/share-users")
		must(t, err)
		if len(grants) != 1 || grants[0].Principal != "erin@example.com" {
			t.Errorf("%s/db: want erin's grant left as it was, got %v", ns, grants)
		}
	}
	var cm corev1.ConfigMap
	must(t, admin.Get(ctx, controller.DefaultParam, &cm))
	if got := cm.Annotations[domain+"/authorization-mode"]; got != string(controller.ModeKubernetes) {
		t.Errorf("want the kubernetes mode left as it was, got %q", got)
	}
}
