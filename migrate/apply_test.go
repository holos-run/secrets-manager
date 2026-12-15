package migrate

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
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

	var before corev1.Secret
	must(t, admin.Get(ctx, client.ObjectKey{Namespace: prj.Name, Name: db.Name}, &before))
	must(t, ApplyReverse(ctx, as(t, consoleUser), admin, in, reversals))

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
	if err := ApplyReverse(ctx, as(t, consoleUser), admin, in, nil); !errors.Is(err, ErrNotKubernetes) {
		t.Errorf("want ErrNotKubernetes, got %v", err)
	}
}
