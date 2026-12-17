package migrate

import (
	"context"
	"maps"
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	clocktesting "k8s.io/utils/clock/testing"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	secretsv1alpha1 "github.com/holos-run/secrets-manager/api/secrets/v1alpha1"
	"github.com/holos-run/secrets-manager/console/bindings"
	"github.com/holos-run/secrets-manager/console/secrets"
	"github.com/holos-run/secrets-manager/controller"
)

// settled waits until the controller's cache holds the RoleBindings and
// ScheduledGrants of a namespace as the API server does.
func settled(t *testing.T, namespace string) {
	t.Helper()
	versions := func(ctx context.Context, c client.Reader) (map[string]string, error) {
		out := map[string]string{}
		var roleBindings rbacv1.RoleBindingList
		if err := c.List(ctx, &roleBindings, client.InNamespace(namespace)); err != nil {
			return nil, err
		}
		for _, rb := range roleBindings.Items {
			out["RoleBinding "+rb.Name] = rb.ResourceVersion
		}
		var grants secretsv1alpha1.ScheduledGrantList
		if err := c.List(ctx, &grants, client.InNamespace(namespace)); err != nil {
			return nil, err
		}
		for _, sg := range grants.Items {
			out["ScheduledGrant "+sg.Name] = sg.ResourceVersion
		}
		return out, nil
	}
	err := wait.PollUntilContextTimeout(context.Background(), 20*time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
		live, err := versions(ctx, admin)
		if err != nil {
			return false, err
		}
		cached, err := versions(ctx, mgr.GetClient())
		return err == nil && maps.Equal(live, cached), err
	})
	if err != nil {
		t.Fatalf("waiting for the cache of %s: %v", namespace, err)
	}
}

// grantBindings lists the RoleBindings of a namespace but the console's,
// which the controller writes in each project and grants no person.
func grantBindings(t *testing.T, namespace string) *rbacv1.RoleBindingList {
	t.Helper()
	var list rbacv1.RoleBindingList
	must(t, admin.List(context.Background(), &list, client.InNamespace(namespace)))
	list.Items = slices.DeleteFunc(list.Items, func(rb rbacv1.RoleBinding) bool { return isConsoleBinding(&rb) })
	return &list
}

// grantsIn returns "role kind subject" of each RoleBinding of the migration
// source in a namespace.
func grantsIn(t *testing.T, namespace string) []string {
	t.Helper()
	var list rbacv1.RoleBindingList
	must(t, admin.List(context.Background(), &list, client.InNamespace(namespace)))
	var out []string
	for _, rb := range list.Items {
		if rb.Annotations[domain+"/source"] == controller.SourceMigration {
			out = append(out, rb.RoleRef.Name+" "+rb.Subjects[0].Kind+" "+rb.Subjects[0].Name)
		}
	}
	slices.Sort(out)
	return out
}

func TestReconciler(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	clk := clocktesting.NewFakePassiveClock(now)
	r := &Reconciler{Converter: Converter{Config: testConfig}, Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Recorder: recorder(), Clock: clk}
	roles := &controller.SecretRoleReconciler{Config: testConfig, Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Recorder: recorder()}
	scheduled := &controller.ScheduledGrantReconciler{Config: testConfig, Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(),
		Recorder: recorder(), Clock: clk, Migration: r}

	reconcile := func(t *testing.T, namespace string) {
		t.Helper()
		if _, err := r.Reconcile(ctx, request(namespace)); err != nil {
			t.Fatalf("reconcile %s: %v", namespace, err)
		}
		settled(t, namespace)
	}

	// share writes the share annotations of a Namespace or Secret as the
	// console, and waits for the cache.
	share := func(t *testing.T, obj client.Object, users, roles []secrets.AnnotationGrant) {
		t.Helper()
		must(t, as(t, consoleUser).Get(ctx, client.ObjectKeyFromObject(obj), obj))
		a := obj.GetAnnotations()
		if a == nil {
			a = map[string]string{}
		}
		delete(a, domain+"/share-users")
		delete(a, domain+"/share-roles")
		maps.Copy(a, shares(t, users, roles))
		obj.SetAnnotations(a)
		must(t, as(t, consoleUser).Update(ctx, obj))
		if s, ok := obj.(*corev1.Secret); ok {
			m := controller.SecretMetadata()
			m.ObjectMeta = s.ObjectMeta
			synced(t, m)
			return
		}
		synced(t, obj)
	}

	t.Run("converts the grants of organizations, projects and Secrets", func(t *testing.T) {
		org := uniqueName("acme")
		orgNS := newNamespace(t, organizationNamespace(org, shares(t,
			[]secrets.AnnotationGrant{{Principal: "Alice@Example.com", Role: "owner"}},
			[]secrets.AnnotationGrant{{Principal: "platform", Role: "viewer"}})))
		prj := newNamespace(t, projectNamespace(uniqueName("api"), org, shares(t,
			[]secrets.AnnotationGrant{{Principal: "alice@example.com", Role: "owner"}}, nil)))
		secret := newSecret(t, prj.Name, "db", shares(t,
			[]secrets.AnnotationGrant{{Principal: "carol@example.com", Role: "viewer"}, {Principal: "alice@example.com", Role: "owner"}}, nil))

		reconcile(t, orgNS.Name)
		reconcile(t, prj.Name)

		if got, want := grantsIn(t, orgNS.Name), []string{
			"holos-org-owner User oidc:alice@example.com",
			"holos-org-viewer Group oidc:platform",
		}; !slices.Equal(got, want) {
			t.Errorf("organization:\n got %v\nwant %v", got, want)
		}
		if got, want := grantsIn(t, prj.Name), []string{
			"holos-project-owner User oidc:alice@example.com",
			bindings.SecretRoleName("db", bindings.SecretEditor) + " User oidc:alice@example.com",
			bindings.SecretRoleName("db", bindings.SecretViewer) + " User oidc:carol@example.com",
		}; !slices.Equal(got, want) {
			t.Errorf("project:\n got %v\nwant %v", got, want)
		}

		// The bindings are in force: once the per-secret Roles are there,
		// carol reads the Secret with kubectl, in the shadow mode.
		if _, err := roles.Reconcile(ctx, ctrlRequest(secret)); err != nil {
			t.Fatalf("reconcile roles: %v", err)
		}
		err := wait.PollUntilContextTimeout(ctx, 100*time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
			var s corev1.Secret
			return as(t, carol).Get(ctx, client.ObjectKey{Namespace: prj.Name, Name: "db"}, &s) == nil, nil
		})
		if err != nil {
			t.Fatalf("want carol to read the Secret: %v", err)
		}

		// The SecretRoleReconciler keeps the per-secret bindings: they were
		// written in the Secret's second, and are owned by it.
		settled(t, prj.Name)
		if got := grantsIn(t, prj.Name); len(got) != 3 {
			t.Errorf("want the per-secret bindings kept, got %v", got)
		}

		// Converting again changes nothing.
		before := versionsOf(t, prj.Name)
		reconcile(t, prj.Name)
		if after := versionsOf(t, prj.Name); !maps.Equal(before, after) {
			t.Errorf("want nothing written again:\n before %v\n after %v", before, after)
		}
	})

	t.Run("prunes the bindings of a grant that is gone, and only those", func(t *testing.T) {
		org := uniqueName("acme")
		orgNS := newNamespace(t, organizationNamespace(org, shares(t,
			[]secrets.AnnotationGrant{{Principal: "alice@example.com", Role: "owner"}, {Principal: "bob@example.com", Role: "viewer"}}, nil)))
		reconcile(t, orgNS.Name)

		other := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: orgNS.Name, Name: "bob-by-hand"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "holos-org-viewer"},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "oidc:bob@example.com"}},
		}
		must(t, admin.Create(ctx, other))

		share(t, orgNS, []secrets.AnnotationGrant{{Principal: "alice@example.com", Role: "owner"}}, nil)
		reconcile(t, orgNS.Name)
		if got, want := grantsIn(t, orgNS.Name), []string{"holos-org-owner User oidc:alice@example.com"}; !slices.Equal(got, want) {
			t.Errorf("got %v, want %v", got, want)
		}
		must(t, admin.Get(ctx, client.ObjectKeyFromObject(other), other))
	})

	t.Run("writes a binding deleted by hand again", func(t *testing.T) {
		orgNS := newNamespace(t, organizationNamespace(uniqueName("acme"), shares(t,
			[]secrets.AnnotationGrant{{Principal: "alice@example.com", Role: "owner"}}, nil)))
		reconcile(t, orgNS.Name)
		var list rbacv1.RoleBindingList
		must(t, admin.List(ctx, &list, client.InNamespace(orgNS.Name)))
		for i := range list.Items {
			must(t, admin.Delete(ctx, &list.Items[i]))
		}
		settled(t, orgNS.Name)
		reconcile(t, orgNS.Name)
		if got := grantsIn(t, orgNS.Name); len(got) != 1 {
			t.Errorf("want the binding written again, got %v", got)
		}
	})

	t.Run("writes nothing outside the shadow mode, and prunes nothing in the kubernetes mode", func(t *testing.T) {
		orgNS := newNamespace(t, organizationNamespace(uniqueName("acme"), shares(t,
			[]secrets.AnnotationGrant{{Principal: "alice@example.com", Role: "owner"}}, nil)))
		for _, mode := range []controller.Mode{controller.ModeAnnotations, controller.ModeKubernetes, "unknown"} {
			setMode(t, mode)
			reconcile(t, orgNS.Name)
			if got := grantsIn(t, orgNS.Name); len(got) != 0 {
				t.Errorf("%s: want nothing written, got %v", mode, got)
			}
		}
		setMode(t, controller.ModeShadow)
		reconcile(t, orgNS.Name)

		setMode(t, controller.ModeKubernetes)
		share(t, orgNS, nil, nil)
		reconcile(t, orgNS.Name)
		if got := grantsIn(t, orgNS.Name); len(got) != 1 {
			t.Errorf("want nothing pruned in the kubernetes mode, got %v", got)
		}
	})

	t.Run("prunes, and only prunes, in the annotations mode", func(t *testing.T) {
		org := uniqueName("acme")
		orgNS := newNamespace(t, organizationNamespace(org, shares(t,
			[]secrets.AnnotationGrant{{Principal: "alice@example.com", Role: "owner"}, {Principal: "bob@example.com", Role: "viewer"}}, nil)))
		prj := newNamespace(t, projectNamespace(uniqueName("api"), org, shares(t,
			[]secrets.AnnotationGrant{{Principal: "carol@example.com", Role: "viewer", Nbf: unix(now.Add(time.Hour))}}, nil)))
		reconcile(t, orgNS.Name)
		reconcile(t, prj.Name)
		if got := grantsIn(t, orgNS.Name); len(got) != 2 {
			t.Fatalf("want alice's and bob's grants converted, got %v", got)
		}
		var grants secretsv1alpha1.ScheduledGrantList
		must(t, admin.List(ctx, &grants, client.InNamespace(prj.Name)))
		if len(grants.Items) != 1 {
			t.Fatalf("want carol's ScheduledGrant, got %d", len(grants.Items))
		}

		// The install leaves the shadow mode for the annotations mode, and
		// the console revokes bob's and carol's grants and gives dave one.
		setMode(t, controller.ModeAnnotations)
		share(t, orgNS, []secrets.AnnotationGrant{{Principal: "alice@example.com", Role: "owner"}, {Principal: "dave@example.com", Role: "viewer"}}, nil)
		share(t, prj, nil, nil)

		// With the param missing, or a mode it does not know, nothing is
		// pruned: a param deleted by accident must not remove every grant.
		missing := testConfig
		missing.Param.Name = "missing"
		noParam := &Reconciler{Converter: Converter{Config: missing}, Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Recorder: recorder(), Clock: clk}
		if _, err := noParam.Reconcile(ctx, request(orgNS.Name)); err != nil {
			t.Fatal(err)
		}
		setMode(t, "unknown")
		reconcile(t, orgNS.Name)
		if got := grantsIn(t, orgNS.Name); len(got) != 2 {
			t.Errorf("want nothing pruned without a known mode, got %v", got)
		}

		setMode(t, controller.ModeAnnotations)
		reconcile(t, orgNS.Name)
		reconcile(t, prj.Name)
		if got, want := grantsIn(t, orgNS.Name), []string{"holos-org-owner User oidc:alice@example.com"}; !slices.Equal(got, want) {
			t.Errorf("want bob's binding pruned, alice's kept and dave's not written:\n got %v\nwant %v", got, want)
		}
		if err := admin.Get(ctx, client.ObjectKeyFromObject(&grants.Items[0]), &grants.Items[0]); !apierrors.IsNotFound(err) {
			t.Errorf("want carol's ScheduledGrant deleted, got %v", err)
		}
	})

	t.Run("applies the rest of a plan when an object fails", func(t *testing.T) {
		orgNS := newNamespace(t, organizationNamespace(uniqueName("acme"), shares(t,
			[]secrets.AnnotationGrant{{Principal: "alice@example.com", Role: "owner"}}, nil)))
		want := r.Convert(orgNS, nil, now)
		bad := want.RoleBindings[0].DeepCopy()
		bad.Name = "migration-not-a-holos-role"
		bad.RoleRef.Name = "cluster-admin" // which the controller fence refuses
		plan := r.Plan(want, nil, nil)
		plan.RoleBindings = append([]BindingChange{{Change: Create, RoleBinding: bad}}, plan.RoleBindings...)
		if err := r.apply(ctx, plan); err == nil {
			t.Error("want the error of the binding that failed")
		}
		if got := grantsIn(t, orgNS.Name); len(got) != 1 {
			t.Errorf("want alice's binding written all the same, got %v", got)
		}

		// A grant whose nbf no Kubernetes time can hold does not stop the
		// others.
		share(t, orgNS, []secrets.AnnotationGrant{
			{Principal: "alice@example.com", Role: "owner"},
			{Principal: "bob@example.com", Role: "viewer", Nbf: unix(time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC))},
			{Principal: "carol@example.com", Role: "viewer", Nbf: unix(now)},
		}, nil)
		reconcile(t, orgNS.Name)
		var grants secretsv1alpha1.ScheduledGrantList
		must(t, admin.List(ctx, &grants, client.InNamespace(orgNS.Name)))
		if len(grants.Items) != 1 || grants.Items[0].Spec.Subject.Name != carol {
			t.Errorf("want carol's ScheduledGrant only, got %+v", grants.Items)
		}
	})

	t.Run("reads the mode from the API server before it writes", func(t *testing.T) {
		orgNS := newNamespace(t, organizationNamespace(uniqueName("acme"), shares(t,
			[]secrets.AnnotationGrant{{Principal: "alice@example.com", Role: "owner"}}, nil)))
		setMode(t, controller.ModeKubernetes)
		stale := &Reconciler{Converter: Converter{Config: testConfig}, Client: staleMode{mgr.GetClient(), controller.ModeShadow},
			APIReader: mgr.GetAPIReader(), Recorder: recorder(), Clock: clk}
		if _, err := stale.Reconcile(ctx, request(orgNS.Name)); err != nil {
			t.Fatal(err)
		}
		if got := grantsIn(t, orgNS.Name); len(got) != 0 {
			t.Errorf("want nothing written in the kubernetes mode the cache has not seen, got %v", got)
		}
	})

	t.Run("schedules a grant that starts later, and cancels it with the grant", func(t *testing.T) {
		org := uniqueName("acme")
		newNamespace(t, organizationNamespace(org, nil))
		nbf := now.Add(time.Hour)
		prj := newNamespace(t, projectNamespace(uniqueName("api"), org, shares(t,
			[]secrets.AnnotationGrant{{Principal: "carol@example.com", Role: "viewer", Nbf: unix(nbf)}}, nil)))
		reconcile(t, prj.Name)

		var grants secretsv1alpha1.ScheduledGrantList
		must(t, admin.List(ctx, &grants, client.InNamespace(prj.Name)))
		if len(grants.Items) != 1 {
			t.Fatalf("want one ScheduledGrant, got %d", len(grants.Items))
		}
		sg := &grants.Items[0]
		if sg.Annotations[domain+"/creator"] != controller.DefaultControllerUser || !testConfig.IsMigrationGrant(sg) {
			t.Errorf("want a ScheduledGrant of the controller and the migration source, got %v", sg.Annotations)
		}

		// At notBefore the ScheduledGrantReconciler asks the conversion, and
		// writes the binding.
		clk.SetTime(nbf)
		if _, err := scheduled.Reconcile(ctx, ctrlRequest(sg)); err != nil {
			t.Fatalf("reconcile the ScheduledGrant: %v", err)
		}
		must(t, admin.Get(ctx, client.ObjectKeyFromObject(sg), sg))
		if c := meta.FindStatusCondition(sg.Status.Conditions, controller.ConditionGranted); c == nil || c.Reason != controller.ReasonGranted {
			t.Fatalf("want the grant written, got %+v", sg.Status.Conditions)
		}
		settled(t, prj.Name)

		// Converted again after notBefore, it is the same ScheduledGrant, and
		// its binding is kept.
		reconcile(t, prj.Name)
		if got, want := grantsIn(t, prj.Name), []string{"holos-project-viewer User oidc:carol@example.com"}; !slices.Equal(got, want) {
			t.Errorf("got %v, want %v", got, want)
		}

		// The grant is gone: the ScheduledGrant and its binding are pruned.
		share(t, prj, nil, nil)
		reconcile(t, prj.Name)
		if got := grantsIn(t, prj.Name); len(got) != 0 {
			t.Errorf("want the binding pruned, got %v", got)
		}
		if err := admin.Get(ctx, client.ObjectKeyFromObject(sg), sg); !apierrors.IsNotFound(err) {
			t.Errorf("want the ScheduledGrant deleted, got %v", err)
		}
		clk.SetTime(now)
	})

	t.Run("denies a scheduled grant the annotations no longer ask for", func(t *testing.T) {
		org := uniqueName("acme")
		orgNS := newNamespace(t, organizationNamespace(org, shares(t,
			[]secrets.AnnotationGrant{{Principal: "carol@example.com", Role: "viewer", Nbf: unix(now)}}, nil)))
		reconcile(t, orgNS.Name)
		var grants secretsv1alpha1.ScheduledGrantList
		must(t, admin.List(ctx, &grants, client.InNamespace(orgNS.Name)))
		if len(grants.Items) != 1 {
			t.Fatalf("want one ScheduledGrant, got %d", len(grants.Items))
		}
		sg := &grants.Items[0]

		// The console removes the grant before the conversion runs again.
		setMode(t, controller.ModeKubernetes)
		share(t, orgNS, nil, nil)
		if _, err := scheduled.Reconcile(ctx, ctrlRequest(sg)); err != nil {
			t.Fatalf("reconcile the ScheduledGrant: %v", err)
		}
		must(t, admin.Get(ctx, client.ObjectKeyFromObject(sg), sg))
		if c := meta.FindStatusCondition(sg.Status.Conditions, controller.ConditionGranted); c == nil || c.Reason != controller.ReasonDenied {
			t.Fatalf("want the grant denied, got %+v", sg.Status.Conditions)
		}
	})

	t.Run("adopts the bindings the console wrote, and revokes them with their grants", func(t *testing.T) {
		// After a rollback from the kubernetes mode, the bindings a person
		// wrote through the console of grants the annotations still ask
		// for are the migration's, and go when an owner removes the grant.
		org := uniqueName("acme")
		grant := shares(t, []secrets.AnnotationGrant{{Principal: "carol@example.com", Role: "viewer"}}, nil)
		orgNS := newNamespace(t, organizationNamespace(org, grant))
		prj := newNamespace(t, projectNamespace(uniqueName("api"), org, nil))
		secret := newSecret(t, prj.Name, "db", grant)

		subject := rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: carol}
		viewer := bindings.SecretRoleName("db", bindings.SecretViewer)
		written := []*rbacv1.RoleBinding{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: orgNS.Name, Name: BindingName("holos-org-viewer", subject)},
				RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "holos-org-viewer"},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: prj.Name, Name: bindings.SecretBindingName(viewer, subject),
					OwnerReferences: []metav1.OwnerReference{bindings.SecretOwnerReference(secret.Name, secret.UID, false)}},
				RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: viewer},
			},
		}
		for _, rb := range written {
			rb.Labels = map[string]string{"app.kubernetes.io/managed-by": domain}
			rb.Subjects = []rbacv1.Subject{subject}
			must(t, admin.Create(ctx, rb))
		}
		settled(t, orgNS.Name)
		settled(t, prj.Name)
		reconcile(t, orgNS.Name)
		reconcile(t, prj.Name)

		for _, rb := range written {
			list := grantBindings(t, rb.Namespace)
			if len(list.Items) != 1 || list.Items[0].Name != rb.Name || list.Items[0].Annotations[domain+"/source"] != controller.SourceMigration {
				t.Errorf("want %s/%s adopted, and no other binding of the grant, got %+v", rb.Namespace, rb.Name, list.Items)
			}
		}

		share(t, orgNS, nil, nil)
		share(t, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: prj.Name, Name: "db"}}, nil, nil)
		reconcile(t, orgNS.Name)
		reconcile(t, prj.Name)
		for _, rb := range written {
			if err := admin.Get(ctx, client.ObjectKeyFromObject(rb), &rbacv1.RoleBinding{}); !apierrors.IsNotFound(err) {
				t.Errorf("want %s/%s revoked with its grant, got %v", rb.Namespace, rb.Name, err)
			}
		}
	})

	t.Run("moves the bindings of a Secret created again to the new one", func(t *testing.T) {
		org := uniqueName("acme")
		newNamespace(t, organizationNamespace(org, nil))
		prj := newNamespace(t, projectNamespace(uniqueName("api"), org, nil))
		grant := shares(t, []secrets.AnnotationGrant{{Principal: "carol@example.com", Role: "viewer"}}, nil)
		old := newSecret(t, prj.Name, "db", grant)
		reconcile(t, prj.Name)

		must(t, as(t, consoleUser).Delete(ctx, &corev1.Secret{ObjectMeta: old.ObjectMeta}))
		gone(t, old)
		time.Sleep(time.Until(old.CreationTimestamp.Add(time.Second)))
		secret := newSecret(t, prj.Name, "db", grant)
		if _, err := roles.Reconcile(ctx, ctrlRequest(secret)); err != nil {
			t.Fatalf("reconcile roles: %v", err)
		}
		settled(t, prj.Name)
		reconcile(t, prj.Name)

		list := grantBindings(t, prj.Name)
		if len(list.Items) != 1 || list.Items[0].OwnerReferences[0].UID != secret.UID {
			t.Errorf("want one binding owned by the new Secret %s, got %+v", secret.UID, list.Items)
		}
	})
}

// staleMode is a client whose policy param is stale: it reads mode.
type staleMode struct {
	client.Client
	mode controller.Mode
}

func (c staleMode) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if err := c.Client.Get(ctx, key, obj, opts...); err != nil {
		return err
	}
	if cm, ok := obj.(*corev1.ConfigMap); ok && key == controller.DefaultParam {
		cm.Annotations[domain+"/authorization-mode"] = string(c.mode)
	}
	return nil
}

// versionsOf returns the resource version of each RoleBinding and
// ScheduledGrant of a namespace.
func versionsOf(t *testing.T, namespace string) map[string]string {
	t.Helper()
	out := map[string]string{}
	var roleBindings rbacv1.RoleBindingList
	must(t, admin.List(context.Background(), &roleBindings, client.InNamespace(namespace)))
	for _, rb := range roleBindings.Items {
		out[rb.Name] = rb.ResourceVersion
	}
	var grants secretsv1alpha1.ScheduledGrantList
	must(t, admin.List(context.Background(), &grants, client.InNamespace(namespace)))
	for _, sg := range grants.Items {
		out[sg.Name] = sg.ResourceVersion
	}
	return out
}

// ctrlRequest returns the reconcile request of a namespaced object.
func ctrlRequest(obj client.Object) ctrl.Request {
	return ctrl.Request{NamespacedName: client.ObjectKeyFromObject(obj)}
}
