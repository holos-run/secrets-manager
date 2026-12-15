package migrate

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	secretsv1alpha1 "github.com/holos-run/secrets-manager/api/secrets/v1alpha1"
	"github.com/holos-run/secrets-manager/console/bindings"
	"github.com/holos-run/secrets-manager/console/secrets"
	"github.com/holos-run/secrets-manager/controller"
)

// changes returns the change of each object of a plan, by name.
func changes(p *Plan) map[string][]Change {
	out := map[string][]Change{}
	for _, c := range p.RoleBindings {
		out["RoleBinding "+c.RoleBinding.Name] = append(out["RoleBinding "+c.RoleBinding.Name], c.Change)
	}
	for _, c := range p.ScheduledGrants {
		out["ScheduledGrant "+c.ScheduledGrant.Name] = append(out["ScheduledGrant "+c.ScheduledGrant.Name], c.Change)
	}
	return out
}

func TestPlan(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	later := now.Add(24 * time.Hour)
	c := &Converter{Config: testConfig}
	ns := namespace("holos-prj-api", "project", map[string]string{
		domain + "/share-users": grantsJSON(t,
			secrets.AnnotationGrant{Principal: "alice@example.com", Role: "viewer"},
			secrets.AnnotationGrant{Principal: "bob@example.com", Role: "editor", Nbf: unix(later)},
		),
	})
	want := c.Convert(ns, nil, now)
	if len(want.RoleBindings) != 1 || len(want.ScheduledGrants) != 1 {
		t.Fatalf("want a binding and a ScheduledGrant, got %+v", want)
	}
	rbName := "RoleBinding " + want.RoleBindings[0].Name
	sgName := "ScheduledGrant " + want.ScheduledGrants[0].Name

	// live returns the objects of want as the API server would hold them.
	live := func() ([]rbacv1.RoleBinding, []secretsv1alpha1.ScheduledGrant) {
		rb := *want.RoleBindings[0].DeepCopy()
		rb.ResourceVersion = "1"
		sg := *want.ScheduledGrants[0].DeepCopy()
		sg.ResourceVersion = "1"
		sg.Annotations[domain+"/creator-groups"] = `["system:authenticated"]`
		return []rbacv1.RoleBinding{rb}, []secretsv1alpha1.ScheduledGrant{sg}
	}

	t.Run("creates what is missing", func(t *testing.T) {
		p := c.Plan(want, nil, nil)
		got := changes(p)
		if !slices.Equal(got[rbName], []Change{Create}) || !slices.Equal(got[sgName], []Change{Create}) {
			t.Errorf("want both created, got %v", got)
		}
		if !p.Changed() {
			t.Error("want the plan to change something")
		}
	})

	t.Run("leaves what is there", func(t *testing.T) {
		bindings, grants := live()
		p := c.Plan(want, bindings, grants)
		got := changes(p)
		if !slices.Equal(got[rbName], []Change{Unchanged}) || !slices.Equal(got[sgName], []Change{Unchanged}) {
			t.Errorf("want both unchanged, got %v", got)
		}
		if p.Changed() {
			t.Error("want the plan to change nothing")
		}
	})

	t.Run("updates an expiry", func(t *testing.T) {
		bindings, grants := live()
		bindings[0].Annotations[domain+"/expires"] = later.Format(time.RFC3339)
		p := c.Plan(want, bindings, grants)
		if got := changes(p); !slices.Equal(got[rbName], []Change{Update}) {
			t.Fatalf("want the binding updated, got %v", got)
		}
		if _, ok := p.RoleBindings[0].RoleBinding.Annotations[domain+"/expires"]; ok {
			t.Error("want the expiry removed")
		}
		if p.RoleBindings[0].RoleBinding.ResourceVersion != "1" {
			t.Error("want the update of the live binding")
		}
	})

	t.Run("deletes what the annotations no longer ask for", func(t *testing.T) {
		bindings, grants := live()
		gone := c.Convert(namespace(ns.Name, "project", nil), nil, now)
		got := changes(c.Plan(gone, bindings, grants))
		if !slices.Equal(got[rbName], []Change{Delete}) || !slices.Equal(got[sgName], []Change{Delete}) {
			t.Errorf("want both deleted, got %v", got)
		}
	})

	t.Run("keeps only the deletes for the annotations mode", func(t *testing.T) {
		bindings, grants := live()
		onlyBob := c.Convert(namespace(ns.Name, "project", map[string]string{
			domain + "/share-users": grantsJSON(t,
				secrets.AnnotationGrant{Principal: "bob@example.com", Role: "editor", Nbf: unix(later)},
				secrets.AnnotationGrant{Principal: "carol@example.com", Role: "viewer"},
			),
		}), nil, now)
		p := c.Plan(onlyBob, bindings, grants)
		got := changes(p.Deletes())
		if len(got) != 1 || !slices.Equal(got[rbName], []Change{Delete}) {
			t.Errorf("want only alice's binding deleted, got %v", got)
		}
	})

	t.Run("keeps the binding of a ScheduledGrant it keeps", func(t *testing.T) {
		bindings, grants := live()
		written := *want.RoleBindings[0].DeepCopy()
		written.Name = controller.ScheduledGrantBindingName(grants[0].Name)
		bindings = append(bindings, written)
		got := changes(c.Plan(want, bindings, grants))
		if _, ok := got["RoleBinding "+written.Name]; ok {
			t.Errorf("want the binding of the ScheduledGrant left, got %v", got)
		}
	})

	t.Run("never touches objects of another source", func(t *testing.T) {
		bindings, grants := live()
		bindings[0].Annotations[domain+"/source"] = controller.SourceDefaultSharing
		person := *want.RoleBindings[0].DeepCopy()
		person.Name = "alice-shares"
		person.Annotations = nil
		bindings = append(bindings, person)
		grants[0].Annotations[domain+"/creator"] = "oidc:alice@example.com"
		gone := c.Convert(namespace(ns.Name, "project", nil), nil, now)
		if got := changes(c.Plan(gone, bindings, grants)); len(got) != 0 {
			t.Errorf("want no change, got %v", got)
		}
		p := c.Plan(want, bindings, grants)
		if got := changes(p); len(got) != 0 {
			t.Errorf("want no change, got %v", got)
		}
		if n := len(slices.DeleteFunc(slices.Clone(p.Findings), func(f Finding) bool { return f.Action != Conflict })); n != 2 {
			t.Errorf("want two conflicts, got %v", p.Findings)
		}
	})

	t.Run("writes a ScheduledGrant that ended again while it is wanted", func(t *testing.T) {
		final := func(reason string) ([]rbacv1.RoleBinding, []secretsv1alpha1.ScheduledGrant) {
			bindings, grants := live()
			grants[0].Status.Conditions = []metav1.Condition{{Type: controller.ConditionGranted, Status: metav1.ConditionFalse, Reason: reason}}
			return bindings, grants
		}
		for _, tc := range []struct {
			reason string
			// binding is a RoleBinding of the name the ScheduledGrant
			// writes, which is not its own.
			binding bool
			want    []Change
			finding string
		}{
			{reason: controller.ReasonRevoked, want: []Change{Delete, Create}},
			{reason: controller.ReasonDenied, want: []Change{Delete, Create}},
			{reason: controller.ReasonInvalidRequester, want: []Change{Delete, Create}},
			{reason: controller.ReasonConflict, want: []Change{Delete, Create}},
			{reason: controller.ReasonConflict, binding: true, want: []Change{Unchanged}, finding: "conflict"},
			{reason: controller.ReasonInvalid, want: []Change{Unchanged}, finding: "skipped"},
			{reason: controller.ReasonExpired, want: []Change{Unchanged}},
			{reason: controller.ReasonPending, want: []Change{Unchanged}},
		} {
			bindings, grants := final(tc.reason)
			if tc.binding {
				other := *want.RoleBindings[0].DeepCopy()
				other.Name = controller.ScheduledGrantBindingName(grants[0].Name)
				other.Annotations = nil
				bindings = append(bindings, other)
			}
			p := c.Plan(want, bindings, grants)
			if got := changes(p); !slices.Equal(got[sgName], tc.want) {
				t.Errorf("%s, binding %v: want %v, got %v", tc.reason, tc.binding, tc.want, got[sgName])
			}
			found := slices.ContainsFunc(p.Findings, func(f Finding) bool {
				return string(f.Action) == tc.finding && strings.Contains(f.Object, want.ScheduledGrants[0].Name)
			})
			if tc.finding != "" && !found {
				t.Errorf("%s, binding %v: want a %s finding, got %v", tc.reason, tc.binding, tc.finding, p.Findings)
			}
		}
	})

	t.Run("replaces an object whose role or subject is not the grant's", func(t *testing.T) {
		bindings, grants := live()
		bindings[0].Subjects[0].Name = "oidc:mallory@example.com"
		grants[0].Spec.Subject.Name = "oidc:mallory@example.com"
		got := changes(c.Plan(want, bindings, grants))
		if !slices.Equal(got[rbName], []Change{Delete, Create}) || !slices.Equal(got[sgName], []Change{Delete, Create}) {
			t.Errorf("want both replaced, got %v", got)
		}
	})
}

// TestPlanAdopts checks that the conversion adopts the binding of a grant a
// person wrote through the console in the kubernetes mode, so that after a
// rollback to the shadow mode the grant is revoked when its annotation goes.
func TestPlanAdopts(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	c := &Converter{Config: testConfig}
	carol := rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "oidc:carol@example.com"}
	grant := grantsJSON(t, secrets.AnnotationGrant{Principal: "carol@example.com", Role: "viewer"})
	prj := namespace("holos-prj-api", "project", map[string]string{domain + "/share-users": grant})
	db := secretMeta(prj.Name, "db", map[string]string{domain + "/share-users": grant})
	want := c.Convert(prj, []metav1.PartialObjectMetadata{db}, now)
	gone := c.Convert(namespace(prj.Name, "project", nil), []metav1.PartialObjectMetadata{secretMeta(prj.Name, "db", nil)}, now)
	viewer := bindings.SecretRoleName("db", bindings.SecretViewer)

	// console returns the binding the console writes as a person of a role
	// to carol: the managed-by label, no provenance, and the Secret as the
	// owner of a per-secret one.
	console := func(name string, ref rbacv1.RoleRef) rbacv1.RoleBinding {
		rb := rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: prj.Name, Name: name, ResourceVersion: "1",
				Labels: map[string]string{"app.kubernetes.io/managed-by": domain}},
			RoleRef:  ref,
			Subjects: []rbacv1.Subject{carol},
		}
		if ref.Kind == "Role" {
			rb.OwnerReferences = []metav1.OwnerReference{bindings.SecretOwnerReference(db.Name, db.UID, false)}
		}
		return rb
	}
	project := console(BindingName("holos-project-viewer", carol), clusterRole("holos-project-viewer"))
	secret := console(bindings.SecretBindingName(viewer, carol),
		rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: viewer})
	for _, tt := range []struct {
		name string
		live rbacv1.RoleBinding
	}{
		{"of a project, under the name conversion writes", project},
		{"of a Secret, under the name of a per-secret binding", secret},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := c.Plan(want, []rbacv1.RoleBinding{tt.live}, nil)
			got := changes(p)
			if !slices.Equal(got["RoleBinding "+tt.live.Name], []Change{Update}) {
				t.Fatalf("changes = %v, want the console's binding updated", got)
			}
			if tt.live.RoleRef.Kind == "Role" && len(got["RoleBinding "+BindingName(viewer, carol)]) != 0 {
				t.Errorf("changes = %v, want no second binding of the grant", got)
			}
			for _, f := range p.Findings {
				if f.Action == Conflict {
					t.Errorf("finding %v, want none a conflict", f)
				}
			}
			var adopted *rbacv1.RoleBinding
			for _, bc := range p.RoleBindings {
				if bc.RoleBinding.Name == tt.live.Name {
					adopted = bc.RoleBinding
				}
			}
			if adopted.Annotations[domain+"/source"] != controller.SourceMigration || adopted.ResourceVersion != "1" {
				t.Errorf("adopted = %+v, want the live binding of the migration source", adopted.ObjectMeta)
			}

			// Adopted, it is a binding of the migration source: kept
			// while the annotation asks for it, and pruned with it.
			if got := changes(c.Plan(want, []rbacv1.RoleBinding{*adopted}, nil)); !slices.Equal(got["RoleBinding "+tt.live.Name], []Change{Unchanged}) {
				t.Errorf("changes = %v, want the adopted binding unchanged", got)
			}
			if got := changes(c.Plan(gone, []rbacv1.RoleBinding{*adopted}, nil).Deletes()); !slices.Equal(got["RoleBinding "+tt.live.Name], []Change{Delete}) {
				t.Errorf("changes = %v, want the adopted binding pruned with its grant", got)
			}
		})
	}

	// The granted-by annotation names who asked for a grant: adoption sets
	// it where the binding has none, and never replaces one it has.
	t.Run("granted-by", func(t *testing.T) {
		const asked = "oidc:alice@example.com"
		for _, tt := range []struct {
			name, has, want string
		}{
			{name: "none", want: testConfig.ControllerUser},
			{name: "empty", has: "", want: testConfig.ControllerUser},
			{name: "a person", has: asked, want: asked},
		} {
			for _, live := range []rbacv1.RoleBinding{project, secret} {
				rb := *live.DeepCopy()
				if tt.name != "none" {
					rb.Annotations = map[string]string{domain + "/granted-by": tt.has}
				}
				var adopted *rbacv1.RoleBinding
				for _, bc := range c.Plan(want, []rbacv1.RoleBinding{rb}, nil).RoleBindings {
					if bc.RoleBinding.Name == rb.Name && bc.Change == Update {
						adopted = bc.RoleBinding
					}
				}
				if adopted == nil {
					t.Fatalf("%s, %s: not adopted", tt.name, rb.Name)
				}
				if got := adopted.Annotations[domain+"/granted-by"]; got != tt.want {
					t.Errorf("%s, %s: granted-by %q, want %q", tt.name, rb.Name, got, tt.want)
				}
				if got := changes(c.Plan(want, []rbacv1.RoleBinding{*adopted}, nil)); !slices.Equal(got["RoleBinding "+rb.Name], []Change{Unchanged}) {
					t.Errorf("%s, %s: changes = %v, want the adopted binding unchanged", tt.name, rb.Name, got)
				}
			}
		}
	})

	t.Run("not one of another role, subject or source, or without the label", func(t *testing.T) {
		for name, change := range map[string]func(*rbacv1.RoleBinding){
			"another subject": func(rb *rbacv1.RoleBinding) { rb.Subjects[0].Name = "oidc:mallory@example.com" },
			"two subjects":    func(rb *rbacv1.RoleBinding) { rb.Subjects = append(rb.Subjects, rb.Subjects[0]) },
			"a source":        func(rb *rbacv1.RoleBinding) { rb.Annotations = map[string]string{domain + "/source": "creator"} },
			"no label":        func(rb *rbacv1.RoleBinding) { rb.Labels = nil },
		} {
			for _, live := range []rbacv1.RoleBinding{project, secret} {
				rb := *live.DeepCopy()
				change(&rb)
				for _, objs := range []*Objects{want, gone} {
					if got := changes(c.Plan(objs, []rbacv1.RoleBinding{rb}, nil)); len(got["RoleBinding "+rb.Name]) != 0 {
						t.Errorf("%s, %s: changes = %v, want it left as it is", name, rb.Name, got)
					}
				}
			}
		}
	})
}

func TestNamespaceOfMigration(t *testing.T) {
	r := &Reconciler{Converter: Converter{Config: testConfig}}
	for _, tc := range []struct {
		obj  client.Object
		want bool
	}{
		{&rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "any", Annotations: map[string]string{
			domain + "/source": controller.SourceMigration}}}, true},
		// Objects in the way of a name conversion writes: their deletion
		// lets it write the grant.
		{&rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "migration-holos-org-viewer-0123"}}, true},
		{&rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: controller.ScheduledGrantBindingName("migration-holos-org-viewer-0123")}}, true},
		{&secretsv1alpha1.ScheduledGrant{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "migration-holos-org-viewer-0123"}}, true},
		// A binding conversion may adopt: the console's of the grant of
		// a Secret.
		{&rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "holos-secret-0123-viewer-4567",
			Labels: map[string]string{"app.kubernetes.io/managed-by": domain}}}, true},
		{&rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "holos-secret-0123-viewer-4567",
			Labels: map[string]string{"app.kubernetes.io/managed-by": domain}, Annotations: map[string]string{domain + "/source": "default-sharing"}}}, false},
		{&secretsv1alpha1.ScheduledGrant{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "grant",
			Labels: map[string]string{"app.kubernetes.io/managed-by": domain}}}, false},
		{&rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "holos-org-owner-creator"}}, false},
		{&secretsv1alpha1.ScheduledGrant{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "grant"}}, false},
	} {
		got := r.namespaceOfMigration(context.Background(), tc.obj)
		if (len(got) == 1 && got[0].Name == "ns") != tc.want {
			t.Errorf("%T %s: want mapped %v, got %v", tc.obj, tc.obj.GetName(), tc.want, got)
		}
	}
}
