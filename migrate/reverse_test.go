package migrate

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	secretsv1alpha1 "github.com/holos-run/secrets-manager/api/secrets/v1alpha1"
	"github.com/holos-run/secrets-manager/console/bindings"
	"github.com/holos-run/secrets-manager/console/secrets"
	"github.com/holos-run/secrets-manager/controller"
)

// liveOf returns the objects of a conversion as the API server holds them,
// with ScheduledGrants not yet written.
func liveOf(objs *Objects) ([]rbacv1.RoleBinding, []secretsv1alpha1.ScheduledGrant) {
	var roleBindings []rbacv1.RoleBinding
	for _, rb := range objs.RoleBindings {
		roleBindings = append(roleBindings, *rb.DeepCopy())
	}
	var grants []secretsv1alpha1.ScheduledGrant
	for _, sg := range objs.ScheduledGrants {
		grants = append(grants, *sg.DeepCopy())
	}
	return roleBindings, grants
}

// newValue returns the new value of an annotation of an object of a
// reversal, and whether it changes.
func newValue(t *testing.T, rv *Reversal, object, key string) ([]secrets.AnnotationGrant, bool) {
	t.Helper()
	for _, c := range rv.Changes {
		if c.Object() != object {
			continue
		}
		for _, k := range c.Keys {
			if k.Key == key {
				var grants []secrets.AnnotationGrant
				if err := json.Unmarshal([]byte(k.New), &grants); err != nil {
					t.Fatal(err)
				}
				return grants, true
			}
		}
	}
	return nil, false
}

func hasFinding(rv *Reversal, action Action, contains string) bool {
	return slices.ContainsFunc(rv.Findings, func(f Finding) bool {
		return f.Action == action && strings.Contains(f.String(), contains)
	})
}

func TestReverse(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	c := &Converter{Config: testConfig}
	users := domain + "/share-users"
	roles := domain + "/share-roles"

	projectUsers := []secrets.AnnotationGrant{
		{Principal: "Alice@Example.com", Role: "owner"},
		{Principal: "bob@example.com", Role: "viewer", Nbf: unix(now.Add(-time.Hour)), Exp: unix(now.Add(time.Hour))},
		{Principal: "carol@example.com", Role: "editor", Nbf: unix(now.Add(time.Hour))},
		{Principal: "dave@example.com", Role: "viewer", Exp: unix(now.Add(-time.Hour))},
	}
	secretUsers := []secrets.AnnotationGrant{{Principal: "erin@example.com", Role: "owner"}}
	ns := namespace("holos-prj-api", "project", shares(t, projectUsers, []secrets.AnnotationGrant{{Principal: "dev", Role: "editor"}}))
	db := secretMeta(ns.Name, "db", shares(t, secretUsers, nil))
	secretList := []metav1.PartialObjectMetadata{db}
	roleBindings, grants := liveOf(c.Convert(ns, secretList, now))

	t.Run("gives back the annotations it converted", func(t *testing.T) {
		rv := c.Reverse(ns, secretList, roleBindings, grants, now)
		if len(rv.Changes) != 0 {
			t.Errorf("want no change, got %+v", rv.Changes)
		}
	})

	t.Run("leaves out the console's binding", func(t *testing.T) {
		live := append(slices.Clone(roleBindings), rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: controller.ConsoleSecretsRole},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: controller.ConsoleSecretsRole},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "secrets-manager", Name: "secrets-manager-console"}},
		})
		rv := c.Reverse(ns, secretList, live, grants, now)
		if len(rv.Changes) != 0 {
			t.Errorf("want no change, got %+v", rv.Changes)
		}
		if hasFinding(rv, Skipped, controller.ConsoleSecretsRole) {
			t.Errorf("want no finding of the console's binding, got %v", rv.Findings)
		}
	})

	t.Run("removes a grant revoked in RBAC", func(t *testing.T) {
		kept := slices.DeleteFunc(slices.Clone(roleBindings), func(rb rbacv1.RoleBinding) bool {
			return rb.Subjects[0].Name == "oidc:alice@example.com"
		})
		rv := c.Reverse(ns, secretList, kept, grants, now)
		got, ok := newValue(t, rv, "Namespace holos-prj-api", users)
		if !ok || slices.ContainsFunc(got, func(g secrets.AnnotationGrant) bool { return g.Principal == "Alice@Example.com" }) {
			t.Errorf("want alice removed, got %v", got)
		}
		if !hasFinding(rv, Removed, "Alice@Example.com owner") {
			t.Errorf("want alice's grant reported removed, got %v", rv.Findings)
		}
		if !slices.ContainsFunc(got, func(g secrets.AnnotationGrant) bool { return g.Principal == "dave@example.com" }) {
			t.Errorf("want the expired grant kept, got %v", got)
		}
	})

	t.Run("adds the grants made in RBAC, of every source", func(t *testing.T) {
		live := append(slices.Clone(roleBindings),
			rbacv1.RoleBinding{
				ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: "frank", Annotations: map[string]string{
					domain + "/expires": now.Add(2 * time.Hour).Format(time.RFC3339),
				}},
				RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "holos-project-viewer"},
				Subjects: []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "oidc:frank@example.com"}},
			},
			rbacv1.RoleBinding{
				ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: "ops", Annotations: map[string]string{
					domain + "/source": controller.SourceDefaultSharing,
				}},
				RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: bindings.SecretRoleName("db", bindings.SecretViewer)},
				Subjects: []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "oidc:ops"}},
			},
		)
		pending := append(slices.Clone(grants), secretsv1alpha1.ScheduledGrant{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: "grace", Annotations: map[string]string{
				domain + "/creator": controller.DefaultControllerUser,
				domain + "/source":  controller.SourceMigration,
			}},
			Spec: secretsv1alpha1.ScheduledGrantSpec{
				Subject:   rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "oidc:grace@example.com"},
				RoleRef:   rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "holos-project-editor"},
				NotBefore: metav1.NewTime(now.Add(3 * time.Hour)),
			},
		})
		rv := c.Reverse(ns, secretList, live, pending, now)
		got, _ := newValue(t, rv, "Namespace holos-prj-api", users)
		want := []secrets.AnnotationGrant{
			{Principal: "frank@example.com", Role: "viewer", Exp: unix(now.Add(2 * time.Hour))},
			{Principal: "grace@example.com", Role: "editor", Nbf: unix(now.Add(3 * time.Hour))},
		}
		for _, w := range want {
			if !slices.ContainsFunc(got, func(g secrets.AnnotationGrant) bool {
				return g.Principal == w.Principal && g.Role == w.Role && sameUnix(g.Nbf, w.Nbf) && sameUnix(g.Exp, w.Exp)
			}) {
				t.Errorf("want %+v in %v", w, got)
			}
		}
		got, _ = newValue(t, rv, "Secret holos-prj-api/db", roles)
		if len(got) != 1 || got[0].Principal != "ops" || got[0].Role != "viewer" {
			t.Errorf("want ops a viewer of db, got %v", got)
		}
	})

	t.Run("leaves a person's ScheduledGrant a ScheduledGrant", func(t *testing.T) {
		person := secretsv1alpha1.ScheduledGrant{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: "heidi", Annotations: map[string]string{
				domain + "/creator": alice,
			}},
			Spec: secretsv1alpha1.ScheduledGrantSpec{
				Subject:   rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "oidc:heidi@example.com"},
				RoleRef:   rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "holos-project-editor"},
				NotBefore: metav1.NewTime(now.Add(3 * time.Hour)),
			},
		}
		// A ScheduledGrant of the migration source a person could not have
		// created is a person's too: only the controller is its creator.
		forged := *person.DeepCopy()
		forged.Name = "ivan"
		forged.Annotations[domain+"/source"] = controller.SourceMigration
		forged.Spec.Subject.Name = "oidc:ivan@example.com"
		rv := c.Reverse(ns, secretList, roleBindings, append(slices.Clone(grants), person, forged), now)
		if len(rv.Changes) != 0 {
			t.Errorf("want no change, got %+v", rv.Changes)
		}
		for _, name := range []string{"heidi", "ivan"} {
			if !hasFinding(rv, Kept, "ScheduledGrant holos-prj-api/"+name) {
				t.Errorf("want %s's ScheduledGrant reported kept, got %v", name, rv.Findings)
			}
		}
	})

	t.Run("keeps a Secret owner, and a lowered project role", func(t *testing.T) {
		live := slices.Clone(roleBindings)
		for i := range live {
			if live[i].Subjects[0].Name == "oidc:alice@example.com" {
				live[i] = *live[i].DeepCopy()
				live[i].RoleRef.Name = "holos-project-editor"
			}
		}
		rv := c.Reverse(ns, secretList, live, grants, now)
		if _, ok := newValue(t, rv, "Secret holos-prj-api/db", users); ok {
			t.Error("want erin kept an owner of db")
		}
		got, _ := newValue(t, rv, "Namespace holos-prj-api", users)
		if !slices.ContainsFunc(got, func(g secrets.AnnotationGrant) bool { return g.Principal == "alice@example.com" && g.Role == "editor" }) {
			t.Errorf("want alice an editor, got %v", got)
		}
		if !hasFinding(rv, Changed, "RBAC holds editor") {
			t.Errorf("want the change reported, got %v", rv.Findings)
		}
	})

	t.Run("skips what the annotations cannot hold", func(t *testing.T) {
		live := []rbacv1.RoleBinding{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: "robot"},
				RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "holos-project-viewer"},
				Subjects: []rbacv1.Subject{
					{Kind: rbacv1.ServiceAccountKind, Namespace: "default", Name: "robot"},
					{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "system:authenticated"},
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: "gone", Annotations: map[string]string{
					domain + "/expires": now.Add(-time.Minute).Format(time.RFC3339),
				}},
				RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "holos-project-viewer"},
				Subjects: []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "oidc:frank@example.com"}},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: "orphan"},
				RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: bindings.SecretRoleName("old", bindings.SecretViewer)},
				Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "oidc:frank@example.com"}},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: "kubectl-edit"},
				RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "edit"},
				Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "oidc:frank@example.com"}},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: "bad-expiry", Annotations: map[string]string{
					domain + "/expires": "tomorrow",
				}},
				RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "holos-project-viewer"},
				Subjects: []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "oidc:frank@example.com"}},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: "org-role"},
				RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "holos-org-owner"},
				Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "oidc:frank@example.com"}},
			},
		}
		revoked := secretsv1alpha1.ScheduledGrant{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: "revoked"},
			Spec: secretsv1alpha1.ScheduledGrantSpec{
				Subject:   rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "oidc:frank@example.com"},
				RoleRef:   rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "holos-project-owner"},
				NotBefore: metav1.NewTime(now.Add(-time.Hour)),
			},
			Status: secretsv1alpha1.ScheduledGrantStatus{Conditions: []metav1.Condition{{
				Type: controller.ConditionGranted, Status: metav1.ConditionFalse, Reason: controller.ReasonRevoked,
			}}},
		}
		rv := c.Reverse(ns, secretList, live, []secretsv1alpha1.ScheduledGrant{revoked}, now)
		got, _ := newValue(t, rv, "Namespace holos-prj-api", users)
		if slices.ContainsFunc(got, func(g secrets.AnnotationGrant) bool { return g.Principal == "frank@example.com" }) {
			t.Errorf("want frank given nothing, got %v", got)
		}
		for _, want := range []string{"ServiceAccount is not a User or Group", "system:authenticated", "expired at", "no holos Secret",
			"is not a role of a Namespace of type project", "ClusterRole edit is not a holos role", "not an RFC 3339 time"} {
			if !hasFinding(rv, Skipped, want) {
				t.Errorf("want a finding %q, got %v", want, rv.Findings)
			}
		}
		// Every binding the annotations cannot hold, but the expired one,
		// stays in force after the rollback, and says so.
		for _, name := range []string{"robot", "orphan", "kubectl-edit", "bad-expiry", "org-role"} {
			if !hasFinding(rv, Skipped, "RoleBinding holos-prj-api/"+name) || !slices.ContainsFunc(rv.Findings, func(f Finding) bool {
				return strings.Contains(f.Object, "/"+name) && strings.Contains(f.Reason, "stays in force after the rollback")
			}) {
				t.Errorf("want %s reported in force after the rollback, got %v", name, rv.Findings)
			}
		}
	})

	// A Secret created in the kubernetes mode carries its creator's user
	// name, and no grant: the creator reads it by their project role, which
	// the annotations do not cascade to a Secret's data.
	t.Run("gives a Secret's creator their own project role on it", func(t *testing.T) {
		creator := domain + "/creator"
		made := []metav1.PartialObjectMetadata{
			db,
			secretMeta(ns.Name, "by-alice", map[string]string{creator: "oidc:alice@example.com"}),
			secretMeta(ns.Name, "by-dev", map[string]string{creator: "oidc:grace@example.com"}),
			secretMeta(ns.Name, "by-system", map[string]string{creator: "system:serviceaccount:ci:deployer"}),
			secretMeta(ns.Name, "by-erin", map[string]string{creator: "oidc:erin@example.com"}),
		}
		rv := c.Reverse(ns, made, roleBindings, grants, now)

		got, ok := newValue(t, rv, "Secret holos-prj-api/by-alice", users)
		if !ok || len(got) != 1 || got[0].Principal != "alice@example.com" || got[0].Role != "owner" {
			t.Errorf("want alice an owner of the Secret she made, as of the project, got %v", got)
		}
		// grace is no one in the project's RBAC: nothing to keep, and said.
		if got, ok := newValue(t, rv, "Secret holos-prj-api/by-dev", users); ok {
			t.Errorf("want no grant for a creator RBAC holds no project grant of, got %v", got)
		}
		if !hasFinding(rv, Skipped, "grace@example.com") {
			t.Errorf("want grace's lost read reported, got %v", rv.Findings)
		}
		if _, ok := newValue(t, rv, "Secret holos-prj-api/by-system", users); ok || hasFinding(rv, Skipped, "deployer") {
			t.Errorf("want nothing of a creator who is no person, got %+v", rv)
		}
		// erin holds no project grant either, nor any grant of by-erin.
		if !hasFinding(rv, Skipped, "erin@example.com") {
			t.Errorf("want erin's lost read reported, got %v", rv.Findings)
		}
	})

	t.Run("keeps a creator's own Secret grant over a lower project role", func(t *testing.T) {
		made := []metav1.PartialObjectMetadata{
			secretMeta(ns.Name, "db", map[string]string{
				domain + "/share-users": grantsJSON(t, secrets.AnnotationGrant{Principal: "erin@example.com", Role: "owner"}),
				domain + "/creator":     "oidc:bob@example.com",
			}),
		}
		live := append(slices.Clone(roleBindings), rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: "bob-db"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: bindings.SecretRoleName("db", bindings.SecretEditor)},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "oidc:bob@example.com"}},
		})
		rv := c.Reverse(ns, made, live, grants, now)
		got, _ := newValue(t, rv, "Secret holos-prj-api/db", users)
		i := slices.IndexFunc(got, func(g secrets.AnnotationGrant) bool { return g.Principal == "bob@example.com" })
		if i < 0 || got[i].Role != "editor" || got[i].Exp != nil {
			t.Errorf("want bob an editor of db, by his own grant over his viewer project grant, got %v", got)
		}
	})

	t.Run("keeps the higher of two grants of a principal", func(t *testing.T) {
		org := namespace("holos-org-acme", "organization", nil)
		live := []rbacv1.RoleBinding{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: org.Name, Name: "viewer"},
				RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "holos-org-viewer"},
				Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "oidc:frank@example.com"}},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: org.Name, Name: "editor", Annotations: map[string]string{
					domain + "/expires": now.Add(time.Hour).Format(time.RFC3339),
				}},
				RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "holos-org-editor"},
				Subjects: []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "oidc:frank@example.com"}},
			},
		}
		rv := c.Reverse(org, nil, live, nil, now)
		got, _ := newValue(t, rv, "Namespace holos-org-acme", users)
		if len(got) != 1 || got[0].Role != "editor" {
			t.Errorf("want frank an editor, got %v", got)
		}
		if !hasFinding(rv, Narrowed, "frank@example.com viewer") {
			t.Errorf("want the viewer grant reported narrowed, got %v", rv.Findings)
		}
	})
}
