package config_test

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	secretsv1alpha1 "github.com/holos-run/secrets-manager/api/secrets/v1alpha1"
)

const scheduledGrantPolicy = "holos-secrets-manager-scheduledgrant"

const creatorGroupsAnnotation = domain + "/creator-groups"

// groupsJSON encodes groups as the creator-groups annotation carries them.
func groupsJSON(t *testing.T, groups []string) string {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(groups); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(buf.String(), "\n")
}

// newScheduledGrant returns a ScheduledGrant whose creator annotations name
// creator, in the groups a client from as(creator) has.
func newScheduledGrant(t *testing.T, namespace, creator, kind, role string) *secretsv1alpha1.ScheduledGrant {
	t.Helper()
	notBefore := metav1.NewTime(time.Now().Add(time.Hour).Truncate(time.Second))
	return &secretsv1alpha1.ScheduledGrant{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace,
			Name:      uniqueName("grant"),
			Annotations: map[string]string{
				creatorAnnotation:       creator,
				creatorGroupsAnnotation: groupsJSON(t, userGroups(creator)),
			},
		},
		Spec: secretsv1alpha1.ScheduledGrantSpec{
			Subject:   rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: carol},
			RoleRef:   rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: kind, Name: role},
			NotBefore: notBefore,
		},
	}
}

func TestScheduledGrant(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()

	t.Run("owner schedules a project role", func(t *testing.T) {
		f := newFixture(t)
		g := newScheduledGrant(t, f.projectNamespace, alice, "ClusterRole", "holos-project-viewer")
		requireAllowed(t, as(t, alice).Create(ctx, g))
	})

	t.Run("owner schedules project owner", func(t *testing.T) {
		// holos-project-owner has the most permissions to check of any role,
		// so this keeps the checks within the API server's cost budget.
		f := newFixture(t)
		g := newScheduledGrant(t, f.projectNamespace, alice, "ClusterRole", "holos-project-owner")
		requireAllowed(t, as(t, alice).Create(ctx, g))
	})

	t.Run("organization owner schedules organization owner", func(t *testing.T) {
		f := newFixture(t)
		g := newScheduledGrant(t, f.orgNamespace, alice, "ClusterRole", "holos-org-owner")
		requireAllowed(t, as(t, alice).Create(ctx, g))
	})

	t.Run("owner schedules a per-secret role", func(t *testing.T) {
		f := newFixture(t)
		g := newScheduledGrant(t, f.projectNamespace, alice, "Role", "holos-secret-0123abcd-editor")
		requireAllowed(t, as(t, alice).Create(ctx, g))
	})

	t.Run("organization owner schedules an organization role", func(t *testing.T) {
		f := newFixture(t)
		g := newScheduledGrant(t, f.orgNamespace, alice, "ClusterRole", "holos-org-viewer")
		requireAllowed(t, as(t, alice).Create(ctx, g))
	})

	t.Run("cluster-admin denied", func(t *testing.T) {
		f := newFixture(t)
		g := newScheduledGrant(t, f.projectNamespace, alice, "ClusterRole", "cluster-admin")
		requireDenied(t, as(t, alice).Create(ctx, g), scheduledGrantPolicy, "roleRef must name a holos role")
	})

	t.Run("organization role denied in a project", func(t *testing.T) {
		f := newFixture(t)
		g := newScheduledGrant(t, f.projectNamespace, alice, "ClusterRole", "holos-org-owner")
		requireDenied(t, as(t, alice).Create(ctx, g), scheduledGrantPolicy, "roleRef must name a holos role")
	})

	t.Run("denied outside organization and project namespaces", func(t *testing.T) {
		g := newScheduledGrant(t, "default", "", "ClusterRole", "holos-project-viewer")
		requireDenied(t, admin.Create(ctx, g), scheduledGrantPolicy, "must be in an organization or project Namespace")
	})

	t.Run("creator annotation must be the requester", func(t *testing.T) {
		f := newFixture(t)
		g := newScheduledGrant(t, f.projectNamespace, bob, "ClusterRole", "holos-project-viewer")
		requireDenied(t, as(t, alice).Create(ctx, g), scheduledGrantPolicy, "must carry the creator annotation")
	})

	t.Run("role the creator does not hold denied", func(t *testing.T) {
		// dave may create ScheduledGrants, and views the project, but does
		// not hold what holos-project-editor grants.
		const dave = "oidc:dave@example.com"
		f := newFixture(t)
		scheduler := &rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{Namespace: f.projectNamespace, Name: "scheduler"},
			Rules: []rbacv1.PolicyRule{{
				APIGroups: []string{secretsv1alpha1.GroupName},
				Resources: []string{"scheduledgrants"},
				Verbs:     []string{"create"},
			}},
		}
		requireAllowed(t, admin.Create(ctx, scheduler))
		requireAllowed(t, admin.Create(ctx, &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: f.projectNamespace, Name: "scheduler"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "scheduler"},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: dave}},
		}))
		bind(t, f.projectNamespace, dave, "holos-project-viewer")

		requireAllowed(t, as(t, dave).Create(ctx, newScheduledGrant(t, f.projectNamespace, dave, "ClusterRole", "holos-project-viewer")))
		requireDenied(t, as(t, dave).Create(ctx, newScheduledGrant(t, f.projectNamespace, dave, "ClusterRole", "holos-project-editor")), scheduledGrantPolicy, "must hold every permission of the role it grants")
		requireDenied(t, as(t, dave).Create(ctx, newScheduledGrant(t, f.projectNamespace, dave, "Role", "holos-secret-0123abcd-editor")), scheduledGrantPolicy, "must hold every permission of the role it grants")
	})

	// scheduler grants user create scheduledgrants in a namespace, which the
	// holos roles below owner do not.
	scheduler := func(t *testing.T, namespace, user string) {
		t.Helper()
		name := uniqueName("scheduler")
		requireAllowed(t, admin.Create(ctx, &rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
			Rules: []rbacv1.PolicyRule{{
				APIGroups: []string{secretsv1alpha1.GroupName},
				Resources: []string{"scheduledgrants"},
				Verbs:     []string{"create"},
			}},
		}))
		requireAllowed(t, admin.Create(ctx, &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: name},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: user}},
		}))
	}

	t.Run("project editor cannot schedule project owner", func(t *testing.T) {
		const grace = "oidc:grace@example.com"
		f := newFixture(t)
		scheduler(t, f.projectNamespace, grace)
		bind(t, f.projectNamespace, grace, "holos-project-editor")
		requireAllowed(t, as(t, grace).Create(ctx, newScheduledGrant(t, f.projectNamespace, grace, "ClusterRole", "holos-project-editor")))
		requireDenied(t, as(t, grace).Create(ctx, newScheduledGrant(t, f.projectNamespace, grace, "ClusterRole", "holos-project-owner")),
			scheduledGrantPolicy, "must hold every permission of the role it grants")
	})

	t.Run("organization editor cannot schedule organization owner", func(t *testing.T) {
		const grace = "oidc:grace@example.com"
		f := newFixture(t)
		scheduler(t, f.orgNamespace, grace)
		bind(t, f.orgNamespace, grace, "holos-org-editor")
		requireAllowed(t, as(t, grace).Create(ctx, newScheduledGrant(t, f.orgNamespace, grace, "ClusterRole", "holos-org-editor")))
		requireDenied(t, as(t, grace).Create(ctx, newScheduledGrant(t, f.orgNamespace, grace, "ClusterRole", "holos-org-owner")),
			scheduledGrantPolicy, "must hold every permission of the role it grants")
	})

	t.Run("namespaced role named like a holos role denied", func(t *testing.T) {
		f := newFixture(t)
		requireAllowed(t, admin.Create(ctx, &rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{Namespace: f.projectNamespace, Name: "holos-project-owner"},
			Rules: []rbacv1.PolicyRule{{
				APIGroups: []string{""},
				Resources: []string{"configmaps"},
				Verbs:     []string{"get"},
			}},
		}))
		g := newScheduledGrant(t, f.projectNamespace, alice, "Role", "holos-project-owner")
		requireDenied(t, as(t, alice).Create(ctx, g), scheduledGrantPolicy, "roleRef must name a holos role")
	})

	t.Run("creator groups annotation is required", func(t *testing.T) {
		f := newFixture(t)
		g := newScheduledGrant(t, f.projectNamespace, alice, "ClusterRole", "holos-project-viewer")
		delete(g.Annotations, creatorGroupsAnnotation)
		requireDenied(t, as(t, alice).Create(ctx, g), scheduledGrantPolicy, "creator-groups annotation")
	})

	t.Run("creator groups annotation must be the requester's groups", func(t *testing.T) {
		f := newFixture(t)
		g := newScheduledGrant(t, f.projectNamespace, alice, "ClusterRole", "holos-project-viewer")
		g.Annotations[creatorGroupsAnnotation] = groupsJSON(t, userGroups(alice, "oidc:platform-team"))
		requireDenied(t, as(t, alice).Create(ctx, g), scheduledGrantPolicy, "creator-groups annotation")
	})

	t.Run("creator groups annotation encodes every group", func(t *testing.T) {
		f := newFixture(t)
		groups := []string{"oidc:platform-team", `oidc:"quoted" \ & <team>`}
		g := newScheduledGrant(t, f.projectNamespace, alice, "ClusterRole", "holos-project-viewer")
		g.Annotations[creatorGroupsAnnotation] = groupsJSON(t, userGroups(alice, groups...))
		requireAllowed(t, as(t, alice, groups...).Create(ctx, g))
	})

	t.Run("creator groups annotation cannot change", func(t *testing.T) {
		f := newFixture(t)
		g := newScheduledGrant(t, f.projectNamespace, alice, "ClusterRole", "holos-project-viewer")
		requireAllowed(t, as(t, alice).Create(ctx, g))
		g.Annotations[creatorGroupsAnnotation] = groupsJSON(t, []string{"system:masters"})
		requireDenied(t, admin.Update(ctx, g), scheduledGrantPolicy, "creator-groups annotation")
	})

	for _, subject := range []rbacv1.Subject{
		{Kind: rbacv1.ServiceAccountKind, Name: "default", Namespace: "default"},
		{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "system:authenticated"},
		{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "system:serviceaccounts"},
		{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "system:serviceaccount:default:default"},
		{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "carol@example.com"},
	} {
		t.Run("subject "+subject.Kind+" "+subject.Name+" denied for a person", func(t *testing.T) {
			f := newFixture(t)
			g := newScheduledGrant(t, f.projectNamespace, alice, "ClusterRole", "holos-project-viewer")
			g.Spec.Subject = subject
			requireDenied(t, as(t, alice).Create(ctx, g), scheduledGrantPolicy, "only to a User or Group whose name starts with oidc:")
		})
	}

	t.Run("group subject allowed", func(t *testing.T) {
		f := newFixture(t)
		g := newScheduledGrant(t, f.projectNamespace, alice, "ClusterRole", "holos-project-viewer")
		g.Spec.Subject = rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "oidc:platform-team"}
		requireAllowed(t, as(t, alice).Create(ctx, g))
	})

	t.Run("creator annotation cannot change", func(t *testing.T) {
		f := newFixture(t)
		g := newScheduledGrant(t, f.projectNamespace, alice, "ClusterRole", "holos-project-viewer")
		requireAllowed(t, as(t, alice).Create(ctx, g))
		g.Annotations[creatorAnnotation] = bob
		requireDenied(t, admin.Update(ctx, g), scheduledGrantPolicy, "must carry the creator annotation")
	})

	t.Run("spec is immutable", func(t *testing.T) {
		f := newFixture(t)
		g := newScheduledGrant(t, f.projectNamespace, alice, "ClusterRole", "holos-project-viewer")
		requireAllowed(t, as(t, alice).Create(ctx, g))
		g.Spec.RoleRef.Name = "holos-project-owner"
		if err := admin.Update(ctx, g); !apierrors.IsInvalid(err) {
			t.Fatalf("want invalid, got: %v", err)
		}
	})

	t.Run("expires must be after notBefore", func(t *testing.T) {
		f := newFixture(t)
		g := newScheduledGrant(t, f.projectNamespace, alice, "ClusterRole", "holos-project-viewer")
		g.Spec.Expires = &metav1.Time{Time: g.Spec.NotBefore.Add(-time.Minute)}
		if err := as(t, alice).Create(ctx, g); !apierrors.IsInvalid(err) {
			t.Fatalf("want invalid, got: %v", err)
		}
	})
}
