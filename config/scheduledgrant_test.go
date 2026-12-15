package config_test

import (
	"context"
	"testing"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	secretsv1alpha1 "github.com/holos-run/secrets-manager/api/secrets/v1alpha1"
)

const scheduledGrantPolicy = "holos-secrets-manager-scheduledgrant"

func newScheduledGrant(namespace, creator, kind, role string) *secretsv1alpha1.ScheduledGrant {
	notBefore := metav1.NewTime(time.Now().Add(time.Hour).Truncate(time.Second))
	return &secretsv1alpha1.ScheduledGrant{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   namespace,
			Name:        uniqueName("grant"),
			Annotations: map[string]string{creatorAnnotation: creator},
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
		g := newScheduledGrant(f.projectNamespace, alice, "ClusterRole", "holos-project-viewer")
		requireAllowed(t, as(t, alice).Create(ctx, g))
	})

	t.Run("owner schedules a per-secret role", func(t *testing.T) {
		f := newFixture(t)
		g := newScheduledGrant(f.projectNamespace, alice, "Role", "holos-secret-0123abcd-editor")
		requireAllowed(t, as(t, alice).Create(ctx, g))
	})

	t.Run("organization owner schedules an organization role", func(t *testing.T) {
		f := newFixture(t)
		g := newScheduledGrant(f.orgNamespace, alice, "ClusterRole", "holos-org-viewer")
		requireAllowed(t, as(t, alice).Create(ctx, g))
	})

	t.Run("cluster-admin denied", func(t *testing.T) {
		f := newFixture(t)
		g := newScheduledGrant(f.projectNamespace, alice, "ClusterRole", "cluster-admin")
		requireDenied(t, as(t, alice).Create(ctx, g), scheduledGrantPolicy, "roleRef must name a holos role")
	})

	t.Run("organization role denied in a project", func(t *testing.T) {
		f := newFixture(t)
		g := newScheduledGrant(f.projectNamespace, alice, "ClusterRole", "holos-org-owner")
		requireDenied(t, as(t, alice).Create(ctx, g), scheduledGrantPolicy, "roleRef must name a holos role")
	})

	t.Run("denied outside organization and project namespaces", func(t *testing.T) {
		g := newScheduledGrant("default", "", "ClusterRole", "holos-project-viewer")
		requireDenied(t, admin.Create(ctx, g), scheduledGrantPolicy, "must be in an organization or project Namespace")
	})

	t.Run("creator annotation must be the requester", func(t *testing.T) {
		f := newFixture(t)
		g := newScheduledGrant(f.projectNamespace, bob, "ClusterRole", "holos-project-viewer")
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

		requireAllowed(t, as(t, dave).Create(ctx, newScheduledGrant(f.projectNamespace, dave, "ClusterRole", "holos-project-viewer")))
		requireDenied(t, as(t, dave).Create(ctx, newScheduledGrant(f.projectNamespace, dave, "ClusterRole", "holos-project-editor")), scheduledGrantPolicy, "must hold the role it grants")
		requireDenied(t, as(t, dave).Create(ctx, newScheduledGrant(f.projectNamespace, dave, "Role", "holos-secret-0123abcd-editor")), scheduledGrantPolicy, "must hold the role it grants")
	})

	t.Run("creator annotation cannot change", func(t *testing.T) {
		f := newFixture(t)
		g := newScheduledGrant(f.projectNamespace, alice, "ClusterRole", "holos-project-viewer")
		requireAllowed(t, as(t, alice).Create(ctx, g))
		g.Annotations[creatorAnnotation] = bob
		requireDenied(t, admin.Update(ctx, g), scheduledGrantPolicy, "must carry the creator annotation")
	})

	t.Run("spec is immutable", func(t *testing.T) {
		f := newFixture(t)
		g := newScheduledGrant(f.projectNamespace, alice, "ClusterRole", "holos-project-viewer")
		requireAllowed(t, as(t, alice).Create(ctx, g))
		g.Spec.RoleRef.Name = "holos-project-owner"
		if err := admin.Update(ctx, g); !apierrors.IsInvalid(err) {
			t.Fatalf("want invalid, got: %v", err)
		}
	})

	t.Run("expires must be after notBefore", func(t *testing.T) {
		f := newFixture(t)
		g := newScheduledGrant(f.projectNamespace, alice, "ClusterRole", "holos-project-viewer")
		g.Spec.Expires = &metav1.Time{Time: g.Spec.NotBefore.Add(-time.Minute)}
		if err := as(t, alice).Create(ctx, g); !apierrors.IsInvalid(err) {
			t.Fatalf("want invalid, got: %v", err)
		}
	})
}
