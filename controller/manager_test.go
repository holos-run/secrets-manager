package controller

import (
	"context"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/utils/clock"
	"sigs.k8s.io/controller-runtime/pkg/client"

	secretsv1alpha1 "github.com/holos-run/secrets-manager/api/secrets/v1alpha1"
)

// TestRun runs the whole controller, as its ServiceAccount, with leader
// election, and checks each reconciler acts on the events of its watches:
// the cache, the watches and the RBAC of the deploy base together.
func TestRun(t *testing.T) {
	requireEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	m, err := NewManager(controllerConfig(), Options{
		Config:                  testConfig,
		MetricsBindAddress:      "0",
		HealthProbeBindAddress:  "0",
		LeaderElection:          true,
		LeaderElectionNamespace: DefaultParam.Namespace,
	})
	must(t, err)
	must(t, Setup(m, testConfig, clock.RealClock{}))
	done := make(chan error, 1)
	go func() { done <- m.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("running the controller: %v", err)
		}
	})

	eventually := func(t *testing.T, what string, cond func(ctx context.Context) (bool, error)) {
		t.Helper()
		if err := wait.PollUntilContextTimeout(ctx, 100*time.Millisecond, 30*time.Second, true, cond); err != nil {
			t.Fatalf("waiting for %s: %v", what, err)
		}
	}
	exists := func(obj client.Object) func(ctx context.Context) (bool, error) {
		return func(ctx context.Context) (bool, error) {
			err := admin.Get(ctx, client.ObjectKeyFromObject(obj), obj)
			return err == nil, client.IgnoreNotFound(err)
		}
	}

	eventually(t, "the leader election Lease", exists(&coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Namespace: DefaultParam.Namespace, Name: Name},
	}))

	// alice creates an organization, is bound its owner, and so may create a
	// project in it, whose owner she is bound in turn.
	org := organizationNamespace(uniqueName("acme"), alice)
	must(t, as(t, alice).Create(ctx, org))
	eventually(t, "the organization owner binding", exists(&rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Namespace: org.Name, Name: creatorBindingName("holos-org-owner")},
	}))
	project := projectNamespace(uniqueName("api"), org.Labels[domain+"/organization"], alice)
	eventually(t, "alice to create a project", func(ctx context.Context) (bool, error) {
		err := as(t, alice).Create(ctx, project.DeepCopy())
		return err == nil, nil
	})
	eventually(t, "the project owner binding", exists(&rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Namespace: project.Name, Name: creatorBindingName("holos-project-owner")},
	}))

	// A Secret gets its Roles.
	eventually(t, "alice to create a Secret", func(ctx context.Context) (bool, error) {
		s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
			Namespace: project.Name,
			Name:      "db",
			Labels:    map[string]string{"app.kubernetes.io/managed-by": domain},
		}}
		return as(t, alice).Create(ctx, s) == nil, nil
	})
	for _, tier := range []string{SecretViewer, SecretEditor} {
		eventually(t, "the "+tier+" Role", exists(&rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{Namespace: project.Name, Name: SecretRoleName("db", tier)},
		}))
	}

	// A ScheduledGrant that starts now and ends in a few seconds.
	expires := metav1.NewTime(time.Now().Add(4 * time.Second))
	sg := &secretsv1alpha1.ScheduledGrant{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: project.Name,
			Name:      "carol",
			Annotations: map[string]string{
				domain + "/creator":        alice,
				domain + "/creator-groups": creatorGroups(t, alice),
			},
		},
		Spec: secretsv1alpha1.ScheduledGrantSpec{
			Subject:   rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: carol},
			RoleRef:   rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: SecretRoleName("db", SecretViewer)},
			NotBefore: metav1.NewTime(time.Now()),
			Expires:   &expires,
		},
	}
	must(t, as(t, alice).Create(ctx, sg))
	rb := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: project.Name, Name: scheduledGrantBindingName(sg.Name)}}
	eventually(t, "the RoleBinding of the ScheduledGrant", exists(rb))
	eventually(t, "the ScheduledGrant to expire", func(ctx context.Context) (bool, error) {
		if err := admin.Get(ctx, client.ObjectKeyFromObject(sg), sg); err != nil {
			return false, err
		}
		c := meta.FindStatusCondition(sg.Status.Conditions, ConditionGranted)
		return c != nil && c.Reason == ReasonExpired, nil
	})
	if err := admin.Get(ctx, client.ObjectKeyFromObject(rb), rb); !apierrors.IsNotFound(err) {
		t.Errorf("want the RoleBinding deleted at expires, got %v", err)
	}
}
