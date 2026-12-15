package controller

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clocktesting "k8s.io/utils/clock/testing"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	secretsv1alpha1 "github.com/holos-run/secrets-manager/api/secrets/v1alpha1"
	"github.com/holos-run/secrets-manager/console/bindings"
)

func TestScheduledGrant(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	clk := clocktesting.NewFakePassiveClock(now)
	r := &ScheduledGrantReconciler{Config: testConfig, Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Recorder: recorder(), Clock: clk}

	// schedule creates a ScheduledGrant as alice, and waits for the cache.
	schedule := func(t *testing.T, namespace, kind, role string, notBefore time.Time, expires *time.Time) *secretsv1alpha1.ScheduledGrant {
		t.Helper()
		sg := &secretsv1alpha1.ScheduledGrant{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: namespace,
				Name:      uniqueName("grant-"),
				Annotations: map[string]string{
					domain + "/creator":        alice,
					domain + "/creator-groups": creatorGroups(t, alice),
				},
			},
			Spec: secretsv1alpha1.ScheduledGrantSpec{
				Subject:   rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: carol},
				RoleRef:   rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: kind, Name: role},
				NotBefore: metav1.NewTime(notBefore),
			},
		}
		if expires != nil {
			sg.Spec.Expires = &metav1.Time{Time: *expires}
		}
		must(t, as(t, alice).Create(ctx, sg))
		synced(t, sg)
		return sg
	}

	// reconcile reconciles a ScheduledGrant at a time, and returns it as it
	// is after, once the cache holds it.
	reconcile := func(t *testing.T, sg *secretsv1alpha1.ScheduledGrant, at time.Time) ctrl.Result {
		t.Helper()
		clk.SetTime(at)
		result, err := r.Reconcile(ctx, request(sg))
		if err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		must(t, admin.Get(ctx, client.ObjectKeyFromObject(sg), sg))
		synced(t, sg)
		return result
	}

	requireCondition := func(t *testing.T, sg *secretsv1alpha1.ScheduledGrant, status metav1.ConditionStatus, reason string) {
		t.Helper()
		c := meta.FindStatusCondition(sg.Status.Conditions, ConditionGranted)
		if c == nil || c.Status != status || c.Reason != reason {
			t.Fatalf("want condition %s %s %s, got %+v", ConditionGranted, status, reason, sg.Status.Conditions)
		}
	}

	binding := func(sg *secretsv1alpha1.ScheduledGrant) (*rbacv1.RoleBinding, error) {
		rb := &rbacv1.RoleBinding{}
		err := admin.Get(ctx, client.ObjectKey{Namespace: sg.Namespace, Name: ScheduledGrantBindingName(sg.Name)}, rb)
		return rb, err
	}

	requireNoBinding := func(t *testing.T, sg *secretsv1alpha1.ScheduledGrant) {
		t.Helper()
		if _, err := binding(sg); !apierrors.IsNotFound(err) {
			t.Fatalf("want no RoleBinding, got %v", err)
		}
	}

	t.Run("writes the RoleBinding at notBefore and deletes it at expires", func(t *testing.T) {
		f := newFixture(t)
		notBefore, expires := now.Add(time.Hour), now.Add(2*time.Hour)
		sg := schedule(t, f.projectNamespace, "ClusterRole", "holos-project-viewer", notBefore, &expires)

		result := reconcile(t, sg, now)
		requireCondition(t, sg, metav1.ConditionFalse, ReasonPending)
		requireNoBinding(t, sg)
		if result.RequeueAfter != time.Hour {
			t.Errorf("want requeue at notBefore, after 1h, got %v", result.RequeueAfter)
		}
		if sg.Status.Requester == nil || sg.Status.Requester.Username != alice {
			t.Errorf("want the requester recorded as %s, got %+v", alice, sg.Status.Requester)
		}

		result = reconcile(t, sg, notBefore)
		requireCondition(t, sg, metav1.ConditionTrue, ReasonGranted)
		rb, err := binding(sg)
		must(t, err)
		if !hasSubject(rb, rbacv1.UserKind, carol) || rb.RoleRef.Name != "holos-project-viewer" {
			t.Errorf("want holos-project-viewer bound to carol, got %+v %+v", rb.RoleRef, rb.Subjects)
		}
		for k, want := range map[string]string{
			domain + "/granted-by": alice,
			domain + "/source":     string(sg.UID),
			domain + "/expires":    expires.UTC().Format(time.RFC3339),
		} {
			if got := rb.Annotations[k]; got != want {
				t.Errorf("%s: got %q, want %q", k, got, want)
			}
		}
		if sg.Status.RoleBinding == nil || sg.Status.RoleBinding.UID != rb.UID {
			t.Errorf("want the status to record RoleBinding %s, got %+v", rb.UID, sg.Status.RoleBinding)
		}
		if result.RequeueAfter != time.Hour {
			t.Errorf("want requeue at expires, after 1h, got %v", result.RequeueAfter)
		}
		var secrets corev1.SecretList
		must(t, as(t, carol).List(ctx, &secrets, client.InNamespace(f.projectNamespace)))

		reconcile(t, sg, expires)
		requireCondition(t, sg, metav1.ConditionFalse, ReasonExpired)
		requireNoBinding(t, sg)
		if sg.Status.RoleBinding != nil {
			t.Errorf("want no RoleBinding in the status, got %+v", sg.Status.RoleBinding)
		}
	})

	t.Run("denies a requester who no longer holds the role", func(t *testing.T) {
		f := newFixture(t)
		sg := schedule(t, f.projectNamespace, "ClusterRole", "holos-project-viewer", now.Add(time.Hour), nil)
		must(t, admin.Delete(ctx, f.projectOwner))

		reconcile(t, sg, now.Add(time.Hour))
		requireCondition(t, sg, metav1.ConditionFalse, ReasonDenied)
		requireNoBinding(t, sg)

		// Denied is final, even once the requester holds the role again.
		bind(t, f.projectNamespace, alice, "holos-project-owner")
		reconcile(t, sg, now.Add(time.Hour))
		requireCondition(t, sg, metav1.ConditionFalse, ReasonDenied)
		requireNoBinding(t, sg)
	})

	t.Run("checks every permission of the role", func(t *testing.T) {
		f := newFixture(t)
		sg := schedule(t, f.projectNamespace, "ClusterRole", "holos-project-owner", now, nil)
		// alice keeps every permission of holos-project-owner but one.
		must(t, admin.Delete(ctx, f.projectOwner))
		bind(t, f.projectNamespace, alice, "holos-project-editor")

		reconcile(t, sg, now)
		requireCondition(t, sg, metav1.ConditionFalse, ReasonDenied)
		requireNoBinding(t, sg)
	})

	t.Run("owns the binding of a per-secret Role by the Secret", func(t *testing.T) {
		f := newFixture(t)
		secret := newSecret(t, alice, f.projectNamespace, "db")
		roles := &SecretRoleReconciler{Config: testConfig, Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Recorder: recorder()}
		if _, err := roles.Reconcile(ctx, request(secret)); err != nil {
			t.Fatalf("reconcile roles: %v", err)
		}
		var role rbacv1.Role
		must(t, admin.Get(ctx, client.ObjectKey{Namespace: f.projectNamespace, Name: bindings.SecretRoleName("db", bindings.SecretEditor)}, &role))
		synced(t, &role)

		sg := schedule(t, f.projectNamespace, "Role", role.Name, now.Add(-time.Minute), nil)
		reconcile(t, sg, now)
		requireCondition(t, sg, metav1.ConditionTrue, ReasonGranted)
		rb, err := binding(sg)
		must(t, err)
		if owner := secretOwner(rb.OwnerReferences, "db"); owner == nil || owner.UID != secret.UID {
			t.Errorf("want the binding owned by the Secret, got %+v", rb.OwnerReferences)
		}
		var s corev1.Secret
		must(t, as(t, carol).Get(ctx, client.ObjectKey{Namespace: f.projectNamespace, Name: "db"}, &s))
	})

	t.Run("does not take a RoleBinding that is not its own", func(t *testing.T) {
		f := newFixture(t)
		sg := schedule(t, f.projectNamespace, "ClusterRole", "holos-project-viewer", now, nil)
		taken := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: f.projectNamespace, Name: ScheduledGrantBindingName(sg.Name)},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "holos-project-viewer"},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: bob}},
		}
		must(t, as(t, alice).Create(ctx, taken))

		reconcile(t, sg, now)
		requireCondition(t, sg, metav1.ConditionFalse, ReasonConflict)
		rb, err := binding(sg)
		must(t, err)
		if !hasSubject(rb, rbacv1.UserKind, bob) {
			t.Errorf("want the RoleBinding left as it was, got %+v", rb.Subjects)
		}
	})

	// scheduleAs creates, as a client of user and groups, a ScheduledGrant of
	// holos-project-viewer to carol that starts now.
	scheduleAs := func(t *testing.T, c client.Client, namespace, user string, groups []string) *secretsv1alpha1.ScheduledGrant {
		t.Helper()
		b, err := json.Marshal(groups)
		must(t, err)
		sg := &secretsv1alpha1.ScheduledGrant{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: namespace,
				Name:      uniqueName("grant-"),
				Annotations: map[string]string{
					domain + "/creator":        user,
					domain + "/creator-groups": string(b),
				},
			},
			Spec: secretsv1alpha1.ScheduledGrantSpec{
				Subject:   rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: carol},
				RoleRef:   rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "holos-project-viewer"},
				NotBefore: metav1.NewTime(now),
			},
		}
		must(t, c.Create(ctx, sg))
		synced(t, sg)
		return sg
	}

	t.Run("checks a role the requester holds through a group", func(t *testing.T) {
		f := newFixture(t)
		const dave, team = "oidc:dave@example.com", "oidc:dev-team"
		rb := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: f.projectNamespace, Name: uniqueName("team-")},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "holos-project-owner"},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: team}},
		}
		must(t, admin.Create(ctx, rb))
		groups := append(userGroups(dave), team)
		sg := scheduleAs(t, asMember(t, dave, team), f.projectNamespace, dave, groups)

		reconcile(t, sg, now)
		requireCondition(t, sg, metav1.ConditionTrue, ReasonGranted)
		if _, err := binding(sg); err != nil {
			t.Fatalf("want the RoleBinding written, got %v", err)
		}
		if sg.Status.Requester == nil || !slices.Equal(sg.Status.Requester.Groups, groups) {
			t.Errorf("want the requester's groups %v recorded, got %+v", groups, sg.Status.Requester)
		}
	})

	t.Run("refuses a requester who is not a person", func(t *testing.T) {
		f := newFixture(t)
		rb := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: f.projectNamespace, Name: uniqueName("robot-")},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "holos-project-owner"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "default", Name: "robot"}},
		}
		must(t, admin.Create(ctx, rb))
		sg := scheduleAs(t, as(t, robot), f.projectNamespace, robot, userGroups(robot))

		reconcile(t, sg, now)
		requireCondition(t, sg, metav1.ConditionFalse, ReasonInvalidRequester)
		requireNoBinding(t, sg)
	})

	t.Run("refuses a role or subject it does not write", func(t *testing.T) {
		f := newFixture(t)
		for name, tc := range map[string]struct {
			namespace, role string
			change          func(sg *secretsv1alpha1.ScheduledGrant)
		}{
			"an organization role in a project": {f.projectNamespace, "holos-project-viewer", func(sg *secretsv1alpha1.ScheduledGrant) {
				sg.Spec.RoleRef.Name = "holos-org-owner"
			}},
			"a project role in an organization": {f.orgNamespace, "holos-org-viewer", func(sg *secretsv1alpha1.ScheduledGrant) {
				sg.Spec.RoleRef.Name = "holos-project-owner"
			}},
			"a per-secret Role in an organization": {f.orgNamespace, "holos-org-viewer", func(sg *secretsv1alpha1.ScheduledGrant) {
				sg.Spec.RoleRef = rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: bindings.SecretRoleName("db", bindings.SecretViewer)}
			}},
			"a role that is not a holos role": {f.projectNamespace, "holos-project-viewer", func(sg *secretsv1alpha1.ScheduledGrant) {
				sg.Spec.RoleRef.Name = "cluster-admin"
			}},
			"a Role that is not a per-secret Role": {f.projectNamespace, "holos-project-viewer", func(sg *secretsv1alpha1.ScheduledGrant) {
				sg.Spec.RoleRef = rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "example"}
			}},
			"a ServiceAccount subject": {f.projectNamespace, "holos-project-viewer", func(sg *secretsv1alpha1.ScheduledGrant) {
				sg.Spec.Subject = rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: "default", Name: "robot"}
			}},
			"a subject without the subject prefix": {f.projectNamespace, "holos-project-viewer", func(sg *secretsv1alpha1.ScheduledGrant) {
				sg.Spec.Subject = rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "system:masters"}
			}},
			"a subject of another API group": {f.projectNamespace, "holos-project-viewer", func(sg *secretsv1alpha1.ScheduledGrant) {
				sg.Spec.Subject.APIGroup = "example.com"
			}},
		} {
			t.Run(name, func(t *testing.T) {
				sg := schedule(t, tc.namespace, "ClusterRole", tc.role, now, nil)
				// The admission policy refuses these from a person: hand the
				// reconciler a changed copy, as if it had admitted one.
				changed := sg.DeepCopy()
				tc.change(changed)
				r := &ScheduledGrantReconciler{Config: testConfig, Client: staleGrant{mgr.GetClient(), changed}, APIReader: mgr.GetAPIReader(), Recorder: recorder(), Clock: clk}
				clk.SetTime(now)
				result, err := r.Reconcile(ctx, request(sg))
				if err != nil {
					t.Fatalf("reconcile: %v", err)
				}
				if result.RequeueAfter != 0 {
					t.Errorf("want no requeue, got %v", result.RequeueAfter)
				}
				must(t, admin.Get(ctx, client.ObjectKeyFromObject(sg), sg))
				requireCondition(t, sg, metav1.ConditionFalse, ReasonInvalid)
				requireNoBinding(t, sg)
			})
		}
	})

	t.Run("refuses a ServiceAccount subject the controller scheduled", func(t *testing.T) {
		f := newFixture(t)
		// The controller is exempt from the subject check of the admission
		// policy, and so is its own requester.
		groups, err := json.Marshal(userGroups(DefaultControllerUser))
		must(t, err)
		sg := &secretsv1alpha1.ScheduledGrant{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: f.projectNamespace,
				Name:      uniqueName("grant-"),
				Annotations: map[string]string{
					domain + "/creator":        DefaultControllerUser,
					domain + "/creator-groups": string(groups),
				},
			},
			Spec: secretsv1alpha1.ScheduledGrantSpec{
				Subject:   rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: "default", Name: "robot"},
				RoleRef:   rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "holos-project-viewer"},
				NotBefore: metav1.NewTime(now),
			},
		}
		must(t, as(t, DefaultControllerUser).Create(ctx, sg))
		synced(t, sg)

		reconcile(t, sg, now)
		requireCondition(t, sg, metav1.ConditionFalse, ReasonInvalid)
		requireNoBinding(t, sg)
	})

	t.Run("reports a deleted RoleBinding revoked and does not write it again", func(t *testing.T) {
		f := newFixture(t)
		sg := schedule(t, f.projectNamespace, "ClusterRole", "holos-project-viewer", now, nil)
		reconcile(t, sg, now)
		requireCondition(t, sg, metav1.ConditionTrue, ReasonGranted)
		rb, err := binding(sg)
		must(t, err)
		must(t, as(t, alice).Delete(ctx, rb))
		gone(t, rb)

		for range 2 {
			reconcile(t, sg, now.Add(time.Minute))
			requireCondition(t, sg, metav1.ConditionFalse, ReasonRevoked)
			requireNoBinding(t, sg)
		}
		if sg.Status.RoleBinding != nil {
			t.Errorf("want no RoleBinding in the status, got %+v", sg.Status.RoleBinding)
		}
	})

	t.Run("does not write the RoleBinding of a cancelled grant", func(t *testing.T) {
		for name, cancel := range map[string]func(t *testing.T, sg *secretsv1alpha1.ScheduledGrant){
			"deleted": func(t *testing.T, sg *secretsv1alpha1.ScheduledGrant) {
				must(t, as(t, alice).Delete(ctx, sg.DeepCopy()))
			},
			"deleted and created again": func(t *testing.T, sg *secretsv1alpha1.ScheduledGrant) {
				must(t, as(t, alice).Delete(ctx, sg.DeepCopy()))
				again := &secretsv1alpha1.ScheduledGrant{
					ObjectMeta: metav1.ObjectMeta{Namespace: sg.Namespace, Name: sg.Name, Annotations: sg.Annotations},
					Spec:       *sg.Spec.DeepCopy(),
				}
				must(t, as(t, alice).Create(ctx, again))
			},
			"being deleted": func(t *testing.T, sg *secretsv1alpha1.ScheduledGrant) {
				held := sg.DeepCopy()
				held.Finalizers = []string{"example.com/hold"}
				must(t, admin.Update(ctx, held))
				must(t, as(t, alice).Delete(ctx, held))
				t.Cleanup(func() {
					must(t, admin.Get(ctx, client.ObjectKeyFromObject(held), held))
					held.Finalizers = nil
					must(t, admin.Update(ctx, held))
				})
			},
		} {
			t.Run(name, func(t *testing.T) {
				f := newFixture(t)
				sg := schedule(t, f.projectNamespace, "ClusterRole", "holos-project-viewer", now, nil)
				stale := sg.DeepCopy()
				cancel(t, sg)

				// The cache has not seen the change yet.
				r := &ScheduledGrantReconciler{Config: testConfig, Client: staleGrant{mgr.GetClient(), stale}, APIReader: mgr.GetAPIReader(), Recorder: recorder(), Clock: clk}
				clk.SetTime(now)
				if _, err := r.Reconcile(ctx, request(sg)); err != nil {
					t.Fatalf("reconcile: %v", err)
				}
				requireNoBinding(t, sg)
			})
		}
	})

	// grantedThen grants a ScheduledGrant that expires in an hour, then
	// calls leave, which leaves the kubernetes mode, and reconciles it at
	// expires.
	grantedThen := func(t *testing.T, leave func(t *testing.T)) {
		t.Helper()
		f := newFixture(t)
		expires := now.Add(time.Hour)
		sg := schedule(t, f.projectNamespace, "ClusterRole", "holos-project-viewer", now, &expires)
		reconcile(t, sg, now)
		requireCondition(t, sg, metav1.ConditionTrue, ReasonGranted)

		leave(t)
		if result := reconcile(t, sg, now.Add(30*time.Minute)); result.RequeueAfter != 30*time.Minute {
			t.Errorf("want requeue at expires, after 30m, got %v", result.RequeueAfter)
		}
		if _, err := binding(sg); err != nil {
			t.Fatalf("want the RoleBinding kept before expires, got %v", err)
		}
		reconcile(t, sg, expires)
		requireCondition(t, sg, metav1.ConditionFalse, ReasonExpired)
		requireNoBinding(t, sg)
	}

	t.Run("deletes its RoleBinding at expires in the annotations mode", func(t *testing.T) {
		grantedThen(t, func(t *testing.T) { setMode(t, ModeAnnotations) })
	})

	t.Run("deletes its RoleBinding at expires without the policy param", func(t *testing.T) {
		grantedThen(t, withoutParam)
	})

	t.Run("does nothing in the annotations mode", func(t *testing.T) {
		setMode(t, ModeAnnotations)
		f := newFixture(t)
		sg := schedule(t, f.projectNamespace, "ClusterRole", "holos-project-viewer", now, nil)
		reconcile(t, sg, now)
		requireNoBinding(t, sg)
		if len(sg.Status.Conditions) != 0 {
			t.Errorf("want no status, got %+v", sg.Status)
		}
	})
}

// staleGrant is a client whose Get of one ScheduledGrant returns it as it
// was, as a cache that has not seen a change of it does.
type staleGrant struct {
	client.Client
	grant *secretsv1alpha1.ScheduledGrant
}

func (c staleGrant) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if sg, ok := obj.(*secretsv1alpha1.ScheduledGrant); ok && key == client.ObjectKeyFromObject(c.grant) {
		c.grant.DeepCopyInto(sg)
		return nil
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

// wants is a Migration that answers every ScheduledGrant of the migration
// source alike, and counts the questions.
type wants struct {
	want  bool
	asked int
}

func (w *wants) Wants(context.Context, *secretsv1alpha1.ScheduledGrant) (bool, error) {
	w.asked++
	return w.want, nil
}

func TestScheduledGrantMigration(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	clk := clocktesting.NewFakePassiveClock(now)

	// schedule creates, as user, a ScheduledGrant of holos-project-viewer to
	// carol that starts at notBefore, with the source annotation, and waits
	// for the cache.
	schedule := func(t *testing.T, namespace, user, source string, notBefore time.Time) *secretsv1alpha1.ScheduledGrant {
		t.Helper()
		sg := &secretsv1alpha1.ScheduledGrant{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: namespace,
				Name:      uniqueName("migration-"),
				Annotations: map[string]string{
					domain + "/creator":        user,
					domain + "/creator-groups": creatorGroups(t, user),
				},
			},
			Spec: secretsv1alpha1.ScheduledGrantSpec{
				Subject:   rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: carol},
				RoleRef:   rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "holos-project-viewer"},
				NotBefore: metav1.NewTime(notBefore),
			},
		}
		if source != "" {
			sg.Annotations[domain+"/source"] = source
		}
		must(t, as(t, user).Create(ctx, sg))
		synced(t, sg)
		return sg
	}

	reconcile := func(t *testing.T, r *ScheduledGrantReconciler, sg *secretsv1alpha1.ScheduledGrant, at time.Time) {
		t.Helper()
		clk.SetTime(at)
		if _, err := r.Reconcile(ctx, request(sg)); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		must(t, admin.Get(ctx, client.ObjectKeyFromObject(sg), sg))
		synced(t, sg)
	}

	requireReason := func(t *testing.T, sg *secretsv1alpha1.ScheduledGrant, reason string) {
		t.Helper()
		if c := meta.FindStatusCondition(sg.Status.Conditions, ConditionGranted); c == nil || c.Reason != reason {
			t.Fatalf("want reason %s, got %+v", reason, sg.Status.Conditions)
		}
	}

	binding := func(sg *secretsv1alpha1.ScheduledGrant) (*rbacv1.RoleBinding, error) {
		rb := &rbacv1.RoleBinding{}
		err := admin.Get(ctx, client.ObjectKey{Namespace: sg.Namespace, Name: ScheduledGrantBindingName(sg.Name)}, rb)
		return rb, err
	}

	newReconciler := func(m Migration) *ScheduledGrantReconciler {
		return &ScheduledGrantReconciler{Config: testConfig, Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(),
			Recorder: recorder(), Clock: clk, Migration: m}
	}

	t.Run("writes the binding of a grant the annotations still ask for", func(t *testing.T) {
		f := newFixture(t)
		m := &wants{want: true}
		r := newReconciler(m)
		sg := schedule(t, f.projectNamespace, DefaultControllerUser, SourceMigration, now.Add(time.Hour))

		reconcile(t, r, sg, now)
		requireReason(t, sg, ReasonPending)
		if sg.Status.Requester == nil || sg.Status.Requester.Username != DefaultControllerUser {
			t.Errorf("want the controller recorded as the requester, got %+v", sg.Status.Requester)
		}

		// The controller holds no get on Secrets: a SubjectAccessReview of
		// it would deny the grant.
		reconcile(t, r, sg, now.Add(time.Hour))
		requireReason(t, sg, ReasonGranted)
		if m.asked == 0 {
			t.Error("want the migration asked whether the annotations still ask for the grant")
		}
		rb, err := binding(sg)
		must(t, err)
		for k, want := range map[string]string{
			domain + "/granted-by": DefaultControllerUser,
			domain + "/source":     SourceMigration,
		} {
			if got := rb.Annotations[k]; got != want {
				t.Errorf("%s: got %q, want %q", k, got, want)
			}
		}
		if got := rb.Labels["app.kubernetes.io/managed-by"]; got != domain {
			t.Errorf("want the managed-by label %s, got %q", domain, got)
		}

		// Reconciled again, it keeps the binding it wrote.
		reconcile(t, r, sg, now.Add(2*time.Hour))
		requireReason(t, sg, ReasonGranted)
	})

	t.Run("denies a grant the annotations no longer ask for", func(t *testing.T) {
		f := newFixture(t)
		r := newReconciler(&wants{want: false})
		sg := schedule(t, f.projectNamespace, DefaultControllerUser, SourceMigration, now)

		reconcile(t, r, sg, now)
		requireReason(t, sg, ReasonDenied)
		if _, err := binding(sg); !apierrors.IsNotFound(err) {
			t.Fatalf("want no RoleBinding, got %v", err)
		}
	})

	t.Run("refuses a grant of the migration source without the migration", func(t *testing.T) {
		f := newFixture(t)
		r := newReconciler(nil)
		sg := schedule(t, f.projectNamespace, DefaultControllerUser, SourceMigration, now)

		reconcile(t, r, sg, now)
		requireReason(t, sg, ReasonInvalidRequester)
		if _, err := binding(sg); !apierrors.IsNotFound(err) {
			t.Fatalf("want no RoleBinding, got %v", err)
		}
	})

	t.Run("refuses the controller as the requester of any other grant", func(t *testing.T) {
		f := newFixture(t)
		r := newReconciler(&wants{want: true})
		sg := schedule(t, f.projectNamespace, DefaultControllerUser, "", now)

		reconcile(t, r, sg, now)
		requireReason(t, sg, ReasonInvalidRequester)
	})

	t.Run("checks a person's grant of the migration source as any other", func(t *testing.T) {
		f := newFixture(t)
		m := &wants{want: true}
		r := newReconciler(m)
		sg := schedule(t, f.projectNamespace, alice, SourceMigration, now)
		must(t, admin.Delete(ctx, f.projectOwner))

		reconcile(t, r, sg, now)
		requireReason(t, sg, ReasonDenied)
		if m.asked != 0 {
			t.Errorf("want the migration not asked about a person's grant, asked %d times", m.asked)
		}
	})
}
