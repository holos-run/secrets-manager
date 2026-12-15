package controller

import (
	"context"
	"errors"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/clock"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/holos-run/secrets-manager/console/bindings"
	"github.com/holos-run/secrets-manager/console/projects"
	"github.com/holos-run/secrets-manager/console/resolver"
	"github.com/holos-run/secrets-manager/console/secrets"
)

// DefaultSharingReconciler applies the default sharing of a project to each
// new Secret in it, as RoleBindings of the Secret's per-secret Roles. The
// default sharing is the default-share-users and default-share-roles
// annotations of the project Namespace, which the project's owners write, the
// same the console applies to a new Secret in the annotations mode.
//
// Each RoleBinding names the controller in its granted-by annotation, not
// the Secret's creator, who may be an editor who granted nothing: the
// project's owners chose the default sharing, and their change of the
// default sharing annotations is in the audit log.
//
// A user grant binds the User of the subject prefix and the lowercased
// principal, and a role grant the Group of the subject prefix and the
// lowercased principal, as the authenticator names people and their groups
// (bindings.Subject), and as the console names the subject of a person's
// grant of a new Secret, so a grant of both is one RoleBinding. A viewer grant binds the
// viewer Role, and an editor or owner grant the editor Role: a per-secret
// Role grants at most get, update and patch of the Secret, and deleting or
// sharing a Secret is for the project's owners. A grant that has expired is
// skipped, and one with an expiry is written with the expires annotation. A
// grant that starts in the future is skipped with a warning Event: it has no
// person to record as the requester a ScheduledGrant needs.
//
// The reconciler applies the default sharing once per Secret: it marks the
// Secret's viewer Role, which the Secret owns, with the UID of the Secret it
// was applied to, once every RoleBinding of it is written. A RoleBinding of
// the name to write that is already there and is not the Secret's, of the
// same role and subject, such as one written for an earlier Secret of the
// same name, it deletes and writes again. One of the Secret that binds the
// same role to the same subject with another expiry, which a person wrote
// when they created the Secret, it leaves as it is, with a warning Event: the
// person's grant stands. A RoleBinding an owner deletes later is not written again,
// and a Secret created again under the same name gets the default sharing of
// the project anew.
//
// The default sharing applies only to a Secret created after the project's
// default-sharing-since time, which the DefaultSharingSinceReconciler stamps
// on the project Namespace when the controller first reconciles it in the
// shadow or kubernetes mode. A Secret created before it, or in its second, is
// marked without RoleBindings, so the default sharing never applies to a
// Secret that predates the controller: one created in the annotations mode,
// or an existing Secret a person labels later. A Secret created after it and
// labelled later gets the default sharing, as the console gives a new
// Secret. Until the project is stamped the reconciler waits; the stamp
// requeues the project's Secrets.
//
// In the shadow mode the console still applies the default sharing to the
// share annotations of a new Secret, which the conversion of annotation
// grants carries into RoleBindings. So in the shadow mode the reconciler
// only marks the Role. A Secret marked so never gets the default sharing from the
// reconciler, in the kubernetes mode either: an owner may have revoked a
// default grant in the shadow mode, and nothing tells that from a
// conversion the move to the kubernetes mode stopped. The checklist's
// migrate --dry-run check of the move finds such a Secret.
type DefaultSharingReconciler struct {
	Config
	Client client.Client
	// APIReader reads a RoleBinding of the name to write that is already
	// there, to check it is the one to write.
	APIReader client.Reader
	Recorder  events.EventRecorder
	Clock     clock.PassiveClock
}

// Reconcile applies the default sharing of its project to the Secret named by
// req, once.
func (r *DefaultSharingReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	mode, err := r.Mode(ctx, r.Client)
	if err != nil || mode == ModeAnnotations {
		return ctrl.Result{}, err
	}

	secret, err := r.projectSecret(ctx, r.Client, req)
	if err != nil || secret == nil {
		return ctrl.Result{}, err
	}

	// The viewer Role carries the mark. Until the SecretRoleReconciler has
	// written it for this Secret there is nothing to do; its change requeues
	// the Secret.
	var role rbacv1.Role
	key := client.ObjectKey{Namespace: secret.Namespace, Name: bindings.SecretRoleName(secret.Name, bindings.SecretViewer)}
	if err := r.Client.Get(ctx, key, &role); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if owner := secretOwner(role.OwnerReferences, secret.Name); owner == nil || owner.UID != secret.UID {
		return ctrl.Result{}, nil
	}
	if role.Annotations[r.DefaultSharingAnnotation()] == string(secret.UID) {
		return ctrl.Result{}, nil
	}

	if mode == ModeKubernetes {
		since, ok, err := r.defaultSharingSince(ctx, secret.Namespace)
		if err != nil || !ok {
			return ctrl.Result{}, err
		}
		if secret.CreationTimestamp.After(since) {
			if err := r.apply(ctx, secret); err != nil {
				return ctrl.Result{}, err
			}
		}
	}

	patch := client.MergeFromWithOptions(role.DeepCopy(), client.MergeFromWithOptimisticLock{})
	if role.Annotations == nil {
		role.Annotations = map[string]string{}
	}
	role.Annotations[r.DefaultSharingAnnotation()] = string(secret.UID)
	return ctrl.Result{}, r.Client.Patch(ctx, &role, patch)
}

// defaultSharingSince returns the default-sharing-since time of a project,
// and false if the project is not stamped, or its stamp is not an RFC 3339
// time, which it reports with a warning Event.
func (r *DefaultSharingReconciler) defaultSharingSince(ctx context.Context, namespace string) (time.Time, bool, error) {
	var ns corev1.Namespace
	if err := r.Client.Get(ctx, client.ObjectKey{Name: namespace}, &ns); err != nil {
		return time.Time{}, false, client.IgnoreNotFound(err)
	}
	value, ok := ns.Annotations[r.DefaultSharingSinceAnnotation()]
	if !ok {
		return time.Time{}, false, nil
	}
	since, err := time.Parse(time.RFC3339, value)
	if err != nil {
		r.Recorder.Eventf(&ns, nil, corev1.EventTypeWarning, "InvalidDefaultSharingSince", "DefaultSharing",
			"the %s annotation is not an RFC 3339 time, so no default sharing is applied: %v",
			r.DefaultSharingSinceAnnotation(), err)
		return time.Time{}, false, nil
	}
	return since, true, nil
}

// apply writes a RoleBinding for each default grant of the Secret's project.
func (r *DefaultSharingReconciler) apply(ctx context.Context, secret *metav1.PartialObjectMetadata) error {
	logger := log.FromContext(ctx)

	var ns corev1.Namespace
	if err := r.Client.Get(ctx, client.ObjectKey{Name: secret.Namespace}, &ns); err != nil {
		return err
	}
	users, err := projects.GetDefaultShareUsers(r.Resolver, &ns)
	if err != nil {
		r.Recorder.Eventf(&ns, nil, corev1.EventTypeWarning, "InvalidDefaultSharing", "DefaultSharing",
			"default user sharing not applied to Secret %s: %v", secret.Name, err)
	}
	roles, err := projects.GetDefaultShareRoles(r.Resolver, &ns)
	if err != nil {
		r.Recorder.Eventf(&ns, nil, corev1.EventTypeWarning, "InvalidDefaultSharing", "DefaultSharing",
			"default role sharing not applied to Secret %s: %v", secret.Name, err)
	}

	now := r.Clock.Now()
	for _, set := range []struct {
		kind   string
		grants []secrets.AnnotationGrant
	}{
		{rbacv1.UserKind, secrets.DeduplicateGrants(users)},
		{rbacv1.GroupKind, secrets.DeduplicateGrants(roles)},
	} {
		for _, g := range set.grants {
			tier := bindings.SecretTier(g.Role)
			switch {
			case tier == "":
				r.Recorder.Eventf(&ns, nil, corev1.EventTypeWarning, "InvalidDefaultSharing", "DefaultSharing",
					"default grant of role %q to %s not applied to Secret %s", g.Role, g.Principal, secret.Name)
				continue
			case g.Exp != nil && *g.Exp <= now.Unix():
				continue
			case g.Nbf != nil && *g.Nbf > now.Unix():
				r.Recorder.Eventf(&ns, nil, corev1.EventTypeWarning, "FutureDefaultSharing", "DefaultSharing",
					"default grant to %s starts in the future and is not applied to Secret %s", g.Principal, secret.Name)
				continue
			}

			subject, err := bindings.Subject(r.SubjectPrefix, set.kind, g.Principal)
			if err != nil {
				r.Recorder.Eventf(&ns, nil, corev1.EventTypeWarning, "InvalidDefaultSharing", "DefaultSharing",
					"default grant to %q not applied to Secret %s: %v", g.Principal, secret.Name, err)
				continue
			}
			role := bindings.SecretRoleName(secret.Name, tier)
			rb := &rbacv1.RoleBinding{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: secret.Namespace,
					Name:      bindings.SecretBindingName(role, subject),
					Annotations: map[string]string{
						r.GrantedByAnnotation(): r.ControllerUser,
						r.SourceAnnotation():    SourceDefaultSharing,
					},
					OwnerReferences: []metav1.OwnerReference{bindings.SecretOwnerReference(secret.Name, secret.UID, false)},
				},
				RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: role},
				Subjects: []rbacv1.Subject{subject},
			}
			if g.Exp != nil {
				rb.Annotations[r.ExpiresAnnotation()] = time.Unix(*g.Exp, 0).UTC().Format(time.RFC3339)
			}
			err = createBinding(ctx, r.Client, r.APIReader, rb, r.ExpiresAnnotation(), func(rb *rbacv1.RoleBinding) bool {
				owner := secretOwner(rb.OwnerReferences, secret.Name)
				return owner != nil && owner.UID == secret.UID
			})
			if errors.Is(err, errOtherExpiry) {
				// A person granted the role to the subject with another
				// expiry: their grant stands.
				logger.Info("not applying a default grant: a person's grant of the role to the subject has another expiry",
					"namespace", rb.Namespace, "rolebinding", rb.Name, "role", role, "subject", subject.Name)
				r.Recorder.Eventf(&ns, nil, corev1.EventTypeWarning, "DefaultSharingNotApplied", "DefaultSharing",
					"default grant of %s to %s not applied to Secret %s: RoleBinding %s binds it with another expiry",
					tier, subject.Name, secret.Name, rb.Name)
				continue
			}
			if err != nil {
				return fmt.Errorf("writing default grant of %s to %s %s: %w", role, subject.Kind, subject.Name, err)
			}
			logger.Info("applied default sharing", "namespace", rb.Namespace, "rolebinding", rb.Name,
				"role", role, "subject", subject.Name)
		}
	}
	return nil
}

// DefaultSharingSinceReconciler stamps each project Namespace, once, with the
// default-sharing-since annotation: the time the controller first reconciled
// the project in the shadow or kubernetes mode. The DefaultSharingReconciler
// applies the project's default sharing only to Secrets created after it.
// Only the controller may write the annotation
// (holos-secrets-manager-namespace-create and -update).
type DefaultSharingSinceReconciler struct {
	Config
	Client client.Client
	Clock  clock.PassiveClock
}

// Reconcile stamps the project Namespace named by req, if it is not stamped.
func (r *DefaultSharingSinceReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	mode, err := r.Mode(ctx, r.Client)
	if err != nil || mode == ModeAnnotations {
		return ctrl.Result{}, err
	}

	var ns corev1.Namespace
	if err := r.Client.Get(ctx, req.NamespacedName, &ns); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !ns.DeletionTimestamp.IsZero() || r.ResourceType(&ns) != resolver.ResourceTypeProject {
		return ctrl.Result{}, nil
	}
	if _, ok := ns.Annotations[r.DefaultSharingSinceAnnotation()]; ok {
		return ctrl.Result{}, nil
	}

	// The optimistic lock keeps a stamp written since the cache read.
	patch := client.MergeFromWithOptions(ns.DeepCopy(), client.MergeFromWithOptimisticLock{})
	if ns.Annotations == nil {
		ns.Annotations = map[string]string{}
	}
	since := r.Clock.Now().UTC().Format(time.RFC3339)
	ns.Annotations[r.DefaultSharingSinceAnnotation()] = since
	if err := r.Client.Patch(ctx, &ns, patch); err != nil {
		return ctrl.Result{}, err
	}
	log.FromContext(ctx).Info("stamped the start of default sharing", "namespace", ns.Name, "since", since)
	return ctrl.Result{}, nil
}
