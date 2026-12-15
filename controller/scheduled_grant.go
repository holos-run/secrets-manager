package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/clock"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	secretsv1alpha1 "github.com/holos-run/secrets-manager/api/secrets/v1alpha1"
	"github.com/holos-run/secrets-manager/console/bindings"
	"github.com/holos-run/secrets-manager/console/resolver"
)

// ConditionGranted is the condition of a ScheduledGrant that is True while
// the RoleBinding it materialized is in force.
const ConditionGranted = "Granted"

// The reasons of the Granted condition.
const (
	// ReasonPending: notBefore is in the future.
	ReasonPending = "Pending"
	// ReasonGranted: the RoleBinding is written.
	ReasonGranted = "Granted"
	// ReasonExpired: expires is past, and the RoleBinding deleted.
	ReasonExpired = "Expired"
	// ReasonDenied: at notBefore the requester no longer held every
	// permission of the role. It is final; create another ScheduledGrant.
	ReasonDenied = "Denied"
	// ReasonInvalidRequester: the creator annotations do not name a
	// requester who is a person. It is final.
	ReasonInvalidRequester = "InvalidRequester"
	// ReasonRoleNotFound: the role does not exist. The controller tries
	// again until expires.
	ReasonRoleNotFound = "RoleNotFound"
	// ReasonConflict: a RoleBinding of the name the controller writes is
	// there and is not this ScheduledGrant's. It is final.
	ReasonConflict = "Conflict"
	// ReasonInvalid: the roleRef or subject is not one the controller
	// writes: a holos role of the Namespace's type, to a User or Group of a
	// person. The admission policy refuses such a ScheduledGrant from a
	// person; the controller checks again before it writes. It is final.
	ReasonInvalid = "Invalid"
	// ReasonRevoked: the RoleBinding the controller wrote was deleted before
	// expires. It is final: the controller writes a RoleBinding at most
	// once, so deleting it revokes the grant.
	ReasonRevoked = "Revoked"
)

// roleNotFoundRetry is how long the reconciler waits to look for a missing
// role again.
const roleNotFoundRetry = time.Minute

// ScheduledGrantReconciler writes the RoleBinding of a ScheduledGrant at
// notBefore and deletes it at expires.
//
// At notBefore it checks again that the requester, the user and groups of
// the ScheduledGrant's creator and creator-groups annotations, which the
// admission policy checked against the request that created it, still holds
// every permission of the role: one SubjectAccessReview for each verb,
// resource and name of each rule of the role, in the ScheduledGrant's
// namespace. That is the API server's escalation check for a RoleBinding a
// person writes, made for the requester at the time the grant starts. If any
// is denied the ScheduledGrant is Denied, and no RoleBinding is written.
//
// The RoleBinding carries the requester in its granted-by annotation, the
// ScheduledGrant's UID in its source annotation, and expires in its expires
// annotation, so the ExpiryReconciler deletes it at expires even if the
// ScheduledGrant is deleted first. The reconciler writes the RoleBinding at
// most once, and the status is the record of that: an owner who deletes the
// RoleBinding has revoked the grant, and the Granted condition becomes False
// with the final reason Revoked.
//
// A ScheduledGrant the controller itself created, when it converted an
// annotation grant that starts at nbf in the shadow mode, has no person to
// record as the requester. It is one whose creator annotation names the
// controller, which the admission policy lets no one else write, and whose
// source annotation is migration. For it the reconciler asks the Migration,
// instead of the authorizer, whether the annotation grant it was converted
// from still asks for it, and writes the RoleBinding with the migration
// source, so the conversion prunes it with the grant. Without a Migration
// such a ScheduledGrant is refused as an InvalidRequester.
//
// It writes RoleBindings only in the shadow and kubernetes modes. It deletes
// the RoleBinding of a grant at expires in every mode, also when the policy
// param is missing, as that only takes access away.
type ScheduledGrantReconciler struct {
	Config
	Client client.Client
	// APIReader reads holos ClusterRoles, which the controller gets by name
	// and does not cache, RoleBindings just written, and the ScheduledGrant
	// just before its RoleBinding is written.
	APIReader client.Reader
	Recorder  events.EventRecorder
	Clock     clock.PassiveClock
	// Migration answers for the ScheduledGrants of the migration source.
	Migration Migration
}

// Migration is the conversion of annotation grants into RBAC, package
// migrate, as the ScheduledGrantReconciler needs it.
type Migration interface {
	// Wants reports whether the annotation grants still ask for a
	// ScheduledGrant of the migration source, as it is.
	Wants(ctx context.Context, sg *secretsv1alpha1.ScheduledGrant) (bool, error)
}

// Reconcile moves the ScheduledGrant named by req on to its next state.
func (r *ScheduledGrantReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	mode, err := r.Mode(ctx, r.Client)
	if err != nil {
		return ctrl.Result{}, err
	}

	var sg secretsv1alpha1.ScheduledGrant
	if err := r.Client.Get(ctx, req.NamespacedName, &sg); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !sg.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}
	// The admission policy admits a person's ScheduledGrant only in an
	// organization or project, and the controller fence refuses the
	// controller's RoleBindings anywhere else.
	namespaceType, err := r.namespaceType(ctx, r.Client, sg.Namespace)
	if err != nil || namespaceType == "" {
		return ctrl.Result{}, err
	}

	status := sg.Status.DeepCopy()
	var result ctrl.Result
	if mode == ModeAnnotations {
		result, err = r.expire(ctx, &sg, status)
	} else {
		result, err = r.reconcile(ctx, &sg, status, namespaceType)
	}
	if errors.Is(err, errGrantGone) {
		return ctrl.Result{}, nil
	}
	if err != nil {
		return ctrl.Result{}, err
	}
	if !equality.Semantic.DeepEqual(&sg.Status, status) {
		status.ObservedGeneration = sg.Generation
		sg.Status = *status
		if err := r.Client.Status().Update(ctx, &sg); err != nil {
			return ctrl.Result{}, err
		}
	}
	return result, nil
}

// expire deletes, at expires, the RoleBinding the status records, and
// requeues for expires until then. It is all the reconciler does in the
// annotations mode, or with no policy param: deleting a grant at its expiry
// only takes access away, and the reconciler writes no RoleBinding there.
func (r *ScheduledGrantReconciler) expire(ctx context.Context, sg *secretsv1alpha1.ScheduledGrant, status *secretsv1alpha1.ScheduledGrantStatus) (ctrl.Result, error) {
	if sg.Spec.Expires == nil || status.RoleBinding == nil {
		return ctrl.Result{}, nil
	}
	now := r.Clock.Now()
	if now.Before(sg.Spec.Expires.Time) {
		return ctrl.Result{RequeueAfter: sg.Spec.Expires.Sub(now)}, nil
	}
	if err := r.deleteBinding(ctx, sg, status); err != nil {
		return ctrl.Result{}, err
	}
	status.RoleBinding = nil
	r.setCondition(status, sg, now, metav1.ConditionFalse, ReasonExpired, "the grant has expired")
	return ctrl.Result{}, nil
}

func (r *ScheduledGrantReconciler) reconcile(ctx context.Context, sg *secretsv1alpha1.ScheduledGrant, status *secretsv1alpha1.ScheduledGrantStatus, namespaceType string) (ctrl.Result, error) {
	now := r.Clock.Now()
	if c := meta.FindStatusCondition(status.Conditions, ConditionGranted); c != nil {
		switch c.Reason {
		case ReasonDenied, ReasonInvalidRequester, ReasonInvalid, ReasonConflict, ReasonExpired, ReasonRevoked:
			return ctrl.Result{}, nil
		}
	}

	if err := r.validate(sg, namespaceType); err != nil {
		r.setCondition(status, sg, now, metav1.ConditionFalse, ReasonInvalid, err.Error())
		r.Recorder.Eventf(sg, nil, corev1.EventTypeWarning, ReasonInvalid, "Grant", "%v", err)
		return ctrl.Result{}, nil
	}

	requester, err := r.requester(sg)
	if err != nil {
		r.setCondition(status, sg, now, metav1.ConditionFalse, ReasonInvalidRequester, err.Error())
		r.Recorder.Eventf(sg, nil, corev1.EventTypeWarning, ReasonInvalidRequester, "Grant", "%v", err)
		return ctrl.Result{}, nil
	}
	status.Requester = requester

	switch {
	case sg.Spec.Expires != nil && !now.Before(sg.Spec.Expires.Time):
		if err := r.deleteBinding(ctx, sg, status); err != nil {
			return ctrl.Result{}, err
		}
		status.RoleBinding = nil
		r.setCondition(status, sg, now, metav1.ConditionFalse, ReasonExpired, "the grant has expired")
		return ctrl.Result{}, nil

	case now.Before(sg.Spec.NotBefore.Time):
		r.setCondition(status, sg, now, metav1.ConditionFalse, ReasonPending, "the grant starts at notBefore")
		return ctrl.Result{RequeueAfter: sg.Spec.NotBefore.Sub(now)}, nil

	case status.RoleBinding == nil:
		rb, reason, message, err := r.grant(ctx, sg, requester)
		if err != nil {
			return ctrl.Result{}, err
		}
		if rb == nil {
			r.setCondition(status, sg, now, metav1.ConditionFalse, reason, message)
			r.Recorder.Eventf(sg, nil, corev1.EventTypeWarning, reason, "Grant", "%s", message)
			if reason == ReasonRoleNotFound {
				return ctrl.Result{RequeueAfter: roleNotFoundRetry}, nil
			}
			return ctrl.Result{}, nil
		}
		status.RoleBinding = &secretsv1alpha1.RoleBindingReference{Name: rb.Name, UID: rb.UID}
		r.Recorder.Eventf(sg, rb, corev1.EventTypeNormal, ReasonGranted, "Grant",
			"wrote RoleBinding %s of %s %s to %s %s", rb.Name, sg.Spec.RoleRef.Kind, sg.Spec.RoleRef.Name,
			sg.Spec.Subject.Kind, sg.Spec.Subject.Name)

	default:
		gone, err := r.bindingGone(ctx, sg.Namespace, status.RoleBinding)
		if err != nil {
			return ctrl.Result{}, err
		}
		if gone {
			message := fmt.Sprintf("RoleBinding %s was deleted, which revokes the grant", status.RoleBinding.Name)
			status.RoleBinding = nil
			r.setCondition(status, sg, now, metav1.ConditionFalse, ReasonRevoked, message)
			r.Recorder.Eventf(sg, nil, corev1.EventTypeNormal, ReasonRevoked, "Grant", "%s", message)
			return ctrl.Result{}, nil
		}
	}

	r.setCondition(status, sg, now, metav1.ConditionTrue, ReasonGranted,
		fmt.Sprintf("RoleBinding %s is in force", status.RoleBinding.Name))
	if sg.Spec.Expires != nil {
		return ctrl.Result{RequeueAfter: sg.Spec.Expires.Sub(now)}, nil
	}
	return ctrl.Result{}, nil
}

// validate checks that the controller writes the role and subject of a
// ScheduledGrant in a Namespace of the type: a holos ClusterRole of an
// organization in an organization, and of a project or a per-secret Role in
// a project, to a User or Group of a person. The admission policy refuses
// any other from a person, and the controller fence any other role; this
// check keeps the controller from writing one if either is changed or
// bypassed.
func (r *ScheduledGrantReconciler) validate(sg *secretsv1alpha1.ScheduledGrant, namespaceType string) error {
	ref := sg.Spec.RoleRef
	if !isHolosRole(ref) {
		return fmt.Errorf("%s %s is not a holos role", ref.Kind, ref.Name)
	}
	var fits bool
	switch namespaceType {
	case resolver.ResourceTypeOrganization:
		fits = ref.Kind == "ClusterRole" && strings.HasPrefix(ref.Name, "holos-org-")
	case resolver.ResourceTypeProject:
		fits = ref.Kind == "Role" || strings.HasPrefix(ref.Name, "holos-project-")
	}
	if !fits {
		return fmt.Errorf("%s %s is not a role of an %s", ref.Kind, ref.Name, namespaceType)
	}

	sub := sg.Spec.Subject
	if (sub.Kind != rbacv1.UserKind && sub.Kind != rbacv1.GroupKind) || sub.APIGroup != rbacv1.GroupName ||
		sub.Namespace != "" || !r.IsPerson(sub.Name) {
		return fmt.Errorf("the subject %s %s is not a User or Group of %s whose name starts with %s",
			sub.Kind, sub.Name, rbacv1.GroupName, r.SubjectPrefix)
	}
	return nil
}

// requester returns the user and groups of the creator annotations. The
// requester must be a person: a user whose name starts with the subject
// prefix and not with system:. A grant only a person may ask for is one the
// controller writes for no one else. The one exception is a grant of the
// migration source, whose requester is the controller.
func (r *ScheduledGrantReconciler) requester(sg *secretsv1alpha1.ScheduledGrant) (*authenticationv1.UserInfo, error) {
	user := sg.Annotations[r.CreatorAnnotation()]
	if user == "" {
		return nil, fmt.Errorf("the %s annotation is missing", r.CreatorAnnotation())
	}
	switch {
	case r.IsMigrationGrant(sg) && r.Migration == nil:
		return nil, fmt.Errorf("the requester %s asked for a grant of the %s source, and the migration is not running",
			user, SourceMigration)
	case r.IsMigrationGrant(sg):
	case !r.IsPerson(user):
		return nil, fmt.Errorf("the requester %s is not a person, whose name starts with %s and not with system",
			user, r.SubjectPrefix)
	}
	var groups []string
	if err := json.Unmarshal([]byte(sg.Annotations[r.CreatorGroupsAnnotation()]), &groups); err != nil {
		return nil, fmt.Errorf("the %s annotation is not a JSON list of groups: %w", r.CreatorGroupsAnnotation(), err)
	}
	return &authenticationv1.UserInfo{Username: user, Groups: groups}, nil
}

// grant checks the requester still holds the role and writes the RoleBinding.
// It returns the RoleBinding, or nil with the reason and message it was not
// written. Just before it checks and writes, it reads the ScheduledGrant from
// the API server, and returns errGrantGone if it has been cancelled.
func (r *ScheduledGrantReconciler) grant(ctx context.Context, sg *secretsv1alpha1.ScheduledGrant, requester *authenticationv1.UserInfo) (*rbacv1.RoleBinding, string, string, error) {
	name := ScheduledGrantBindingName(sg.Name)

	migration := r.IsMigrationGrant(sg)
	source := string(sg.UID)
	if migration {
		source = SourceMigration
	}

	// A RoleBinding written before the status update that records it failed.
	var rb rbacv1.RoleBinding
	err := r.APIReader.Get(ctx, client.ObjectKey{Namespace: sg.Namespace, Name: name}, &rb)
	switch {
	case err == nil && rb.Annotations[r.SourceAnnotation()] == source && rb.RoleRef == sg.Spec.RoleRef &&
		len(rb.Subjects) == 1 && rb.Subjects[0] == sg.Spec.Subject:
		return &rb, "", "", nil
	case err == nil:
		return nil, ReasonConflict, fmt.Sprintf("RoleBinding %s is there and is not this grant's", name), nil
	case !apierrors.IsNotFound(err):
		return nil, "", "", err
	}

	rules, secret, err := r.roleRules(ctx, sg)
	if apierrors.IsNotFound(err) {
		return nil, ReasonRoleNotFound, fmt.Sprintf("%s %s not found", sg.Spec.RoleRef.Kind, sg.Spec.RoleRef.Name), nil
	}
	if err != nil {
		return nil, "", "", err
	}
	if err := r.live(ctx, sg); err != nil {
		return nil, "", "", err
	}
	if migration {
		wanted, err := r.Migration.Wants(ctx, sg)
		if err != nil || !wanted {
			return nil, ReasonDenied, "the annotation grant it was converted from no longer asks for it", err
		}
	} else if denied, err := r.check(ctx, sg.Namespace, requester, rules); err != nil || denied != "" {
		return nil, ReasonDenied, denied, err
	}

	rb = rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: sg.Namespace,
			Name:      name,
			Annotations: map[string]string{
				r.GrantedByAnnotation(): requester.Username,
				r.SourceAnnotation():    source,
			},
		},
		RoleRef:  sg.Spec.RoleRef,
		Subjects: []rbacv1.Subject{sg.Spec.Subject},
	}
	if migration {
		rb.Labels = map[string]string{r.Resolver.ManagedByLabel(): r.Resolver.ManagedByValue()}
	}
	if sg.Spec.Expires != nil {
		rb.Annotations[r.ExpiresAnnotation()] = sg.Spec.Expires.UTC().Format(time.RFC3339)
	}
	if secret != nil {
		rb.OwnerReferences = []metav1.OwnerReference{bindings.SecretOwnerReference(secret.Name, secret.UID, false)}
	}
	if err := r.Client.Create(ctx, &rb); err != nil {
		return nil, "", "", fmt.Errorf("writing RoleBinding %s/%s: %w", sg.Namespace, name, err)
	}
	log.FromContext(ctx).Info("wrote the RoleBinding of a ScheduledGrant", "namespace", sg.Namespace,
		"scheduledgrant", sg.Name, "rolebinding", rb.Name, "requester", requester.Username)
	return &rb, "", "", nil
}

// errGrantGone is the error of a ScheduledGrant deleted, being deleted, or
// deleted and created again since the cache read.
var errGrantGone = errors.New("the ScheduledGrant is gone")

// live reads the ScheduledGrant from the API server, and returns errGrantGone
// if it is no longer the one read from the cache, or is being deleted: a
// person who deletes a ScheduledGrant has cancelled it, and the cache may
// not have seen that yet.
func (r *ScheduledGrantReconciler) live(ctx context.Context, sg *secretsv1alpha1.ScheduledGrant) error {
	var live secretsv1alpha1.ScheduledGrant
	if err := r.APIReader.Get(ctx, client.ObjectKeyFromObject(sg), &live); err != nil {
		if apierrors.IsNotFound(err) {
			return errGrantGone
		}
		return err
	}
	if live.UID != sg.UID || !live.DeletionTimestamp.IsZero() {
		return errGrantGone
	}
	return nil
}

// roleRules returns the rules of the ScheduledGrant's role and, for a
// per-secret Role, the metadata of its Secret if it exists.
func (r *ScheduledGrantReconciler) roleRules(ctx context.Context, sg *secretsv1alpha1.ScheduledGrant) ([]rbacv1.PolicyRule, *metav1.PartialObjectMetadata, error) {
	ref := sg.Spec.RoleRef
	if ref.Kind == "ClusterRole" {
		var role rbacv1.ClusterRole
		if err := r.APIReader.Get(ctx, client.ObjectKey{Name: ref.Name}, &role); err != nil {
			return nil, nil, err
		}
		return role.Rules, nil, nil
	}

	var role rbacv1.Role
	if err := r.Client.Get(ctx, client.ObjectKey{Namespace: sg.Namespace, Name: ref.Name}, &role); err != nil {
		return nil, nil, err
	}
	name := role.Annotations[r.SecretAnnotation()]
	if name == "" {
		return role.Rules, nil, nil
	}
	secret := SecretMetadata()
	if err := r.Client.Get(ctx, client.ObjectKey{Namespace: sg.Namespace, Name: name}, secret); err != nil {
		if apierrors.IsNotFound(err) {
			return role.Rules, nil, nil
		}
		return nil, nil, err
	}
	return role.Rules, secret, nil
}

// check asks the authorizer, with a SubjectAccessReview for each permission
// the rules grant, whether the requester holds it in the namespace. It
// returns why the first permission denied was denied, or "" if every one is
// allowed.
func (r *ScheduledGrantReconciler) check(ctx context.Context, namespace string, requester *authenticationv1.UserInfo, rules []rbacv1.PolicyRule) (string, error) {
	for _, rule := range rules {
		if len(rule.NonResourceURLs) > 0 {
			return "the role grants non-resource URLs, which a ScheduledGrant cannot grant", nil
		}
		names := rule.ResourceNames
		if len(names) == 0 {
			names = []string{""}
		}
		for _, group := range rule.APIGroups {
			for _, res := range rule.Resources {
				resource, subresource, _ := strings.Cut(res, "/")
				for _, verb := range rule.Verbs {
					for _, name := range names {
						attrs := &authorizationv1.ResourceAttributes{
							Namespace:   namespace,
							Verb:        verb,
							Group:       group,
							Resource:    resource,
							Subresource: subresource,
							Name:        name,
						}
						sar := &authorizationv1.SubjectAccessReview{
							Spec: authorizationv1.SubjectAccessReviewSpec{
								User:               requester.Username,
								Groups:             requester.Groups,
								ResourceAttributes: attrs,
							},
						}
						if err := r.Client.Create(ctx, sar); err != nil {
							return "", fmt.Errorf("reviewing %s %s for %s: %w", verb, res, requester.Username, err)
						}
						if !sar.Status.Allowed {
							return fmt.Sprintf("%s no longer holds %s %s%s in %s", requester.Username, verb,
								qualified(group, res), named(name), namespace), nil
						}
					}
				}
			}
		}
	}
	return "", nil
}

// bindingGone reports whether the RoleBinding the status records is gone:
// deleted, being deleted, or replaced by another of the same name. It reads
// the cache, and the API server if the cache does not hold the RoleBinding,
// which it may not yet just after the controller wrote it.
func (r *ScheduledGrantReconciler) bindingGone(ctx context.Context, namespace string, ref *secretsv1alpha1.RoleBindingReference) (bool, error) {
	key := client.ObjectKey{Namespace: namespace, Name: ref.Name}
	var rb rbacv1.RoleBinding
	err := r.Client.Get(ctx, key, &rb)
	if apierrors.IsNotFound(err) {
		err = r.APIReader.Get(ctx, key, &rb)
	}
	if apierrors.IsNotFound(err) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return (ref.UID != "" && rb.UID != ref.UID) || !rb.DeletionTimestamp.IsZero(), nil
}

// deleteBinding deletes the RoleBinding the status records, if it is still
// the one the controller wrote.
func (r *ScheduledGrantReconciler) deleteBinding(ctx context.Context, sg *secretsv1alpha1.ScheduledGrant, status *secretsv1alpha1.ScheduledGrantStatus) error {
	if status.RoleBinding == nil {
		return nil
	}
	rb := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: sg.Namespace, Name: status.RoleBinding.Name}}
	var opts []client.DeleteOption
	if status.RoleBinding.UID != "" {
		opts = append(opts, client.Preconditions{UID: &status.RoleBinding.UID})
	}
	err := r.Client.Delete(ctx, rb, opts...)
	if apierrors.IsNotFound(err) || apierrors.IsConflict(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("deleting the expired RoleBinding %s/%s: %w", rb.Namespace, rb.Name, err)
	}
	log.FromContext(ctx).Info("deleted the RoleBinding of an expired ScheduledGrant", "namespace", sg.Namespace,
		"scheduledgrant", sg.Name, "rolebinding", rb.Name)
	return nil
}

func (r *ScheduledGrantReconciler) setCondition(status *secretsv1alpha1.ScheduledGrantStatus, sg *secretsv1alpha1.ScheduledGrant, now time.Time, s metav1.ConditionStatus, reason, message string) {
	meta.SetStatusCondition(&status.Conditions, metav1.Condition{
		Type:               ConditionGranted,
		Status:             s,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: sg.Generation,
		LastTransitionTime: metav1.NewTime(now),
	})
}

func qualified(group, resource string) string {
	if group == "" {
		return resource
	}
	return resource + "." + group
}

func named(name string) string {
	if name == "" {
		return ""
	}
	return " " + name
}
