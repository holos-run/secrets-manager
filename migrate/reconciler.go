package migrate

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	utilerrors "k8s.io/apimachinery/pkg/util/errors"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/clock"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	secretsv1alpha1 "github.com/holos-run/secrets-manager/api/secrets/v1alpha1"
	"github.com/holos-run/secrets-manager/controller"
)

// Reconciler converts the annotation grants of each organization and project
// Namespace, and of the Secrets of each project, into RBAC while the
// authorization mode is shadow. It writes the objects Convert returns, and
// deletes the objects of the migration source the annotations no longer ask
// for, so the RBAC follows the annotations both ways. It touches no object
// of another source.
//
// In the annotations mode it only deletes: an install moved back from the
// shadow mode keeps the migration RoleBindings in force for the Kubernetes
// API, and a grant revoked in the console must still lose its binding. It
// writes nothing there. In the kubernetes mode, and when the param is
// missing or its mode is not one of the three, it writes and deletes
// nothing: in the kubernetes mode RoleBindings are the source of truth, and
// a param deleted by accident must not remove every migration binding.
//
// The shadow mode is not a dry run. The annotations still decide what the
// console allows, but the RoleBindings it writes are in force at once for
// anyone who calls the Kubernetes API.
//
// It reads Secrets from the controller's metadata-only cache, and never their
// data.
type Reconciler struct {
	Converter
	Client client.Client
	// APIReader reads the policy param from the API server just before the
	// reconciler writes, so a mode the cache has not seen yet stops it.
	APIReader client.Reader
	Recorder  events.EventRecorder
	Clock     clock.PassiveClock

	mu sync.Mutex
	// groups is the creator-groups annotation of the ScheduledGrants the
	// reconciler creates: the groups of the controller's user, as the
	// admission policy checks them, from a SelfSubjectReview.
	groups string
}

// Setup adds a Reconciler to the manager, and returns it as the
// ScheduledGrantReconciler asks it: it is a controller.NewMigration.
func Setup(mgr manager.Manager, c controller.Config, clk clock.PassiveClock) (controller.Migration, error) {
	r := &Reconciler{
		Converter: Converter{Config: c},
		Client:    mgr.GetClient(),
		APIReader: mgr.GetAPIReader(),
		Recorder:  mgr.GetEventRecorder(controller.Name),
		Clock:     clk,
	}
	return r, r.SetupWithManager(mgr)
}

// SetupWithManager adds the reconciler to the manager. It reconciles
// Namespaces, and a Namespace again when one of its Secrets, or a
// RoleBinding or ScheduledGrant in it of the migration source or of a name
// conversion writes, changes, and every Namespace when the policy param
// changes.
func (r *Reconciler) SetupWithManager(mgr manager.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("migration").
		For(&corev1.Namespace{}).
		Watches(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(namespaceOf), builder.OnlyMetadata).
		Watches(&rbacv1.RoleBinding{}, handler.EnqueueRequestsFromMapFunc(r.namespaceOfMigration)).
		Watches(&secretsv1alpha1.ScheduledGrant{}, handler.EnqueueRequestsFromMapFunc(r.namespaceOfMigration)).
		Watches(&corev1.ConfigMap{}, handler.EnqueueRequestsFromMapFunc(r.everyNamespace)).
		Complete(r)
}

// Reconcile converts the annotation grants of the Namespace named by req,
// and of its Secrets, in the shadow mode, and prunes the objects of the
// grants that are gone in the shadow and annotations modes.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	mode, err := r.declaredMode(ctx, r.Client)
	if err != nil || (mode != controller.ModeShadow && mode != controller.ModeAnnotations) {
		return ctrl.Result{}, err
	}

	var ns corev1.Namespace
	if err := r.Client.Get(ctx, req.NamespacedName, &ns); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !ns.DeletionTimestamp.IsZero() || r.ResourceType(&ns) == "" {
		return ctrl.Result{}, nil
	}

	now := r.Clock.Now()
	want, err := r.convert(ctx, &ns)
	if err != nil {
		return ctrl.Result{}, err
	}
	var bindings rbacv1.RoleBindingList
	if err := r.Client.List(ctx, &bindings, client.InNamespace(ns.Name)); err != nil {
		return ctrl.Result{}, err
	}
	var grants secretsv1alpha1.ScheduledGrantList
	if err := r.Client.List(ctx, &grants, client.InNamespace(ns.Name)); err != nil {
		return ctrl.Result{}, err
	}

	plan := r.Plan(want, bindings.Items, grants.Items)
	if mode == controller.ModeAnnotations {
		plan = plan.Deletes()
	}
	for _, f := range plan.Findings {
		if f.Action == Conflict {
			r.Recorder.Eventf(&ns, nil, corev1.EventTypeWarning, "MigrationConflict", "Migrate", "%s", f.String())
		}
	}
	// The cache may not have seen a change of the mode yet. The param watch
	// reconciles every Namespace again once it has.
	if live, err := r.declaredMode(ctx, r.APIReader); err != nil || live != mode {
		return ctrl.Result{}, err
	}
	if err := r.apply(ctx, plan); err != nil {
		return ctrl.Result{}, err
	}
	if !want.Next.IsZero() && want.Next.After(now) {
		return ctrl.Result{RequeueAfter: want.Next.Sub(now)}, nil
	}
	return ctrl.Result{}, nil
}

// declaredMode returns the authorization mode the policy param declares, or
// "" if the param is missing or its mode is not one of the three modes.
// Config.Mode reads both as the annotations mode, where the reconciler
// prunes; declaredMode tells them apart, so only an install that says it is
// in the annotations mode is pruned.
func (r *Reconciler) declaredMode(ctx context.Context, c client.Reader) (controller.Mode, error) {
	var cm corev1.ConfigMap
	if err := c.Get(ctx, r.Param, &cm); err != nil {
		return "", client.IgnoreNotFound(err)
	}
	switch m := controller.Mode(cm.Annotations[r.ModeAnnotation()]); m {
	case controller.ModeAnnotations, controller.ModeShadow, controller.ModeKubernetes:
		return m, nil
	}
	return "", nil
}

// Wants reports whether the annotation grants still ask for a ScheduledGrant
// of the migration source, as it is: the conversion of its Namespace, read
// from the cache, wants a ScheduledGrant of its name and spec.
func (r *Reconciler) Wants(ctx context.Context, sg *secretsv1alpha1.ScheduledGrant) (bool, error) {
	var ns corev1.Namespace
	if err := r.Client.Get(ctx, client.ObjectKey{Name: sg.Namespace}, &ns); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	want, err := r.convert(ctx, &ns)
	if err != nil {
		return false, err
	}
	for _, w := range want.ScheduledGrants {
		if w.Name == sg.Name && sameSpec(&w.Spec, &sg.Spec) {
			return true, nil
		}
	}
	return false, nil
}

// convert converts the grants of a Namespace and of its Secrets, from the
// cache.
func (r *Reconciler) convert(ctx context.Context, ns *corev1.Namespace) (*Objects, error) {
	secrets := controller.SecretMetadataList()
	if err := r.Client.List(ctx, secrets, client.InNamespace(ns.Name)); err != nil {
		return nil, err
	}
	return r.Convert(ns, secrets.Items, r.Clock.Now()), nil
}

// apply deletes, then creates and updates, the objects of a plan. A delete
// names the UID of the object it read, so it never deletes another of the
// name. An object that fails does not stop the others: it returns the errors
// of all that failed, and the reconcile is retried.
func (r *Reconciler) apply(ctx context.Context, plan *Plan) error {
	logger := log.FromContext(ctx)
	var errs []error
	for _, c := range plan.RoleBindings {
		if c.Change != Delete {
			continue
		}
		rb := c.RoleBinding
		if err := r.Client.Delete(ctx, rb, client.Preconditions{UID: &rb.UID}); client.IgnoreNotFound(err) != nil {
			errs = append(errs, fmt.Errorf("deleting RoleBinding %s/%s: %w", rb.Namespace, rb.Name, err))
			continue
		}
		logger.Info("deleted a RoleBinding whose annotation grant is gone", "namespace", rb.Namespace, "rolebinding", rb.Name)
	}
	for _, c := range plan.ScheduledGrants {
		if c.Change != Delete {
			continue
		}
		sg := c.ScheduledGrant
		if err := r.Client.Delete(ctx, sg, client.Preconditions{UID: &sg.UID}); client.IgnoreNotFound(err) != nil {
			errs = append(errs, fmt.Errorf("deleting ScheduledGrant %s/%s: %w", sg.Namespace, sg.Name, err))
			continue
		}
		logger.Info("deleted a ScheduledGrant whose annotation grant is gone", "namespace", sg.Namespace, "scheduledgrant", sg.Name)
	}

	for _, c := range plan.RoleBindings {
		rb := c.RoleBinding.DeepCopy()
		var err error
		switch c.Change {
		case Create:
			err = r.Client.Create(ctx, rb)
		case Update:
			err = r.Client.Update(ctx, rb)
		default:
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s of RoleBinding %s/%s: %w", c.Change, rb.Namespace, rb.Name, err))
			continue
		}
		logger.Info("converted an annotation grant", "change", c.Change, "namespace", rb.Namespace, "rolebinding", rb.Name,
			"role", rb.RoleRef.Name, "subject", rb.Subjects[0].Name)
	}
	for _, c := range plan.ScheduledGrants {
		sg := c.ScheduledGrant.DeepCopy()
		var err error
		switch c.Change {
		case Create:
			var groups string
			if groups, err = r.creatorGroups(ctx); err == nil {
				sg.Annotations[r.CreatorGroupsAnnotation()] = groups
				err = r.Client.Create(ctx, sg)
			}
		case Update:
			err = r.Client.Update(ctx, sg)
		default:
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s of ScheduledGrant %s/%s: %w", c.Change, sg.Namespace, sg.Name, err))
			continue
		}
		logger.Info("converted an annotation grant", "change", c.Change, "namespace", sg.Namespace, "scheduledgrant", sg.Name,
			"role", sg.Spec.RoleRef.Name, "subject", sg.Spec.Subject.Name)
	}
	return utilerrors.NewAggregate(errs)
}

// creatorGroups returns the groups of the controller's user as the admission
// policy compares them with the creator-groups annotation of a ScheduledGrant:
// a compact JSON list, in the order the API server has them. It asks the API
// server once, with a SelfSubjectReview, which also checks the controller
// runs as the user its flags name.
func (r *Reconciler) creatorGroups(ctx context.Context) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.groups != "" {
		return r.groups, nil
	}
	review := &authenticationv1.SelfSubjectReview{}
	if err := r.Client.Create(ctx, review); err != nil {
		return "", fmt.Errorf("reviewing the controller's own user: %w", err)
	}
	if user := review.Status.UserInfo.Username; user != r.ControllerUser {
		return "", fmt.Errorf("the controller runs as %s, not as %s, its controller user", user, r.ControllerUser)
	}
	groups, err := compactJSON(review.Status.UserInfo.Groups)
	if err != nil {
		return "", err
	}
	r.groups = groups
	return groups, nil
}

// compactJSON returns v as compact JSON, with no HTML escapes, as the
// admission policy writes the groups of a request.
func compactJSON(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

// namespaceOf maps an object to its Namespace.
func namespaceOf(_ context.Context, obj client.Object) []reconcile.Request {
	return []reconcile.Request{{NamespacedName: client.ObjectKey{Name: obj.GetNamespace()}}}
}

// namespaceOfMigration maps a RoleBinding or ScheduledGrant of the migration
// source, or of a name conversion writes, to its Namespace. An object of
// such a name and another source is a conflict, and when it changes or is
// deleted the conversion runs again, and may write the grant. It maps a
// RoleBinding with the managed-by label and no source too, which conversion
// may adopt.
func (r *Reconciler) namespaceOfMigration(ctx context.Context, obj client.Object) []reconcile.Request {
	name := obj.GetName()
	source, sourced := obj.GetAnnotations()[r.SourceAnnotation()]
	_, binding := obj.(*rbacv1.RoleBinding)
	switch {
	case source == controller.SourceMigration:
	case strings.HasPrefix(name, NamePrefix), strings.HasPrefix(name, controller.ScheduledGrantBindingName(NamePrefix)):
	case binding && !sourced && obj.GetLabels()[r.Resolver.ManagedByLabel()] == r.Resolver.ManagedByValue():
	default:
		return nil
	}
	return namespaceOf(ctx, obj)
}

// everyNamespace maps the policy param, whose change may change the mode, to
// every organization and project Namespace.
func (r *Reconciler) everyNamespace(ctx context.Context, obj client.Object) []reconcile.Request {
	if obj.GetNamespace() != r.Param.Namespace || obj.GetName() != r.Param.Name {
		return nil
	}
	var namespaces corev1.NamespaceList
	if err := r.Client.List(ctx, &namespaces); err != nil {
		log.FromContext(ctx).Error(err, "listing Namespaces to convert after a change of the policy param")
		return nil
	}
	requests := make([]reconcile.Request, 0, len(namespaces.Items))
	for _, ns := range namespaces.Items {
		requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKey{Name: ns.Name}})
	}
	return requests
}
