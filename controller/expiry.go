package controller

import (
	"context"
	"errors"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/clock"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

// ExpiryReconciler deletes a RoleBinding of a holos role in an organization
// or project Namespace once the time in its expires annotation, an RFC 3339
// time, has passed, and requeues it for that time until then. Whoever wrote
// the annotation, the controller or a person, the grant ends at that time.
// An expires annotation that is not an RFC 3339 time is reported with a
// warning Event and left: the binding does not expire.
//
// Deleting an expired binding only takes access away, so the reconciler
// does it in every authorization mode, also when the policy param is
// missing: a grant never outlives its expiry because an install is in, or
// moved back to, the annotations mode.
type ExpiryReconciler struct {
	Config
	Client   client.Client
	Recorder events.EventRecorder
	Clock    clock.PassiveClock
}

// Reconcile deletes the RoleBinding named by req if it has expired.
func (r *ExpiryReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var rb rbacv1.RoleBinding
	if err := r.Client.Get(ctx, req.NamespacedName, &rb); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	expires, ok, err := r.expires(ctx, &rb)
	if err != nil || !ok {
		return ctrl.Result{}, err
	}
	if now := r.Clock.Now(); now.Before(expires) {
		return ctrl.Result{RequeueAfter: expires.Sub(now)}, nil
	}

	if err := r.Client.Delete(ctx, &rb, client.Preconditions{UID: &rb.UID}); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	log.FromContext(ctx).Info("deleted an expired RoleBinding", "namespace", rb.Namespace, "rolebinding", rb.Name,
		"expires", expires.Format(time.RFC3339))
	return ctrl.Result{}, nil
}

// expires returns the expiry of a RoleBinding the controller expires: a
// binding of a holos role, in an organization or project Namespace, with an
// expires annotation.
func (r *ExpiryReconciler) expires(ctx context.Context, rb *rbacv1.RoleBinding) (time.Time, bool, error) {
	t, ok, err := r.bindingExpiry(ctx, r.Client, rb)
	if err != nil {
		var perr *time.ParseError
		if errors.As(err, &perr) {
			r.Recorder.Eventf(rb, nil, corev1.EventTypeWarning, "InvalidExpires", "Expire",
				"the %s annotation is not an RFC 3339 time: %v", r.ExpiresAnnotation(), err)
			return time.Time{}, false, nil
		}
	}
	return t, ok, err
}

// bindingExpiry returns the expiry of a RoleBinding the controller expires,
// and false for any other. A parse error is a *time.ParseError.
func (c *Config) bindingExpiry(ctx context.Context, r client.Reader, rb *rbacv1.RoleBinding) (time.Time, bool, error) {
	value, ok := rb.Annotations[c.ExpiresAnnotation()]
	if !ok || !rb.DeletionTimestamp.IsZero() || !isHolosRole(rb.RoleRef) {
		return time.Time{}, false, nil
	}
	if t, err := c.namespaceType(ctx, r, rb.Namespace); err != nil || t == "" {
		return time.Time{}, false, err
	}
	expires, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, false, err
	}
	return expires, true, nil
}

// OverdueBindings is the collector of the secrets_manager_overdue_bindings
// gauge: the RoleBindings the ExpiryReconciler expires whose expires time
// has passed, and which are still there. Above zero for long, the controller
// is not deleting expired grants: it is not running, not the leader, or
// refused.
type OverdueBindings struct {
	Config
	// Reader lists RoleBindings and Namespaces, from the cache.
	Reader client.Reader
	Clock  clock.PassiveClock
}

// OverdueBindingsMetric is the name of the gauge of overdue RoleBindings,
// which config/monitoring alerts on.
const OverdueBindingsMetric = "secrets_manager_overdue_bindings"

var overdueDesc = prometheus.NewDesc(
	OverdueBindingsMetric,
	"RoleBindings of holos roles in organization and project Namespaces still there after the time of their expires annotation.",
	nil, nil,
)

// Describe implements prometheus.Collector.
func (o *OverdueBindings) Describe(ch chan<- *prometheus.Desc) { ch <- overdueDesc }

// Collect implements prometheus.Collector.
func (o *OverdueBindings) Collect(ch chan<- prometheus.Metric) {
	n, err := o.Count(context.Background())
	if err != nil {
		ch <- prometheus.NewInvalidMetric(overdueDesc, err)
		return
	}
	ch <- prometheus.MustNewConstMetric(overdueDesc, prometheus.GaugeValue, float64(n))
}

// Count returns the number of overdue RoleBindings.
func (o *OverdueBindings) Count(ctx context.Context) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var bindings rbacv1.RoleBindingList
	if err := o.Reader.List(ctx, &bindings); err != nil {
		return 0, err
	}
	now := o.Clock.Now()
	n := 0
	for i := range bindings.Items {
		expires, ok, err := o.bindingExpiry(ctx, o.Reader, &bindings.Items[i])
		if err == nil && ok && !now.Before(expires) {
			n++
		}
	}
	return n, nil
}
