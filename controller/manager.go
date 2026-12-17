package controller

import (
	"context"
	"crypto/tls"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/selection"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/utils/clock"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	secretsv1alpha1 "github.com/holos-run/secrets-manager/api/secrets/v1alpha1"
	"github.com/holos-run/secrets-manager/console/bindings"
	"github.com/holos-run/secrets-manager/console/resolver"
)

// Options configures the controller's manager.
type Options struct {
	Config

	// MetricsBindAddress serves the Prometheus metrics over HTTPS, with a
	// self-signed certificate, to clients whose bearer token the API server
	// authenticates and authorizes for get on the /metrics non-resource URL;
	// "0" turns them off.
	MetricsBindAddress string
	// HealthProbeBindAddress serves /healthz and /readyz; "0" turns them off.
	HealthProbeBindAddress string
	// LeaderElection runs the reconcilers in one replica at a time, the
	// holder of a Lease in LeaderElectionNamespace.
	LeaderElection          bool
	LeaderElectionNamespace string
	// NewMigration adds the conversion of annotation grants, package
	// migrate, to the manager. Without it the controller converts nothing,
	// and refuses the ScheduledGrants of the migration source.
	NewMigration NewMigration
}

// NewMigration adds the reconciler that converts annotation grants in the
// shadow mode to a manager, and returns it as the ScheduledGrantReconciler
// asks it. Package migrate, which builds on this one, provides it.
type NewMigration func(mgr manager.Manager, c Config, clk clock.PassiveClock) (Migration, error)

// disableHTTP2 serves metrics over HTTP/1.1 only, as kubebuilder does, to
// stay clear of the HTTP/2 Stream Cancellation and Rapid Reset
// vulnerabilities (CVE-2023-44487, CVE-2023-39325).
func disableHTTP2(c *tls.Config) {
	c.NextProtos = []string{"http/1.1"}
}

// NewScheme returns the scheme of every type the controller reads or writes.
func NewScheme() *runtime.Scheme {
	scheme := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(secretsv1alpha1.AddToScheme(scheme))
	return scheme
}

// CacheOptions returns the options of the controller's cache, which hold it
// to what it needs:
//
//   - Namespaces: organizations and projects, by their labels.
//   - Secrets: metadata only, of Secrets with the managed-by label. The
//     reconcilers read them as PartialObjectMetadata, so the cache never
//     holds Secret data. RBAC cannot grant list and watch of metadata only:
//     the controller's list and watch secrets would also return data, and
//     it relies on its code, not its RBAC, never to ask for it.
//   - Roles: the per-secret Roles, which carry the managed-by label.
//   - RoleBindings and ScheduledGrants: in every Namespace, as an informer
//     cannot select Namespaces by label. The reconcilers act only in
//     organization and project Namespaces.
//   - ConfigMaps: only the policy param.
//
// The cache fails a read of any type it has no informer for, so a read of a
// Secret with its data can never start an informer of Secrets.
func CacheOptions(c *Config) cache.Options {
	managed := labels.SelectorFromSet(labels.Set{c.Resolver.ManagedByLabel(): c.Resolver.ManagedByValue()})
	holos, err := labels.NewRequirement(c.Resolver.ResourceTypeLabel(), selection.In,
		[]string{resolver.ResourceTypeOrganization, resolver.ResourceTypeProject})
	utilruntime.Must(err)
	return cache.Options{
		ReaderFailOnMissingInformer: true,
		DefaultTransform:            cache.TransformStripManagedFields(),
		ByObject: map[client.Object]cache.ByObject{
			&corev1.Namespace{}: {Label: managed.Add(*holos)},
			&corev1.Secret{}:    {Label: managed},
			&rbacv1.Role{}:      {Label: managed},
			&corev1.ConfigMap{}: {
				Namespaces: map[string]cache.Config{c.Param.Namespace: {}},
				Field:      fields.OneTermEqualSelector("metadata.name", c.Param.Name),
			},
		},
	}
}

// cachedObjects returns an object of each type the controller caches.
func cachedObjects() []client.Object {
	return []client.Object{
		&corev1.Namespace{},
		SecretMetadata(),
		&rbacv1.Role{},
		&rbacv1.RoleBinding{},
		&secretsv1alpha1.ScheduledGrant{},
		&corev1.ConfigMap{},
	}
}

// NewManager returns a manager of the controller's cache, with an informer
// for each type the reconcilers read, and no reconcilers: Setup adds them.
func NewManager(cfg *rest.Config, o Options) (manager.Manager, error) {
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme: NewScheme(),
		Cache:  CacheOptions(&o.Config),
		Metrics: metricsserver.Options{
			BindAddress:    o.MetricsBindAddress,
			SecureServing:  true,
			FilterProvider: filters.WithAuthenticationAndAuthorization,
			TLSOpts:        []func(*tls.Config){disableHTTP2},
		},
		HealthProbeBindAddress:        o.HealthProbeBindAddress,
		LeaderElection:                o.LeaderElection,
		LeaderElectionID:              Name,
		LeaderElectionNamespace:       o.LeaderElectionNamespace,
		LeaderElectionReleaseOnCancel: true,
	})
	if err != nil {
		return nil, err
	}
	for _, obj := range cachedObjects() {
		if _, err := mgr.GetCache().GetInformer(context.Background(), obj); err != nil {
			return nil, fmt.Errorf("adding the informer of %T: %w", obj, err)
		}
	}
	return mgr, nil
}

// Setup adds every reconciler of the controller to the manager, and the
// migration if newMigration is not nil.
func Setup(mgr manager.Manager, c Config, clk clock.PassiveClock, newMigration NewMigration) error {
	recorder := mgr.GetEventRecorder(Name)
	var migration Migration
	if newMigration != nil {
		m, err := newMigration(mgr, c, clk)
		if err != nil {
			return fmt.Errorf("setting up the migration: %w", err)
		}
		migration = m
	}
	reconcilers := []interface{ SetupWithManager(manager.Manager) error }{
		&NamespaceOwnerReconciler{Config: c, Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Recorder: recorder},
		&SecretRoleReconciler{Config: c, Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Recorder: recorder},
		&DefaultSharingSinceReconciler{Config: c, Client: mgr.GetClient(), Clock: clk},
		&DefaultSharingReconciler{Config: c, Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Recorder: recorder, Clock: clk},
		&ScheduledGrantReconciler{Config: c, Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Recorder: recorder, Clock: clk, Migration: migration},
		&ExpiryReconciler{Config: c, Client: mgr.GetClient(), Recorder: recorder, Clock: clk},
		&ConsoleSecretsReconciler{Config: c, Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Recorder: recorder},
	}
	for _, r := range reconcilers {
		if err := r.SetupWithManager(mgr); err != nil {
			return fmt.Errorf("setting up %T: %w", r, err)
		}
	}
	return nil
}

// Run runs the controller until ctx is done.
func Run(ctx context.Context, cfg *rest.Config, o Options) error {
	mgr, err := NewManager(cfg, o)
	if err != nil {
		return err
	}
	clk := clock.RealClock{}
	if err := Setup(mgr, o.Config, clk, o.NewMigration); err != nil {
		return err
	}
	if err := metrics.Registry.Register(&OverdueBindings{Config: o.Config, Reader: mgr.GetClient(), Clock: clk}); err != nil {
		return err
	}
	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		return err
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		return err
	}
	return mgr.Start(ctx)
}

// SetupWithManager adds the reconciler to the manager.
func (r *NamespaceOwnerReconciler) SetupWithManager(mgr manager.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("namespace-owner").
		For(&corev1.Namespace{}).
		Watches(&corev1.ConfigMap{}, r.onParam(mgr, &corev1.NamespaceList{})).
		Complete(r)
}

// SetupWithManager adds the reconciler to the manager.
func (r *SecretRoleReconciler) SetupWithManager(mgr manager.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("secret-roles").
		For(&corev1.Secret{}, builder.OnlyMetadata).
		Owns(&rbacv1.Role{}).
		Watches(&rbacv1.RoleBinding{}, handler.EnqueueRequestsFromMapFunc(r.secretOfBinding)).
		Watches(&corev1.ConfigMap{}, r.onParam(mgr, SecretMetadataList())).
		Complete(r)
}

// secretOfBinding maps a RoleBinding of a per-secret Role to its Secret.
func (r *SecretRoleReconciler) secretOfBinding(ctx context.Context, obj client.Object) []reconcile.Request {
	rb, ok := obj.(*rbacv1.RoleBinding)
	if !ok || rb.RoleRef.Kind != "Role" || !bindings.SecretRoleNamePattern.MatchString(rb.RoleRef.Name) {
		return nil
	}
	var role rbacv1.Role
	if err := r.Client.Get(ctx, client.ObjectKey{Namespace: rb.Namespace, Name: rb.RoleRef.Name}, &role); err != nil {
		return nil
	}
	name := role.Annotations[r.SecretAnnotation()]
	if name == "" {
		return nil
	}
	return []reconcile.Request{{NamespacedName: client.ObjectKey{Namespace: rb.Namespace, Name: name}}}
}

// SetupWithManager adds the reconciler to the manager.
func (r *DefaultSharingSinceReconciler) SetupWithManager(mgr manager.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("default-sharing-since").
		For(&corev1.Namespace{}).
		Watches(&corev1.ConfigMap{}, r.onParam(mgr, &corev1.NamespaceList{})).
		Complete(r)
}

// SetupWithManager adds the reconciler to the manager.
func (r *DefaultSharingReconciler) SetupWithManager(mgr manager.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("default-sharing").
		For(&corev1.Secret{}, builder.OnlyMetadata).
		Owns(&rbacv1.Role{}).
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(r.secretsOfProject)).
		Watches(&corev1.ConfigMap{}, r.onParam(mgr, SecretMetadataList())).
		Complete(r)
}

// secretsOfProject maps a stamped project Namespace to its Secrets, so the
// default sharing of a Secret waiting for the stamp is applied once it is
// there.
func (r *DefaultSharingReconciler) secretsOfProject(ctx context.Context, obj client.Object) []reconcile.Request {
	if _, ok := obj.GetAnnotations()[r.DefaultSharingSinceAnnotation()]; !ok {
		return nil
	}
	list := SecretMetadataList()
	if err := r.Client.List(ctx, list, client.InNamespace(obj.GetName())); err != nil {
		ctrl.LoggerFrom(ctx).Error(err, "listing the Secrets of a project", "namespace", obj.GetName())
		return nil
	}
	requests := make([]reconcile.Request, 0, len(list.Items))
	for _, s := range list.Items {
		requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&s)})
	}
	return requests
}

// SetupWithManager adds the reconciler to the manager.
func (r *ScheduledGrantReconciler) SetupWithManager(mgr manager.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("scheduledgrant").
		For(&secretsv1alpha1.ScheduledGrant{}).
		Watches(&rbacv1.RoleBinding{}, handler.EnqueueRequestsFromMapFunc(grantOfBinding)).
		Watches(&corev1.ConfigMap{}, r.onParam(mgr, &secretsv1alpha1.ScheduledGrantList{})).
		Complete(r)
}

// grantOfBinding maps a RoleBinding named for a ScheduledGrant to it, so a
// deleted RoleBinding is reported Revoked. The RoleBinding of a grant whose
// name is too long is named by a hash, and is reported at the next sync.
func grantOfBinding(_ context.Context, obj client.Object) []reconcile.Request {
	name, ok := strings.CutPrefix(obj.GetName(), scheduledGrantBindingPrefix)
	if !ok {
		return nil
	}
	return []reconcile.Request{{NamespacedName: client.ObjectKey{Namespace: obj.GetNamespace(), Name: name}}}
}

// SetupWithManager adds the reconciler to the manager.
func (r *ExpiryReconciler) SetupWithManager(mgr manager.Manager) error {
	hasExpires := predicate.NewPredicateFuncs(func(obj client.Object) bool {
		_, ok := obj.GetAnnotations()[r.ExpiresAnnotation()]
		return ok
	})
	return ctrl.NewControllerManagedBy(mgr).
		Named("expiry").
		For(&rbacv1.RoleBinding{}, builder.WithPredicates(hasExpires)).
		Complete(r)
}

// SetupWithManager adds the reconciler to the manager.
func (r *ConsoleSecretsReconciler) SetupWithManager(mgr manager.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("console-secrets").
		For(&corev1.Namespace{}).
		Watches(&rbacv1.RoleBinding{}, handler.EnqueueRequestsFromMapFunc(namespaceOfConsoleBinding)).
		Complete(r)
}

// namespaceOfConsoleBinding maps a RoleBinding named ConsoleSecretsRole to
// its Namespace, so a deleted or changed one is written again.
func namespaceOfConsoleBinding(_ context.Context, obj client.Object) []reconcile.Request {
	if obj.GetName() != ConsoleSecretsRole {
		return nil
	}
	return []reconcile.Request{{NamespacedName: client.ObjectKey{Name: obj.GetNamespace()}}}
}

// onParam returns a handler that, on any change of the policy param, such as
// a change of the authorization mode, enqueues every cached object of the
// list's type.
func (c *Config) onParam(mgr manager.Manager, list client.ObjectList) handler.EventHandler {
	return handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []reconcile.Request {
		if obj.GetNamespace() != c.Param.Namespace || obj.GetName() != c.Param.Name {
			return nil
		}
		list := list.DeepCopyObject().(client.ObjectList)
		if err := mgr.GetClient().List(ctx, list); err != nil {
			ctrl.LoggerFrom(ctx).Error(err, "listing objects to reconcile after a change of the policy param")
			return nil
		}
		var requests []reconcile.Request
		_ = apimeta.EachListItem(list, func(item runtime.Object) error {
			if o, ok := item.(client.Object); ok {
				requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(o)})
			}
			return nil
		})
		return requests
	})
}

// SecretMetadataList returns an empty list of Secret metadata.
func SecretMetadataList() *metav1.PartialObjectMetadataList {
	l := &metav1.PartialObjectMetadataList{}
	l.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("SecretList"))
	return l
}
