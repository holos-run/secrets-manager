package controller

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/holos-run/secrets-manager/console/resolver"
)

// NamespaceOwnerReconciler binds the creator of a new organization or project
// Namespace owner of it, once. The Namespace admission policy admits an
// organization or project only with a creator annotation equal to the user
// who creates it, or, for the console's ServiceAccount and for the platform
// ServiceAccounts in the Namespaces the param names, with none, so the
// annotation names who asked. Once the binding is written, or there is none
// to write, the reconciler marks the Namespace with the owner-bound
// annotation and never binds its creator again: an owner who removes the
// creator's binding has removed it for good.
//
// It binds only people, users whose names start with the subject prefix. A
// ServiceAccount, or another non-person, that creates an organization or
// project is not bound: automation that creates Namespaces holds what it
// needs through its own RBAC.
type NamespaceOwnerReconciler struct {
	Config
	Client client.Client
	// APIReader reads a RoleBinding of the name to write that is already
	// there, to check it binds the creator.
	APIReader client.Reader
	Recorder  events.EventRecorder
}

// Reconcile binds the creator of the Namespace named by req.
func (r *NamespaceOwnerReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	mode, err := r.Mode(ctx, r.Client)
	if err != nil || mode == ModeAnnotations {
		return ctrl.Result{}, err
	}

	var ns corev1.Namespace
	if err := r.Client.Get(ctx, req.NamespacedName, &ns); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !ns.DeletionTimestamp.IsZero() || ns.Annotations[r.OwnerBoundAnnotation()] != "" {
		return ctrl.Result{}, nil
	}
	creator := ns.Annotations[r.CreatorAnnotation()]
	if creator == "" {
		// The console's ServiceAccount creates Namespaces without a creator
		// in the annotations and shadow modes, and grants by annotation; a
		// platform ServiceAccount of the policy param, such as Argo CD,
		// may create the Namespaces the param names without one too, and
		// grants as it chooses. Such a Namespace is never marked
		// owner-bound.
		return ctrl.Result{}, nil
	}

	var role string
	switch r.ResourceType(&ns) {
	case resolver.ResourceTypeOrganization:
		role = "holos-org-owner"
	case resolver.ResourceTypeProject:
		role = "holos-project-owner"
	default:
		return ctrl.Result{}, nil
	}

	if r.IsPerson(creator) {
		if err := r.bind(ctx, &ns, role, creator); err != nil {
			return ctrl.Result{}, err
		}
		logger.Info("bound the creator owner", "namespace", ns.Name, "user", creator, "role", role)
		r.Recorder.Eventf(&ns, nil, corev1.EventTypeNormal, "BoundCreator", "Bind",
			"bound %s to %s, the creator", creator, role)
	} else {
		logger.Info("not binding a creator who is not a person", "namespace", ns.Name, "user", creator)
		r.Recorder.Eventf(&ns, nil, corev1.EventTypeNormal, "CreatorNotBound", "Bind",
			"%s is not a person, so is not bound %s", creator, role)
	}

	patch := client.MergeFrom(ns.DeepCopy())
	ns.Annotations[r.OwnerBoundAnnotation()] = "true"
	return ctrl.Result{}, r.Client.Patch(ctx, &ns, patch)
}

// bind writes the RoleBinding of role to the creator in the Namespace. A
// binding of that name already there, from an earlier attempt, is kept if it
// binds role to the creator; any other is deleted, and bind returns an error
// so the reconcile writes it again.
func (r *NamespaceOwnerReconciler) bind(ctx context.Context, ns *corev1.Namespace, role, creator string) error {
	rb := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns.Name,
			Name:      creatorBindingName(role),
			Annotations: map[string]string{
				r.GrantedByAnnotation(): creator,
				r.SourceAnnotation():    SourceCreator,
			},
		},
		RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role},
		Subjects: []rbacv1.Subject{{
			APIGroup: rbacv1.GroupName,
			Kind:     rbacv1.UserKind,
			Name:     creator,
		}},
	}
	if err := createBinding(ctx, r.Client, r.APIReader, rb, r.ExpiresAnnotation(), nil); err != nil {
		return fmt.Errorf("binding %s to %s in %s: %w", role, creator, ns.Name, err)
	}
	return nil
}
