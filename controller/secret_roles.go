package controller

import (
	"context"
	"fmt"
	"maps"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/holos-run/secrets-manager/console/resolver"
)

// SecretRoleReconciler keeps the two per-secret Roles of each Secret of a
// project, holos-secret-<hash>-viewer and -editor, whose single rule names the
// Secret, and makes the Secret the owner of every RoleBinding to them.
//
// The Roles and the RoleBindings are owned by the Secret, with
// blockOwnerDeletion false, so the garbage collector deletes them with it. A
// Secret deleted and created again under the same name is a new object with a
// new UID, and must not inherit the grants of the old one, which the garbage
// collector may not have deleted yet. So the reconciler deletes every
// RoleBinding to the Secret's Roles whose Secret owner has another UID, and
// every one with no Secret owner that was not created after the Secret: it
// may have been written for an earlier Secret. Creation times have a
// resolution of one second, so a binding of the same second as the Secret is
// taken to be older. A RoleBinding with no Secret owner created in a later
// second, a person's share, it adopts; a share written with the Secret names
// the Secret its owner. It deletes those bindings before it makes the Roles
// the Secret's.
//
// It reads Secrets from a metadata-only cache, and never their data.
type SecretRoleReconciler struct {
	Config
	Client client.Client
	// APIReader reads a Role the cache does not hold: the Role cache holds
	// only Roles with the managed-by label the controller sets.
	APIReader client.Reader
	Recorder  events.EventRecorder
}

// Reconcile keeps the Roles and the RoleBinding owners of the Secret named
// by req.
func (r *SecretRoleReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	mode, err := r.Mode(ctx, r.Client)
	if err != nil || mode == ModeAnnotations {
		return ctrl.Result{}, err
	}

	secret, err := r.projectSecret(ctx, r.Client, req)
	if err != nil || secret == nil {
		return ctrl.Result{}, err
	}

	// Delete the bindings of an earlier Secret before the Roles are made
	// this Secret's, so its Roles never grant the earlier Secret's grants.
	if err := r.ownBindings(ctx, secret); err != nil {
		return ctrl.Result{}, err
	}
	for _, tier := range []string{SecretViewer, SecretEditor} {
		if err := r.ensureRole(ctx, secret, tier); err != nil {
			return ctrl.Result{}, err
		}
	}
	return ctrl.Result{}, nil
}

// ensureRole creates or updates the Role of a tier for a Secret.
func (r *SecretRoleReconciler) ensureRole(ctx context.Context, secret *metav1.PartialObjectMetadata, tier string) error {
	want := r.SecretRole(secret, tier)

	var role rbacv1.Role
	err := r.Client.Get(ctx, client.ObjectKeyFromObject(want), &role)
	if apierrors.IsNotFound(err) {
		err = r.Client.Create(ctx, want)
		if err == nil || !apierrors.IsAlreadyExists(err) {
			return err
		}
		// A Role of the name without the managed-by label, which the cache
		// does not hold.
		err = r.APIReader.Get(ctx, client.ObjectKeyFromObject(want), &role)
	}
	if err != nil {
		return err
	}

	updated := role.DeepCopy()
	if updated.Labels == nil {
		updated.Labels = map[string]string{}
	}
	maps.Copy(updated.Labels, want.Labels)
	if updated.Annotations == nil {
		updated.Annotations = map[string]string{}
	}
	maps.Copy(updated.Annotations, want.Annotations)
	updated.OwnerReferences = want.OwnerReferences
	updated.Rules = want.Rules
	if equality.Semantic.DeepEqual(&role, updated) {
		return nil
	}
	if err := r.Client.Update(ctx, updated); err != nil {
		return fmt.Errorf("updating Role %s/%s: %w", role.Namespace, role.Name, err)
	}
	log.FromContext(ctx).Info("updated per-secret Role", "namespace", role.Namespace, "role", role.Name)
	return nil
}

// SecretRole returns the per-secret Role of a tier, viewer or editor, for a
// Secret, as the SecretRoleReconciler writes it.
func (c *Config) SecretRole(secret *metav1.PartialObjectMetadata, tier string) *rbacv1.Role {
	verbs := []string{"get"}
	if tier == SecretEditor {
		verbs = []string{"get", "update", "patch"}
	}
	return &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       secret.Namespace,
			Name:            SecretRoleName(secret.Name, tier),
			Labels:          map[string]string{c.Resolver.ManagedByLabel(): c.Resolver.ManagedByValue()},
			Annotations:     map[string]string{c.SecretAnnotation(): secret.Name},
			OwnerReferences: []metav1.OwnerReference{SecretOwnerReference(secret, true)},
		},
		Rules: []rbacv1.PolicyRule{{
			APIGroups:     []string{""},
			Resources:     []string{"secrets"},
			ResourceNames: []string{secret.Name},
			Verbs:         verbs,
		}},
	}
}

// ownBindings makes the Secret the owner of the RoleBindings to its Roles,
// and deletes those written for an earlier Secret of the same name.
func (r *SecretRoleReconciler) ownBindings(ctx context.Context, secret *metav1.PartialObjectMetadata) error {
	logger := log.FromContext(ctx)
	roles := map[string]bool{
		SecretRoleName(secret.Name, SecretViewer): true,
		SecretRoleName(secret.Name, SecretEditor): true,
	}
	var bindings rbacv1.RoleBindingList
	if err := r.Client.List(ctx, &bindings, client.InNamespace(secret.Namespace)); err != nil {
		return err
	}
	for i := range bindings.Items {
		rb := &bindings.Items[i]
		if rb.RoleRef.APIGroup != rbacv1.GroupName || rb.RoleRef.Kind != "Role" ||
			!roles[rb.RoleRef.Name] || !rb.DeletionTimestamp.IsZero() {
			continue
		}
		owner := secretOwner(rb.OwnerReferences, secret.Name)
		switch {
		case owner != nil && owner.UID == secret.UID:
			continue
		case owner != nil || !rb.CreationTimestamp.After(secret.CreationTimestamp.Time):
			err := r.Client.Delete(ctx, rb, client.Preconditions{UID: &rb.UID})
			if client.IgnoreNotFound(err) != nil {
				return fmt.Errorf("deleting RoleBinding %s/%s of an earlier Secret: %w", rb.Namespace, rb.Name, err)
			}
			logger.Info("deleted a RoleBinding of an earlier Secret", "namespace", rb.Namespace, "rolebinding", rb.Name)
			r.Recorder.Eventf(rb, nil, corev1.EventTypeNormal, "EarlierSecret", "Delete",
				"deleted: written for an earlier Secret %s", secret.Name)
		default:
			patch := client.MergeFromWithOptions(rb.DeepCopy(), client.MergeFromWithOptimisticLock{})
			rb.OwnerReferences = append(rb.OwnerReferences, SecretOwnerReference(secret, false))
			if err := r.Client.Patch(ctx, rb, patch); err != nil {
				return fmt.Errorf("setting the owner of RoleBinding %s/%s: %w", rb.Namespace, rb.Name, err)
			}
			logger.Info("set the Secret owner of a RoleBinding", "namespace", rb.Namespace, "rolebinding", rb.Name)
		}
	}
	return nil
}

// projectSecret returns the metadata of the holos Secret named by req, or nil
// if there is none to reconcile: the Secret is gone, being deleted, or not in
// a project.
func (c *Config) projectSecret(ctx context.Context, r client.Reader, req ctrl.Request) (*metav1.PartialObjectMetadata, error) {
	secret := SecretMetadata()
	if err := r.Get(ctx, req.NamespacedName, secret); err != nil {
		return nil, client.IgnoreNotFound(err)
	}
	if !secret.DeletionTimestamp.IsZero() ||
		secret.Labels[c.Resolver.ManagedByLabel()] != c.Resolver.ManagedByValue() {
		return nil, nil
	}
	t, err := c.namespaceType(ctx, r, secret.Namespace)
	if err != nil || t != resolver.ResourceTypeProject {
		return nil, err
	}
	return secret, nil
}

// SecretMetadata returns an empty PartialObjectMetadata of a Secret, which the
// client reads from the metadata-only cache.
func SecretMetadata() *metav1.PartialObjectMetadata {
	m := &metav1.PartialObjectMetadata{}
	m.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("Secret"))
	return m
}

// SecretOwnerReference returns an ownerReference to a Secret. It never blocks
// the Secret's deletion: blocking needs update on the Secret's finalizers,
// which the controller does not hold, and a Secret must be deletable.
func SecretOwnerReference(secret *metav1.PartialObjectMetadata, controller bool) metav1.OwnerReference {
	ref := metav1.OwnerReference{
		APIVersion:         "v1",
		Kind:               "Secret",
		Name:               secret.Name,
		UID:                secret.UID,
		BlockOwnerDeletion: ptr.To(false),
	}
	if controller {
		ref.Controller = ptr.To(true)
	}
	return ref
}

// secretOwner returns the ownerReference to the Secret of a name, or nil.
func secretOwner(refs []metav1.OwnerReference, name string) *metav1.OwnerReference {
	for i := range refs {
		if refs[i].APIVersion == "v1" && refs[i].Kind == "Secret" && refs[i].Name == name {
			return &refs[i]
		}
	}
	return nil
}
