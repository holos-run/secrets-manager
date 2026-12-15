package controller

import (
	"context"
	"fmt"
	"slices"

	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

// createBinding creates want. If a RoleBinding of its name is already there,
// from an earlier attempt, it reads that binding from the API server, not
// the cache, and keeps it only if it has want's roleRef and subjects and
// owned reports true for it. Any other binding of the name, such as one
// written for an earlier Secret of the same name, it deletes, with its UID as
// a precondition, and returns an error, so the reconcile is tried again and
// writes want. A caller records a binding as written only once createBinding
// returns nil.
func createBinding(ctx context.Context, c client.Client, r client.Reader, want *rbacv1.RoleBinding, owned func(*rbacv1.RoleBinding) bool) error {
	err := c.Create(ctx, want)
	if err == nil || !apierrors.IsAlreadyExists(err) {
		return err
	}

	var rb rbacv1.RoleBinding
	if err := r.Get(ctx, client.ObjectKeyFromObject(want), &rb); err != nil {
		return fmt.Errorf("reading RoleBinding %s/%s: %w", want.Namespace, want.Name, err)
	}
	if !rb.DeletionTimestamp.IsZero() {
		return fmt.Errorf("RoleBinding %s/%s is being deleted", rb.Namespace, rb.Name)
	}
	if rb.RoleRef == want.RoleRef && slices.Equal(rb.Subjects, want.Subjects) && (owned == nil || owned(&rb)) {
		return nil
	}

	if err := c.Delete(ctx, &rb, client.Preconditions{UID: &rb.UID}); client.IgnoreNotFound(err) != nil {
		return fmt.Errorf("deleting RoleBinding %s/%s, which is not the one to write: %w", rb.Namespace, rb.Name, err)
	}
	log.FromContext(ctx).Info("deleted a RoleBinding of the name to write, which is not the one to write",
		"namespace", rb.Namespace, "rolebinding", rb.Name)
	return fmt.Errorf("RoleBinding %s/%s was not the one to write: deleted it, to write it again", rb.Namespace, rb.Name)
}
