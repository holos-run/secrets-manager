package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"

	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/holos-run/secrets-manager/console/bindings"
)

// errOtherExpiry is the error of createBinding for a RoleBinding of the name
// to write that binds its role to its subjects with another expiry, and that
// the controller did not write: a person's grant, which createBinding leaves
// as it is.
var errOtherExpiry = errors.New("is there with another expiry, and was not written by the controller")

// createBinding creates want. If a RoleBinding of its name is already there,
// it reads that binding from the API server, not the cache. It keeps it if
// it has want's roleRef and subjects, owned reports true for it, and its
// expires annotation, the annotation key expires, is want's, or neither has
// one. One that differs only in its expiry it keeps too, and returns an
// error that wraps errOtherExpiry, unless the controller wrote it, on an
// earlier attempt: it has every other annotation of want, such as the
// granted-by and source annotations only the controller writes. Any other
// binding of the name, such as one written for an earlier Secret of the same
// name, it deletes, with its UID as a precondition, and returns an error, so
// the reconcile is tried again and writes want. A caller records a binding
// as written only once createBinding returns nil.
func createBinding(ctx context.Context, c client.Client, r client.Reader, want *rbacv1.RoleBinding, expires string, owned func(*rbacv1.RoleBinding) bool) error {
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
		switch {
		case bindings.SameExpiry(&rb, want, expires):
			return nil
		case !hasAnnotations(&rb, want, expires):
			return fmt.Errorf("RoleBinding %s/%s %w", rb.Namespace, rb.Name, errOtherExpiry)
		}
	}

	if err := c.Delete(ctx, &rb, client.Preconditions{UID: &rb.UID}); client.IgnoreNotFound(err) != nil {
		return fmt.Errorf("deleting RoleBinding %s/%s, which is not the one to write: %w", rb.Namespace, rb.Name, err)
	}
	log.FromContext(ctx).Info("deleted a RoleBinding of the name to write, which is not the one to write",
		"namespace", rb.Namespace, "rolebinding", rb.Name)
	return fmt.Errorf("RoleBinding %s/%s was not the one to write: deleted it, to write it again", rb.Namespace, rb.Name)
}

// hasAnnotations reports whether rb has every annotation of want but the
// annotation key except, with want's value.
func hasAnnotations(rb, want *rbacv1.RoleBinding, except string) bool {
	for k, v := range want.Annotations {
		if got, ok := rb.Annotations[k]; k != except && (!ok || got != v) {
			return false
		}
	}
	return true
}
