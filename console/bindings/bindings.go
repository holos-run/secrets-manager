// Package bindings names and writes the RBAC objects of grants in the
// kubernetes and shadow authorization modes: the per-secret Roles the
// controller keeps, the Users and Groups of people, and the RoleBindings of
// a grant. The controller, the migration and the console, as the person,
// name them alike, so the binding of a role to a subject has one name
// whoever writes it.
package bindings

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/utils/ptr"
)

// DefaultSubjectPrefix starts the name of every person the authenticator
// maps, as the subjectPrefix of the policy param does by default.
const DefaultSubjectPrefix = "oidc:"

// The two tiers of a per-secret Role.
const (
	SecretViewer = "viewer"
	SecretEditor = "editor"
)

// SecretRoleNamePattern matches the name of a per-secret Role, as the
// controller fence and the RoleBinding and ScheduledGrant policies do.
var SecretRoleNamePattern = regexp.MustCompile(`^holos-secret-[a-z0-9]+-(viewer|editor)$`)

// SecretRoleName returns the name of the per-secret Role of a tier, viewer
// or editor, for a Secret: holos-secret-<hash>-<tier>, where the hash is the
// first 128 bits of the SHA-256 of the Secret's name in hex. A Secret name is
// up to 253 characters and may hold dots; the hash keeps the Role name short
// and in the alphabet the admission policies match.
func SecretRoleName(secret, tier string) string {
	return "holos-secret-" + Hash(secret) + "-" + tier
}

// SecretTier returns the per-secret Role tier of a console role name,
// viewer, editor or owner, without case, or "" for any other. An owner of a
// Secret is its editor: a per-secret Role grants at most get, update and
// patch of the Secret, and deleting or sharing a Secret is for the project's
// owners.
func SecretTier(role string) string {
	switch strings.ToLower(role) {
	case "viewer":
		return SecretViewer
	case "editor", "owner":
		return SecretEditor
	default:
		return ""
	}
}

// SecretBindingName returns the name of the RoleBinding of a per-secret Role
// to a subject: the Role's name and a hash of the subject, so the binding of
// a role to a subject has one name.
func SecretBindingName(role string, subject rbacv1.Subject) string {
	return role + "-" + Hash(subject.Kind + ":" + subject.Namespace + ":" + subject.Name)[:12]
}

// SecretOwnerReference returns an ownerReference to a Secret, which the
// per-secret Roles and every RoleBinding to them carry, so the garbage
// collector deletes them with the Secret, and a Secret created again under
// the same name never inherits them. It never blocks the Secret's deletion:
// blocking needs update on the Secret's finalizers, and a Secret must be
// deletable.
func SecretOwnerReference(name string, uid types.UID, controller bool) metav1.OwnerReference {
	ref := metav1.OwnerReference{
		APIVersion:         "v1",
		Kind:               "Secret",
		Name:               name,
		UID:                uid,
		BlockOwnerDeletion: ptr.To(false),
	}
	if controller {
		ref.Controller = ptr.To(true)
	}
	return ref
}

// GrantNamePrefix starts the name of the RoleBinding of a grant of an
// organization or project, and of every ScheduledGrant of a grant: the
// migration named them first, when it converted the share annotations, and
// the console names the grants a person makes alike, so a grant has one name
// whoever writes it.
const GrantNamePrefix = "migration-"

// GrantBindingName returns the name of the RoleBinding of a role to a
// subject: migration-<role>-<hash of the subject>.
func GrantBindingName(role string, subject rbacv1.Subject) string {
	return GrantNamePrefix + role + "-" + Hash(subject.Kind+":"+subject.Name)
}

// ScheduledGrantName returns the name of the ScheduledGrant of a role to a
// subject from nbf until exp, if any: migration-<role>-<hash of the subject,
// nbf and exp>. The ScheduledGrant's spec cannot change, so a grant of
// another time is another ScheduledGrant, of another name.
func ScheduledGrantName(role string, subject rbacv1.Subject, nbf time.Time, exp *time.Time) string {
	key := subject.Kind + ":" + subject.Name + ":" + strconv.FormatInt(nbf.Unix(), 10)
	if exp != nil {
		key += ":" + strconv.FormatInt(exp.Unix(), 10)
	}
	return GrantNamePrefix + role + "-" + Hash(key)
}

// ScheduledGrantBindingPrefix starts the name of the RoleBinding the
// controller writes of a ScheduledGrant.
const ScheduledGrantBindingPrefix = "scheduledgrant-"

// ScheduledGrantBindingName returns the name of the RoleBinding the
// controller writes of a ScheduledGrant at its notBefore:
// scheduledgrant-<name>, or scheduledgrant-<hash of the name> for a name
// too long to fit.
func ScheduledGrantBindingName(grant string) string {
	if len(ScheduledGrantBindingPrefix)+len(grant) > 253 {
		return ScheduledGrantBindingPrefix + Hash(grant)
	}
	return ScheduledGrantBindingPrefix + grant
}

// Hash returns the first 128 bits of the SHA-256 of s in hex.
func Hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:16])
}

// IsPerson reports whether a user or group name is one of the people, or
// groups of people, of the authenticator, which the admission policies let
// people name: it starts with the subject prefix, and not with system:.
func IsPerson(prefix, name string) bool {
	return strings.HasPrefix(name, prefix) && !strings.HasPrefix(name, "system:")
}

// Subject returns the subject of a grant's principal, an email or a role, as
// the authenticator names people and their groups: the User, or for a role
// the Group, of the subject prefix and the lowercased principal. Kubernetes
// compares user and group names exactly. It returns an error for a
// principal that names no person.
func Subject(prefix, kind, principal string) (rbacv1.Subject, error) {
	switch {
	case principal == "":
		return rbacv1.Subject{}, fmt.Errorf("empty principal")
	case strings.ContainsFunc(principal, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }):
		return rbacv1.Subject{}, fmt.Errorf("white space or a control character in the principal, which no person's name has")
	}
	name := prefix + strings.ToLower(principal)
	if !IsPerson(prefix, name) {
		return rbacv1.Subject{}, fmt.Errorf("%s is not a person's name, which starts with %q and not with system", name, prefix)
	}
	return rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: kind, Name: name}, nil
}

// The errors of Write for a RoleBinding of the name that is already there
// and is not rb, which Write leaves as it is.
var (
	// ErrOtherExpiry: it binds the same role to the same subjects, with
	// another expiry or none.
	ErrOtherExpiry = errors.New("binds the role to the subjects with another expiry")
	// ErrOtherBinding: it binds another role, or to other subjects.
	ErrOtherBinding = errors.New("binds another role or other subjects")
)

// Write creates rb with cs, as whoever cs calls the API as: the API server's
// escalation check lets a person bind only a role they hold, and only one
// that exists. A RoleBinding of the name already there counts as written
// when it binds the same role to the same subjects, with the same value of
// the expires annotation, the annotation key expires, or none if rb has none,
// and has every owner rb has, so writing again, such as on a retry, is
// harmless. Any other is left as it is. For one being deleted, or one of an
// earlier owner of the name of an owner of rb, such as a Secret deleted and
// created again, which the garbage collector deletes, Write returns the
// AlreadyExists error; for any other, an error that wraps ErrOtherExpiry or
// ErrOtherBinding.
func Write(ctx context.Context, cs kubernetes.Interface, rb *rbacv1.RoleBinding, expires string) error {
	_, err := cs.RbacV1().RoleBindings(rb.Namespace).Create(ctx, rb, metav1.CreateOptions{})
	if !apierrors.IsAlreadyExists(err) {
		return err
	}
	got, getErr := cs.RbacV1().RoleBindings(rb.Namespace).Get(ctx, rb.Name, metav1.GetOptions{})
	if getErr != nil {
		return getErr
	}
	switch {
	case got.DeletionTimestamp != nil || earlierOwner(got.OwnerReferences, rb.OwnerReferences):
		return err
	case !hasOwners(got.OwnerReferences, rb.OwnerReferences) ||
		got.RoleRef != rb.RoleRef || !slices.Equal(got.Subjects, rb.Subjects):
		return fmt.Errorf("RoleBinding %s %w", rb.Name, ErrOtherBinding)
	case !SameExpiry(got, rb, expires):
		return fmt.Errorf("RoleBinding %s %w", rb.Name, ErrOtherExpiry)
	}
	return nil
}

// SameExpiry reports whether two RoleBindings have the same value of the
// expires annotation, the annotation key expires, or neither has it.
func SameExpiry(a, b *rbacv1.RoleBinding, expires string) bool {
	av, aok := a.Annotations[expires]
	bv, bok := b.Annotations[expires]
	return aok == bok && av == bv
}

// earlierOwner reports whether refs holds an owner of the kind and name of an
// owner of want, but not of its UID: an object of the name deleted since.
func earlierOwner(refs, want []metav1.OwnerReference) bool {
	if hasOwners(refs, want) {
		return false
	}
	for _, w := range want {
		if slices.ContainsFunc(refs, func(r metav1.OwnerReference) bool {
			return r.Kind == w.Kind && r.Name == w.Name && r.UID != w.UID
		}) {
			return true
		}
	}
	return false
}

// hasOwners reports whether refs holds an owner of each UID of want.
func hasOwners(refs, want []metav1.OwnerReference) bool {
	for _, w := range want {
		if !slices.ContainsFunc(refs, func(r metav1.OwnerReference) bool { return r.UID == w.UID }) {
			return false
		}
	}
	return true
}
