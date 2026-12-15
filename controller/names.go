package controller

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"

	rbacv1 "k8s.io/api/rbac/v1"
)

// The two tiers of a per-secret Role.
const (
	SecretViewer = "viewer"
	SecretEditor = "editor"
)

// secretRoleNamePattern matches the name of a per-secret Role, as the
// controller fence and the ScheduledGrant policy do.
var secretRoleNamePattern = regexp.MustCompile(`^holos-secret-[a-z0-9]+-(viewer|editor)$`)

// SecretRoleName returns the name of the per-secret Role of a tier, viewer
// or editor, for a Secret: holos-secret-<hash>-<tier>, where the hash is the
// first 128 bits of the SHA-256 of the Secret's name in hex. A Secret name is
// up to 253 characters and may hold dots; the hash keeps the Role name short
// and in the alphabet the admission policies match.
func SecretRoleName(secret, tier string) string {
	return "holos-secret-" + shortHash(secret) + "-" + tier
}

// shortHash returns the first 128 bits of the SHA-256 of s in hex.
func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:16])
}

// secretBindingName returns the name of the RoleBinding of a per-secret Role
// to a subject: the Role's name and a hash of the subject, so the binding of
// a role to a subject has one name.
func secretBindingName(role string, subject rbacv1.Subject) string {
	return role + "-" + shortHash(subject.Kind + ":" + subject.Namespace + ":" + subject.Name)[:12]
}

// creatorBindingName returns the name of the RoleBinding that makes the
// creator of an organization or project its owner.
func creatorBindingName(clusterRole string) string {
	return clusterRole + "-creator"
}

// scheduledGrantBindingPrefix starts the name of the RoleBinding of a
// ScheduledGrant.
const scheduledGrantBindingPrefix = "scheduledgrant-"

// scheduledGrantBindingName returns the name of the RoleBinding a
// ScheduledGrant materializes.
func scheduledGrantBindingName(grant string) string {
	if len(scheduledGrantBindingPrefix)+len(grant) > 253 {
		return scheduledGrantBindingPrefix + shortHash(grant)
	}
	return scheduledGrantBindingPrefix + grant
}
