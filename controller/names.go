package controller

import (
	"github.com/holos-run/secrets-manager/console/bindings"
)

// creatorBindingName returns the name of the RoleBinding that makes the
// creator of an organization or project its owner.
func creatorBindingName(clusterRole string) string {
	return clusterRole + "-creator"
}

// scheduledGrantBindingPrefix starts the name of the RoleBinding of a
// ScheduledGrant.
const scheduledGrantBindingPrefix = "scheduledgrant-"

// ScheduledGrantBindingName returns the name of the RoleBinding a
// ScheduledGrant materializes.
func ScheduledGrantBindingName(grant string) string {
	if len(scheduledGrantBindingPrefix)+len(grant) > 253 {
		return scheduledGrantBindingPrefix + bindings.Hash(grant)
	}
	return scheduledGrantBindingPrefix + grant
}
