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
const scheduledGrantBindingPrefix = bindings.ScheduledGrantBindingPrefix

// ScheduledGrantBindingName returns the name of the RoleBinding a
// ScheduledGrant materializes, bindings.ScheduledGrantBindingName.
func ScheduledGrantBindingName(grant string) string {
	return bindings.ScheduledGrantBindingName(grant)
}
