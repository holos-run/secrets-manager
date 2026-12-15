// Package migrate moves an install of the secrets manager from its own
// annotation grants to Kubernetes RBAC, and back.
//
// Convert turns the share-users and share-roles annotations of an
// organization or project Namespace, and of the Secrets of a project, into
// the RoleBindings and ScheduledGrants of the kubernetes authorization mode,
// and reports every grant it skipped, narrowed or changed in meaning. Plan
// compares them with the live objects. Two callers use them:
//
//   - The controller, through Reconciler, applies the plan while the
//     authorization mode is shadow, so the RBAC follows the annotations both
//     ways: it writes what they ask for, and deletes the objects of the
//     migration source they no longer ask for. The shadow mode is not a dry
//     run: the RoleBindings are in force at once for anyone who calls the
//     Kubernetes API. In the annotations mode it applies only the deletes.
//   - secrets-manager migrate --dry-run prints the plan of every Namespace
//     for review, with the caller's credentials, reading Secrets as metadata
//     only.
//
// Reverse rebuilds the share annotations from the RoleBindings and
// ScheduledGrants in force, for a rollback from the kubernetes mode to the
// shadow mode that never grants again what was revoked after the move:
// secrets-manager migrate --reverse.
package migrate
