// Package controller is the secrets manager controller, the
// secrets-manager controller subcommand. It keeps the Kubernetes RBAC of
// organizations, projects and Secrets: RoleBindings are the source of truth
// of every grant in force, and the controller writes the ones no person
// writes themselves.
//
// Each reconciler is its own small type:
//
//   - NamespaceOwnerReconciler binds the creator of a new organization or
//     project owner.
//   - SecretRoleReconciler keeps the per-secret Roles of each Secret, and the
//     Secret the owner of every RoleBinding to them.
//   - DefaultSharingSinceReconciler stamps each project with the time from
//     which its default sharing applies.
//   - DefaultSharingReconciler applies a project's default sharing to a
//     Secret created after that time.
//   - ScheduledGrantReconciler writes the RoleBinding of a ScheduledGrant at
//     notBefore, and deletes it at expires.
//   - ExpiryReconciler deletes a RoleBinding past its expires annotation.
//   - ConsoleSecretsReconciler binds the console's ServiceAccount its rights
//     on Secrets in each project Namespace.
//
// Package migrate adds one more, through Options.NewMigration: in the shadow
// mode it converts the share annotations of organizations, projects and
// Secrets into RoleBindings and ScheduledGrants of the migration source.
//
// Every RoleBinding the controller writes carries the granted-by and source
// annotations, so an auditor can follow a grant past the controller to the
// person who asked. The admission policies under config/policy let only the
// controller write them, and fence what it may write.
//
// The controller grants people access only in the shadow and kubernetes
// authorization modes, the authorization-mode annotation of the policy
// param. In the annotations mode, the default, and when the param is
// missing, its reconcilers write no grant of a person; they only delete
// RoleBindings past their expiry, which takes access away and never grants
// it. ConsoleSecretsReconciler writes in every mode, and with no param: it
// grants the console, never a person.
package controller
