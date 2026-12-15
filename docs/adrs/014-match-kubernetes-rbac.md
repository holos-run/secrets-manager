# ADR 014: The Secrets Manager Matches Kubernetes RBAC

## Status

Accepted

Supersedes, for the kubernetes authorization mode, the rule that reading a
secret's data always requires a direct per-secret grant. That rule stays in
force in the annotations and shadow modes.

## Context

The console decided access itself, from grants it kept in the
`holos.run/share-users` and `holos.run/share-roles` annotations, and called
the Kubernetes API as its own ServiceAccount. Two problems followed.

- **The audit log named the console, not the person.** Every read and
  write of a Secret was the console's ServiceAccount to the API server. Who
  read what was only in the console's own log, which an auditor has to
  trust separately and join by hand.
- **Two models of access disagreed.** The console's model let a project
  role change a secret without reading it: project grants cascaded list,
  write, delete and share, but never read, which always needed a grant on
  the secret itself. Kubernetes RBAC cannot say that. `update` returns the
  Secret, `patch` returns it, a delete that does not finish at once returns
  it, and `list` returns every Secret with its data. Anyone with kubectl
  access, or a Kubernetes role such as `edit`, got access the console's
  model did not show.

The primary goal of the move is one consistent audit log: every decision is
the API server's, and every event names the person.

## Decision

In the kubernetes authorization mode the console decides nothing. It calls
the Kubernetes API as the person, through holos-authenticator, which
impersonates `oidc:<lowercased email>` with the groups `oidc:<lowercased
role>`. Access is plain RBAC, and the secrets manager matches Kubernetes:

1. **No write without read.** Kubernetes gives no write without read, so
   neither does the secrets manager. A role that may change or list a
   Secret may read it.
2. **Project roles read every secret in the project.** `holos-project-viewer`
   gets, lists and watches Secrets in the project; `holos-project-editor`
   also creates, updates and patches them; `holos-project-owner` also
   deletes them and shares.
3. **No per-secret owner tier.** A secret has a viewer Role (get) and an
   editor Role (get, update, patch), which the controller keeps. Deleting and
   sharing a secret are for the project's owners. A request for an owner
   grant on a secret is written as editor, and the response says so.
4. **Sharing is writing a RoleBinding as yourself.** No holos role carries
   `bind` or `escalate`. The API server's escalation check is the sharing
   rule: a person grants only what they hold. Each grant of a save succeeds
   or fails alone. The console adds no check of its own.

[ADR 007](007-org-grants-no-cascade.md) still holds. Organization roles grant
nothing on projects or Secrets.

## Consequences

- Every read and write of a Secret, and every grant, is an event in the
  Kubernetes audit log under the person's name. The controller marks each
  RoleBinding it writes for someone else with `holos.run/granted-by` and
  `holos.run/source`, so a grant leads back to a person.
- The console, kubectl and any other client of the API agree on who may do
  what, because the API server decides for all of them.
- A project viewer now reads every secret of the project. Installs that
  relied on project grants giving metadata only must review who holds them
  before they move. `secrets-manager migrate --dry-run` reports each
  converted grant whose meaning changes so.
- An owner grant on one secret no longer lets its holder delete or share it.
- Only owners see who has access: listing RoleBindings is an owner's
  permission.
- Rules RBAC cannot express are admission policies (Kubernetes 1.30 or
  later): who may create an organization or project, which metadata a
  person may change, that a Secret delete returns nothing, whom a holos role
  may be bound to, and how a person may change a grant in place.
- The annotations and shadow modes keep the console's model, with its
  per-secret read rule, until an install moves. The shadow mode counts every
  decision the two models make differently, and says which of them this
  decision is expected to cause.
