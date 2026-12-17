# The controller

`secrets-manager controller` keeps the Kubernetes RBAC of organizations,
projects and Secrets. It runs from the same binary and image as the console,
as its own Deployment of two replicas that elect a leader
(`config/deploy/controller`). The code is in `controller/`, one small
reconciler type for each job; `cli/controller.go` holds its flags.

RoleBindings are the source of truth for every grant in force. The controller
writes the ones no person writes themselves, and every one it writes carries
`holos.run/granted-by` (the person who asked, or the controller's own user
where no one person did) and
`holos.run/source` (a ScheduledGrant's UID, `creator`, `default-sharing` or
`migration`). Only the controller may write those two annotations
(`holos-secrets-manager-rolebinding-provenance`).

## Reconcilers

| Type | Watches | Does |
|------|---------|------|
| `NamespaceOwnerReconciler` | organization and project Namespaces | Binds the person in `holos.run/creator` to `holos-org-owner` or `holos-project-owner` (`<role>-creator`), then sets `holos.run/owner-bound`, so it binds them once. A `<role>-creator` binding already there that binds another role or subject is deleted and written again before the mark. A creator who is not a person (does not start with the subject prefix, such as a ServiceAccount) is marked but not bound. A Namespace with no creator, which the console's ServiceAccount may create, and the platform ServiceAccounts of the policy param may create in the Namespaces its `platformNamespaces` names ([authorization-modes.md](authorization-modes.md#platform-serviceaccounts)), is left as it is: no binding, no mark, no error. It never gets `holos.run/owner-bound`, and needs none: its grants are the platform's, or the console's. |
| `SecretRoleReconciler` | holos Secrets (metadata only), their Roles, RoleBindings | Keeps `holos-secret-<hash>-viewer` (get) and `-editor` (get, update, patch) for each holos Secret of a project; `<hash>` is the first 128 bits of the SHA-256 of the Secret's name in hex, and the name is in the Role's `holos.run/secret` annotation. Sets the Secret as owner, `blockOwnerDeletion: false`, of the Roles and of every RoleBinding to them. Deletes the RoleBindings to them owned by another Secret UID, or with no Secret owner and not created after the Secret (creation times have a resolution of one second, so the same second counts as before), so a recreated Secret never inherits old grants; it does so before it makes the Roles the new Secret's. A share written with a new Secret names the Secret its owner. |
| `DefaultSharingSinceReconciler` | project Namespaces | Stamps each project Namespace once with `holos.run/default-sharing-since`, the RFC 3339 time the controller first reconciles it in the shadow or kubernetes mode. Only the controller may set or change it (`holos-secrets-manager-namespace-create` and `-update`). |
| `DefaultSharingReconciler` | holos Secrets, their Roles, project Namespaces | Applies the project's `default-share-users` and `default-share-roles` once per Secret UID, recorded in `holos.run/default-sharing` on the viewer Role once every binding is written. A binding of the name to write already there that is not the Secret's, of the same role and subject, such as an earlier Secret's, is deleted and written again before the mark. One of the Secret that binds the same role and subject with another `holos.run/expires`, which a person wrote, is left as it is with a `DefaultSharingNotApplied` warning Event; one the controller wrote on an earlier attempt is written again. Users bind `oidc:<email>`, roles bind Group `oidc:<role>`, lowercased, as the authenticator names people and the console names a person's grant; a principal that names no person is skipped with a warning Event; viewer binds the viewer Role, editor and owner the editor Role. Each binding's `granted-by` is the controller's own user, never the Secret's creator, who may be an editor who granted nothing; the project owners' change of the default share annotations is in the audit log. Expired grants are skipped; grants with `exp` carry `holos.run/expires`; grants that start in the future are skipped with a warning Event. Applies only to a Secret created after the project's `default-sharing-since`; see below. |
| `ScheduledGrantReconciler` | ScheduledGrants, RoleBindings named for them | At `notBefore`, checks with one SubjectAccessReview per verb, resource and name of each rule of the live role that the requester (`holos.run/creator` and `holos.run/creator-groups`) still holds it, then writes `scheduledgrant-<name>` with `holos.run/expires`. Just before the reviews and the write it reads the ScheduledGrant again from the API server, and stops if it was deleted, is being deleted or was created again: deleting a ScheduledGrant cancels it. Before it writes, it checks again what the admission policy checks of a person's ScheduledGrant: the roleRef is a holos role of the Namespace's type (an organization ClusterRole in an organization; a project ClusterRole or a per-secret Role in a project), and the subject a User or Group of `rbac.authorization.k8s.io` whose name starts with the subject prefix; otherwise the grant is `Invalid`. Denied, a missing or invalid requester (one who is not a person: a user whose name does not start with the subject prefix, or starts with `system:`), an invalid role or subject, a name conflict and expiry are final. Requeues at the next boundary. Writes the binding at most once, and the status is the record of that: deleting the binding revokes the grant, which the reconciler reports with the final reason `Revoked` and never writes again. A ScheduledGrant the controller created itself, whose creator is the controller and whose source annotation is `migration`, is checked by asking the migration whether the annotation grant it was converted from still asks for it, in place of the reviews, and is `Denied` if not; its binding carries the `migration` source. |
| `ExpiryReconciler` | RoleBindings with `holos.run/expires` | Deletes a RoleBinding of a holos role in an organization or project Namespace once its RFC 3339 `holos.run/expires` has passed, in every authorization mode. `OverdueBindings` exports `secrets_manager_overdue_bindings`, the count still there past it; `config/monitoring` alerts on it and on the controller being absent. |
| `ConsoleSecretsReconciler` | project Namespaces, RoleBindings named `secrets-manager-console-secrets`, the policy param | Keeps, in each project Namespace, the RoleBinding `secrets-manager-console-secrets` of the ClusterRole of that name to the console's ServiceAccount, the `consoleServiceAccount` of the policy param, with `granted-by` the controller and source `console`: the console's only right on Secrets. Writes it in every authorization mode, since it grants the console and never a person; with no param, or a `consoleServiceAccount` that is no ServiceAccount, binds no one. Writes it again after a delete, and deletes and writes again a RoleBinding of that name that binds anything else. The kubernetes overlay leaves the ClusterRole out, so there the binding grants nothing. The controller fence lets it write that RoleBinding only under that name, in a project Namespace, to one ServiceAccount of the `secrets-manager` Namespace, and `holos-secrets-manager-rolebinding-subjects` refuses a person's binding of the ClusterRole. |
| `migrate.Reconciler` (package `migrate`, added through `Options.NewMigration`) | organization and project Namespaces, holos Secrets (metadata only), RoleBindings and ScheduledGrants of the `migration` source or of a name it writes, the policy param | In the shadow mode, converts the `share-users` and `share-roles` annotations of each Namespace and of its Secrets into RoleBindings and ScheduledGrants of the `migration` source, and deletes those whose grant is gone. In the annotations mode, only deletes those whose grant is gone; with no param or an unknown mode, and in the kubernetes mode, does nothing. Touches no object of another source. See [migration.md](migration.md). |

The re-check at `notBefore` reviews the requester with the groups recorded in
`holos.run/creator-groups` when the ScheduledGrant was created, which the
admission policy checked equal to the groups of that request. They are frozen:
the controller cannot learn a person's groups later, as the authenticator gives
them only with a request. So the re-check sees a role the requester lost
through RBAC, including a RoleBinding to one of their groups deleted, but not
their removal from a group at the identity provider.

Times come from a `clock.PassiveClock`, so the tests drive the boundaries
with a fake clock.

## Authorization modes

The controller reads the mode from the `holos.run/authorization-mode`
annotation of the policy param, `secrets-manager/secrets-manager-policy`, and
reconciles everything again when the param changes.

- `annotations` (the default, also when the param is missing or the mode
  unknown): the reconcilers write nothing. They still delete RoleBindings
  past their expiry: the `ExpiryReconciler` every expired binding of a holos
  role, and the `ScheduledGrantReconciler` the binding of its grant at
  `expires`. Deleting an expired grant only takes access away, so a grant
  never outlives its expiry because an install is in, or moved back to, this
  mode.
- `shadow`: everything but default sharing, which the console still writes to
  the share annotations of a new Secret; the reconciler only marks the Secret
  as handled. The migration converts the share annotations into RBAC, which
  carries those default grants too. The shadow mode is not a dry run: the
  RoleBindings are in force at once for anyone who calls the Kubernetes API.
- `kubernetes`: everything but the migration, which writes and deletes
  nothing: RoleBindings are the source of truth.

The migration also deletes, in the annotations mode, the RoleBindings and
ScheduledGrants of a grant revoked in the console, so the bindings it wrote
in the shadow mode never outlive their grant; it writes nothing there, and
does nothing at all when the param is missing or its mode unknown.

## Default sharing applies to new Secrets only

The console applies a project's default sharing to a Secret when it creates
it, never to Secrets that already exist. The controller keeps that rule with
the `holos.run/default-sharing-since` stamp on each project Namespace, the
time it first reconciled the project in the shadow or kubernetes mode. It
applies the project's default sharing only to a Secret whose
`creationTimestamp` is strictly after the stamp; a Secret of the same second
or earlier is marked as handled with no RoleBindings. Until a project is
stamped, its Secrets wait, and the stamp requeues them.

So a Secret created in the annotations mode, before the controller ran, never
gets the defaults, whether the install moves to `kubernetes` through `shadow`
or straight from `annotations`, and neither does an existing Secret a person
labels `app.kubernetes.io/managed-by` later. A Secret created after the stamp
and labelled later does get them, as the console gives them to a Secret it
creates.

## Cache and RBAC

The cache holds organization and project Namespaces (by label), holos Secrets
as metadata only (by the managed-by label), the per-secret Roles (by the
managed-by label the controller sets), every RoleBinding and ScheduledGrant,
and the policy param alone. The cache refuses a read of a type it has no
informer for, so no code path can start an informer of Secrets with their
data.

RoleBindings and ScheduledGrants are cached cluster-wide, in every Namespace.
An informer selects objects by their own labels and fields, or by a fixed list
of Namespaces, but not by the labels of their Namespace, and organization and
project Namespaces are known only by their labels and come and go at any time.
A RoleBinding a person writes carries no label the controller could select it
by. That is acceptable:

- The controller's ClusterRole already grants list and watch of RoleBindings
  and ScheduledGrants in every Namespace, so the cache reads nothing its
  ServiceAccount could not. Neither holds secret data.
- The reconcilers act only on RoleBindings and ScheduledGrants in organization
  and project Namespaces, and the controller fence
  (`holos-secrets-manager-controller-rbac`) refuses any controller write of a
  Role or RoleBinding elsewhere.
- The cost is memory for every RoleBinding of the cluster, with managed fields
  stripped, which is small next to what a cluster's own controllers cache.

RBAC cannot grant list and watch of metadata only: the controller's
`list`/`watch secrets` would return data too, in every Namespace. It holds no
`get` on Secrets. It may `get` the holos ClusterRoles it binds, by name, to
re-check a ScheduledGrant against the live role.

The migration creates its ScheduledGrants with the controller's own groups
in `holos.run/creator-groups`, as the admission policy requires, which it
learns once with a SelfSubjectReview; every authenticated user may create one
through the default `system:basic-user` ClusterRole. The review also checks
the controller runs as its `--controller-user`.

Each replica serves its metrics on `:8443` over HTTPS, with a self-signed
certificate, through controller-runtime's authentication and authorization
filter: a scrape needs a bearer token the API server authenticates (a
TokenReview) and authorizes for `get` on the `/metrics` non-resource URL (a
SubjectAccessReview), so the controller's ClusterRole may create both. Bind
`secrets-manager-controller-metrics-reader` to the ServiceAccount of the
Prometheus that scrapes it; `config/monitoring` scrapes with that token and
skips verifying the self-signed certificate. A cert-manager certificate is the
production choice.

All informers list at start, so the controller reconciles every object when it
starts or takes the lease, and again at controller-runtime's sync period.

## Running and testing

`./cmd` embeds the built web UI, `console/dist`, which git does not hold:
run `make generate` once in a checkout first. For the same reason `go run`
of the module at a version does not build; operators use the binary of the
release image.

```bash
go run ./cmd controller --help
KUBECONFIG=~/.kube/config go run ./cmd controller --leader-elect=false
```

Run it with the same `--namespace-prefix`, `--organization-prefix`,
`--project-prefix` and `--metadata-domain` as the console, and the
`--subject-prefix` and `--controller-user` of the policy param.

The tests in `controller/` start envtest, install `config/crd`, `config/rbac`,
`config/deploy` and `config/policy`, and run each reconciler against the API
server as the impersonated controller ServiceAccount, reading from the
controller's own cache. `TestRun` runs the whole controller with leader
election. There is no garbage collector in envtest, so the objects of a deleted
owner stay, as they may for a while in a cluster.

The tests in `migrate/` install the same bases and run the migration the same
way, and their `TestRun` runs the whole controller with it.

```bash
KUBEBUILDER_ASSETS="$(make -s envtest)" go test -race ./controller ./migrate
```
