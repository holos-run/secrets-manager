# Migrating from annotation grants to Kubernetes RBAC

An install moves from the console's own access control, the `share-users`
and `share-roles` annotations, to plain Kubernetes RBAC through three
authorization modes. The mode is the `holos.run/authorization-mode`
annotation of the policy param, the ConfigMap
`secrets-manager/secrets-manager-policy` (`config/policy/params.yaml`), which
`controller.Config.Mode` reads:

| Mode | Who decides | What the migration does |
|------|-------------|-------------------------|
| `annotations` (default) | the share annotations | prunes only: deletes the objects of the migration source whose grant is gone, and writes nothing |
| `shadow` | the share annotations, in the console | converts the annotations into RoleBindings and ScheduledGrants, and prunes them |
| `kubernetes` | RoleBindings | nothing; `migrate --reverse` rolls back to `shadow` |
| no param, or a mode not one of these | the share annotations | nothing |

**The shadow mode is not a dry run.** The console still decides from the
annotations, but the RoleBindings the controller writes are in force at once
for anyone who calls the Kubernetes API, with kubectl or otherwise. Entering
the shadow mode is the change a board approves, and `migrate --dry-run` is
its evidence.

How the console decides in each mode, the console's `--authorization-mode`
ceiling, and the shadow mode's disagreement metrics are in
[authorization-modes.md](authorization-modes.md).

The code is in `migrate/`. `Converter.Convert` turns the annotations of one
Namespace and its Secrets into objects, `Converter.Plan` compares them with
the live objects, `Reconciler` applies the plan in the controller, and
`DryRun`, `PlanReverse` and `ApplyReverse` back the `secrets-manager migrate`
subcommand (`cli/migrate.go`).

## The conversion

Each grant of a share annotation becomes one object in its Namespace:

| Annotation grant | Object |
|------------------|--------|
| `share-users` principal `alice@example.com` | subject `User oidc:alice@example.com` |
| `share-roles` principal `Platform` | subject `Group oidc:platform` |
| organization viewer, editor, owner | `holos-org-viewer`, `-editor`, `-owner` |
| project viewer, editor, owner | `holos-project-viewer`, `-editor`, `-owner` |
| Secret viewer | the Secret's `holos-secret-<hash>-viewer` Role |
| Secret editor or owner | the Secret's `holos-secret-<hash>-editor` Role |
| no `nbf` | a RoleBinding |
| `nbf`, past or future | a ScheduledGrant of the controller, `notBefore` = `nbf` |
| `exp` | `holos.run/expires` on the RoleBinding, `expires` of the ScheduledGrant |
| `exp` passed, or not after `nbf` | nothing |

The subject prefix is the param's `subjectPrefix`. Principals are lowercased:
the console compares them without case, the API server exactly, so the
authenticator must give lowercased names too (for example a claim mapping of
`claims.email.lowerAscii()`). Grants that fold to the same role and subject
are one object, with the later expiry. A grant with a `nbf` is a
ScheduledGrant whether `nbf` has passed or not, so the kind of a grant's
object never changes with time; one that has started is written at once.

Every object carries the `app.kubernetes.io/managed-by` label of the
metadata domain and `holos.run/source: migration`; RoleBindings carry
`holos.run/granted-by`, the controller's user, as the console's ServiceAccount
wrote the annotation and the person who asked is in the console's audit log.
A per-secret object has the Secret as its owner, `blockOwnerDeletion: false`.

Conversion reports each grant it could not carry over as it was:

- **skipped**: expired, never in force, a `nbf` or `exp` outside the years
  0000 to 9999, which no Kubernetes time holds, an empty principal or one with white
  space or control characters, a name that is not a person's (it would start
  with `system:`), an unknown role, or an annotation that is not a JSON list.
- **narrowed**: a Secret owner is an editor of the Secret: get, update and
  patch. Deleting and sharing a Secret are for the project's owners.
- **changed**: a principal was lowercased; and a project grant, as
  `holos-project-*` grants get, list and watch of every Secret in the
  project, which return Secret data, where the annotation grant gave a
  Secret's data only with a grant on the Secret. Organization grants never
  cascade to projects, as in the annotations mode.

The conversion reads the share annotations whoever wrote them: the
console's ServiceAccount, or a platform ServiceAccount of the policy param
syncing them from git in a Namespace the param names ([authorization-modes.md](authorization-modes.md#platform-serviceaccounts)).

The project's `default-share-users` and `default-share-roles` are not
converted: they are templates, not grants. In the shadow mode the console
still writes them into the share annotations of each new Secret, and the
`DefaultSharingReconciler` only marks the Secret, so conversion carries them
once and nothing applies them twice.

## Idempotence and pruning

Names are derived from the grant: a RoleBinding is
`migration-<role>-<hash of kind and subject>`, a ScheduledGrant
`migration-<role>-<hash of kind, subject, nbf and exp>`, the hash being the
first 128 bits of a SHA-256 in hex, as in the names of the per-secret Roles.
The same annotations give the same objects under the same names, so a second
reconcile writes nothing. Two grants of different roles or subjects under one
name, which only a collision of the hash gives, are never merged: the second
is a conflict, reported and not written.

In the kubernetes mode the console writes an owner's grant of an
organization or project under the same name, as the person, with the
managed-by label and no source annotation, which only the controller may
write ([authorization-modes.md](authorization-modes.md#sharing)), and a
Secret's grant under the name of the per-secret RoleBinding. After a
rollback to the shadow mode the annotations ask for that grant, and `Plan`
adopts the person's binding: one with the managed-by label and no source
annotation that binds the role of the grant to its subject alone, under the
name conversion writes or, for a Secret's grant, the name of the per-secret
RoleBinding. It writes the migration source on it, with the provenance,
expiry and owners of the grant, and writes no second binding beside it. It
keeps a `holos.run/granted-by` the binding has (`updateMeta`); the console's
bindings have none, as the provenance policy lets only the controller write
it, so an adopted binding names the controller, and the person who asked is
in the Kubernetes audit log's `create` of that RoleBinding's name. From
then on the binding is of the migration source, and goes when the
annotations no longer ask for the grant. The controller's own bindings, of
the creator and of default sharing, carry a source and are never adopted.

`Plan` touches only objects of the migration source: RoleBindings whose
`holos.run/source` is `migration`, which the provenance policy lets only the
controller write, and ScheduledGrants whose creator is the controller and
whose source is `migration`, which the ScheduledGrant policy lets only the
controller create, and the bindings it adopts, above. It creates what is
missing, updates labels, provenance, expiry and owners, deletes objects of
the migration source the annotations no longer ask for, and keeps the
RoleBinding a kept ScheduledGrant wrote. Any other object of a name to write
that is not of the migration source is a conflict:
it is left as it is, with a warning Event on the Namespace. So the RBAC
follows the annotations both ways: a binding deleted by hand in the shadow
mode is written again, and a ScheduledGrant that ended `Revoked`, `Denied`
or `InvalidRequester` is created again while the annotations ask for it, as
is one that ended in `Conflict` once the RoleBinding of its name is gone;
while that RoleBinding is there it is a conflict. One that ended `Invalid` is
left as it is and reported, as the controller would refuse the same spec
again, and one that ended `Expired` is pruned once its `exp` has passed.

The reconciler works per Namespace. It runs again when the Namespace or one
of its holos Secrets changes; when a RoleBinding or ScheduledGrant in it
changes that is of the migration source or of a name it writes
(`migration-*`, `scheduledgrant-migration-*`), so removing an object in the
way of a grant writes the grant; when a RoleBinding in it changes that has
the managed-by label and no source, which it may adopt; when the param
changes; and at the next expiry of a grant. An object it fails to write or delete does not stop the
others: it applies the whole plan, then returns every error, and is retried.
It reads the mode from the cache, and again from the API server just before
it writes; if they differ it writes nothing, and runs again when the cache
sees the param change.

## Leaving the shadow mode

An install moved from the shadow mode back to the annotations mode keeps the
migration RoleBindings, and they stay in force for anyone who calls the
Kubernetes API. So in the annotations mode the reconciler still prunes: it
applies only the deletes of the plan, so a grant revoked in the console loses
its RoleBinding and ScheduledGrant, and it never creates or updates an object
there. It does so only when the param says `annotations`. With the param
missing, or a mode it does not know, it deletes nothing, so a param deleted by
accident does not remove every migration binding at once. In the kubernetes
mode it deletes nothing: RoleBindings are the source of truth, and owners
manage them.

To abandon the migration and remove every object of the migration source, set
the mode to `annotations` first, so nothing writes them again, then delete
the ScheduledGrants before the RoleBindings, so none is written in between,
as a cluster administrator:

```bash
for kind in scheduledgrants rolebindings; do
  kubectl get "$kind" -A -o jsonpath='{range .items[?(@.metadata.annotations.holos\.run/source=="migration")]}{.metadata.namespace}{" "}{.metadata.name}{"\n"}{end}' |
    while read -r ns name; do kubectl delete "$kind" -n "$ns" "$name"; done
done
```

Replace `holos.run` with the install's metadata domain. Only the controller
writes the `migration` source, so this deletes no binding a person or another
source wrote. The per-secret Roles stay; they grant nothing without a binding.

## Grants that start later

A ScheduledGrant names a requester, and the `ScheduledGrantReconciler`
refuses one who is not a person and re-checks a person with
SubjectAccessReviews at `notBefore`. A converted grant has no person behind
it, so:

- The controller creates it with `holos.run/creator` its own user and
  `holos.run/creator-groups` its own groups, which it learns with a
  SelfSubjectReview, as the ScheduledGrant policy demands of every creator.
  The policy makes the creator equal the user creating it, so no one else can
  create a ScheduledGrant the controller is the requester of; no policy
  changed.
- The reconciler accepts the controller as the requester only of a
  ScheduledGrant with `holos.run/source: migration`, and only when the
  migration is set up (`controller.Options.NewMigration`); otherwise the
  grant is `InvalidRequester`.
- At `notBefore`, in place of the reviews, it asks the migration whether the
  conversion of the live annotations, from the cache, still wants a
  ScheduledGrant of that name and spec. If not, the grant is `Denied`.
- Its RoleBinding carries the `migration` source and the managed-by label,
  so the conversion prunes it with the ScheduledGrant once the annotation
  grant is gone.

A migration ScheduledGrant created in the shadow mode is still written at
`notBefore` after the move to the kubernetes mode, which is why a grant with
`nbf` is not simply written by the conversion when it starts. There it is
written with no requester's SubjectAccessReviews: the controller asks only
whether the share annotations, which no longer decide and which the console
no longer writes, still ask for it. Owners see it, as `kubectl get
scheduledgrants` in the Namespace with `holos.run/source: migration`, and
cancel it by deleting it before `notBefore`, or revoke it by deleting its
RoleBinding after.

## Per-secret Roles

The `SecretRoleReconciler` writes the per-secret Roles in the shadow mode. A
RoleBinding to a Role not yet written is valid and grants nothing until the
Role is there. Migration bindings to per-secret Roles are owned by their
Secret's UID, so the `SecretRoleReconciler` keeps them whatever their
creation time, including in the Secret's own second. A Secret deleted and
created again has a new UID: the `SecretRoleReconciler` deletes the old
Secret's bindings, and the conversion writes those of the new Secret's
annotations, or moves the owner of a binding of the same name to the new
Secret.

## migrate --dry-run

The command is the `secrets-manager` binary of the release image,
`/bin/secrets-manager`. `go run` or `go install` of
`github.com/holos-run/secrets-manager/cmd@<version>` does not build: the
binary embeds `console/dist`, the built web UI, which is not in the module.
In a checkout, run `make generate` before `go run ./cmd migrate`.

```bash
secrets-manager migrate --dry-run [--kubeconfig PATH] [--context NAME]
```

It reads the install's names from the policy param, then prints, as a stream
of YAML documents grouped by Namespace, the per-secret Roles and the
RoleBindings and ScheduledGrants the controller writes in the shadow mode,
each after a comment marking it `create`, `update`, `unchanged` or `delete`
against the cluster. It ends with a summary and every finding: grants
skipped, narrowed or changed, and conflicts. Run it before entering the shadow
mode, for the board, and again after, where everything should be `unchanged`.

It writes nothing. It runs as the caller, who needs list on namespaces,
secrets, roles, rolebindings and scheduledgrants, and get on the param. It
lists Secrets as `PartialObjectMetadata` through the metadata API, and never
reads Secret data; RBAC cannot grant list of metadata only, so a reviewer's
`list secrets` would also allow reading data, which the command does not do.

## migrate --reverse

```bash
secrets-manager migrate --reverse --dry-run   # print the annotation changes
secrets-manager migrate --reverse             # write them, then set the mode to shadow
```

A rollback from the kubernetes mode cannot simply set the mode back: the
annotations are as they were at the move, and would grant again every grant
revoked since. `--reverse` rebuilds the share annotations of every
organization, project and holos Secret from the RBAC in force, then sets the
mode to shadow, where the conversion makes the RBAC follow the rebuilt
annotations.

Roll the console back with it: apply the console's shadow overlay,
`config/deploy/console/shadow`, before `--reverse` lowers the mode, then set
the console's `--authorization-mode` to `shadow`. The kubernetes overlay
gives the console's ServiceAccount no access to Secrets, so a console that
follows the marker down to the shadow mode while it still runs with that
overlay fails every Secret and Namespace call
([authorization-modes.md](authorization-modes.md#rolling-back)).

Before it writes, `--reverse` asks the API server, with a
SelfSubjectAccessReview as the console's ServiceAccount, impersonated as its
writes are, whether it may `patch` each Namespace and Secret it changes. If it
may not patch any of them, it names each one, writes nothing, leaves the mode
at `kubernetes` and exits non-zero, so a gap in the console's rights, such as
an overlay that leaves out `secrets-manager-console-secrets` or a project the
controller has not bound the console in, is found before anything changes
rather than half way.
`--reverse --dry-run` prints the same list after the annotation changes. Each
later pass checks again before it writes.

It rebuilds from every RoleBinding of a holos role of the Namespace's type to
a User or Group of a person, whatever its source: migration, creator, default
sharing, a ScheduledGrant, or a person with kubectl, as RoleBindings are the
source of truth in the kubernetes mode and grants made there must survive.
It adds every migration ScheduledGrant not yet written and not final, with
its `notBefore` as `nbf`.

A ScheduledGrant a person created is not put in the annotations: it stays a
ScheduledGrant, and is reported `kept`. In the annotations the conversion
would write it at `nbf` as the controller, with no requester to check; as a
ScheduledGrant the controller checks at `notBefore`, with SubjectAccessReviews,
that the person who asked still holds the role. The console does not show
it, as the annotations do not hold it, and its RoleBinding is in force for the
Kubernetes API from `notBefore`, of the ScheduledGrant's source, so the
conversion never prunes it; an owner cancels it by deleting it.

A RoleBinding past its expiry, a subject that is not a
person, a role that is not a holos role (such as `edit` or `admin`), a role
of the wrong Namespace type, a per-secret Role of no holos Secret, or an
`expires` that is not an RFC 3339 time is skipped and reported. Each such
binding but the expired one stays in force after the rollback, unless it is
of the migration source, which the conversion deletes; the report says which,
as the annotations, and so the console, do not show it. A principal holds one grant of an annotation: of two, the
higher role, then the one that starts first and ends last.

The creator of a Secret created in the kubernetes mode, whose
`holos.run/creator` annotation is their user name, reads it by their project
role, which the annotations do not cascade to a Secret's data, and has no
grant of it. So `--reverse` gives the creator, on the Secret, the role of
their own project grant, with its `nbf` and `exp`, unless a grant of their
own on the Secret is higher: what RBAC gave them at the rollback, and no
more. A creator RBAC holds no project grant of, or one only through a group,
whose members the annotations do not show, gets nothing; the Secret is
reported `skipped` for them, as they lose the read. Anyone else who read a
Secret by their project role alone loses it too, as the annotations do not
cascade it.

A grant of the annotations that RBAC holds as it was converted is kept as
written: its case, a `nbf` that has passed, and a Secret owner, which RBAC
holds as an editor. An expired grant, which grants nothing, is kept for the
console to show. Any other grant of the annotations is removed and reported:
RBAC no longer holds it.

It refuses unless the mode is kubernetes. It writes each object with a JSON
merge patch at the resource version it read, Secrets through the metadata
API, so a concurrent change fails it; run it again. RBAC read once may be
stale by the time the annotations are written: a RoleBinding deleted with
kubectl during the run would still be in them, and the conversion would
write it again. So after writing it reads RBAC again and writes what
changed, pass after pass, until a pass finds nothing to change, and prints
the changes of each further pass. Only then does it set the mode to shadow,
with an update at the resource version of the param it read before that
last pass, so the update fails if the param changed since, and only if the
mode is still kubernetes. If RBAC still changes after five passes it fails
and leaves the mode as it is.

A write to RBAC between the last pass and the change of the mode is still
not seen, so stop writes first: the console's, and anyone's to RoleBindings
and ScheduledGrants in organization and project Namespaces. After the
rollback, run `migrate --dry-run` and check that the plan deletes nothing it
should keep and creates nothing revoked.

The conversion adopts the bindings people wrote through the console, above,
so a grant revoked in the console in the shadow mode after a rollback loses
its binding. Bindings of other sources stay after the rollback, and the
conversion writes a migration binding beside each, as the rebuilt
annotations ask: a grant revoked in the console after the rollback loses the
migration binding, and an owner must also delete the binding of the other
source, such as one of default sharing or a person's written with kubectl.

A platform ServiceAccount of the policy param that syncs the share
annotations of a Namespace from git writes git's back on its next sync, over
the rebuilt annotations, and the conversion then makes the RBAC follow git:
grants made in the kubernetes mode and not in git lose their migration
bindings. Put them in git before the rollback, or stop the platform's sync of
those Namespaces with the other writes.

Never set the mode from kubernetes to shadow by hand: the conversion would
grant again from the stale annotations.

## Identities

| Step | Runs as | Needs |
|------|---------|-------|
| conversion, in the controller | `secrets-manager-controller` | its ClusterRole, the controller fence, and `selfsubjectreviews` create (`system:basic-user`) |
| `migrate --dry-run` | the caller's kubeconfig | list namespaces, secrets, roles, rolebindings, scheduledgrants; get the param |
| `migrate --reverse`, reads | the caller | as `--dry-run` |
| `migrate --reverse`, share annotations | `secrets-manager-console`, impersonated by the caller | the caller: impersonate that ServiceAccount; the console: patch namespaces, which `config/deploy/console/annotations` (and so `shadow`) grants, and patch secrets in each project, `secrets-manager-console-secrets`, which those overlays ship and the controller binds in each project; `kubernetes` grants neither; apply `config/deploy/console/shadow` before the rollback |
| `migrate --reverse`, the mode | the caller | system:masters, or `holos-policy-param-writer` and update of the ConfigMap |
| entering the shadow mode | an operator | as the mode step above: `kubectl annotate configmap -n secrets-manager secrets-manager-policy holos.run/authorization-mode=shadow --overwrite` |

The admission policies let only the console's ServiceAccount write the share
annotations, also to cluster administrators; the reverse writes them as it,
so the audit log names the operator as the impersonator, and no policy is
weakened. A cluster administrator holds the impersonation and the param.

## Testing

```bash
go test ./migrate                                         # conversion, plan, reverse: unit tests
KUBEBUILDER_ASSETS="$(make -s envtest)" go test -race ./migrate
```

The envtest tests install the CRDs, ClusterRoles, deploy RBAC and admission
policies, run the reconcilers as the impersonated controller and write share
annotations as the impersonated console, as in a cluster. `TestDryRun` fails
any read of Secret data.
