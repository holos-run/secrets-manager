---
title: Access control
description: Who can read, change and share organizations, projects and secrets, the Kubernetes RBAC behind it, and how to read it in the audit log.
---

The secrets manager authorizes in one of three modes, which the operator
sets: `annotations`, the default, `shadow` and `kubernetes`. See
[Authorization modes](authorization-modes.md).

- In the **kubernetes** mode the console decides nothing itself. It calls
  the Kubernetes API as the signed-in person, through holos-authenticator,
  and the API server decides by plain Kubernetes RBAC. Every read and write
  lands in the Kubernetes audit log under the person's name.
- In the **annotations** and **shadow** modes the console decides from
  grants it keeps in annotations on Namespaces and Secrets, and calls the
  API as its own ServiceAccount. See
  [Access in the annotations and shadow modes](#access-in-the-annotations-and-shadow-modes).

The kubernetes mode matches Kubernetes: Kubernetes gives no write without
read, so neither does the secrets manager. Whoever may change or list a
Secret may read it. See
[ADR 014](../adrs/014-match-kubernetes-rbac.md).

## Organizations and projects

An **organization** is a Kubernetes Namespace named
`{namespace-prefix}{organization-prefix}{name}`, `holos-org-<name>` by
default, with the label `holos.run/resource-type=organization`.

A **project** is a Namespace named `{namespace-prefix}{project-prefix}{name}`,
`holos-prj-<name>` by default, with the label
`holos.run/resource-type=project`. The project name is in the
`holos.run/project` label. The optional `holos.run/organization` label
associates the project with an organization. It is not containment: an
organization's roles never reach its projects or their secrets
([ADR 007](../adrs/007-org-grants-no-cascade.md)).

A secret is an `Opaque` Secret in a project Namespace, with the label
`app.kubernetes.io/managed-by=holos.run`.

| Resource | Pattern | Flags | Defaults | Example (`--namespace-prefix=prod-`) |
|---|---|---|---|---|
| Organization | `{namespace-prefix}{organization-prefix}{name}` | `--namespace-prefix`, `--organization-prefix` | `holos-`, `org-` | `acme` → `prod-org-acme` |
| Project | `{namespace-prefix}{project-prefix}{name}` | `--namespace-prefix`, `--project-prefix` | `holos-`, `prj-` | `api` → `prod-prj-api` |

Give each install its own `--namespace-prefix` to run more than one in a
cluster. Set it to an empty string for the two-part `{type-prefix}{name}`
form.

`--metadata-domain` changes the domain of every label and annotation key the
secrets manager writes, and the value of `app.kubernetes.io/managed-by`. It
defaults to `holos.run`: `--metadata-domain=example.com` gives
`example.com/resource-type`. The examples on this page use `holos.run`.

## Access in the kubernetes mode

### Roles

Access is a RoleBinding of one of these roles in the organization's or the
project's Namespace. They are ClusterRoles, bound with RoleBindings, so each
reaches one Namespace.

| Role | Grants |
|---|---|
| `holos-project-viewer` | `get`, `list` and `watch` Secrets in the project. `get` the project Namespace. `get projects.secrets.holos.run`, the mark of a project member. |
| `holos-project-editor` | The viewer's, and `create`, `update` and `patch` Secrets. |
| `holos-project-owner` | The editor's, and `delete` Secrets. `get`, `list`, `watch`, `create`, `patch` and `delete` RoleBindings, and `get`, `list`, `watch`, `create` and `delete` ScheduledGrants: sharing. `update`, `patch` and `delete` the project Namespace. `update projects.secrets.holos.run`: the project's default sharing. |
| `holos-org-viewer` | `get` the organization Namespace, and `get organizations.secrets.holos.run`, the mark of a member. Nothing on Secrets. |
| `holos-org-editor` | The viewer's, and `update` and `patch` the organization Namespace. |
| `holos-org-owner` | The editor's, and `delete` the organization Namespace. RoleBindings and ScheduledGrants as a project owner has them: sharing the organization. `create projects.secrets.holos.run`: creating projects in the organization. |
| `holos-secret-<hash>-viewer` | A Role of one Secret: `get` it. |
| `holos-secret-<hash>-editor` | A Role of one Secret: `get`, `update` and `patch` it. |

What follows from them:

- **A project role reads every secret in the project.** `list` returns each
  Secret with its data, and Kubernetes cannot grant `update` without
  `get`. A project viewer reads every secret of the project, an editor
  also creates and changes them, and an owner also deletes and shares them.
- **Organization roles give nothing on projects or secrets.** An
  organization owner shares the organization and creates projects in it,
  and holds no project role by it.
- **A per-secret Role gives one Secret.** The controller keeps a viewer and
  an editor Role for each secret. There is no per-secret owner: deleting
  and sharing a secret are for the project's owners. A grant of Owner on a
  secret is written as editor, and the console says so.
- **The admission policies narrow the Namespace rules.** A person changes
  only the display name and the description of an organization or project
  Namespace, and the default sharing of a project if they are its owner.
- **Only the holos roles make a member.** The cluster's `view`, `edit` and
  `admin` roles, bound in a project Namespace, let a person read its
  Secrets through the API, but the console does not list the project for
  them. Cluster administrators hold every permission, and so read every
  secret.

| Action | Project viewer | Project editor | Project owner |
|---|---|---|---|
| See the project and list its secrets | Yes | Yes | Yes |
| Read secret data | Yes | Yes | Yes |
| Create and update secrets | - | Yes | Yes |
| Delete secrets | - | - | Yes |
| Share the project and its secrets | - | - | Yes |
| Change the project's display name, description and default sharing | - | - | Yes |
| Delete the project | - | - | Yes |

| Action | Organization viewer | Organization editor | Organization owner |
|---|---|---|---|
| See the organization | Yes | Yes | Yes |
| Change its display name and description | - | Yes | Yes |
| Share the organization | - | - | Yes |
| Create projects in it | - | - | Yes, with `holos-namespace-creator` |
| Delete it, once it has no projects | - | - | Yes |

| Action | Secret viewer | Secret editor |
|---|---|---|
| Read the secret | Yes | Yes |
| Update the secret | - | Yes |

The console lists a project and its secrets only to project members. A
person with only a per-secret grant reaches the secret by its link, or with
kubectl.

### Who can share

Sharing is writing a RoleBinding, as yourself:

- **Project owners** share the project and every secret in it. A project
  editor or viewer cannot share, and neither can the editor of one secret.
- **Organization owners** share the organization.
- **You grant only what you hold.** The API server's escalation check
  refuses a RoleBinding of a role with a permission you do not have. A
  project owner can make another project owner; an organization owner
  cannot grant a project role.
- **Each grant stands alone.** A save writes each grant on its own. The
  console saves the rest, and lists each grant it did not save with the
  reason, such as `permission denied: requires project owner`.
- **Grants go to people.** A person shares only with users and groups of
  the subject prefix, `oidc:` by default: an email address or an OIDC
  role. An admission policy refuses a holos role bound to a ServiceAccount
  or a `system:` group.

The console names a user `oidc:` and the email in lower case, and a role
`oidc:` and the role in lower case, as holos-authenticator names the person.
So `Alice@Example.com` and `alice@example.com` are one person.

### What people see

Only owners see who has access. An editor or viewer of an organization,
project or secret sees no grants, only their own role. In the annotations
and shadow modes everyone who can open them sees the grants: this changes
when an install moves to the kubernetes mode.

An owner sees every RoleBinding of a holos role in the Namespace, made in
the console or not, and every ScheduledGrant still to start.

### Read-only grants

The console shows some grants read-only. It never changes or removes them,
whatever a save names:

- a RoleBinding made outside the console, for example with kubectl or by a
  GitOps tool: one without the console's `app.kubernetes.io/managed-by`
  label or a controller's `holos.run/source` annotation;
- a RoleBinding of more than one subject;
- a grant to a subject who is not a person, such as a ServiceAccount or the
  `system:authenticated` group, shown with its kind and its name as the
  RoleBinding has it;
- a ScheduledGrant the controller refused, shown as not in force, with the
  reason.

Remove them with the tool that made them.

### Expiry and scheduled grants

- **An end time** is the `holos.run/expires` annotation of the RoleBinding,
  an RFC 3339 time. The controller deletes the RoleBinding at that time, in
  every mode. If it is late, the `SecretsManagerOverdueBindings` alert
  fires.
- **A start time in the future** is a ScheduledGrant. At its start the
  controller checks that the person who made it still holds every
  permission of the role, then writes the RoleBinding. If they no longer
  do, it refuses the grant, and owners see it read-only with the reason.
  Removing a ScheduledGrant before its start cancels it. Sharing the same
  grant again fails until the refused ScheduledGrant is deleted, for
  example with kubectl.
- **Changing an end time** patches the `holos.run/expires` annotation of the
  RoleBinding in place, so the grant is never missing. That annotation is
  the only part of a holos RoleBinding a person may change. To change
  anything else, remove the grant and share it again.

The controller learns a person's groups when they make a ScheduledGrant,
and checks those groups at its start. It sees a role the person lost
through RBAC, but not their removal from a group at the identity provider.

### Removing your own access

Owners may remove any grant, their own too. The console removes your own
grants last in a save. Nothing keeps a last owner: if you remove the grant
that makes you an owner, you lose that access when the save ends, and the
console shows the role you still hold. Another owner, or a cluster
administrator, can give it back.

### Creating organizations, projects and secrets

A person creates as themselves, and the controller finishes the job a
moment later:

- **Organizations.** A person needs `holos-org-creator` and
  `holos-namespace-creator`, bound to them with ClusterRoleBindings. The
  `--disable-org-creation`, `--org-creator-users` and `--org-creator-roles`
  flags do not apply in this mode.
- **Projects.** A person needs owner of the organization, and
  `holos-namespace-creator`.
- **Secrets.** A person needs project editor.

The controller binds the creator of an organization or project its owner,
from the `holos.run/creator` annotation, which an admission policy holds to
the user who created it. It makes the per-secret Roles of a new secret.
Until then the creator cannot read what they made. The console waits up to
5 seconds. If the controller is slower, the console says setup is still
finishing, and writes the other grants of the request once it can. If a
grant is still pending, share it again once setup is done.

### Default sharing

A project's default sharing is still a project setting, kept in its
`holos.run/default-share-users` and `holos.run/default-share-roles`
annotations, which only project owners change. The controller applies it to
each new secret as per-secret RoleBindings. It applies it only to secrets
created after it first saw the project in the shadow or kubernetes mode,
never to secrets that were already there.

### kubectl

Access is plain RBAC, so the same grants hold for anyone who calls the
Kubernetes API through holos-authenticator, with kubectl or another tool.
A project viewer can `kubectl get secrets` in the project. Owners can list
the grants with `kubectl get rolebindings,scheduledgrants` in the
Namespace.

## The audit log

In the kubernetes mode each request the console makes for a person reaches
the API server through holos-authenticator, which impersonates the person.
The audit event names the authenticator's credential in `user`, and the
person in `impersonatedUser`, with their groups. The authorization
annotations name the RoleBinding that allowed the request.

The events below are illustrative. They show the fields that matter, with
the rest left out, for a person `alice@example.com` in the group
`payments-team`, a project `payments` and the authenticator's
`holos-authenticator-impersonator` ServiceAccount. Your user names, groups
and Namespaces differ.

A read of one secret, `GetSecret`, at the `Metadata` level:

```json
{
  "kind": "Event",
  "apiVersion": "audit.k8s.io/v1",
  "level": "Metadata",
  "stage": "ResponseComplete",
  "verb": "get",
  "requestURI": "/api/v1/namespaces/holos-prj-payments/secrets/db-credentials",
  "user": {
    "username": "system:serviceaccount:holos-authenticator:holos-authenticator-impersonator",
    "groups": ["system:serviceaccounts", "system:serviceaccounts:holos-authenticator", "system:authenticated"]
  },
  "impersonatedUser": {
    "username": "oidc:alice@example.com",
    "groups": ["oidc:payments-team", "system:authenticated"]
  },
  "userAgent": "secrets-manager-console",
  "objectRef": {
    "resource": "secrets",
    "namespace": "holos-prj-payments",
    "name": "db-credentials",
    "apiVersion": "v1"
  },
  "responseStatus": {"code": 200},
  "annotations": {
    "authorization.k8s.io/decision": "allow",
    "authorization.k8s.io/reason": "RBAC: allowed by RoleBinding \"migration-holos-project-viewer-81fe18ddbf3b06d5cf82a68976554cf3/holos-prj-payments\" of ClusterRole \"holos-project-viewer\" to Group \"oidc:payments-team\""
  }
}
```

A list of the project's secrets, `ListSecrets`. A list returns every
Secret it matches with its data, so it is a read of each of them, though
the event names none:

```json
{
  "kind": "Event",
  "apiVersion": "audit.k8s.io/v1",
  "level": "Metadata",
  "stage": "ResponseComplete",
  "verb": "list",
  "requestURI": "/api/v1/namespaces/holos-prj-payments/secrets?labelSelector=app.kubernetes.io%2Fmanaged-by%3Dholos.run",
  "user": {"username": "system:serviceaccount:holos-authenticator:holos-authenticator-impersonator"},
  "impersonatedUser": {
    "username": "oidc:alice@example.com",
    "groups": ["oidc:payments-team", "system:authenticated"]
  },
  "userAgent": "secrets-manager-console",
  "objectRef": {"resource": "secrets", "namespace": "holos-prj-payments", "apiVersion": "v1"},
  "responseStatus": {"code": 200},
  "annotations": {
    "authorization.k8s.io/decision": "allow",
    "authorization.k8s.io/reason": "RBAC: allowed by RoleBinding \"migration-holos-project-viewer-81fe18ddbf3b06d5cf82a68976554cf3/holos-prj-payments\" of ClusterRole \"holos-project-viewer\" to Group \"oidc:payments-team\""
  }
}
```

A share: Alice, a project owner, gives `bob@example.com` viewer on the
project until the end of the year. At the `Request` level the event carries
the RoleBinding she wrote:

```json
{
  "kind": "Event",
  "apiVersion": "audit.k8s.io/v1",
  "level": "Request",
  "stage": "ResponseComplete",
  "verb": "create",
  "requestURI": "/apis/rbac.authorization.k8s.io/v1/namespaces/holos-prj-payments/rolebindings",
  "user": {"username": "system:serviceaccount:holos-authenticator:holos-authenticator-impersonator"},
  "impersonatedUser": {
    "username": "oidc:alice@example.com",
    "groups": ["oidc:payments-team", "system:authenticated"]
  },
  "userAgent": "secrets-manager-console",
  "objectRef": {
    "resource": "rolebindings",
    "namespace": "holos-prj-payments",
    "name": "migration-holos-project-viewer-18a38f39b66e64f53ec67c60052c8383",
    "apiGroup": "rbac.authorization.k8s.io",
    "apiVersion": "v1"
  },
  "requestObject": {
    "kind": "RoleBinding",
    "apiVersion": "rbac.authorization.k8s.io/v1",
    "metadata": {
      "name": "migration-holos-project-viewer-18a38f39b66e64f53ec67c60052c8383",
      "namespace": "holos-prj-payments",
      "labels": {"app.kubernetes.io/managed-by": "holos.run"},
      "annotations": {"holos.run/expires": "2027-01-01T00:00:00Z"}
    },
    "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "holos-project-viewer"},
    "subjects": [{"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": "oidc:bob@example.com"}]
  },
  "responseStatus": {"code": 201},
  "annotations": {
    "authorization.k8s.io/decision": "allow",
    "authorization.k8s.io/reason": "RBAC: allowed by RoleBinding \"holos-project-owner-creator/holos-prj-payments\" of ClusterRole \"holos-project-owner\" to User \"oidc:alice@example.com\""
  }
}
```

A refused request has `"decision": "forbid"` and a `403` response code.

The audit policy decides the level of each request. Log Secrets at
`Metadata`, never `Request` or above, or the log holds their data. Log
writes of RoleBindings, ScheduledGrants and Namespaces at `Request` to see
what each grant and setting was. In the kubernetes mode the console also
asks the API server about the person's memberships and roles with
SelfSubjectAccessReviews, one for each question, so expect those in the
log too.

### Following a grant back to a person

A RoleBinding a person writes, in the console or with kubectl, is in the
audit log under their name. The controller writes some RoleBindings that no
person writes themselves. Each carries two annotations that only the
controller may write, so an auditor can trust them:

- `holos.run/granted-by`: the person who asked, or the controller's own
  user where no one person did;
- `holos.run/source`: why the controller wrote it.

| `holos.run/source` | Binding | `holos.run/granted-by` | How to find the person |
|---|---|---|---|
| `creator` | `holos-org-owner-creator` or `holos-project-owner-creator` | the creator | The Namespace's `holos.run/creator` annotation names the same user, and the audit log has their `create` of the Namespace. |
| A ScheduledGrant's UID | `scheduledgrant-<name of the ScheduledGrant>` | the person who made the ScheduledGrant | The ScheduledGrant of that name, if it is still there, names them in `holos.run/creator`, and the audit log has their `create` of `scheduledgrants` with that name in the Namespace. |
| `default-sharing` | `holos-secret-<hash>-<tier>-<hash>`, owned by the Secret | the controller | The project's default sharing named the grant. The audit log has the `update` or `patch` of the project Namespace that set its `holos.run/default-share-users` or `holos.run/default-share-roles` annotation, by a project owner. |
| `migration` | `migration-<role>-<hash>`, or `holos-secret-<hash>-<tier>-<hash>` | the controller | The controller converted a share annotation in the shadow mode. The console's ServiceAccount wrote that annotation, so the person is in the console's own audit log, the `sharing_update`, `project_sharing_update` or `organization_sharing_update` action with their email ([Observability](observability.md)). |
| `migration` | `scheduledgrant-migration-<role>-<hash>` | the controller | A converted grant with a start time: the conversion wrote the ScheduledGrant `migration-<role>-<hash>`, and the controller wrote this binding at its start. The person is in the console's own audit log, as above. |
| none | any | none | A person wrote it: the audit log has their `create` of the RoleBinding. The console's bindings carry its `app.kubernetes.io/managed-by` label. |

After a rollback to the shadow mode the conversion adopts the bindings the
console wrote as a person in the kubernetes mode, of the grants the rebuilt
annotations ask for: it writes the `migration` source on them, and
`holos.run/granted-by` where they have none, which names the controller.
The person who made such a grant is in the Kubernetes audit log's `create`
of that RoleBinding's name, in the kubernetes mode.

## Access in the annotations and shadow modes

In these modes the console decides from grants it keeps in annotations, and
calls the Kubernetes API as its own ServiceAccount. The Kubernetes audit log
names that ServiceAccount, and the console's own log names the person
([Observability](observability.md)). Grants are evaluated in three tiers,
and the highest role wins.

ADR 014 supersedes this model for the kubernetes mode. Its rule that reading
a secret's data needs a grant on the secret itself still holds in these two
modes, until an install moves.

### Grant annotations

Grants are JSON annotations on the organization and project Namespaces and
on the Secrets:

| Annotation | Format | Description |
|---|---|---|
| `holos.run/share-users` | `[{"principal":"email","role":"role","nbf":ts,"exp":ts}]` | Grants to users |
| `holos.run/share-roles` | `[{"principal":"role","role":"role","nbf":ts,"exp":ts}]` | Grants to OIDC roles |

| Field | Type | Required | Description |
|---|---|---|---|
| `principal` | string | yes | Email address (users) or OIDC role name (roles) |
| `role` | string | yes | One of `viewer`, `editor`, `owner` |
| `nbf` | int64 | no | Unix time before which the grant is not in force |
| `exp` | int64 | no | Unix time at or after which the grant is not in force |

Principals match without case. Once the admission policies are installed,
only the console's ServiceAccount may write these annotations. The
platform ServiceAccounts of the policy param may also write them on the
organization and project Namespaces it names, but not on Secrets
([Authorization modes](authorization-modes.md#platform-serviceaccounts)).

### Secret access

1. **Per-secret grants**: read, write, delete and share the secret.
2. **Project grants**: limited. A viewer lists the secrets' metadata, an
   editor also creates and updates secrets, an owner also deletes and shares
   them. Reading a secret's data needs a grant on the secret itself.
3. **Organization grants**: never reach secrets.

| Project role | List | Read data | Create and update | Delete | Share |
|---|---|---|---|---|---|
| Viewer | Yes | No | No | No | No |
| Editor | Yes | No | Yes | No | No |
| Owner | Yes | No | Yes | Yes | Yes |

Creating a secret needs project editor or owner. The grants a create names
become the new secret's grants. They do not authorize the create.

### Project and organization access

Project grants authorize the project. Organization grants authorize the
organization alone, and never reach projects or secrets. A person sees a
project only with a project grant of at least viewer.

| Action | Viewer | Editor | Owner |
|---|---|---|---|
| See it | Yes | Yes | Yes |
| Change its display name and description | - | Yes | Yes |
| Delete it | - | - | Yes |
| Share it | - | - | Yes |

Creating a project needs owner of any project, or of the organization.
Organization creation is set by flags: by default every signed-in person
may create one. `--disable-org-creation` takes that away, and
`--org-creator-users` and `--org-creator-roles` name who still may. The
creator of an organization, project or secret becomes its owner.

### Example

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: holos-org-my-org
  labels:
    app.kubernetes.io/managed-by: holos.run
    holos.run/resource-type: organization
  annotations:
    holos.run/display-name: "My Organization"
    holos.run/share-users: '[{"principal":"alice@example.com","role":"owner"}]'
    holos.run/share-roles: '[{"principal":"dev-team","role":"editor"}]'
---
apiVersion: v1
kind: Namespace
metadata:
  name: holos-prj-my-project
  labels:
    app.kubernetes.io/managed-by: holos.run
    holos.run/resource-type: project
    holos.run/organization: my-org
    holos.run/project: my-project
  annotations:
    holos.run/display-name: "My Project"
    holos.run/share-users: '[{"principal":"bob@example.com","role":"viewer","exp":1735689600}]'
---
apiVersion: v1
kind: Secret
metadata:
  name: my-app-credentials
  namespace: holos-prj-my-project
  labels:
    app.kubernetes.io/managed-by: holos.run
  annotations:
    holos.run/share-users: '[{"principal":"carol@example.com","role":"viewer"}]'
```

- Alice owns `my-org`. She manages its grants, and holds nothing in its
  projects by it.
- `dev-team` edits `my-org`, with the same limit.
- Bob views `my-project`. He lists its secrets' metadata, but cannot read
  their data.
- Carol views `my-app-credentials`, and reads its data.

The same grants in the kubernetes mode, after the shadow mode converts
them: Alice and `dev-team` keep their organization roles, Bob reads every
secret in `my-project`, and Carol reads `my-app-credentials`.
`secrets-manager migrate --dry-run` reports each grant whose meaning
changes so ([Moving to Kubernetes RBAC](moving-to-kubernetes-rbac.md)).
