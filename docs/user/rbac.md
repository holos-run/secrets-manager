---
title: Access control
description: Organization, project and secret grants, and the permissions each role gives.
---

Holos Secrets Manager uses a three-tier access control model combining **organization-level grants**, **project-level grants**, and **per-secret sharing grants**.

## Organizations

An **organization** is a Kubernetes Namespace with the name `{namespace-prefix}{organization-prefix}{name}` (defaults: `holos-` namespace prefix, `org-` organization prefix) and the label `holos.run/resource-type=organization`. Permission grants are stored as annotations on the Namespace resource.

Organization grants authorize only organization-level operations (viewing the org, managing IAM bindings). They do **not** cascade to projects or secrets (see [ADR 007](../adrs/007-org-grants-no-cascade.md)). Users see only organizations where they have at least viewer-level access.

### Creating Organizations

Organization creation is controlled by CLI flags rather than grant-based authorization:

- `--disable-org-creation`: Disables the implicit grant that allows all authenticated principals to create organizations. Explicit creator lists are still honored when this flag is set.
- `--org-creator-users`: Comma-separated email addresses allowed to create organizations
- `--org-creator-roles`: Comma-separated OIDC role names allowed to create organizations

The creator is automatically added as owner on the new organization.

## Projects

A **project** is a Kubernetes Namespace with the name `{namespace-prefix}{project-prefix}{name}` (defaults: `holos-` namespace prefix, `prj-` project prefix) and the label `holos.run/resource-type=project`. Projects are global resources — the `holos.run/organization` label is optional and represents an IAM association, not a containment relationship. The project name is stored in the `holos.run/project` label. Permission grants are stored as annotations on the Namespace resource.

Project grants cascade to all secrets within the project. Users see only projects where they hold a project grant of at least viewer level. An organization grant does not show a project.

## Namespace Prefix Scheme

User-facing names are translated to Kubernetes namespace names using a three-part naming scheme: `{namespace-prefix}{type-prefix}{name}`. The optional `--namespace-prefix` flag enables multiple console instances (e.g., ci, qa, prod) to coexist in the same Kubernetes cluster by prepending a global prefix to all namespace names.

| Resource | Pattern | CLI Flags | Default | Example (`--namespace-prefix=prod-`) |
|---|---|---|---|---|
| Organization | `{namespace-prefix}{org-prefix}{name}` | `--namespace-prefix`, `--organization-prefix` | `holos-`, `org-` | `acme` → `prod-org-acme` |
| Project | `{namespace-prefix}{prj-prefix}{name}` | `--namespace-prefix`, `--project-prefix` | `holos-`, `prj-` | `api` → `prod-prj-api` |

With the default `--namespace-prefix=holos-`, namespace names include all three parts (for example, `holos-org-acme` and `holos-prj-api`). Set the flag to an empty string to use the two-part `{type-prefix}{name}` form.

Namespaces are distinguished by labels:
- `holos.run/resource-type`: `organization` or `project`
- `holos.run/organization`: the organization name (optional, on project namespaces)
- `holos.run/project`: the project name (on project namespaces)

The `--metadata-domain` flag changes the domain portion of every managed label
and annotation key, and the value of `app.kubernetes.io/managed-by`. It defaults
to `holos.run`; for example, `--metadata-domain=example.com` produces
`example.com/resource-type` and `example.com/share-users`. The path after the
slash is fixed.

## Access Evaluation

Grants on a resource authorize operations on **that resource level only**. Parent grants use scope-aware cascade — they do not implicitly grant full access to child resources.

### Secret access

Access to a secret is evaluated in this order:

1. **Per-secret grants** — Full secret permissions (read, write, delete, admin)
2. **Project grants (cascade)** — Limited: list metadata only (viewer), create/update (editor), delete/admin (owner). **Reading secret data always requires a direct per-secret grant.**
3. **Organization grants** — Never cascade to secrets

If no grant matches at any tier, access is denied.

### Project access

Access to a project is evaluated in this order:

1. **Project grants** — Full project permissions
2. **Organization grants** — Never cascade to projects. Org grants only authorize viewing the org resource itself.

### Role-per-scope cascade tables

Cascade behavior is defined by an explicit permission table per scope. Each table maps a parent role to the set of child permissions it grants.

#### Project role to secret permissions

| Project Role | `SECRETS_LIST` | `SECRETS_READ` | `SECRETS_WRITE` | `SECRETS_DELETE` | `SECRETS_ADMIN` |
|---|---|---|---|---|---|
| Viewer | yes | **no** | no | no | no |
| Editor | yes | **no** | yes | no | no |
| Owner | yes | **no** | yes | yes | yes |

`SECRETS_READ` is never cascaded — reading secret data always requires a direct per-secret grant.

Organization grants have no cascade tables — they never cascade to projects or secrets ([ADR 007](../adrs/007-org-grants-no-cascade.md)).

## Grant Annotations

Grants are stored as JSON annotations on Namespace and Secret resources:

| Annotation | Format | Description |
|---|---|---|
| `holos.run/share-users` | `[{"principal":"email","role":"role","nbf":ts,"exp":ts}]` | Per-user grants |
| `holos.run/share-roles` | `[{"principal":"role","role":"role","nbf":ts,"exp":ts}]` | Per-role grants |

Each grant is a JSON object with:

| Field | Type | Required | Description |
|---|---|---|---|
| `principal` | string | yes | Email address (users) or OIDC role name (roles) |
| `role` | string | yes | One of `viewer`, `editor`, `owner` |
| `nbf` | int64 | no | Unix timestamp before which the grant is inactive |
| `exp` | int64 | no | Unix timestamp at or after which the grant is inactive |

When `nbf` or `exp` is omitted, the grant has no time restriction for that bound.

## Roles

### Direct grant permissions

When a role is granted directly on a resource, it authorizes these operations:

| Role | Secrets Permissions | Project Permissions | Organization Permissions |
|---|---|---|---|
| Viewer | List, Read | List, Read | List, Read |
| Editor | List, Read, Write | List, Read, Write | List, Read, Write |
| Owner | List, Read, Write, Delete, Admin | List, Read, Write, Delete, Admin, Create | List, Read, Write, Delete, Admin |

### Cascade permissions (parent → child)

Parent grants do **not** implicitly grant full access to child resources:

| Parent Grant | Child: List metadata | Child: Read data | Child: Write | Child: Delete/Admin |
|---|---|---|---|---|
| Project → Secret | Viewer | Never | Editor | Owner |
| Org → Project | Never | Never | Never | Never |
| Org → Secret | Never | Never | Never | Never |

`PERMISSION_PROJECTS_CREATE` requires owner on **at least one existing project** or owner on the target organization (checked via a separate authorization path, not cascade).

Organization creation is controlled by CLI flags (`--disable-org-creation`, `--org-creator-users`, `--org-creator-roles`), not by grant-based authorization.

## Example: Organization with Project and Secrets

```yaml
# Organization namespace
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
# Project namespace (optionally associated with the organization)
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
    holos.run/description: "Production secrets"
    holos.run/share-users: '[{"principal":"bob@example.com","role":"viewer","exp":1735689600}]'
---
# Secret within the project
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

In this example:
- Alice has **owner** on `my-org` — this grants access to the org resource itself only; it does not cascade to projects or secrets
- Members of `dev-team` have **editor** on `my-org` — same scope restriction as above
- Bob has **viewer** on `my-project` — can view the project and list secret metadata, but **cannot read secret data** (requires a direct per-secret grant)
- Carol has **viewer** on `my-app-credentials` — can read the secret data via the direct per-secret grant

## Permission Matrix

### Secret Permissions

| Permission | Viewer | Editor | Owner |
|---|---|---|---|
| List secrets | Yes | Yes | Yes |
| Read secret data | Yes | Yes | Yes |
| Create secrets | - | Yes | Yes |
| Update secret data | - | Yes | Yes |
| Delete secrets | - | - | Yes |
| Update sharing grants | - | - | Yes |

### Project Permissions

| Permission | Viewer | Editor | Owner |
|---|---|---|---|
| List projects | Yes | Yes | Yes |
| Read project metadata | Yes | Yes | Yes |
| Update project metadata | - | Yes | Yes |
| Delete project | - | - | Yes |
| Update project sharing | - | - | Yes |
| Create new projects | - | - | Yes (on any project or org) |

### Organization Permissions

| Permission | Viewer | Editor | Owner |
|---|---|---|---|
| List organizations | Yes | Yes | Yes |
| Read organization metadata | Yes | Yes | Yes |
| Update organization metadata | - | Yes | Yes |
| Delete organization | - | - | Yes |
| Update organization sharing | - | - | Yes |
| Create new organizations | - | - | Via CLI flags only |

## Sharing in the kubernetes authorization mode

The grants above are share annotations, which the console evaluates in the
default `annotations` authorization mode and in `shadow`. In the
`kubernetes` authorization mode, Kubernetes RBAC decides instead: every
grant is a RoleBinding in the organization's or project's Namespace, which
the console writes with the signed-in person's own credentials, and the
Kubernetes API server allows or refuses it.

### Who shares

- **Project owners** share the project and every secret in it. A project
  editor or viewer cannot share, and neither can the owner of a single
  secret.
- **Organization owners** share the organization. Organization roles give
  nothing on projects or secrets.
- **Nobody grants more than they hold.** Kubernetes refuses a RoleBinding
  of a role with a permission the person does not have. Each grant of a
  save is decided on its own: the console saves the rest, and lists each
  grant it did not save with the reason, such as
  `permission denied: requires project owner`.
- An **Owner** grant on a secret gives Editor on that secret: deleting and
  sharing secrets are for the project's owners. The console says so when it
  saves one.

### What people see

Only owners see who has access. An editor or viewer of an organization,
project or secret sees no grants, only their own role. In the annotations
and shadow modes everyone who can open them sees the grants; this is a
change when an installation moves to the kubernetes mode.

An owner sees every RoleBinding of a holos role in the Namespace, including
ones made outside the console, for example with `kubectl`. The console
shows those as **read-only**: it never changes or removes them, whatever
a save names. Remove them with the tool that made them. A grant to a
subject who is not a person, such as a ServiceAccount or the
`system:authenticated` group, is read-only too, and shown with its kind
and its name as the RoleBinding has it.

### Time bounds

- A grant with an expiration is a RoleBinding with the
  `holos.run/expires` annotation; the controller deletes it when it expires.
- A grant with a not-before time in the future is a ScheduledGrant, which
  the controller turns into a RoleBinding at that time, if the person who
  made it still holds the role. Until then owners see it with its time
  bounds; removing it cancels it. If the controller refuses it, for example
  because that person no longer holds the role, owners see it read-only,
  marked not in force with the reason, and sharing the same grant again
  fails until the ScheduledGrant is deleted, for example with `kubectl`.
- Changing the expiration of an existing grant changes the
  `holos.run/expires` annotation of its RoleBinding in place, so the grant
  is never missing. Owners may change a holos RoleBinding only in that
  annotation: an admission policy refuses any other change to one, so
  remove the grant and share it again instead.

### Removing your own access

Owners may remove any grant, their own too. The console removes your own
grants last in a save, but nothing keeps a last owner: if you remove the
grant that makes you an owner, you lose that access when the save ends,
and the console shows the role you still hold. Another owner, or a
cluster administrator, can give it back.

### New organizations and projects

The grants named when creating an organization or project are written once
the controller has made the creator its owner. If that takes longer than a
few seconds, each grant is reported as pending: share the organization or
project again once it is set up.

### Default sharing

A project's default secret sharing is still a project setting, which only
project owners change. The controller applies it to each new secret.
