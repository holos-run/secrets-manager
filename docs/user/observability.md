---
title: Observability
description: Audit log attributes and actions, and how to query them in Datadog.
---

## Structured Log Attributes

### `resource_type`

Every audit log event includes a `resource_type` attribute identifying the
category of resource involved in the operation. This attribute enables faceted
search and filtering in log aggregation systems like Datadog.

| Value          | Description                          |
|----------------|--------------------------------------|
| `secret`       | Secret CRUD and sharing events       |
| `project`      | Project CRUD and sharing events      |
| `organization` | Organization CRUD and sharing events |

Project and organization actions start with `project_` and
`organization_`. Each action below has a `project_` and an
`organization_` form, but `project_default_sharing_update` and
`project_default_sharing_denied`, which only projects have:

| Action | Level | Description |
|---|---|---|
| `<type>_list` | Info | Listed |
| `<type>_read`, `<type>_read_denied` | Info, Warn | Read, or refused |
| `<type>_raw`, `<type>_raw_denied` | Info, Warn | The raw Namespace read, or refused |
| `<type>_create`, `<type>_create_denied` | Info, Warn | Created, or refused |
| `<type>_create_retried` | Info | A create sent again by its creator answered again, in the kubernetes mode |
| `<type>_create_pending`, `<type>_create_retried_pending` | Info | Created, and the controller had not yet bound the owner |
| `<type>_create_refused` | Warn | Refused while the authorization mode changes |
| `<type>_update`, `<type>_update_denied` | Info, Warn | Display name or description changed, or refused |
| `<type>_delete`, `<type>_delete_denied` | Info, Warn | Deleted, or refused |
| `<type>_sharing_update`, `<type>_sharing_denied` | Info, Warn | Sharing saved, or refused |
| `<type>_sharing_refused` | Warn | Sharing refused while the authorization mode changes |
| `<type>_grant`, `<type>_grant_removed` | Info | In the kubernetes mode, one grant of a save written or removed |

The `_refused` actions are the console's own refusals between the move of
the mode marker to `kubernetes` and the console's rollout, with the
Connect code: `failed_precondition`, or `unavailable` when it could not
read the marker ([Authorization modes](authorization-modes.md#while-the-marker-is-above-the-console)).

### Audit Log Actions

All secret audit events include both `action` and `resource_type` attributes:

| Action                  | Level | Description                        |
|-------------------------|-------|------------------------------------|
| `secrets_list`          | Info  | Secrets listed                     |
| `secret_access`         | Info  | Secret read access granted         |
| `secret_access_denied`  | Warn  | Secret read access denied          |
| `secret_create`         | Info  | Secret created                     |
| `secret_create_denied`  | Warn  | Secret creation denied             |
| `secret_create_retried` | Info  | A create sent again by its creator answered again, in the kubernetes mode |
| `secret_create_refused` | Warn  | A create shared beyond its creator and the defaults, refused while the authorization mode changes |
| `secret_update`         | Info  | Secret updated                     |
| `secret_update_denied`  | Warn  | Secret update denied               |
| `secret_delete`         | Info  | Secret deleted                     |
| `secret_delete_denied`  | Warn  | Secret deletion denied             |
| `sharing_update`        | Info  | Sharing grants updated             |
| `sharing_update_denied` | Warn  | Sharing grants update denied       |
| `sharing_update_refused` | Warn | Sharing refused while the authorization mode changes |
| `secret_grant`, `secret_grant_removed` | Info | In the kubernetes mode, one grant of a create or a save written or removed |

## The Kubernetes audit log

In the `annotations` and `shadow` authorization modes the console calls the
Kubernetes API as its own ServiceAccount, so the Kubernetes audit log names
the console, and this log names the person. In the `kubernetes` mode the
Kubernetes audit log names the person too, for every read and write. See
[The audit log](rbac.md#the-audit-log).

## Datadog Queries

Filter all secret-related audit events:

```
@resource_type:secret
```

Filter denied operations only:

```
@resource_type:secret @level:warn
```

Filter by specific action:

```
@resource_type:secret @action:secret_access_denied
```

Filter by user email:

```
@resource_type:secret @email:alice\@example.com
```

## Datadog Facet Setup

1. Navigate to **Logs > Facets** in Datadog.
2. Click **Add Facet**.
3. Set the path to `@resource_type`.
4. Name the facet **Resource Type**.
5. Set the group to **Custom** (or a project-specific group).
6. Save.

Once created, `@resource_type` appears in the facet panel for filtering and
can be used in dashboards, monitors, and saved views.
