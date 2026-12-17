---
title: Authorization modes
description: The annotations, shadow and kubernetes modes, what each one needs installed, and every flag and setting of the move to Kubernetes RBAC.
---

The secrets manager authorizes in one of three modes. An install starts in
`annotations`, and moves to `kubernetes` through `shadow`, one step at a
time. Nothing changes until an operator moves the mode.

| Mode | Who decides | How the console calls the Kubernetes API |
|---|---|---|
| `annotations` (default) | The console, from the share annotations | As its own ServiceAccount |
| `shadow` | The console, from the share annotations. Beside each decision it asks RBAC what it would decide, as the person, and counts where the two differ. | As its own ServiceAccount. The questions to RBAC as the person. |
| `kubernetes` | The API server, by RBAC | As the person, through holos-authenticator |

[Access control](rbac.md) says what each role may do in each mode.
[Moving to Kubernetes RBAC](moving-to-kubernetes-rbac.md) is the checklist
to move an install, and to roll it back.

**The shadow mode is not a dry run.** In it the controller converts every
share annotation into RoleBindings and ScheduledGrants. The console still
decides from the annotations, but those RoleBindings are in force at once
for anyone who calls the Kubernetes API, with kubectl or otherwise. Entering
the shadow mode is the change to approve.

## The mode marker and the ceiling

The mode is set in two places, and the console runs in the lesser of them,
in the order `annotations < shadow < kubernetes`:

- **The marker**: the `holos.run/authorization-mode` annotation of the
  policy param, the ConfigMap `secrets-manager-policy` in the
  `secrets-manager` Namespace. The console and the controller read it. A
  missing ConfigMap, a missing annotation or an unknown value reads as
  `annotations`.
- **The ceiling**: the console's `--authorization-mode` flag. A console at
  the `annotations` ceiling, the default, reads no marker.

The console reads the marker again every 10 seconds. A marker that goes
down takes effect within that time. One that goes up never takes the
console past its flag. The console refuses to start with
`--authorization-mode=kubernetes` unless the marker says `kubernetes`, and
with `shadow` or `kubernetes` if it cannot read the marker.

The controller follows the marker alone, and reconciles everything again
when it changes.

### While the marker is above the console

Below the `kubernetes` mode the console writes grants to the share
annotations, and the controller converts them into RoleBindings only while
the marker says `annotations` or `shadow`. So while the marker says
`kubernetes` and a console still runs at the `shadow` ceiling, as between
the marker's move and the console's rollout, a grant it wrote would never
be given, and a revoke would never take effect.

Such a console refuses the requests that change grants, with
`FailedPrecondition` and the message "the authorization mode is changing to
kubernetes". It refuses:

- saving the sharing of an organization, a project or a secret;
- creating an organization or a project, whose creator owns it by its
  share annotations;
- creating a secret shared with anyone but its creator, beyond the
  project's default sharing.

Everything else goes on: reading, changing a secret's data, deleting,
changing a display name or description, and changing a project's default
sharing, which the controller applies in the `kubernetes` mode too.

Before each request that changes grants the console reads the marker, so
it refuses from the marker's move on. If it cannot read the marker it
refuses the request with `Unavailable`. The metric
`secrets_manager_authorization_mode_changing` is 1 on such a console, it
logs a warning when it starts refusing, and each refusal is an audit line
([Observability](observability.md)).

A save can still be lost in two short windows: one made just before the
marker's move that the controller had not yet converted, and one made
between the console's read of the marker and its write. A secret created
just before the move can lose its default sharing the same way: in the
`shadow` mode the controller leaves the default sharing to the conversion,
and does not apply it to that secret later. The checklist's step 8 finds
what was lost with `migrate --dry-run`.

A console at the `annotations` ceiling reads no marker, so it cannot tell:
never set the marker to `kubernetes` while a console runs at the
`annotations` ceiling.

Each mode also needs the console's ServiceAccount RBAC of its mode, the
kustomize overlay `config/deploy/console/<mode>`. The `annotations` and
`shadow` overlays let the ServiceAccount read and write Namespaces, and ship
`secrets-manager-console-secrets`, its rights on Secrets, which the
controller binds in each project Namespace in every mode, as the RoleBinding
of that name. The `kubernetes` overlay only lists Namespaces and leaves that
ClusterRole out, so those RoleBindings grant nothing there. Change the overlay
and the marker together, as the checklist says, or the console calls the
API without the rights it needs.

## What to install

The release's manifests are kustomize bases in its `config` directory. The
`secrets-manager` Namespace must exist first.

| Base | What it is | Needed in |
|---|---|---|
| `config/crd` | The `ScheduledGrant` CustomResourceDefinition, `secrets.holos.run/v1alpha1`. Never prune it: deleting it deletes every ScheduledGrant. | every mode: the controller watches ScheduledGrants |
| `config/rbac` | The holos ClusterRoles: `holos-org-*`, `holos-project-*`, and the creator roles `holos-org-creator`, `holos-namespace-creator` and `holos-unmanaged-namespace-creator`. | shadow, kubernetes |
| `config/policy` | The admission policies and their param, `secrets-manager-policy`. They need Kubernetes 1.30 or later. | shadow, kubernetes |
| `config/deploy` | The console's ServiceAccount and its RBAC for the `annotations` mode, and the controller. Use `config/deploy/console/shadow` or `config/deploy/console/kubernetes` in place of `config/deploy/console/annotations` for the other modes. Set the controller's image to the console's release. | every mode, the controller too: it binds the console's rights on Secrets in each project |
| `config/monitoring` | The Prometheus Operator objects that scrape the controller and alert on it, and the alerts on the console's shadow comparison and mode. | where the Prometheus Operator runs |

An install that stays in the `annotations` mode needs `config/crd` and
`config/deploy`: from v0.23.0 the console's rights on Secrets are the
RoleBinding the controller keeps in each project, so the controller runs in
every mode. It needs no param there, and grants no person.

Set the values of the param to the flags the console and the controller run
with: the prefixes, the metadata domain and the subject prefix. The bindings
of the policies select organization and project Namespaces by labels in the
`holos.run` domain. An install with another metadata domain patches them to
match.

### The admission policies

They cover what RBAC cannot say. Every one fails closed, and every binding
with a param refuses what it matches while the param is missing. They hold
in every mode once installed.

| Policy | What it holds |
|---|---|
| `holos-secrets-manager-param` | Only cluster administrators, and holders of `holos-policy-param-writer` bound in the `secrets-manager` Namespace, write the param. The holders also need RBAC to write the ConfigMap, such as `get` and `patch` for `kubectl annotate`. Whoever writes it can turn the policies off. |
| `holos-secrets-manager-namespace-create` | A person creates an organization only with `holos-org-creator`, and a project only as owner of its organization. The creator annotation names the person creating it. |
| `holos-secrets-manager-namespace-unmanaged` | Any user but ServiceAccounts and the control plane needs `holos-unmanaged-namespace-creator`, or cluster administrator, to create a Namespace that is not an organization or project. |
| `holos-secrets-manager-namespace-update` | The holos labels and the creator never change. A person changes only the display name and the description, and a project owner the default sharing. Only the console's ServiceAccount writes the share annotations. |
| `holos-secrets-manager-secret` | Only the console's ServiceAccount writes a Secret's share annotations. A person sets no owners or finalizers. No `kubernetes.io/service-account-token` Secret. |
| `holos-secrets-manager-secret-delete` | A Secret delete is in the background, and never a dry run, so a delete never stands in for a read. |
| `holos-secrets-manager-rolebinding-subjects` | A person binds a holos role only to users and groups of the subject prefix. |
| `holos-secrets-manager-rolebinding-update` | A person changes a holos RoleBinding only in its `holos.run/expires` annotation. |
| `holos-secrets-manager-rolebinding-provenance` | Only the controller writes `holos.run/granted-by` and `holos.run/source`. |
| `holos-secrets-manager-scheduledgrant` | A ScheduledGrant names a holos role of its Namespace and a person, records who made it, and its maker holds the role now. |
| `holos-secrets-manager-controller-rbac` | The controller writes Roles and RoleBindings only in organization and project Namespaces, and only of holos roles. |

### The authenticator Backend for the console

In the `shadow` and `kubernetes` modes the console calls the API server as
the person through a holos-authenticator Backend of its own, with the
person's ID token. Use holos-authenticator 0.25.0 or later, which has the
settings below. Set the Backend so the names it gives are the names the
secrets manager binds:

| Backend field | Value |
|---|---|
| `spec.oidc.issuerURL`, `spec.oidc.clientID` | The console's `--issuer` and `--client-id` |
| `spec.oidc.usernameClaim` | `email` |
| `spec.oidc.groupsClaim` | The console's `--roles-claim` |
| `spec.oidc.usernamePrefix`, `spec.oidc.groupsPrefix` | The subject prefix, `oidc:` by default |
| `spec.oidc.lowercaseUsername`, `spec.oidc.lowercaseGroups` | `true`: RoleBindings match names exactly, and the secrets manager writes them in lower case |
| `spec.oidc.requireEmailVerified` | `true`, as the console's `--require-email-verified` |
| `spec.requirePrefix` | `true` |

Point the console at it with `--kubernetes-backend-url`, and
`--kubernetes-backend-ca-file` if its certificate is not from a system root.
Let only the console reach it. The checklist says how to probe it.

## The controller

`secrets-manager controller` runs from the console's image, as its own
Deployment of two replicas that elect a leader. Run it with the same
`--namespace-prefix`, `--organization-prefix`, `--project-prefix` and
`--metadata-domain` as the console, and the `--subject-prefix` and
`--controller-user` of the param.

- It binds the creator of a new organization or project its owner.
- It keeps a viewer and an editor Role for each secret.
- It applies a project's default sharing to new secrets.
- It writes the RoleBinding of a ScheduledGrant at its start, after it
  checks the person who made it still holds the role.
- It deletes RoleBindings at their `holos.run/expires` time, in every mode.
- In the shadow mode it converts the share annotations into RoleBindings and
  ScheduledGrants, and deletes those whose grant is gone.

In the `annotations` mode it writes nothing. It still deletes expired
RoleBindings, and the RoleBindings and ScheduledGrants the shadow mode
converted whose grant has since been revoked in the console. Every RoleBinding it writes carries `holos.run/granted-by` and
`holos.run/source` ([Access control](rbac.md#following-a-grant-back-to-a-person)).

Each replica serves metrics on port 8443 over HTTPS, to a client whose token
the API server allows `get` on `/metrics`. Bind
`secrets-manager-controller-metrics-reader` to the ServiceAccount of the
Prometheus that scrapes it.

## Metrics and alerts

| Metric | Served by | What it says |
|---|---|---|
| `secrets_manager_authorization_mode{mode}` | console | 1 for the mode the console runs in, 0 for the others |
| `secrets_manager_authorization_mode_last_read_timestamp_seconds` | console | The Unix time of the last successful read of the marker. 0 in the `annotations` mode, which reads none. |
| `secrets_manager_authorization_mode_changing` | console | 1 while the marker says `kubernetes` and the console runs below it, refusing the requests that change grants |
| `secrets_manager_authz_shadow_checks_total{rpc}` | console | Decisions the shadow mode asked RBAC about |
| `secrets_manager_authz_disagreements_total{rpc,direction,expected}` | console | Decisions RBAC would have made otherwise. `direction` is `rbac_allows_more` or `rbac_allows_less`. `expected` is `true` when the move to RBAC itself causes it. |
| `secrets_manager_authz_shadow_errors_total{rpc}` | console | Decisions that could not be compared, such as a review the Backend refused |
| `secrets_manager_overdue_bindings` | controller | RoleBindings still there after their `holos.run/expires` time |

`config/monitoring` has two alerts on the controller, both critical after
10 minutes:

- `SecretsManagerOverdueBindings`: a RoleBinding is in force past its
  expiry.
- `SecretsManagerControllerAbsent`: no controller replica has been scraped.
  While it is absent, no grant expires, no ScheduledGrant starts, and no new
  organization, project or secret gets its RoleBindings.

It has three on the console, warnings, since in the shadow mode the share
annotations still decide and no one's access changes:

- `SecretsManagerUnexpectedAuthzDisagreements`: in the last hour RBAC would
  have decided a request otherwise, and the move to RBAC does not explain
  it, by RPC and direction. It fires after 5 minutes, on the first one.
- `SecretsManagerAuthzShadowErrors`: in the last hour a decision could not
  be compared with RBAC, by RPC. It fires after 5 minutes, on the first one.
- `SecretsManagerAuthorizationModeChanging`: a console replica has run
  below a `kubernetes` marker, refusing sharing, for 30 minutes.

Either of the first two firing during the shadow mode restarts the days the
checklist counts. A console at the `shadow` or `kubernetes` ceiling exports
each shadow series at zero when it starts, so the first disagreement or
error of an RPC is an increase Prometheus sees. A disagreement or error
before Prometheus first scrapes a new pod is in that first sample, which
`increase()` cannot see: compare the counters' values too, as the
checklist does.

The console serves its metrics on `/metrics` of its own port.
`config/monitoring` has no ServiceMonitor for it, as the release does not
deploy the console's Service: scrape it as you scrape the console today.
The console's alerts select no job, so they hold whatever the job is named.

A disagreement is also logged at the `debug` level as
`authorization disagreement`, with the RPC, the Namespace, the object, the
direction and the person's email. No secret data or token is logged.

### Expected disagreements

The move to RBAC changes some decisions on purpose. These count with
`expected="true"`:

- A project viewer or editor reading a secret: RBAC allows more.
- The owner of one secret deleting or sharing it, or listing the project:
  RBAC allows less.
- A project editor changing the project: RBAC allows less, only owners may.
- A project owner who does not own the organization creating a project in
  it: RBAC allows less.
- Anyone the RBAC bindings do not name creating an organization: RBAC allows
  less.

Any other disagreement counts with `expected="false"`. Look at each one
before you leave the shadow mode: someone with the cluster's `edit` role
reading a secret the annotations do not share with them, a converted grant
that is missing, or an organization owner without
`holos-namespace-creator`. A disagreement about creating a secret is never
expected.

## Platform ServiceAccounts

A platform may manage some organizations and projects from outside the
console, such as Argo CD syncing them, with their share annotations, from
git. Two fields of the param name it, and a platform is exempt only where
both do:

- `platformServiceAccounts`: the platform's ServiceAccounts, as full user
  names, `system:serviceaccount:<namespace>:<name>`.
- `platformNamespaces`: the organization and project Namespaces it owns, by
  exact name. There are no patterns.

Separate the names with commas, spaces, tabs or newlines. Either field
empty, the default, exempts no one.

In a Namespace `platformNamespaces` names, a platform ServiceAccount may
write the share and default sharing annotations, create the Namespace with
no creator annotation, set its owners and finalizers, change its labels and
annotations outside the metadata domain, and set the owners and finalizers
of its Secrets. In everything else, and in every other Namespace, the
policies treat it as a person.

Everyone who can act as a named ServiceAccount is a grant authority over the
named Namespaces: its pods, whoever may create its tokens or impersonate it,
and, for Argo CD, every tenant whose AppProject may sync Namespaces. Name
only the ServiceAccounts, and only the Namespaces, whose grants git owns.

In the `kubernetes` mode the share annotations of a Namespace decide
nothing. Git declares a grant there as a RoleBinding of a holos role to a
user or group of the subject prefix, without the console's
`app.kubernetes.io/managed-by` label. The console shows it read-only and
never deletes it.

Argo CD prunes in the foreground, which `holos-secrets-manager-secret-delete`
refuses. An Application that prunes Secrets in an organization or project
needs the sync option `PrunePropagationPolicy=background`, and the
finalizer `resources-finalizer.argocd.argoproj.io/background` if it deletes
in cascade.

## Every new flag and setting

Release 0.22.0 adds these. The console's other flags are as before.

| Where | Name | Default | What it does |
|---|---|---|---|
| console | `--authorization-mode` | `annotations` | The ceiling: the highest mode the console runs in |
| console | `--kubernetes-backend-url` | none | The https URL of the holos-authenticator Backend. Required in `shadow` and `kubernetes`. |
| console | `--kubernetes-backend-ca-file` | none, the system roots | The CA bundle of the Backend's certificate |
| console | `--require-email-verified` | `true` | In `kubernetes`, refuse an ID token whose `email_verified` claim is not `true`. Set it as the Backend's `spec.oidc.requireEmailVerified`. |
| console | `--subject-prefix` | `oidc:` | The prefix of people's user and group names, the param's `subjectPrefix` |
| console, controller, migrate | `--policy-namespace` | `secrets-manager` | The Namespace of the param |
| console, controller, migrate | `--policy-param` | `secrets-manager-policy` | The name of the param |
| console | `--disable-org-creation`, `--org-creator-users`, `--org-creator-roles` | unchanged | Now apply in `annotations` and `shadow` only. In `kubernetes`, the bindings of `holos-org-creator` decide. |
| controller | `--controller-user` | `system:serviceaccount:secrets-manager:secrets-manager-controller` | The controller's own user, the param's `controllerServiceAccount` |
| controller | `--subject-prefix` | `oidc:` | As the console's |
| controller | `--namespace-prefix`, `--organization-prefix`, `--project-prefix` | `holos-`, `org-`, `prj-` | As the console's |
| controller | `--metadata-domain` | `holos.run` | As the console's |
| controller | `--leader-elect` | `true` | One replica reconciles at a time |
| controller | `--leader-election-namespace` | `secrets-manager` | The Namespace of the leader election Lease |
| controller | `--metrics-bind-address` | `:8443` | Metrics over HTTPS; `0` turns them off |
| controller | `--health-probe-bind-address` | `:8081` | `/healthz` and `/readyz`; `0` turns them off |
| controller, migrate | `--log-level` | `info` | `debug`, `info`, `warn` or `error` |
| migrate | `--dry-run` | `false` | Print what would be written, and write nothing |
| migrate | `--reverse` | `false` | Rebuild the share annotations from RBAC, and set the mode to `shadow` |
| migrate | `--kubeconfig` | `$KUBECONFIG`, or `~/.kube/config` | The kubeconfig to use |
| migrate | `--context` | the current context | The kubeconfig context to use |
| param annotation | `holos.run/authorization-mode` | `annotations` | The mode marker |
| param | `namespacePrefix`, `organizationPrefix`, `projectPrefix` | `holos-`, `org-`, `prj-` | As the console's flags |
| param | `metadataDomain` | `holos.run` | As the console's `--metadata-domain` |
| param | `subjectPrefix` | `oidc:` | As `--subject-prefix` |
| param | `consoleServiceAccount` | `system:serviceaccount:secrets-manager:secrets-manager-console` | The console's user, which the policies exempt where it needs it |
| param | `controllerServiceAccount` | `system:serviceaccount:secrets-manager:secrets-manager-controller` | The controller's user, as `--controller-user` |
| param | `platformServiceAccounts` | empty | The platform's ServiceAccounts ([Platform ServiceAccounts](#platform-serviceaccounts)) |
| param | `platformNamespaces` | empty | The Namespaces the platform owns |

### The Holos distro

The [Holos distro](https://github.com/holos-run/distro) renders all of this
from a few settings of its own, from secrets-manager 0.22.0. Its
`holos/README.md`, Secrets Manager RBAC, says how to move a cluster's mode
with them.

| Setting | Default | What it does |
|---|---|---|
| Pin `secretsManager.authorizationMode` | unset, `annotations` | The cluster's mode: the marker and the console's `--authorization-mode` move with it. `shadow` and `kubernetes` need holos-authenticator 0.25.0. |
| Pin `secretsManager.consoleRights` | unset, the mode | The console overlay's rights. Set only to `shadow`, while the mode is `kubernetes`, during a move between the two. |
| `SecretsManager.git` | the platform organization and project | The organizations and projects git owns. Their Namespaces are the param's `platformNamespaces`, and Argo CD's application controller its `platformServiceAccounts`. In `kubernetes` their grants are rendered as RoleBindings too. |
| `SecretsManager.orgCreators` | the platform owners group | The groups bound `holos-org-creator` and `holos-namespace-creator`, and the console's `--org-creator-roles` |
