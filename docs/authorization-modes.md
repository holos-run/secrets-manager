# Console authorization modes

The console authorizes requests in one of three modes. The controller and
the migration follow the same mode ([migration.md](migration.md),
[controller.md](controller.md)); this page is the console's side. The code
is in `console/authz` (modes, reviews, shadow comparisons and error
mapping), `console/kubeclient` (the person's clients), `console/sharing`
(grants as RoleBindings) and the
`kubernetes.go` and `shadow.go` files of `console/secrets`,
`console/projects` and `console/organizations`.

The operator's side, what each mode needs installed, every flag and param,
and the checklist to move an install, is published from
[docs/user/authorization-modes.md](user/authorization-modes.md) and
[docs/user/moving-to-kubernetes-rbac.md](user/moving-to-kubernetes-rbac.md).
The decision is [ADR 014](adrs/014-match-kubernetes-rbac.md).

| Mode | Who decides | How the console calls the API |
|------|-------------|-------------------------------|
| `annotations` (default) | the share annotations, in the console | as its own ServiceAccount |
| `shadow` | the share annotations, in the console; RBAC is asked beside each decision and the disagreements counted | as its own ServiceAccount; the reviews as the person |
| `kubernetes` | the API server, by RBAC | as the person, for every Secret and Namespace read and write |

The annotations mode is the console as it was before the modes: the handlers
get a nil `*authz.Authorizer`, the console reads no marker, and nothing in
this page applies to it. One change applies to it too: `CreateSecret` is
allowed by the caller's project role alone (a project editor or owner). The
grants the request names, and the project's default sharing, become the new
Secret's share annotations; they used to authorize the create as well, so
anyone could create a Secret in any project by naming themselves its owner.

## The flag is a ceiling

The console runs in the lesser of two modes, in the order
`annotations < shadow < kubernetes`:

- `--authorization-mode`, the ceiling an operator deploys
  (default `annotations`);
- the mode marker, the `<metadata-domain>/authorization-mode` annotation of
  the policy param, `--policy-namespace`/`--policy-param` (default
  `secrets-manager/secrets-manager-policy`), which the console reads with its
  own ServiceAccount. A missing ConfigMap, a missing annotation or an
  unknown value reads as `annotations`.

`authz.NewModes` reads the marker at start. In the `kubernetes` mode the
console refuses to start unless the marker says `kubernetes`; in `shadow` and
`kubernetes` it refuses to start if it cannot read the marker. While it runs,
`Modes.Run` reads the marker again every 10 seconds (`markerInterval` in
`console/console.go`): a marker that goes down takes effect within that
interval, and one that goes up never takes the console past the flag. A read
that fails keeps the current mode and logs a warning. Each request reads the
mode once, so a change never applies halfway through one.

Two gauges show the mode a console runs in:
`secrets_manager_authorization_mode{mode}` is 1 for the current mode and 0
for the others, and
`secrets_manager_authorization_mode_last_read_timestamp_seconds` is the
Unix time of the last read of the marker that succeeded (0 in the
annotations mode, which reads none). A last read older than a few intervals
means the console has kept its mode without seeing the marker.

### The flip window

Below the kubernetes mode the console writes grants to the share
annotations, and the controller converts them into RoleBindings only while
the marker says `annotations` or `shadow` (`migrate.Reconciler`). Once the
marker says `kubernetes` the RoleBindings are what is in force: a grant
written to the annotations then would never be given, and a revoke never
take effect. That is the state of a console at the shadow ceiling between
the marker's move and its rollout. A marker of `shadow` above an
annotations console loses nothing: the conversion runs.

`authz.GrantsLost(mode, marker)` is that rule, `mode != kubernetes &&
marker == kubernetes`, and `Modes` keeps the marker it last read beside the
mode (`Modes.Marker`, `Modes.Changing`). `Authorizer.GrantWrites(ctx, mode)`,
with the mode the request read, returns `FailedPrecondition`, "the
authorization mode is changing to kubernetes: …", when it holds. Below the
kubernetes mode it first reads the marker (`Modes.Refresh`, one GET as the
ServiceAccount), and sets the console's state and gauge from that read: the
controller sees a move of the marker at once, and the poll of up to 10
seconds ago would let a save through that is never converted. If the read
fails it returns `Unavailable`, as it cannot tell. The handlers ask it, in
the annotations and shadow modes, once the caller may make the change and
just before they write it:

- `UpdateOrganizationSharing`, `UpdateProjectSharing` and `UpdateSharing`;
- `CreateOrganization` and `CreateProject`: the creator owns the new
  Namespace by its share annotations, and the console's ServiceAccount
  creates it with no creator annotation for the controller to bind;
- `CreateSecret`, only with a grant other than the creator's own user grant,
  which their project role holds more than, and other than a grant
  identical to a default grant of the project, which the controller applies
  to a new Secret in the kubernetes mode; expired grants carry nothing
  (`grantsOnlyAnnotationsCarry`). The SPA's dialog sends the creator and the
  defaults, so its creates go on.

Reads, `UpdateSecret`, deletes, `UpdateOrganization`, `UpdateProject` and
`UpdateProjectDefaultSharing` go on: the controller applies a project's
default sharing from its annotation in the kubernetes mode too.

Each refusal is an audit line of its own action, at `Warn`:
`organization_create_refused`, `organization_sharing_refused`,
`project_create_refused`, `project_sharing_refused`,
`secret_create_refused` and `sharing_update_refused`, with the Connect code.

Two windows remain, both short: the time between the read and the write
(milliseconds), and the time between a write and the controller's
conversion of it, which a marker move in between stops. A Secret created just
before the move has the same window for its default sharing: in the shadow
mode the `DefaultSharingReconciler` only marks its viewer Role, the
conversion carries the default grants, and once marked it never applies
them in the kubernetes mode. The checklist's `migrate --dry-run` check in
step 8 finds what either window lost, as a `create` or a `delete`.

A console at the annotations ceiling reads no marker, and so has no guard:
move the ceiling to `shadow` before the marker to `kubernetes`, as the
checklist does. With the kubernetes ceiling a request that read the shadow
mode before the console moved up is refused too, as `GrantWrites` takes the
request's mode.

`secrets_manager_authorization_mode_changing` (`authz.ModeChangingMetric`)
is 1 while `Changing` holds, and the console logs a warning when it starts
and a line when it stops.

### Rolling back

Each mode needs the console's ServiceAccount RBAC of its overlay,
`config/deploy/console/<mode>`: the annotations and shadow overlays let the
ServiceAccount read and write Namespaces, and ship its rights on Secrets,
`secrets-manager-console-secrets`, which `controller.ConsoleSecretsReconciler`
binds in each project Namespace in every mode; the kubernetes overlay only
lists Namespaces, and leaves that ClusterRole out, so the bindings grant
nothing there until a rollback applies a lower overlay. Lowering the marker alone takes a console
deployed with the kubernetes overlay to the shadow or annotations mode
within 10 seconds, where the annotations handlers call the API as the
ServiceAccount, which may no longer do so: every Secret and Namespace call
fails with `PermissionDenied`. To roll back, change the deploy overlay and
the marker together: apply the overlay of the lower mode first, so the
ServiceAccount has the rules before the handlers need them, then lower the
marker and the console's `--authorization-mode`. A rollback from the
kubernetes mode goes through `migrate --reverse` ([migration.md](migration.md)).

The shadow and kubernetes modes also need:

- `--kubernetes-backend-url`, the https URL of the holos-authenticator
  Backend, which accepts the person's OIDC ID token as a bearer token and
  passes the request on to the API server as that person;
- `--kubernetes-backend-ca-file`, optional, the CA of the Backend's serving
  certificate (otherwise the system roots);
- an OIDC issuer and client ID.

In these modes the auth interceptor keeps the raw token and its expiry in
the context (`rpc.IDTokenFromContext`) for the person's client.

In the kubernetes mode, with `--require-email-verified` (default `true`), the
auth interceptor also requires the ID token's `email_verified` claim to be
the JSON boolean `true` (a string `"true"` is refused) and returns
`Unauthenticated` otherwise (`rpc.RequireVerifiedEmail`). The flag mirrors
the Backend's `spec.oidc.requireEmailVerified`: set them alike. A Backend
that requires a verified email refuses such a token on every call, so the
console refuses the request once, up front. In the shadow mode the claim is
not checked: the share annotations decide as before, and the reviews the
Backend refuses are counted in `secrets_manager_authz_shadow_errors_total`.

The SPA does not yet sign the person in again on `Unauthenticated`: it shows
the error, and the person signs out and in. Handling it in the SPA is a later
UI item.

## The person's client

`kubeclient.Backend` builds a `rest.Config` per ID token: the Backend's host
and CA, and the token as `BearerToken`. Clients are cached by the SHA-256 of
the token until the token expires, at most 10,000 of them: past that the
least recently used is dropped, as is an expired one when it is looked up.
A client is built outside the cache's lock, and two requests with one token
keep the first client stored. A token with less than 15 seconds left
(`kubeclient.MinRemaining`) is refused, and the request gets
`Unauthenticated`, so a call never starts with a token that may expire on its
way. The cutoff is short of the 60 seconds before expiry at which the SPA's
oidc-client-ts renews the tokens, so the renewed token arrives first. The cache holds clients only: no Secret data is cached, and no token or
Secret data is logged.

## The kubernetes mode

Every Secret and Namespace read and write runs as the person; the console's
own RBAC checks are skipped. The console's ServiceAccount
(`config/deploy/console/kubernetes`) only lists Namespaces, to find
organizations and projects, and reads the policy param.

| RPC | As the person | Notes |
|-----|---------------|-------|
| `ListOrganizations`, `ListProjects` | membership reviews | The ServiceAccount lists the labelled Namespaces; each is kept if a SelfSubjectAccessReview of `get organizations.secrets.holos.run` (or `projects`) in it is allowed. Further reviews give the role badge (below), at most 8 Namespaces at once. Responses carry no grants, with `grants_hidden`; a project keeps its default sharing. |
| `GetOrganization(Raw)`, `GetProject(Raw)` | get the Namespace, then list its RoleBindings and ScheduledGrants | role badge by the same reviews; the grants for an owner, none with `grants_hidden` for anyone else. See [Sharing](#sharing) |
| `UpdateOrganization`, `UpdateProject` | update the Namespace | `holos-org-editor` may update an organization; only `holos-project-owner` updates a project Namespace |
| `UpdateProjectDefaultSharing` | update the Namespace | the admission policy lets only holders of `update projects.secrets.holos.run`, project owners, change it |
| `DeleteOrganization`, `DeleteProject` | delete the Namespace | an owner: `holos-org-owner` and `holos-project-owner` delete the Namespace they are bound in, and no other. `DeleteOrganization` first asks a review of `delete namespaces/<ns>` as the person, and only if it is allowed has the ServiceAccount count the organization's projects: an organization with projects is still refused, by the console (below), and only those who may delete it learn whether it has any. |
| `CreateOrganization` | create the Namespace | the bindings of `holos-org-creator` and `holos-namespace-creator`; `--disable-org-creation` and `--org-creator-*` do not apply. See [Creating as the person](#creating-as-the-person) |
| `CreateProject` | create the Namespace | an organization owner bound `holos-namespace-creator`. See [Creating as the person](#creating-as-the-person) |
| `UpdateOrganizationSharing`, `UpdateProjectSharing`, `UpdateSharing` | list, create, patch and delete RoleBindings, and list, create and delete ScheduledGrants | an owner: of the organization, or of the project for the project and its Secrets. Each grant succeeds or fails alone. See [Sharing](#sharing) |
| `ListSecrets` | list Secrets; for a project owner, its RoleBindings and ScheduledGrants too | a plain list; every listed Secret is accessible, since RBAC cannot grant write without read. Each Secret carries the person's `user_role`, by their project role, and its grants for a project owner, none with `grants_hidden` for anyone else |
| `GetSecret`, `GetSecretRaw` | get the Secret | a project viewer, or a viewer of the Secret through its per-secret Role. A Secret without the console's managed-by label is `NotFound`, as `ListSecrets` does not list it, even where RBAC lets the person read it |
| `CreateSecret` | create the Secret, then a RoleBinding per grant | a project editor. Each grant of the request is a per-secret RoleBinding the person writes; a grant they may not give fails alone, not the create. No share annotations are written. See [Creating as the person](#creating-as-the-person) |
| `UpdateSecret` | update the Secret | a project editor, or an editor of the Secret |
| `DeleteSecret` | delete the Secret | a project owner |

The console refuses to delete an organization that still has projects, but
RBAC cannot say so: an organization owner who deletes the organization's
Namespace with kubectl leaves its projects naming an organization that no
longer exists. The projects keep their own RoleBindings, and organization
roles never reach them in this mode (ADR 007); in the annotations and shadow
modes, though, an organization's grants cascade to its projects, so whoever
creates an organization of the same name later gains them. Delete the
projects first.

### Creating as the person

A person creates an organization, project or Secret with their own client,
and the controller finishes it a moment later (`docs/controller.md`): it
binds the creator of a Namespace `holos-org-owner` or `holos-project-owner`,
and makes a new Secret's per-secret viewer and editor Roles. Until then the
creator cannot read what they made. The console's own creator-becomes-owner
rule does not apply in this mode.

- **Organizations and projects.** The console asks the person's user name
  with a SelfSubjectReview and creates the Namespace with its labels, display
  name, description and the `holos.run/creator` annotation, which the
  admission policy requires to be the requester (`config/policy`). The
  other grants of the request are written as RoleBindings, as the person,
  as [Sharing](#sharing) writes them, once the controller has bound the
  creator owner within the wait; until then they cannot be, and each is
  `PENDING` with a message to share the organization or project again once
  it is set up. The creator's own grant is `SKIPPED`. A project needs its
  organization.
- **Secrets.** The console creates the Secret with the creator annotation,
  then writes each grant of the request as a RoleBinding of the Secret's
  per-secret Role, as the person (`console/bindings`): the name
  `holos-secret-<hash>-<tier>-<hash of the subject>`, the subject
  `--subject-prefix` (default `oidc:`; set it as the controller's flag and
  the policy param's `subjectPrefix`) and the lowercased email or role, and
  an owner reference to the Secret, so the controller keeps it. Owner maps to
  the editor Role, the highest per-secret Role. The creator's own grant and
  an expired grant are skipped, and so is a grant of a new Secret identical
  to a default grant the controller applies to it (it writes the same
  RoleBinding): one of a project whose `holos.run/default-sharing-since` is
  before the Secret's creation. A create sent again writes every grant,
  whatever the default sharing is now. A grant that starts later is a
  ScheduledGrant of the per-secret Role, owned by the Secret, which the
  controller writes at its time.

The create then waits up to 5 seconds (`authz.CreateWait`), retrying with a
backoff from 100ms to 1s, for the controller: for a Namespace, until reviews
as the person show the owner tier, asked past the 30-second answer cache (an
allowed answer replaces a cached denial; a denial is never kept), and once it
answers pending, for 5 minutes (`authz.PendingTTL`) no review of the new
Namespace keeps a denial for that ID token, so a list shows it as soon as
the controller binds the person; for a
Secret, until each grant's RoleBinding is written, since the API server
refuses a RoleBinding of a Role that does not exist yet. If the wait runs
out, the response is `pending: true`, with the organization or project
itself, or for a Secret each grant's result: `WRITTEN`, `PENDING`, `FAILED`
with its message, or `SKIPPED`. A grant the person may not give, such as a
project editor who may not create RoleBindings, is `FAILED` with
`permission denied: requires project owner`, and one an admission policy
refuses is `FAILED` with the policy's message; the Secret is still created.
A RoleBinding of the grant's name already there counts as written only if it
binds the same role to the same subject with the same `holos.run/expires`,
or none; one of another expiry, or another role or subject, is `FAILED`. A
binding of an earlier Secret of the name, which the garbage collector
deletes, leaves the grant `PENDING`, as a missing Role does.

A create sent again answers again rather than `AlreadyExists`, as long as
what it created is still there. If the person's create answers
`AlreadyExists`, the console checks whether the person made it: a Namespace
by its creator, display name and description annotations, and for a project
its organization label (the ServiceAccount lists it, as the person may not
read it yet), and a Secret as the person by its creator, description, URL
and data. If so it waits again and answers as before, writing the grants
still pending, and logs the `*_create_retried` audit action in place of
`*_create`; if not, the person gets `AlreadyExists`. Only those allowed to
create learn that a name exists: the API server authorizes and admits a
create before it looks for the object. A create sent again is still a
create: if what it made was deleted in between, it makes it again.

To finish a Secret's pending grants without that risk, a client sends the
request again with `retry_uid` set to the `uid` of the response. That
creates nothing: it writes the grants on the Secret if it still has that UID
and the person created it, and answers `NotFound` otherwise. The other modes
refuse `retry_uid` with `FailedPrecondition`.

The SPA's create dialogs never send a create again on their own. While a
create is pending they show "Finishing setup" and poll once a second, up to
20 times: an organization or project with `GetOrganization` or
`GetProject`, until it answers the person's role as owner (a
`PermissionDenied` means not yet), and a Secret's grants with the create
sent again by `retry_uid`. They then list each grant not written, with a
"Try again" that sends it again by `retry_uid` too, and each grant written
with a message, such as an Owner grant written as editor of the Secret. They stop polling when
the dialog closes or unmounts, and then neither navigate, call back nor
toast, so nothing is sent for what the person may delete next.

In the annotations and shadow modes the console creates as its
ServiceAccount, as before, and answers with the creator as owner at once,
never pending; the grant results are empty there.

### Sharing

A grant is a RoleBinding of a holos role in the organization's or project's
Namespace, or of a Secret's per-secret Role, which the person writes with
their own client; the API server decides it. So the rules of sharing are
those of RBAC, and the console adds no check of its own:

- Owners share. `holos-org-owner` and `holos-project-owner` may get, list,
  create and delete RoleBindings and ScheduledGrants in their Namespace, and
  patch RoleBindings; the editor and viewer roles may not. A project owner
  shares the project and every Secret of it; an organization owner shares
  the organization, and holds nothing of its projects (ADR 007).
- Owners change a RoleBinding of a holos role only in its
  `holos.run/expires` annotation. The
  `holos-secrets-manager-rolebinding-update` admission policy refuses a
  person's update or patch of one that changes anything else: its
  subjects, labels, owners, finalizers or other annotations. Any other
  change is a delete and a new binding. The API server's escalation check
  applies to the update as to a create, so an owner changes only the expiry
  of a binding of a role they hold.
- A person grants only what they hold: the API server's escalation check
  refuses a RoleBinding of a role with a permission the person does not
  have, unless they may `bind` it. It is decided for each grant, so a save
  that names a grant above the person's own fails that grant alone, with
  `permission denied: requires project owner` (or the organization's).
- An owner grant of a Secret binds its editor Role, the highest per-secret
  Role, and the result says so: deleting and sharing a Secret are for the
  project's owners.

**Reading.** `GetOrganization`, `GetProject` and, for a project owner,
`ListSecrets` list the Namespace's RoleBindings and ScheduledGrants as the
person (`console/sharing`). A person the API server does not let list
them, anyone but an owner, gets no grants, `grants_hidden`, and their own
role (`user_role`, or the role badge). An owner sees every RoleBinding of a
holos role to a person (a User or Group with the subject prefix, shown
without it), and every ScheduledGrant that has not yet been written, with
its `nbf` and `exp`; one written is shown by its RoleBinding, whose
`holos.run/expires` is the grant's `exp`. A RoleBinding of a Secret's Role is
shown for that Secret alone. A grant the console does not manage is
`read_only`: the console manages a RoleBinding or ScheduledGrant with its
`app.kubernetes.io/managed-by` label, which it writes, or with a
`holos.run/source` annotation, and with one subject. On a RoleBinding the
source is the controller's (the creator's owner binding, default sharing, a
ScheduledGrant's binding, a migration's), which the provenance policy lets
only the controller write. On a ScheduledGrant no policy guards it: the
ScheduledGrant policy guards only the controller's creator with the
migration source, so a ScheduledGrant an owner writes with kubectl and any
source is managed too, and the console may delete it, as the owner may.
Anything else, such as a RoleBinding made with kubectl or one of several
subjects, is read-only.

A RoleBinding to a subject who is no person, a ServiceAccount or a User or
Group without the subject prefix, is shown read-only with its kind
(`subject_kind`), a ServiceAccount as `namespace/name`. A ScheduledGrant the
controller refused, `Denied`, `InvalidRequester`, `Conflict` or `Invalid`,
with no RoleBinding written, is shown read-only with its `status`, the
reason and message of its condition, so an owner sees why it is not in
force; one `Revoked` or `Expired` is not shown.

**Saving.** `Update*Sharing` takes the grants the person wants and
compares them with those there now:

- a grant already there, managed or not, is kept, `WRITTEN`. Principals
  match without case, as the share annotations do;
- a new grant is written: a RoleBinding named as the migration names it
  (`migration-<role>-<hash>` for an organization or project,
  `holos-secret-<hash>-<tier>-<hash>` for a Secret), with the managed-by
  label and `holos.run/expires` for an `exp`, or, for an `nbf` in the
  future, a ScheduledGrant with the person's `holos.run/creator` and
  `holos.run/creator-groups`, which the controller writes at its time;
- a grant whose expiry changes keeps its RoleBinding, which is patched in
  place with a JSON merge patch of `holos.run/expires` alone, at the UID
  and resource version read, so the grant is never missing. If the binding
  changed or went since it was read, the grant is `PENDING` and the save is
  to be sent again;
- a managed grant the request does not name is deleted, by its UID, after
  the writes, and answered `REMOVED`, so a changed grant is never missing
  in between. Deleting a ScheduledGrant cancels it, and the console
  deletes the RoleBinding it wrote too, should the controller have written
  it since the grant was read. A read-only grant is never deleted, whatever the request names, and
  the SPA does not send it. The person's own grants, to them or a group of
  their ID token, are removed last, so the removals of others do not fail
  for a grant they removed first. Nothing keeps the last owner: an owner who
  removes their own owner grant loses the access it gave, as with kubectl,
  and the response then answers the role they hold after the save.

Each grant succeeds or fails alone, and a save that fails some grants still
answers; the response carries a result for each grant of the request, then
one for each grant removed. A new grant whose ScheduledGrant ended, as when
the controller refused it, fails until an owner deletes the ScheduledGrant.
A grant of an organization or project whose role is not there fails
(`NotFound`); one of a Secret whose per-secret Role the controller has not
made yet is `PENDING`. Only a request the person may not make at all, such
as a project editor's, is `PermissionDenied`, before anything is written.
After a save the console forgets the role reviews it keeps of the person
and answers the role they hold now (`user_role`).

The default sharing of a project stays a share annotation of its Namespace,
which the controller applies to each new Secret (`docs/controller.md`):
`UpdateProjectDefaultSharing` writes it as the person, and the admission
policy lets only project owners.

This changes what people see: in the annotations and shadow modes anyone
who may read an organization, project or Secret sees its grants; in the
kubernetes mode only its owners do.

### Membership and role badges

`config/rbac` has no object for an organization or project, so membership is
a virtual resource in the `secrets.holos.run` group that only the holos roles
grant. `authz.ProjectRole` and `authz.OrganizationRole` ask, in order:

| Tier | Project | Organization |
|------|---------|--------------|
| member | `get projects.secrets.holos.run` | `get organizations.secrets.holos.run` |
| owner | `update projects.secrets.holos.run` | `create projects.secrets.holos.run` in the Namespace |
| editor | `create secrets` | `update namespaces/<ns>` |

A person who is not a member has no role, even with the cluster's `edit` or
`admin` bound in the Namespace. Organization roles never raise a project's
badge (ADR 007).

A list asks these reviews of up to 8 Namespaces at once. `authz.Reviewer`
keeps each answer, allowed or denied, for 30 seconds (`authz.ReviewTTL`), by
the SHA-256 of the person's ID token and the question, as the API server's
webhook authorizer keeps its answers; it keeps at most 10,000 answers, and
drops the least recently used past that. A UI that lists the same
organizations again and again so asks the API server once in the window.
The window is how long a revoked membership may still list a Namespace's
name, display name and role badge: never a Secret, and never a write, which
the API server decides as the person on every call. Failed reviews are not
kept.

### Errors

`authz.KubeError` maps an API error to a Connect error the person can act on,
naming the tier that would allow the request and never an `oidc:` subject or
a Namespace name:

| API error | Connect code and message |
|-----------|--------------------------|
| Forbidden | `PermissionDenied`, `permission denied: requires project editor` (the tier of the request); the API server's reason and message are logged at debug level |
| a 403 that is not a Kubernetes Status: the Backend refused the request | `Unavailable`, and a warning in the console's log, `authenticator backend refused the request` |
| Unauthorized | `Unauthenticated`, sign in again |
| NotFound | `NotFound`, `secret "db" not found` |
| AlreadyExists | `AlreadyExists` |
| Conflict | `Aborted`, try again |
| Invalid, BadRequest | `InvalidArgument`, with the API server's message (admission policy messages), the Namespace's name replaced by the project or organization it is (`authz.Scope`) |
| TooManyRequests, ServiceUnavailable, timeouts | `Unavailable` |
| a token missing or about to expire | `Unauthenticated` |
| the Backend cannot be reached | `Unavailable` |
| a Namespace that is not a holos organization or project | `NotFound` |

## The shadow mode

The share annotations decide, exactly as in the annotations mode. Beside each
decision the handler sends an `authz.Check` to `Authorizer.Compare`: the RPC,
the object, the annotations' decision, and the questions RBAC is asked. The
`Shadow` asks them with SelfSubjectAccessReviews as the person, through the
Backend, in the background after the request has its answer: at most 64
requests' reviews at once (more are dropped and counted as errors), up to 8
reviews of one request at once (a list sends one check per Namespace), and
10 seconds for each request's reviews. The answers are kept by the same
`authz.Reviewer`, for 30 seconds. A failure never changes a decision.

| RPC | Question |
|-----|----------|
| `ListSecrets` | `list secrets` in the project; the annotations allow it when the project's grants cascade list or one listed Secret is accessible |
| `GetSecret`, `GetSecretRaw` | `get secrets/<name>` |
| `CreateSecret` | `create secrets`; the annotations allow it by the project role alone, never by the grants the request names |
| `UpdateSecret` | `update secrets/<name>` |
| `DeleteSecret` | `delete secrets/<name>` |
| `UpdateSharing`, `Update*Sharing` | `create rolebindings` |
| `ListProjects`, `ListOrganizations` | the membership question of each Namespace listed |
| `GetProject(Raw)`, `GetOrganization(Raw)` | `get namespaces/<ns>` |
| `UpdateProject`, `UpdateOrganization` | `update namespaces/<ns>` |
| `DeleteProject`, `DeleteOrganization` | `delete namespaces/<ns>` |
| `UpdateProjectDefaultSharing` | `update projects.secrets.holos.run` |
| `CreateProject` | `create namespaces` and `create projects.secrets.holos.run` in the organization |
| `CreateOrganization` | `create namespaces` and `create organizations.secrets.holos.run` |

The console's ServiceAccount needs no rule for this: every authenticated user
may create a SelfSubjectAccessReview, so `config/deploy/console/shadow` holds
exactly the rules of the annotations mode.

### Metrics

| Metric | Labels | Counts |
|--------|--------|--------|
| `secrets_manager_authz_shadow_checks_total` | `rpc` | decisions sent to RBAC |
| `secrets_manager_authz_disagreements_total` | `rpc`, `direction`, `expected` | decisions RBAC would have made otherwise |
| `secrets_manager_authz_shadow_errors_total` | `rpc` | decisions that could not be compared: no person's client, a failed review, or too many in flight |
| `secrets_manager_authorization_mode` | `mode` | 1 for the mode the console runs in, 0 for the others (in every mode) |
| `secrets_manager_authorization_mode_last_read_timestamp_seconds` | | the last read of the mode marker that succeeded |
| `secrets_manager_authorization_mode_changing` | | 1 while the marker says kubernetes and the console runs below it, refusing the requests that change grants ([The flip window](#the-flip-window)) |

`console.Server.authorizer` calls `authz.InitShadowMetrics` with every
method of the organization, project and secret services, which exports the
checks, errors and disagreements (each direction, expected or not) of each
at zero: `increase()` cannot see the first sample of a series, so a series
that first appeared at one would hide the first disagreement or error from
the alerts. The alerts are `config/monitoring/console_prometheus_rule.yaml`:
`SecretsManagerUnexpectedAuthzDisagreements` and
`SecretsManagerAuthzShadowErrors` on any increase over an hour, and
`SecretsManagerAuthorizationModeChanging` on 30 minutes of the flip window;
`config/TestConsoleAlerts` keeps their metric names those of
`console/authz`.

`direction` is `rbac_allows_more` (the annotations denied, RBAC would allow)
or `rbac_allows_less` (the annotations allowed, RBAC would deny). Each
disagreement is also logged at debug level, `authorization disagreement`,
with the RPC, Namespace, object, direction, whether it is expected, the
person's email and the questions; never Secret data or a token.

### Expected disagreements

A disagreement is `expected="true"` when the move to RBAC itself causes it.
For organizations and projects, that is when the person's role, by the share
annotations, lies between the lowest role that allows the request under the
annotations and under `config/rbac` (`authz.Check.Expect`):

| Request | Annotations | config/rbac | Expected disagreement |
|---------|-------------|-------------|-----------------------|
| update a project | editor | owner | a project editor: less |
| create a project in an organization | owner of any project, or of the organization | organization owner (with `holos-namespace-creator`) | a project owner who does not own the organization: less |
| create an organization | everyone, unless `--disable-org-creation` | `holos-org-creator` and `holos-namespace-creator` | anyone not named by `--org-creator-users`/`--org-creator-roles`: less |

For Secrets, the project roles of `config/rbac` read and list every Secret of
the project for a viewer, write for an editor, and delete and share for an
owner, where the annotations cascade only list, write, and delete and share;
the per-secret Roles carry a Secret's own grants to get and update it, but
not to delete or share it. So RBAC allowing more is expected when the
person's project role reaches the verb's tier (a project viewer reading a
Secret), and allowing less when it does not and the per-secret Roles do not
carry the verb (the owner of one Secret deleting it, sharing it or listing
the project). Creating a Secret is the exception: both models let a project
editor create one, and nothing else, since no grant of a Secret that does
not exist yet can allow it, so any disagreement about `CreateSecret` is
`expected="false"`.

Any other disagreement is `expected="false"` and worth a look before the
install moves to the kubernetes mode: someone with the cluster's `edit` role
reading a Secret the annotations do not share with them, a converted grant
that is missing, or an organization owner who could not create a project
because `holos-namespace-creator` is not bound to them.

## Platform ServiceAccounts

A platform may manage some organizations and projects from outside the
console: Argo CD's application controller, say, syncing a platform
organization and project Namespace from git with their share annotations,
and a platform controller writing Secrets into that project. Two fields of
the policy param name them, and a platform is exempt only where both do:

- `platformServiceAccounts`: the platform's ServiceAccounts, as full user
  names, `system:serviceaccount:<namespace>:<name>`. An entry that is not
  exactly four colon-separated segments starting with
  `system:serviceaccount:`, such as a person's name or a group, is ignored.
- `platformNamespaces`: the organization and project Namespaces the platform
  owns, as exact Namespace names, such as `seabank-org-platform` and
  `seabank-prj-platform`. There are no patterns.

Each list is separated by commas, spaces, tabs or newlines. Other Unicode
white space separates nothing, so a list that uses it names nothing it
meant to. Either field empty or absent, the default, exempts no one, and
the policies are as they were before the fields existed. The param is
Tier-0, so naming a ServiceAccount or a Namespace there is the cluster
administrator's decision (`holos-secrets-manager-param`).

The scope is by name because nothing on a Namespace says the platform owns
it. The creator annotation cannot: the console's ServiceAccount creates
Namespaces with no creator in the annotations and shadow modes, so an
absent creator does not mean the platform's, and the creator never
changes, so an existing platform Namespace cannot be marked.

Naming a ServiceAccount makes everyone who can act as it a grant authority
over the Namespaces `platformNamespaces` names: the pods that run as it,
whoever may create its tokens or impersonate it, and, for Argo CD's
application controller, every Argo CD tenant whose AppProject allows
Namespace resources. Name only the ServiceAccounts, and only the
Namespaces, whose grants git owns, and keep the platform's Namespaces out
of reach of the tenants of the tool that drives it.

In a Namespace `platformNamespaces` names, the admission policies
(`config/policy`) treat a platform ServiceAccount as the console's
ServiceAccount in four things, the first four rows below, and as a person
in all else. In every other Namespace, a person's project among them, it is
a person in all things.

| Rule | A platform ServiceAccount, in a Namespace the param names | Why |
|------|-----------------------------------------------------------|-----|
| The share and default sharing annotations of an organization or project Namespace, at create (`namespace-create`) and update (`namespace-update`) | writes them | git owns the grants of what it declares |
| The creator annotation of a new organization or project (`namespace-create`) | may leave it out; if set, it must name the platform | the controller binds no owner of a Namespace without a creator, nor of a creator who is no person (`docs/controller.md`). A creator it names would have the controller, which holds `bind`, make another user owner |
| The owners and finalizers of an organization or project Namespace, at create (`namespace-create`) and update (`namespace-update`), and of a Secret in it (`secret`) | sets them | a controller owns what it writes, and a check at create alone would be undone by the next update |
| The labels and annotations of an organization or project Namespace outside the metadata domain, such as Argo CD's tracking ones and the Pod Security labels, on update (`namespace-update`) | changes them | a platform keeps its own metadata on what it manages |
| The names and labels of an organization or project, and `create organizations` and `create projects` (`namespace-create`) | as a person | which organizations and projects a platform may create is RBAC's to decide: bind it `holos-org-creator`, or `holos-org-owner` in the organization |
| The holos labels and the creator annotation never change, and the controller markers are the controller's (`namespace-create`, `namespace-update`) | as a person | the controller's state and who created a Namespace are not git's |
| The share annotations of a Secret, its creator annotation, and no `service-account-token` Secret (`secret`) | as a person | a project's grants cover its Secrets; a token Secret would mint a ServiceAccount token from Secret write access |
| The subjects, provenance and in-place changes of holos RoleBindings (`rolebinding-subjects`, `rolebinding-provenance`, `rolebinding-update`) and ScheduledGrants (`scheduledgrant`) | as a person | a holos role goes only to people, and only the controller vouches for a grant's provenance |
| Deleting a Secret only with the Background propagation policy, and never as a dry run (`secret-delete`) | as anyone | a delete must not stand in for a get. Argo CD prunes with the Foreground policy unless a sync option says `PrunePropagationPolicy=background`, and an Application's cascading-delete finalizer `resources-finalizer.argocd.argoproj.io` deletes in the foreground: use `resources-finalizer.argocd.argoproj.io/background` |

`namespace-create` does not check the labels and annotations of a new
Namespace outside the metadata domain, for anyone: a person who may create
an organization or project may set its Pod Security labels, for one. This
is a known gap, older than the platform fields; `namespace-update` refuses
a person's later change of them.

The unmanaged Namespace check, `holos-secrets-manager-namespace-unmanaged`,
applies to every user but ServiceAccounts and the control plane: no
ServiceAccount, platform or not, needs `holos-unmanaged-namespace-creator`
to create a Namespace that is not an organization or project, and every
other user does, a person of any authenticator and a user of a client
certificate alike. The policy has no param and names no subject prefix, so
it holds whatever the prefix and when the param is missing.

What the platform writes decides as the console's writes do:

- **Annotations and shadow modes.** The share annotations decide, whoever
  wrote them, and the migration converts them in the shadow mode
  ([migration.md](migration.md)). A Namespace whose share annotations git
  owns is shared in git: the console's ServiceAccount may still write them,
  but the platform writes git's back when it next syncs.
- **Kubernetes mode.** The share annotations of a Namespace decide nothing;
  the default sharing annotations of a project still do, through the
  controller. Git declares a grant as a RoleBinding of a holos role to a
  User or Group with the subject prefix, in the Namespace, with no
  `app.kubernetes.io/managed-by` label and no `holos.run/source`: the console
  shows it read-only and never deletes it. The RoleBinding policies hold for
  the platform as for a person, so change a git-owned grant by deleting its
  binding and writing another, as a binding named for its role and subject
  is when either changes, never by updating its subjects or labels in
  place.

## Tests

`console/modes` runs the handlers against envtest with `config/rbac`,
`config/deploy` and `config/policy` installed, in all three modes. The
Backend is absent there: the person's client impersonates
`oidc:<email>` with the groups `oidc:<role>`, as the Backend would. In the
kubernetes mode a guard on the ServiceAccount's transport fails any request
other than listing Namespaces, and a list that is neither the first call of
a request, as in the list RPCs, nor after a review as the person allowed
them to delete a Namespace, as in `DeleteOrganization`, nor after the
person's create of a Namespace answered `AlreadyExists`. `TestDecisions` lists the requests whose
outcome changes between the modes, organization and project creates among
them, and in the shadow mode checks the disagreement each one counts.
`TestCreateAsPerson` creates an organization, a project and a Secret with
grants in the kubernetes mode, first with no controller (each answers
pending, and again when sent again), then with the controller's owner and
Secret Role reconcilers running as its ServiceAccount (each finishes within
the wait); `TestCreateResponses` covers the annotations and shadow modes.
`TestShareProject`, `TestShareOrganization` and `TestShareSecret` share in
the kubernetes mode: an owner shares, with a grant that starts later and
one that ends, and changes and removes them; an editor or viewer may not,
and sees only their own role; a person with the right to write RoleBindings
binds only the roles they hold; a binding made by an administrator survives
a save and is read-only. `TestFlipWindow` runs a console at the shadow
ceiling under a kubernetes marker, read as its ServiceAccount: every request
that changes grants is refused and writes nothing, the others go on, and
the console shares again once the marker comes down. `console/sharing` has
the unit tests of reading and saving.

```bash
KUBEBUILDER_ASSETS="$(make -s envtest)" go test -race -run 'TestDecisions|TestShadow|TestCreate|TestShare|TestFlipWindow' ./console/modes
```
