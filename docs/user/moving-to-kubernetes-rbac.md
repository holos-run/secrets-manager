---
title: Moving to Kubernetes RBAC
description: The checklist to move an install from the annotations mode through shadow to kubernetes, with a written criterion for each step, and how to roll it back.
---

This is the checklist to move an install from the `annotations` mode to the
`kubernetes` mode, through `shadow`, and to roll it back. Each step ends with
the criterion to meet before the next one. Read
[Authorization modes](authorization-modes.md) first.

Installs of the [Holos distro](https://github.com/holos-run/distro) move
their mode with its pins instead of by hand: follow its `holos/README.md`,
Secrets Manager RBAC, Moving the mode, and meet the criteria below as
[On the Holos distro](#on-the-holos-distro) says.

The examples use the default names: the param `secrets-manager-policy` in
the `secrets-manager` Namespace, the console's ServiceAccount
`secrets-manager-console`, the `holos.run` metadata domain, the `oidc:`
subject prefix and the `holos-` Namespace prefix. On the distro the
console's ServiceAccount is `secrets-manager`, and the Namespace prefix is
the brand's, such as `seabank-`.

## Run the migrate command

`secrets-manager migrate` runs on an operator's machine with a kubeconfig.
Use the release the cluster runs. Its image holds the binary at
`/bin/secrets-manager`, built for Linux:

```bash
id=$(docker create ghcr.io/holos-run/secrets-manager:v0.22.0)
docker cp "$id":/bin/secrets-manager ./secrets-manager
docker rm "$id"
./secrets-manager migrate --help
```

`go install` or `go run` of `github.com/holos-run/secrets-manager/cmd@v0.22.0`
does not build: the binary embeds the console's web UI, which the release
image holds and the Go module does not. Use the binary from the image.

`migrate --dry-run` needs `list` on Namespaces, Secrets, Roles, RoleBindings
and ScheduledGrants, and `get` on the param. It reads Secrets as metadata
only, never their data, but RBAC cannot grant `list` of metadata alone: a
reviewer who may run it may also read every Secret. Run it as a cluster
administrator. `migrate --reverse` needs a cluster administrator.

## 1. Check the prerequisites

1. **Kubernetes 1.30 or later.** The admission policies need it.

   Criterion: `kubectl version` shows a server version of 1.30 or later.

2. **The console runs 0.22.0 in the annotations mode.** Upgrade it, and
   read the [release notes](releases/v0.22.0.md).

   Criterion: the console answers as before, and its metric
   `secrets_manager_authorization_mode{mode="annotations"}` is 1.

3. **Every person has a verified email.** In the kubernetes mode the console
   and the Backend refuse an ID token whose `email_verified` claim is not
   `true`. A person without one still signs in to the identity provider,
   and cannot use the console.

   Criterion: your identity provider lists no user of the console whose
   email is not verified.

4. **holos-authenticator 0.25.0 or later, with a Backend for the console.**
   Set it as [Authorization modes](authorization-modes.md#the-authenticator-backend-for-the-console)
   says: the console's client ID, the email as the user name, the `oidc:`
   prefixes, lower case, a verified email and `requirePrefix`. Let only the
   console reach it.

   Criterion: `kubectl get backends -A -o yaml` shows those fields on the
   console's Backend, and its status reports no error.

5. **Probe the Backend with a person's ID token.** Sign in to the console as
   a test person whose email has upper case letters at the identity
   provider, if you have one. In the browser's developer tools, the
   console's session storage holds a key that starts with `oidc.user:`.
   Copy the `id_token` of its value into a file, then ask the Backend who
   you are, from a place that may reach it:

   ```bash
   KUBECONFIG=/dev/null kubectl auth whoami \
     --server=https://<the Backend's host> \
     --certificate-authority=backend-ca.pem \
     --token="$(cat id-token)"
   rm id-token
   ```

   The ID token is a credential until it expires: keep it out of shell
   history and shared files. If the Backend admits only the console's pods,
   run the probe in an ephemeral debug container of a console pod.

   Criterion: the user name is `oidc:` and the email in lower case, and the
   groups are `oidc:` and each role in lower case, with
   `system:authenticated`. The same request from a pod that is not the
   console's is refused, if you limited the Backend to the console.

## 2. Install the bases and the controller

1. Apply `config/crd` and `config/rbac`.
2. Set the values of `config/policy/params.yaml` to the console's flags,
   leave its marker at `annotations`, and apply `config/policy`.
3. Apply `config/deploy` with the console's `annotations` overlay, and the
   controller with the console's image.
4. Apply `config/monitoring` where the Prometheus Operator runs. Bind
   `secrets-manager-controller-metrics-reader` to the ServiceAccount of
   Prometheus, and route its alerts to the team that runs the console.
   Scrape the console's `/metrics` too, if you do not already: the console
   alerts need its metrics.

The policies hold as soon as they are installed, in every mode. Before you
apply them:

- Bind `holos-unmanaged-namespace-creator` to each person, or client
  certificate user, who creates Namespaces and is not a cluster
  administrator. Without it they cannot create a Namespace.
- If a GitOps tool writes the share annotations of some organizations or
  projects, name it and those Namespaces in `platformServiceAccounts` and
  `platformNamespaces` ([Authorization modes](authorization-modes.md#platform-serviceaccounts)).
- If a GitOps tool prunes Secrets in organization or project Namespaces, have
  it prune in the background.

Criteria:

- `kubectl get crd scheduledgrants.secrets.holos.run` finds it.
- `kubectl get validatingadmissionpolicybindings | grep -c holos-secrets-manager`
  prints 11.
- `kubectl -n secrets-manager get deploy secrets-manager-controller` is
  available, and `kubectl -n secrets-manager get lease` shows a holder.
- Prometheus scrapes `secrets_manager_overdue_bindings` from both replicas,
  and its value is 0.
- `SecretsManagerOverdueBindings`, `SecretsManagerControllerAbsent`,
  `SecretsManagerUnexpectedAuthzDisagreements`,
  `SecretsManagerAuthzShadowErrors` and
  `SecretsManagerAuthorizationModeChanging` are loaded, and reach the team.
  Prometheus scrapes `secrets_manager_authorization_mode` from every console
  replica. Scale the controller to 0 on a non-production
  install, and see `SecretsManagerControllerAbsent` fire after 10 minutes.

## 3. Bind the creator roles

In the kubernetes mode the console's organization creator flags do not
apply. ClusterRoleBindings decide instead:

- `holos-org-creator` and `holos-namespace-creator` to the users or groups
  who create organizations. Name the same people as `--org-creator-users`
  and `--org-creator-roles`, as `oidc:` and the email or role in lower case.
  Without `--disable-org-creation` every signed-in person may create an
  organization today; decide who keeps that. Never bind
  `system:authenticated`.
- `holos-namespace-creator` also to the organization owners who create
  projects. A project needs owner of its organization as well.

Criterion: as a cluster administrator, ask for a creator and for someone
else, as the Backend names them: the user, an `--as-group` for each of
their roles, and `system:authenticated`. `--as` alone sends no groups, so a
creator bound by a group would answer `no`.

```bash
for resource in organizations.secrets.holos.run namespaces; do
  kubectl auth can-i create "$resource" --as=oidc:<email> \
    --as-group=oidc:<role> --as-group=system:authenticated
done
```

Both answer `yes` for a creator. For someone else
`organizations.secrets.holos.run` answers `no`. For an organization owner
who creates projects, `namespaces` answers `yes`. kubectl warns that the
server has no resource type `organizations` in group `secrets.holos.run`:
it is a permission only RBAC and the policies know, and the answer stands.

## 4. Review the conversion

The shadow mode writes RoleBindings that are in force at once, so review
them before you enter it:

```bash
./secrets-manager migrate --dry-run > conversion.yaml
```

It prints each per-secret Role, RoleBinding and ScheduledGrant the
controller will write, grouped by Namespace and marked `create`, `update`,
`unchanged` or `delete`, then a summary of every grant it skips, narrows or
changes, and every conflict.

Read the findings with the people who own the data:

- **changed**: each project grant now reads every secret in the project,
  where it gave only metadata. Decide for each project whether its viewers
  and editors may read all of its secrets. Remove the grants that may not,
  in the console, and run the dry run again.
- **narrowed**: an owner of one secret becomes its editor, and no longer
  deletes or shares it.
- **skipped**: expired grants, and principals that are not people.
- **conflicts**: an object of the name to write that the migration does not
  own. Remove it, or understand it.

Criterion: your change board has the dry run's output and approved it. Every
`changed` grant is accepted or removed, and there is no conflict left
unexplained.

## 5. Enter the shadow mode

1. Apply the console's `shadow` overlay. It holds the same rights as the
   `annotations` overlay.
2. Run the console with `--authorization-mode=shadow`,
   `--kubernetes-backend-url`, and `--kubernetes-backend-ca-file` if you need
   it. It stays in the annotations mode while the marker says so.
3. Set the marker, as a cluster administrator, or as someone who holds
   both `holos-policy-param-writer`, bound in the `secrets-manager`
   Namespace, which the admission policy checks, and RBAC `get` and `patch`
   on the ConfigMap, which `kubectl annotate` needs:

   ```bash
   kubectl annotate configmap -n secrets-manager secrets-manager-policy \
     holos.run/authorization-mode=shadow --overwrite
   ```

The controller converts every share annotation within moments. The console
starts comparing within 10 seconds.

Criteria:

- `secrets_manager_authorization_mode{mode="shadow"}` is 1 on every console
  replica.
- `secrets_manager_authz_shadow_checks_total` grows as people use the
  console.
- `./secrets-manager migrate --dry-run` marks every object `unchanged`.
- Through the Backend, as in step 1.5, a project member's
  `kubectl auth can-i get projects.secrets.holos.run -n holos-prj-<project>`
  answers `yes`.

## 6. Watch the shadow mode

Leave the install in the shadow mode for the number of days your change
board agreed: long enough to see how people really use the console,
month end and on-call included. Over that time:

```promql
sum by (rpc, direction) (increase(secrets_manager_authz_disagreements_total{expected="false"}[1d]))
sum by (rpc) (increase(secrets_manager_authz_shadow_errors_total[1d]))
```

`SecretsManagerUnexpectedAuthzDisagreements` and
`SecretsManagerAuthzShadowErrors` fire on the first of each.

For each unexpected disagreement, run one console replica with
`--log-level=debug` and find its `authorization disagreement` line. It names
the RPC, the Namespace, the object, the direction and the person. Fix the
grant or the binding, or accept it on the record. Shadow errors are reviews
that could not be made: a token the Backend refuses, such as one with an
unverified email, or a Backend that cannot be reached. Start counting the
days again after each fix.

The [expected disagreements](authorization-modes.md#expected-disagreements)
are the changes the board approved in step 4. Look at them too: they show
who will gain or lose access.

Criteria, over the whole period:

- `secrets_manager_authz_disagreements_total{expected="false"}` did not
  grow, and `SecretsManagerUnexpectedAuthzDisagreements` never fired.
- `secrets_manager_authz_shadow_errors_total` did not grow, and
  `SecretsManagerAuthzShadowErrors` never fired.
- Read both counters on every replica at the end too, not only the alerts:
  a replica that started during the period shows 0, and one that ran
  through it the value it had at the start. `increase()` cannot see a
  disagreement or error a new pod counted before Prometheus first scraped
  it, but its value shows it.
- `secrets_manager_authz_shadow_checks_total` grew: the comparison ran.
- `time() - secrets_manager_authorization_mode_last_read_timestamp_seconds`
  stayed under a minute on every replica.
- No alert of `config/monitoring` fired.

## 7. Rehearse the rollback

On a non-production install, do steps 8 and 9, then [Roll back](#roll-back).
Before the rollback, make a grant in the console and revoke another.

Criteria:

- After the rollback the marker says `shadow`, and the console runs in it.
- The grant made in the kubernetes mode is in force, and in the console.
- The grant revoked in the kubernetes mode is not back.
- `./secrets-manager migrate --dry-run` lists what the
  [Roll back](#roll-back) criteria allow, and nothing else.

## 8. Move to the kubernetes mode

Between the marker and the console's rollout, a console still at the
`shadow` ceiling would write grants to the annotations, which the
controller no longer converts. So it refuses the requests that change
grants until it is replaced: sharing, creating an organization or a
project, and creating a secret shared beyond its creator and the project's
defaults ([Authorization modes](authorization-modes.md#while-the-marker-is-above-the-console)).
It reads the marker before each of them, so it refuses from the marker's
move on. People see "the authorization mode is changing" and try again
once the rollout is done. Every other request goes on.

A save made just before the move, which the controller had not yet
converted, can still be lost, and so can the default sharing of a secret
created just before it. Step 8.3 finds them. Make the move at a quiet time,
and keep the rollout short.

1. Check that every console replica runs at the `shadow` ceiling: one at
   the `annotations` ceiling reads no marker and refuses nothing. On each
   replica `secrets_manager_authorization_mode{mode="shadow"}` is 1 and
   `secrets_manager_authorization_mode_last_read_timestamp_seconds` is above
   0, so this counts the console Deployment's replicas:

   ```promql
   count(
     secrets_manager_authorization_mode{mode="shadow"} == 1
     and on (instance) secrets_manager_authorization_mode_last_read_timestamp_seconds > 0
   )
   ```

2. Set the marker:

   ```bash
   kubectl annotate configmap -n secrets-manager secrets-manager-policy \
     holos.run/authorization-mode=kubernetes --overwrite
   ```

   The console stays in the shadow mode, its ceiling. Within 10 seconds
   `secrets_manager_authorization_mode_changing` is 1 on every replica, and
   `SecretsManagerAuthorizationModeChanging` fires if one stays so for 30
   minutes.
3. Find the saves that were lost. Once every replica shows
   `secrets_manager_authorization_mode_changing` 1, and before any replica
   runs with `--authorization-mode=kubernetes`:

   ```bash
   ./secrets-manager migrate --dry-run > flip.yaml
   grep -E '^# (create|delete) ' flip.yaml
   ```

   Each object should be `unchanged`, but for the secrets created after
   the marker moved:

   - A `delete` is a revoke that was lost: its RoleBinding or ScheduledGrant
     is still in force.
   - A `create` of a grant of a secret created after the marker moved, as
     its owner reference and the secret's `creationTimestamp` show, is not
     lost: the creator reads it by their project role, and the controller
     applies the project's default sharing to it.
   - Any other `create` is a grant that was lost. A secret created just
     before the move shows its default sharing here: the controller left it
     to the conversion in the shadow mode, and does not apply it later.

   Write each lost save down, and make it again once the rollout is done:
   an owner revokes the grant, or shares it again, in the console.
4. Run the console with `--authorization-mode=kubernetes`, and
   `--require-email-verified=true`, the default, as the Backend. Keep the
   `shadow` overlay until every replica is replaced: the old replicas still
   call the API as the ServiceAccount.
5. Apply the `kubernetes` overlay, and delete the `annotations` overlay's
   ClusterRoles `secrets-manager-console-annotations` and
   `secrets-manager-console-secrets`, and its ClusterRoleBinding
   `secrets-manager-console-annotations`, if your tool does not prune them.
   The controller's `secrets-manager-console-secrets` RoleBinding in each
   project stays, and grants nothing without its ClusterRole.

Criteria:

- The dry run of step 3 listed no lost save, or each one is made again.
- `secrets_manager_authorization_mode{mode="kubernetes"}` is 1, and
  `secrets_manager_authorization_mode_changing` is 0, on every replica.
- `kubectl auth can-i get secrets -A --as=system:serviceaccount:secrets-manager:secrets-manager-console`
  answers `no`, and `kubectl auth can-i list namespaces` as the same user
  answers `yes`.

## 9. Check the kubernetes mode

Criteria:

- A project viewer reads a secret in the console. The Kubernetes audit log
  has the `get` with the person in `impersonatedUser` and
  `authorization.k8s.io/decision` `allow` ([Access control](rbac.md#the-audit-log)).
- A person with no role in the project is refused.
- Creating an organization, a project and a secret finishes in a few
  seconds: the controller binds the creator owner.
- A project owner shares the project, and
  `kubectl get rolebindings -n holos-prj-<project>` shows the new binding.
  Removing the grant removes it.
- `secrets_manager_authz_shadow_checks_total` no longer grows, and no
  alert of `config/monitoring` fires.

## Roll back

From the kubernetes mode, roll back to the shadow mode with
`migrate --reverse`. It rebuilds the share annotations from the RBAC in
force, so a grant made in the kubernetes mode survives and one revoked there
is not given again, then sets the marker to `shadow` itself.

**Never set the marker from `kubernetes` to `shadow` by hand.** The
conversion would grant again from the annotations as they were at the move:
every grant revoked since would be back, and every grant made since would be
gone.

1. Apply the console's `shadow` overlay. The ServiceAccount gets back the
   rights it needs, and `migrate --reverse` writes the annotations as it.
2. Stop writes: scale the console to 0, and ask people not to write
   RoleBindings or ScheduledGrants in organization and project Namespaces.
   If a GitOps tool writes the share annotations of a Namespace, put the
   grants made there in the kubernetes mode in git first, and pause its sync.
3. As a cluster administrator, read the dry run, roll back, and at once
   read what the conversion will write:

   ```bash
   ./secrets-manager migrate --reverse --dry-run
   ./secrets-manager migrate --reverse
   ./secrets-manager migrate --dry-run > after-reverse.yaml
   ```

   The dry run ends with the objects the console's ServiceAccount may not
   patch; the list must be empty. If it is not, `--reverse` refuses, writes
   nothing and leaves the marker at `kubernetes`: give the console `patch`
   on Secrets in each Namespace named, and on Namespaces, then run it again.
   If a concurrent change fails `--reverse`, run it again.
4. Run the console with `--authorization-mode=shadow`, and scale it back up.
5. Run `./secrets-manager migrate --dry-run` again.

Criteria:

- The marker says `shadow`, and every console replica reports
  `mode="shadow"`.
- `after-reverse.yaml` lists no `delete`. Each `create` is a `migration-`
  RoleBinding beside a RoleBinding of another source that binds the same
  role to the same subject, such as the creator's owner binding, one of
  default sharing or one git renders. Each `update` adopts a RoleBinding the
  console wrote in the kubernetes mode. Every other object is `unchanged`.
  A `delete`, or any other `create`, would give back a revoked grant or
  take away a kept one: stop and find out why. The exception is a
  `create` of a Secret's own viewer or editor binding to the person who
  created it in the kubernetes mode: `--reverse` gives each such creator
  their project role on the Secret, so they keep reading it.
- The dry run of step 5, once the controller has converted, lists every
  object `unchanged`.
- A person who read a Secret by their project role alone loses that read:
  the annotations cascade a project role to listing Secrets, not to their
  data. The Secret's creator keeps it, by the grant `--reverse` gives them.
  `--reverse` reports a creator it gives nothing as `skipped`, such as one
  whose project role came through a group: share the Secret with them again
  in the console.
- The rollback reports the RoleBindings it could not put in the
  annotations, such as ones to ServiceAccounts or of other roles. They stay
  in force, and the console does not show them.

### Back to the annotations mode

From the shadow mode, set the marker to `annotations`, and the console's
`--authorization-mode` to `annotations`. The console follows within 10
seconds.

The RoleBindings the shadow mode wrote stay, and stay in force for anyone
who calls the Kubernetes API. The controller still deletes the ones whose
grant is revoked in the console. To remove them all, as a cluster
administrator, with the marker at `annotations`, delete the ScheduledGrants
first, then the RoleBindings:

```bash
for kind in scheduledgrants rolebindings; do
  kubectl get "$kind" -A -o jsonpath='{range .items[?(@.metadata.annotations.holos\.run/source=="migration")]}{.metadata.namespace}{" "}{.metadata.name}{"\n"}{end}' |
    while read -r ns name; do kubectl delete "$kind" -n "$ns" "$name"; done
done
```

Only the controller writes the `migration` source, so this deletes nothing a
person wrote.

## On the Holos distro

The distro moves the mode with its pins, as its `holos/README.md`, Secrets
Manager RBAC, Moving the mode, says. It has no Prometheus, does not vendor
`config/monitoring`, and runs one console replica. The steps above change
so:

- **Step 2.** The README's check of the controller and the policies takes
  the place of the criteria on Prometheus and the alerts.
- **The console's metrics.** Read them from each console pod yourself. The
  console serves `/metrics` in plain HTTP on its port, 8080, which the
  gateway's route leaves out:

  ```bash
  kubectl -n secrets-manager get pods -l app.kubernetes.io/name=secrets-manager
  kubectl -n secrets-manager port-forward pod/<pod> 8080:8080 &
  curl -s http://localhost:8080/metrics | grep -E '^secrets_manager_(authz|authorization_mode)'
  kill %1
  ```

  Where a step above names a metric's value on every replica, read it so.
  A query or an alert has no counterpart: read the values instead.
- **Step 6.** A counter starts at 0 with its pod, and a rollout or a
  restart replaces it. Read the counters at the start of the period, at its
  end, and before each rollout or restart in between (`kubectl get pods`
  shows the restarts and the pod's age), and add up each pod's growth. The
  criteria then read: `secrets_manager_authz_disagreements_total` with
  `expected="false"` and `secrets_manager_authz_shadow_errors_total` grew
  by 0, `secrets_manager_authz_shadow_checks_total` grew, and at each read
  `secrets_manager_authorization_mode_last_read_timestamp_seconds` is within
  a minute of `date +%s`.
- **Step 8 is one change.** The pin `authorizationMode: "kubernetes"`, with
  `consoleRights: "shadow"`, moves the marker and the console's flag in one
  sync, and Argo CD applies the marker first. From the marker's move the
  old pod refuses the requests that change grants, until the new pod
  replaces it, which leaves no time for step 8.3 between the two. Run its
  dry run as soon as
  `kubectl -n secrets-manager rollout status deploy/secrets-manager`
  returns, at the quiet time of the move, and before the README's cleanup
  deletes the `migration-` bindings of git's grants. Read it so: a `delete`
  is always a revoke that was lost, as the kubernetes mode makes none. A
  `create` is a grant that was lost, a grant of a secret created after the
  marker moved, as step 8.3 says, or one an owner revoked in the kubernetes
  mode since the rollout: ask the owner which.
- **Roll back** with the README's way down. Its `migrate --reverse` is
  step 3 of [Roll back](#roll-back), and the same criteria apply.
