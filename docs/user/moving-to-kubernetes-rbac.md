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
Secrets Manager RBAC, Moving the mode. The criteria below still apply.

The examples use the default names: the param `secrets-manager-policy` in
the `secrets-manager` Namespace, the `holos.run` metadata domain, the `oidc:`
subject prefix and the `holos-` Namespace prefix.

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

Criterion: as a cluster administrator,
`kubectl auth can-i create organizations.secrets.holos.run --as=oidc:<creator email>`
answers `yes` for a creator, and `no` for someone else.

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
3. Set the marker, as a cluster administrator or a holder of
   `holos-policy-param-writer`:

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
- `./secrets-manager migrate --dry-run` deletes nothing that should stay,
  and creates nothing that was revoked.

## 8. Move to the kubernetes mode

Between the marker and the console's rollout, a console still at the
`shadow` ceiling would write grants to the annotations, which the
controller no longer converts. So it refuses the requests that change
grants until it is replaced: sharing, creating an organization or a
project, and creating a secret shared beyond its creator and the project's
defaults ([Authorization modes](authorization-modes.md#while-the-marker-is-above-the-console)).
People see "the authorization mode is changing" and try again once the
rollout is done. Every other request goes on.

A replica starts refusing at its next read of the marker, within 10
seconds, and a save in those seconds can still be lost: make the move at a
quiet time, and keep the rollout short. Check first that every replica
runs at the `shadow` ceiling: one at the `annotations` ceiling reads no
marker and refuses nothing.

1. Set the marker:

   ```bash
   kubectl annotate configmap -n secrets-manager secrets-manager-policy \
     holos.run/authorization-mode=kubernetes --overwrite
   ```

   The console stays in the shadow mode, its ceiling. Within 10 seconds
   `secrets_manager_authorization_mode_changing` is 1 on every replica, and
   `SecretsManagerAuthorizationModeChanging` fires if one stays so for 30
   minutes.
2. Run the console with `--authorization-mode=kubernetes`, and
   `--require-email-verified=true`, the default, as the Backend. Keep the
   `shadow` overlay until every replica is replaced: the old replicas still
   call the API as the ServiceAccount.
3. Apply the `kubernetes` overlay, and delete the `annotations` overlay's
   ClusterRole and ClusterRoleBinding, `secrets-manager-console-annotations`,
   if your tool does not prune them.

Criteria:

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
3. As a cluster administrator, read the dry run, then roll back:

   ```bash
   ./secrets-manager migrate --reverse --dry-run
   ./secrets-manager migrate --reverse
   ```

   If a concurrent change fails it, run it again.
4. Run the console with `--authorization-mode=shadow`, and scale it back up.
5. Run `./secrets-manager migrate --dry-run`.

Criteria: the marker says `shadow`, every console replica reports
`mode="shadow"`, and the dry run deletes nothing that should stay and
creates nothing that was revoked. The rollback reports the RoleBindings it
could not put in the annotations, such as ones to ServiceAccounts or of
other roles. They stay in force, and the console does not show them.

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
