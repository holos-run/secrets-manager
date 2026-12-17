---
docsite: true
title: Holos Secrets Manager
linkTitle: Secrets manager
description: A web console and API for Kubernetes Secrets, with OIDC sign-in and access by organization, project and secret, decided by the console or by Kubernetes RBAC.
---

Holos Secrets Manager is a web console and a ConnectRPC API for Kubernetes
Secrets. People sign in with OIDC. They create organizations and projects,
store secrets in them, and share each secret with users and roles.

The secrets manager keeps no database. An organization or a project is a
Kubernetes Namespace, and a secret is a standard `Opaque` Secret. Pods
consume the secrets with the usual volume mounts and environment variables.

Access is decided in one of three authorization modes. In the default,
`annotations`, the console decides from grants it keeps in annotations on
those objects. In `kubernetes`, it calls the Kubernetes API as the signed-in
person, and Kubernetes RBAC decides, so every read and write is in the
Kubernetes audit log under the person's name. `shadow` is the step between.
See [Authorization modes](authorization-modes.md).

This guide is for the platform engineer who deploys and runs the secrets
manager.

## How it runs

The secrets manager is one Go binary. The web console is built into it. The
container image is `ghcr.io/holos-run/secrets-manager:<tag>`, where `<tag>` is
a release such as `v0.21.0`. It is built for `linux/amd64` and `linux/arm64`
on a distroless base, runs as a non-root user, and is signed with cosign.

The server serves these paths on one port:

| Path | Purpose |
|------|---------|
| `/` | The web console |
| `/holos.console.v1.*` | The ConnectRPC API |
| `/healthz` | Liveness probe |
| `/readyz` | Readiness probe |
| `/metrics` | Prometheus metrics |

It writes JSON logs to standard error. `--log-level` sets the level, and
`--log-health-checks` logs the probe requests, which are left out by default.

## Deploy it

1. **Give it access to the cluster.** The server uses its in-cluster service
   account, or `KUBECONFIG` when it runs outside a cluster. In the
   `annotations` and `shadow` modes it needs `get`, `list`, `create`,
   `update`, `patch` and `delete` on `namespaces`, since each organization
   and project is a namespace, and the same on `secrets` in each project. The
   release's kustomize base `config/deploy/console/annotations` binds the
   first to the `secrets-manager-console` ServiceAccount, and ships the
   second as the ClusterRole `secrets-manager-console-secrets`, which the
   controller binds in each project as it is made, and nowhere else. Run the
   controller, from `config/deploy`, in every mode. Other modes need other
   rights: see [Authorization modes](authorization-modes.md#what-to-install).
2. **Register an OIDC client.** Register a public client that supports PKCE
   with S256 at your identity provider. Allow the redirect URI
   `<origin>/pkce/verify`, where `<origin>` is the public URL of the console.
   See [Authentication](authentication.md).
3. **Run the container** with the flags for your provider and your URL:

   ```bash
   secrets-manager \
     --origin=https://secrets.example.com \
     --issuer=https://idp.example.com \
     --client-id=secrets-manager \
     --cert=/etc/tls/tls.crt \
     --key=/etc/tls/tls.key
   ```

   Behind a proxy that terminates TLS, use `--plain-http --listen=:8080`
   instead of `--cert` and `--key`. See
   [Hostname configuration](hostname-configuration.md).
4. **Point the probes** at `/healthz` and `/readyz`.

Never use `--enable-insecure-dex` in production. It starts an embedded
identity provider that signs in anyone without a password. It is there for
local development and a quick trial.

## Choose who can do what

In the `annotations` and `shadow` modes every signed-in user can create an
organization by default. To limit that, set `--disable-org-creation`, and
name the creators with `--org-creator-users` and `--org-creator-roles`. In
the `kubernetes` mode the ClusterRoleBindings of `holos-org-creator` decide
instead. `--roles-claim` names the ID token claim that holds a user's roles,
`groups` by default.

`--namespace-prefix`, `--organization-prefix` and `--project-prefix` set the
names of the namespaces. Give each instance its own `--namespace-prefix` to
run more than one in a cluster. `--metadata-domain` sets the domain of the
labels and annotations the secrets manager writes, `holos.run` by default.

Run `secrets-manager --help` for every flag.

## Guides

- [Authentication](authentication.md): the OIDC flow, the flags, and how to
  use an external provider.
- [Hostname configuration](hostname-configuration.md): the public URL, the
  issuer, and running behind a reverse proxy.
- [Access control](rbac.md): the roles of organizations, projects and
  secrets in each authorization mode, sharing, and the audit log.
- [Authorization modes](authorization-modes.md): the three modes, what each
  needs installed, the controller, its metrics and alerts, and every flag
  and setting.
- [Moving to Kubernetes RBAC](moving-to-kubernetes-rbac.md): the checklist
  to move an install to the kubernetes mode, and to roll it back.
- [Secrets](secrets.md): the data model, the console workflows, how pods
  consume secrets, and the API.
- [Observability](observability.md): the audit log and how to query it.
- [Releases](releases/_index.md): the notes of each release.
