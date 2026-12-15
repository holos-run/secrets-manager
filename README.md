# Holos Secrets Manager

A Go HTTPS server that serves a web UI for managing Kubernetes secrets with OIDC authentication and role-based access control. The built UI is embedded into the Go binary for single-binary deployment.

## Quick Start

```bash
make certs   # Generate TLS certificates (one-time)
make run     # Build and start the server
```

Open <https://localhost:8443/> in your browser. `make run` enables the embedded
Dex OIDC provider (`--enable-insecure-dex`) for local development and tests.
Embedded Dex is unsupported in production; production deployments must
configure an external OIDC provider.

## Reference Documentation

| Document | Description |
|----------|-------------|
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development setup, build commands, testing, and commit message format |
| [AGENTS.md](AGENTS.md) | Agent and CI guidance for working with this codebase |
| [docs/user/](docs/user/) | User guide for platform engineers, published at <https://holos.run/docs/secrets-manager/> |
| [docs/user/authentication.md](docs/user/authentication.md) | OIDC PKCE authentication with embedded Dex or external provider |
| [docs/spa-authentication.md](docs/spa-authentication.md) | How the React SPA signs in and sends the ID token |
| [docs/user/rbac.md](docs/user/rbac.md) | Roles of organizations, projects and secrets in each authorization mode, sharing, and the audit log |
| [docs/user/authorization-modes.md](docs/user/authorization-modes.md) | The authorization modes, what each needs installed, and every flag and setting |
| [docs/user/moving-to-kubernetes-rbac.md](docs/user/moving-to-kubernetes-rbac.md) | The checklist to move an install to Kubernetes RBAC, and to roll it back |
| [docs/user/releases/](docs/user/releases/) | Release notes, one page per tag |
| [docs/authorization-modes.md](docs/authorization-modes.md) | How the console authorizes in each mode, for contributors |
| [docs/controller.md](docs/controller.md) | The controller's reconcilers, for contributors |
| [docs/migration.md](docs/migration.md) | The conversion of annotation grants and `migrate`, for contributors |
| [docs/user/secrets.md](docs/user/secrets.md) | Secret data model, UI workflows, and consuming secrets in pods |
| [docs/dev-server.md](docs/dev-server.md) | Two-server development setup (Go backend + Vite dev server) |
| [docs/user/hostname-configuration.md](docs/user/hostname-configuration.md) | Hostname and port configuration, reverse proxy setup |
| [docs/hostname-configuration-flow.md](docs/hostname-configuration-flow.md) | How origin and issuer flow through the code |
| [docs/user/observability.md](docs/user/observability.md) | Structured logging, audit events, and Datadog integration |
| [docs/rpc-service-definitions.md](docs/rpc-service-definitions.md) | Protobuf and ConnectRPC code generation, adding new RPCs |
| [docs/adrs/](docs/adrs/) | Architecture Decision Records |
| [docs/research/](docs/research/) | Technical research and analysis documents |
