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
| [docs/user/rbac.md](docs/user/rbac.md) | Project-level grants, per-secret sharing grants, and permission model |
| [docs/user/secrets.md](docs/user/secrets.md) | Secret data model, UI workflows, and consuming secrets in pods |
| [docs/dev-server.md](docs/dev-server.md) | Two-server development setup (Go backend + Vite dev server) |
| [docs/user/hostname-configuration.md](docs/user/hostname-configuration.md) | Hostname and port configuration, reverse proxy setup |
| [docs/hostname-configuration-flow.md](docs/hostname-configuration-flow.md) | How origin and issuer flow through the code |
| [docs/user/observability.md](docs/user/observability.md) | Structured logging, audit events, and Datadog integration |
| [docs/rpc-service-definitions.md](docs/rpc-service-definitions.md) | Protobuf and ConnectRPC code generation, adding new RPCs |
| [docs/adrs/](docs/adrs/) | Architecture Decision Records |
| [docs/research/](docs/research/) | Technical research and analysis documents |
