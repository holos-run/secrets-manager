---
title: Hostname configuration
description: Set the public URL, the OIDC issuer and the listen address, directly or behind a reverse proxy.
---

This page explains how the hostname and port flow through the secrets manager.

## Key Concepts

Two flags control how the server presents itself externally:

| Flag | Default | Purpose |
|------|---------|---------|
| `--origin` | derived from `--listen` | Public-facing base URL for redirect URIs |
| `--issuer` | derived from `--listen` with embedded Dex, else none | OIDC issuer URL for Dex and token validation |
| `--listen` | `:8443` | Internal bind address |

The `--origin` flag is the source of truth for the server's public-facing base URL. Redirect URIs are derived from it:

| Derived URI | Value |
|-------------|-------|
| Redirect URI | `{origin}/pkce/verify` |
| Post-logout redirect URI | `{origin}/` |

The `--issuer` flag determines the OIDC issuer URL used for JWT validation. When `--enable-insecure-dex` is set, it also configures the embedded Dex provider. It does not affect redirect URIs.

When `--origin` is not set, it is derived from `--listen`. When `--enable-insecure-dex` is set and `--issuer` is not, the issuer is derived from `--listen` too. Without embedded Dex, set `--issuer` to your external provider. With `--plain-http`, the scheme is `http`. The host `0.0.0.0` becomes `localhost`:

```
--listen :8443  →  origin  = https://localhost:8443
                →  issuer  = https://localhost:8443/dex
```

The server injects the issuer and the redirect URIs into the web console when it serves the page, so the browser always uses the values of these flags.

## Examples

### Defaults

```bash
./secrets-manager --enable-insecure-dex
# Equivalent to:
# --listen=:8443 --origin=https://localhost:8443 --issuer=https://localhost:8443/dex
```

| Component | URL |
|-----------|-----|
| OIDC Issuer | `https://localhost:8443/dex` |
| Redirect URI | `https://localhost:8443/pkce/verify` |
| Post-logout | `https://localhost:8443/` |

### Custom Hostname

```bash
./secrets-manager \
  --listen=:9443 \
  --cert=myhost.example.pem \
  --key=myhost.example-key.pem \
  --origin=https://myhost.example:9443 \
  --issuer=https://idp.example.com
```

### Behind a Reverse Proxy

When a reverse proxy terminates TLS, the listen address and external URLs differ:

```bash
./secrets-manager \
  --plain-http \
  --listen=:8080 \
  --origin=https://console.example.com \
  --issuer=https://idp.example.com
```

The proxy forwards to port 8080. The `--origin` and `--issuer` reflect the external URLs that clients use.

## Common Mistakes

### Missing /dex Suffix on the Embedded Issuer

With embedded Dex, the issuer is the server's own URL with the `/dex` path:

```bash
# Wrong: the embedded issuer must include /dex
./secrets-manager --enable-insecure-dex --issuer=https://localhost:8443

# Correct
./secrets-manager --enable-insecure-dex --issuer=https://localhost:8443/dex
```

### Mismatched Origin and Issuer Hosts with Embedded Dex

With embedded Dex, the origin and issuer must share the same scheme and host (the issuer adds the `/dex` path):

```bash
# Wrong: different hosts
--origin=https://console.example.com --issuer=https://other.example.com/dex

# Correct: same host
--origin=https://console.example.com --issuer=https://console.example.com/dex
```

An external issuer has its own host, so this rule does not apply to it.

### Forgetting Certificates for New Hostnames

When you change the hostname, give the server a certificate for the new name with `--cert` and `--key`, or terminate TLS at a proxy that has one.
