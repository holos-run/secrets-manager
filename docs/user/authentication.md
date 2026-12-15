---
title: Authentication
description: Sign in to the secrets manager with OIDC and PKCE, through an external OIDC provider in production.
---

## Overview

The secrets manager uses OIDC (OpenID Connect) with PKCE (Proof Key for Code Exchange) for authentication. The application embeds [Dex](https://dexidp.io/), a CNCF identity provider, which can be enabled for local development via the `--enable-insecure-dex` flag. For production, configure an external OIDC provider.

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                     secrets-manager binary                      │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  ┌──────────────────┐      ┌──────────────────────────────────┐ │
│  │   Embedded Dex   │      │         Console Server           │ │
│  │  (opt-in only)   │      │                                  │ │
│  │  /dex/*          │      │  /*             (React SPA)      │ │
│  │                  │      │  /holos.*       (ConnectRPC)     │ │
│  │  Auto-Login      │      │  /metrics       (Prometheus)     │ │
│  │  Connector       │      │                                  │ │
│  │  (no credentials │      │  JWT Validation via              │ │
│  │   required)      │      │  --issuer (any OIDC provider)    │ │
│  └──────────────────┘      └──────────────────────────────────┘ │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

## Embedded Dex Provider

The embedded Dex OIDC provider is **disabled by default** and must be explicitly enabled with the `--enable-insecure-dex` flag. It is unsupported in production. When enabled, it runs at `/dex/*` and provides:

- **OIDC Discovery**: `/.well-known/openid-configuration` (under `/dex/`)
- **Authorization**: `/dex/auth`
- **Token Exchange**: `/dex/token`
- **User Info**: `/dex/userinfo`
- **JWKS**: `/dex/keys`

### Development Auto-Login

> **WARNING**: The embedded Dex server performs **no authentication**. Users are automatically logged in without entering credentials when they click "Login". Only enable this for local development or a trial.

The auto-login connector:
- Immediately authenticates users without showing a login form
- Assigns the configured username (default: `admin`)
- Assigns the user to the `owner` group (full permissions)
- Is intended for **local development only**

### Enabling Embedded Dex

```bash
./secrets-manager --enable-insecure-dex --cert certs/tls.crt --key certs/tls.key
```

### Customizing the Auto-Login Username

Override via environment variable before starting the server:

```bash
export HOLOS_DEX_INITIAL_ADMIN_USERNAME=myuser
./secrets-manager --enable-insecure-dex --cert certs/tls.crt --key certs/tls.key
```

## Authentication Flow

1. **User clicks Login** - The web console starts the OIDC flow
2. **PKCE Challenge Generated** - The browser generates a code verifier and challenge
3. **Redirect to the provider** - The browser redirects to the provider's authorization endpoint with PKCE parameters
4. **User signs in** - The provider authenticates the user (embedded Dex skips this step)
5. **Authorization Code Returned** - The provider redirects to `/pkce/verify` with a code
6. **Token Exchange** - The browser exchanges the code for tokens at the provider's token endpoint
7. **Session Established** - Tokens are stored in session storage, and the user returns to the app
8. **RPCs Authenticated** - The console sends the ID token as `Authorization: Bearer <id_token>` on every request

## CLI Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--enable-insecure-dex` | `false` | Enable the built-in Dex OIDC provider with auto-login |
| `--issuer` | (none) | OIDC issuer URL for token validation |
| `--client-id` | `secrets-manager` | Expected audience for tokens |
| `--roles-claim` | `groups` | ID token claim that holds role memberships |
| `--ca-cert` | (none) | PEM-encoded CA certificate to trust when it fetches the issuer's discovery document and keys |
| `--listen` | `:8443` | Address to listen on |
| `--cert` | (auto-generated) | TLS certificate file |
| `--key` | (auto-generated) | TLS key file |
| `--id-token-ttl` | `1h` | ID token lifetime |
| `--refresh-token-ttl` | `12h` | Refresh token absolute lifetime |

## Using an External OIDC Provider

For production, configure an external identity provider:

```bash
./secrets-manager \
  --issuer=https://dex.example.com \
  --origin=https://console.example.com \
  --client-id=secrets-manager \
  --cert server.crt \
  --key server.key
```

When `--issuer` points to an external URL, JWT validation uses the external issuer's OIDC discovery. The embedded Dex provider is not started unless `--enable-insecure-dex` is also set.

### External Provider Requirements

Your external OIDC provider must:

1. Support PKCE with S256 challenge method
2. Allow public clients (no client secret)
3. Have `secrets-manager` registered as a client with redirect URI matching your deployment
4. For the `shadow` and `kubernetes` [authorization modes](authorization-modes.md), put the `email` and `email_verified` claims in the ID token, and the person's roles in the claim `--roles-claim` names

### Example: Configuring Dex as External Provider

```yaml
# dex-config.yaml
issuer: https://dex.example.com

staticClients:
  - id: secrets-manager
    name: Holos Secrets Manager
    public: true
    redirectURIs:
      - https://console.example.com/pkce/verify
```

## Bearer Token: Send the ID Token, Not the Access Token

Every authenticated request carries the OIDC **ID token** as `Authorization: Bearer <id_token>`. Clients must not send the OAuth access token. This applies to the web console and to any script or tool that calls the API.

Why:

- **Access tokens are opaque to the client.** OAuth 2.0 defines the access token as a credential whose format the client does not interpret ([RFC 6749, Section 1.4](https://datatracker.ietf.org/doc/html/rfc6749#section-1.4)). Its format and claims vary by provider: Dex issues JWT access tokens with the client ID as `aud`, while Keycloak issues access tokens with no `aud` (or `aud: account`) unless an audience mapper is configured.
- **ID tokens are well defined.** OpenID Connect requires the ID token to be a signed JWT with specified claims, including `iss`, `sub`, `aud` (which must contain the client ID), and `exp`, plus `email` and `groups` when the corresponding scopes are requested ([OpenID Connect Core 1.0, Section 2](https://openid.net/specs/openid-connect-core-1_0.html#IDToken)).
- **The server verifies an ID token.** It rejects any token whose `aud` does not contain `--client-id`. An access token from Keycloak fails this check, so sending it makes every RPC return `Unauthenticated`. See [SECURITY.md](../../SECURITY.md) for each validation step.

In the `shadow` and `kubernetes` authorization modes the console also passes the ID token on to the Kubernetes API, through the holos-authenticator Backend that `--kubernetes-backend-url` names, which checks it again and calls the API as the person. The console refuses a token with less than 15 seconds left with `Unauthenticated`, so a call never starts with a token that may expire on its way; the console renews its tokens 60 seconds before they expire. In the `kubernetes` mode, with `--require-email-verified` (the default), it also refuses a token whose `email_verified` claim is not `true`.

On token refresh, the console requests the `openid` scope so the provider returns a new ID token with the refreshed tokens. If a provider does not return an ID token on refresh, the console keeps the previous one, which is rejected once its `exp` passes.

## Security Considerations

### PKCE

PKCE (RFC 7636) prevents authorization code interception attacks. The browser generates a random code verifier, hashes it to create a challenge, and the authorization server verifies the original verifier during token exchange.

### Token Storage

Tokens are stored in session storage (not local storage) by default:
- Survives page refreshes within the same session
- Cleared when the browser tab is closed
- Not shared between tabs

### Automatic Token Renewal

The console automatically renews tokens before expiration using silent refresh.

## Troubleshooting

### "OIDC discovery failed"

Verify the OIDC provider is accessible from the server:

```bash
curl https://dex.example.com/.well-known/openid-configuration
```

If the issuer's certificate is signed by a private CA, pass that CA to the server with `--ca-cert`.

### "Callback error" after login

Check that the redirect URI the provider allows matches `https://your-host/pkce/verify`, where `https://your-host` is the value of `--origin`. See [Hostname configuration](hostname-configuration.md).

### CORS errors

The embedded Dex provider allows CORS from the same origin. For external providers, configure CORS to allow your deployment origin.
