# Hostname Configuration Flow

This page is for contributors. It traces how `--origin` and `--issuer` flow through the code. For the flags and examples, see [Hostname configuration](user/hostname-configuration.md).

## 1. CLI Entry Point

**File:** [cli/cli.go](../cli/cli.go)

The `deriveOrigin()` and `deriveIssuer()` functions resolve defaults from `--listen` when the flags are not explicitly set. With `--plain-http`, the scheme changes to `http`. The host `0.0.0.0` is normalized to `localhost`.

## 2. Console Server

**File:** [console/console.go](../console/console.go)

The server uses `origin` and `issuer` independently:

```go
// Redirect URIs derived from origin (not issuer)
redirectURI := deriveRedirectURI(s.cfg.Origin)       // {origin}/pkce/verify
postLogout := derivePostLogoutRedirectURI(s.cfg.Origin) // {origin}/

// Issuer passed directly to embedded Dex
oidcHandler, err := oidc.NewHandler(ctx, oidc.Config{
    Issuer:       s.cfg.Issuer,
    RedirectURIs: redirectURIs,
})
```

The OIDC configuration injected into the frontend combines both:

```go
oidcConfig = &OIDCConfig{
    Authority:             s.cfg.Issuer,                        // from --issuer
    RedirectURI:           deriveRedirectURI(s.cfg.Origin),     // from --origin
    PostLogoutRedirectURI: derivePostLogoutRedirectURI(s.cfg.Origin),
}
```

## 3. Embedded OIDC Provider (Dex)

**File:** [console/oidc/oidc.go](../console/oidc/oidc.go)

Dex receives the issuer URL and uses it for the OIDC discovery document, the `iss` claim in tokens, and the JWKS endpoint. It is mounted at `/dex/`.

## 4. React SPA

**File:** [frontend/src/lib/auth.ts](../frontend/src/lib/auth.ts)

The server injects `window.__OIDC_CONFIG__` into the HTML with the authority, redirect URI, and post-logout redirect URI. The SPA reads this at startup. A fallback derives these from `window.location.origin` if injection is missing.

During development, the Vite dev server proxies `/dex` requests to the Go backend so the SPA's origin-based URLs resolve correctly. See [dev-server.md](dev-server.md).
