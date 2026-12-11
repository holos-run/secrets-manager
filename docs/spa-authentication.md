# SPA Authentication

This page is for contributors. It describes how the React SPA signs in and sends the bearer token. For the authentication model, the flags and the external provider setup, see [Authentication](user/authentication.md).

## Libraries

The React frontend uses [oidc-client-ts](https://github.com/authts/oidc-client-ts) for OIDC with PKCE. `frontend/src/lib/auth.ts` holds the auth context, and `frontend/src/lib/transport.ts` sets the bearer on the ConnectRPC transport.

## Using the Auth Hook

```tsx
import { useAuth } from './auth'

function LoginButton() {
  const { isAuthenticated, login, logout, user } = useAuth()

  if (isAuthenticated) {
    return (
      <button onClick={logout}>
        Logout {user?.profile.name}
      </button>
    )
  }

  return <button onClick={login}>Login</button>
}
```

## Getting the ID Token for API Calls

RPCs issued through the shared ConnectRPC transport (`frontend/src/lib/transport.ts`) already carry the bearer. For any other request, use `getIdToken()`:

```tsx
import { useAuth } from './auth'

function MyComponent() {
  const { getIdToken } = useAuth()

  const fetchData = async () => {
    const token = getIdToken()
    const response = await fetch('/api/endpoint', {
      headers: {
        Authorization: `Bearer ${token}`,
      },
    })
    // ...
  }
}
```

## The Bearer Is the ID Token

The SPA transport, any direct `fetch` from the SPA, and the Playwright helpers all send the OIDC ID token, never the access token. [Authentication](user/authentication.md#bearer-token-send-the-id-token-not-the-access-token) explains why.

`LazyAuthInterceptor` in `console/rpc/auth.go` uses the go-oidc ID token verifier (`oidc.Config{ClientID: clientID}`), which rejects any token whose `aud` does not contain `--client-id`.

On token refresh, the SPA requests the `openid` scope. oidc-client-ts replaces `user.id_token` with the new one, and `AuthProvider` updates the transport bearer. If a provider does not return an ID token on refresh, oidc-client-ts keeps the previous one.

The SPA treats a stored ID token as expired according to its own `exp` claim, not the access token's `expires_at`.

## Development Redirect URI

With the Vite dev server (`make dev`), the redirect URI is `https://localhost:5173/pkce/verify`. Start the backend with `make run`, which sets `--enable-insecure-dex`. See [dev-server.md](dev-server.md).
