package rpc

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/coreos/go-oidc/v3/oidc"
)

// LazyAuthInterceptor returns a ConnectRPC interceptor that lazily initializes
// the OIDC verifier on first use. This is needed because the OIDC provider (Dex)
// may not be running when the interceptor is created. The provided HTTP client
// is used for OIDC discovery and must trust the issuer's TLS certificate.
//
// If OIDC discovery fails, the error is not cached. Subsequent requests retry
// discovery until it succeeds, at which point the verifier is cached permanently.
func LazyAuthInterceptor(issuer, clientID, rolesClaim string, client *http.Client, opts ...AuthOption) connect.UnaryInterceptorFunc {
	var (
		mu       sync.Mutex
		verifier *oidc.IDTokenVerifier
	)
	var o authOptions
	for _, opt := range opts {
		opt(&o)
	}

	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			// Double-checked locking: fast path avoids the mutex when already initialized.
			mu.Lock()
			v := verifier
			mu.Unlock()

			if v == nil {
				mu.Lock()
				v = verifier
				if v == nil {
					oidcCtx := oidc.ClientContext(ctx, client)
					provider, err := oidc.NewProvider(oidcCtx, issuer)
					if err != nil {
						mu.Unlock()
						return nil, connect.NewError(connect.CodeUnavailable, err)
					}
					v = provider.Verifier(&oidc.Config{
						ClientID: clientID,
					})
					verifier = v
				}
				mu.Unlock()
			}

			claims, token, err := verifyRequest(ctx, req, v, rolesClaim)
			if err != nil {
				return nil, connect.NewError(connect.CodeUnauthenticated, err)
			}
			if o.requireVerifiedEmail != nil && o.requireVerifiedEmail() && !token.emailVerified {
				return nil, connect.NewError(connect.CodeUnauthenticated, errEmailNotVerified)
			}

			ctx = ContextWithClaims(ctx, claims)
			ctx = ContextWithIDToken(ctx, IDToken{Raw: token.raw, Expiry: token.expiry})
			return next(ctx, req)
		}
	}
}

// AuthOption configures LazyAuthInterceptor.
type AuthOption func(*authOptions)

type authOptions struct {
	requireVerifiedEmail func() bool
}

// RequireVerifiedEmail makes LazyAuthInterceptor refuse, as Unauthenticated,
// an ID token whose email_verified claim is not the JSON boolean true, while
// required returns true. A holos-authenticator Backend that requires a
// verified email refuses such a token on every call made with it, so the
// console refuses the request once, up front, rather than fail each call.
// required is called on every request, so it can follow the authorization
// mode as it changes.
func RequireVerifiedEmail(required func() bool) AuthOption {
	return func(o *authOptions) { o.requireVerifiedEmail = required }
}

var errEmailNotVerified = errors.New("the ID token's email_verified claim is not true")

// AuthInterceptor returns a ConnectRPC interceptor that requires a valid bearer token.
// Requests without a valid token are rejected with an Unauthenticated error.
func AuthInterceptor(verifier *oidc.IDTokenVerifier, rolesClaim string) connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			claims, err := extractAndVerifyToken(ctx, req, verifier, rolesClaim)
			if err != nil {
				return nil, connect.NewError(connect.CodeUnauthenticated, err)
			}

			ctx = ContextWithClaims(ctx, claims)
			return next(ctx, req)
		}
	}
}

// OptionalAuthInterceptor returns a ConnectRPC interceptor that validates bearer tokens
// if present, but allows unauthenticated requests through.
func OptionalAuthInterceptor(verifier *oidc.IDTokenVerifier, rolesClaim string) connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			claims, err := extractAndVerifyToken(ctx, req, verifier, rolesClaim)
			if err == nil && claims != nil {
				ctx = ContextWithClaims(ctx, claims)
			}
			// Allow unauthenticated requests through
			return next(ctx, req)
		}
	}
}

// verifiedToken is what verifyRequest learns of a verified ID token besides
// its claims.
type verifiedToken struct {
	raw    string
	expiry time.Time
	// emailVerified is whether the email_verified claim is the JSON boolean
	// true, and not merely a value that decodes to it.
	emailVerified bool
}

// extractAndVerifyToken extracts the bearer token from the Authorization header
// and verifies it using the provided verifier.
func extractAndVerifyToken(ctx context.Context, req connect.AnyRequest, verifier *oidc.IDTokenVerifier, rolesClaim string) (*Claims, error) {
	claims, _, err := verifyRequest(ctx, req, verifier, rolesClaim)
	return claims, err
}

// verifyRequest extracts the bearer token from the Authorization header,
// verifies it using the provided verifier, and returns its claims.
func verifyRequest(ctx context.Context, req connect.AnyRequest, verifier *oidc.IDTokenVerifier, rolesClaim string) (*Claims, verifiedToken, error) {
	auth := req.Header().Get("Authorization")
	if auth == "" {
		return nil, verifiedToken{}, connect.NewError(connect.CodeUnauthenticated, nil)
	}

	const bearerPrefix = "Bearer "
	if !strings.HasPrefix(auth, bearerPrefix) {
		return nil, verifiedToken{}, connect.NewError(connect.CodeUnauthenticated, nil)
	}

	token := strings.TrimPrefix(auth, bearerPrefix)
	if token == "" {
		return nil, verifiedToken{}, connect.NewError(connect.CodeUnauthenticated, nil)
	}

	idToken, err := verifier.Verify(ctx, token)
	if err != nil {
		return nil, verifiedToken{}, err
	}

	var claims Claims
	if err := idToken.Claims(&claims); err != nil {
		return nil, verifiedToken{}, err
	}
	var verified struct {
		EmailVerified any `json:"email_verified"`
	}
	if err := idToken.Claims(&verified); err != nil {
		return nil, verifiedToken{}, err
	}
	emailVerified, _ := verified.EmailVerified.(bool)

	// Extract roles from the configured claim name (supports non-standard claim names).
	// The json:"groups" tag on Claims.Roles handles the default "groups" claim, but
	// when a custom rolesClaim is configured, we need to extract from a raw map.
	if rolesClaim != "" && rolesClaim != "groups" {
		var rawClaims map[string]interface{}
		if err := idToken.Claims(&rawClaims); err == nil {
			claims.Roles = ExtractRoles(rawClaims, rolesClaim)
		}
	}

	// Ensure Sub is set from the token's Subject
	if claims.Sub == "" {
		claims.Sub = idToken.Subject
	}

	return &claims, verifiedToken{raw: token, expiry: idToken.Expiry, emailVerified: emailVerified}, nil
}
