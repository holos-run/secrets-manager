package rpc

import (
	"context"
	"time"
)

// Claims represents the claims extracted from an OIDC ID token.
type Claims struct {
	// Sub is the subject identifier (unique user ID).
	Sub string `json:"sub"`

	// Email is the user's email address.
	Email string `json:"email"`

	// EmailVerified indicates whether the email has been verified.
	EmailVerified bool `json:"email_verified"`

	// Name is the user's full name.
	Name string `json:"name"`

	// Roles is the list of roles the user belongs to (from the configured OIDC claim).
	Roles []string `json:"groups"`
}

// ExtractRoles extracts roles from a generic claims map using the specified claim name.
// This allows operators to configure which OIDC claim is used for role membership.
func ExtractRoles(claims map[string]interface{}, rolesClaim string) []string {
	val, ok := claims[rolesClaim]
	if !ok {
		return nil
	}
	arr, ok := val.([]interface{})
	if !ok {
		return nil
	}
	roles := make([]string, 0, len(arr))
	for _, v := range arr {
		if s, ok := v.(string); ok {
			roles = append(roles, s)
		}
	}
	return roles
}

// claimsKey is the context key for storing claims.
type claimsKey struct{}

// ContextWithClaims returns a new context with the claims stored.
func ContextWithClaims(ctx context.Context, claims *Claims) context.Context {
	return context.WithValue(ctx, claimsKey{}, claims)
}

// ClaimsFromContext retrieves the claims from the context.
// Returns nil if no claims are present.
func ClaimsFromContext(ctx context.Context) *Claims {
	claims, _ := ctx.Value(claimsKey{}).(*Claims)
	return claims
}

// IDToken is the verified OIDC ID token of a request. In the shadow and
// kubernetes authorization modes the console calls the Kubernetes API with
// it, as the person. Never log it.
type IDToken struct {
	// Raw is the compact JWT the request carried as its bearer token.
	Raw string
	// Expiry is the token's exp claim.
	Expiry time.Time
}

// idTokenKey is the context key for storing the ID token.
type idTokenKey struct{}

// ContextWithIDToken returns a new context with the verified ID token stored.
func ContextWithIDToken(ctx context.Context, token IDToken) context.Context {
	return context.WithValue(ctx, idTokenKey{}, token)
}

// IDTokenFromContext retrieves the verified ID token from the context.
func IDTokenFromContext(ctx context.Context) (IDToken, bool) {
	token, ok := ctx.Value(idTokenKey{}).(IDToken)
	return token, ok && token.Raw != ""
}
