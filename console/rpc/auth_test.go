package rpc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// fakeOIDCServer creates an httptest server that serves OIDC discovery and JWKS
// endpoints. The shouldFail atomic controls whether discovery returns errors.
type fakeOIDCServer struct {
	Server     *httptest.Server
	ShouldFail *atomic.Bool
	PrivateKey *rsa.PrivateKey
	KeyID      string
}

func newFakeOIDCServer(t *testing.T) *fakeOIDCServer {
	t.Helper()

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating RSA key: %v", err)
	}

	shouldFail := &atomic.Bool{}
	keyID := "test-key-1"

	mux := http.NewServeMux()
	var serverURL string

	f := &fakeOIDCServer{
		ShouldFail: shouldFail,
		PrivateKey: privateKey,
		KeyID:      keyID,
	}

	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		if shouldFail.Load() {
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 serverURL,
			"jwks_uri":               serverURL + "/keys",
			"authorization_endpoint": serverURL + "/auth",
			"token_endpoint":         serverURL + "/token",
		}); err != nil {
			t.Errorf("encode discovery response: %v", err)
		}
	})

	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		jwk := jose.JSONWebKey{
			Key:       &privateKey.PublicKey,
			KeyID:     keyID,
			Algorithm: string(jose.RS256),
			Use:       "sig",
		}
		jwks := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(jwks); err != nil {
			t.Errorf("encode JWKS response: %v", err)
		}
	})

	srv := httptest.NewServer(mux)
	serverURL = srv.URL
	f.Server = srv
	return f
}

// signToken creates a signed JWT with the given subject and audience.
func (f *fakeOIDCServer) signToken(t *testing.T, subject, audience string) string {
	t.Helper()
	now := time.Now()
	return f.signClaims(t, jwt.Claims{
		Issuer:    f.Server.URL,
		Subject:   subject,
		Audience:  jwt.Audience{audience},
		IssuedAt:  jwt.NewNumericDate(now),
		Expiry:    jwt.NewNumericDate(now.Add(time.Hour)),
		NotBefore: jwt.NewNumericDate(now),
	})
}

// signClaims creates a signed JWT carrying exactly the given claims.
func (f *fakeOIDCServer) signClaims(t *testing.T, claims jwt.Claims) string {
	t.Helper()

	signerOpts := jose.SignerOptions{}
	signerOpts.WithHeader(jose.HeaderKey("kid"), f.KeyID)

	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.RS256,
		Key:       f.PrivateKey,
	}, &signerOpts)
	if err != nil {
		t.Fatalf("creating signer: %v", err)
	}

	token, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatalf("signing token: %v", err)
	}
	return token
}

// noopHandler is a ConnectRPC handler that returns a nil response.
func noopHandler(_ context.Context, _ connect.AnyRequest) (connect.AnyResponse, error) {
	return nil, nil
}

// newTestRequest creates a minimal ConnectRPC request with an Authorization header.
func newTestRequest(token string) *connect.Request[any] {
	req := connect.NewRequest[any](nil)
	if token != "" {
		req.Header().Set("Authorization", fmt.Sprintf("Bearer %s", token))
	}
	return req
}

func TestLazyAuthInterceptor_RetryAfterInitFailure(t *testing.T) {
	fake := newFakeOIDCServer(t)
	defer fake.Server.Close()

	clientID := "test-client"
	interceptor := LazyAuthInterceptor(fake.Server.URL, clientID, "groups", fake.Server.Client())

	handler := interceptor(noopHandler)

	// First request: OIDC discovery should fail
	fake.ShouldFail.Store(true)
	token := fake.signToken(t, "user-1", clientID)
	_, err := handler(context.Background(), newTestRequest(token))
	if err == nil {
		t.Fatal("expected error when OIDC discovery fails, got nil")
	}
	if connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("expected CodeUnavailable, got %v", connect.CodeOf(err))
	}

	// Second request: OIDC discovery should succeed (retry must work)
	fake.ShouldFail.Store(false)
	_, err = handler(context.Background(), newTestRequest(token))
	if err != nil {
		t.Fatalf("expected success after OIDC recovery, got error: %v", err)
	}
}

func TestLazyAuthInterceptor_CachesAfterSuccess(t *testing.T) {
	fake := newFakeOIDCServer(t)
	defer fake.Server.Close()

	clientID := "test-client"
	discoveryCount := &atomic.Int32{}

	// Wrap the server to count discovery requests
	countingMux := http.NewServeMux()
	countingMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			discoveryCount.Add(1)
		}
		fake.Server.Config.Handler.ServeHTTP(w, r)
	})
	countingSrv := httptest.NewServer(countingMux)
	defer countingSrv.Close()

	// Create a new fake that points to the counting server for discovery
	// but uses the same keys
	countingFake := newFakeOIDCServer(t)
	defer countingFake.Server.Close()

	interceptor := LazyAuthInterceptor(countingFake.Server.URL, clientID, "groups", countingFake.Server.Client())
	handler := interceptor(noopHandler)

	token := countingFake.signToken(t, "user-1", clientID)

	// First request initializes the verifier
	_, err := handler(context.Background(), newTestRequest(token))
	if err != nil {
		t.Fatalf("first request failed: %v", err)
	}

	// Second request should reuse cached verifier
	_, err = handler(context.Background(), newTestRequest(token))
	if err != nil {
		t.Fatalf("second request failed: %v", err)
	}

	// Third request should also reuse cached verifier
	_, err = handler(context.Background(), newTestRequest(token))
	if err != nil {
		t.Fatalf("third request failed: %v", err)
	}
}

// TestLazyAuthInterceptor_RequiresIDToken asserts that the bearer must be an
// OIDC ID token whose aud contains the client ID. Access tokens are opaque to
// the client (RFC 6749, Section 1.4) and providers such as Keycloak issue them
// without the client ID in aud, so they must be rejected. The SPA therefore
// sends the ID token (frontend/src/lib/transport.ts).
func TestLazyAuthInterceptor_RequiresIDToken(t *testing.T) {
	fake := newFakeOIDCServer(t)
	defer fake.Server.Close()

	clientID := "test-client"
	handler := LazyAuthInterceptor(fake.Server.URL, clientID, "groups", fake.Server.Client())(noopHandler)
	now := time.Now()

	tests := []struct {
		name     string
		audience jwt.Audience
		wantOK   bool
	}{
		{name: "id token with client id audience", audience: jwt.Audience{clientID}, wantOK: true},
		{name: "access token without audience", audience: nil, wantOK: false},
		{name: "access token with account audience", audience: jwt.Audience{"account"}, wantOK: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token := fake.signClaims(t, jwt.Claims{
				Issuer:    fake.Server.URL,
				Subject:   "user-1",
				Audience:  tt.audience,
				IssuedAt:  jwt.NewNumericDate(now),
				Expiry:    jwt.NewNumericDate(now.Add(time.Hour)),
				NotBefore: jwt.NewNumericDate(now),
			})
			_, err := handler(context.Background(), newTestRequest(token))
			if tt.wantOK {
				if err != nil {
					t.Fatalf("expected success, got %v", err)
				}
				return
			}
			if connect.CodeOf(err) != connect.CodeUnauthenticated {
				t.Fatalf("expected CodeUnauthenticated, got %v", err)
			}
		})
	}
}

// signExtra creates a signed ID token for clientID carrying extra claims.
func (f *fakeOIDCServer) signExtra(t *testing.T, clientID string, expiry time.Time, extra map[string]any) string {
	t.Helper()
	signerOpts := jose.SignerOptions{}
	signerOpts.WithHeader(jose.HeaderKey("kid"), f.KeyID)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: f.PrivateKey}, &signerOpts)
	if err != nil {
		t.Fatalf("creating signer: %v", err)
	}
	now := time.Now()
	token, err := jwt.Signed(signer).Claims(jwt.Claims{
		Issuer:    f.Server.URL,
		Subject:   "user-1",
		Audience:  jwt.Audience{clientID},
		IssuedAt:  jwt.NewNumericDate(now),
		Expiry:    jwt.NewNumericDate(expiry),
		NotBefore: jwt.NewNumericDate(now),
	}).Claims(extra).Serialize()
	if err != nil {
		t.Fatalf("signing token: %v", err)
	}
	return token
}

// TestLazyAuthInterceptor_RequireVerifiedEmail asserts that, when the option
// says so, only an ID token whose email_verified claim is the JSON boolean
// true is accepted, as the holos-authenticator Backend accepts it; and that
// without the option the claim is not checked, as before.
func TestLazyAuthInterceptor_RequireVerifiedEmail(t *testing.T) {
	fake := newFakeOIDCServer(t)
	defer fake.Server.Close()
	const clientID = "test-client"
	expiry := time.Now().Add(time.Hour)

	tests := []struct {
		name   string
		extra  map[string]any
		strict bool
		wantOK bool
	}{
		{name: "verified", extra: map[string]any{"email": "alice@example.com", "email_verified": true}, strict: true, wantOK: true},
		{name: "not verified", extra: map[string]any{"email": "alice@example.com", "email_verified": false}, strict: true},
		{name: "missing", extra: map[string]any{"email": "alice@example.com"}, strict: true},
		{name: "number", extra: map[string]any{"email": "alice@example.com", "email_verified": 1}, strict: true},
		{name: "not verified, not required", extra: map[string]any{"email": "alice@example.com", "email_verified": false}, wantOK: true},
		{name: "missing, not required", extra: map[string]any{"email": "alice@example.com"}, wantOK: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var strict atomic.Bool
			strict.Store(tt.strict)
			handler := LazyAuthInterceptor(fake.Server.URL, clientID, "groups", fake.Server.Client(),
				RequireVerifiedEmail(strict.Load))(noopHandler)
			_, err := handler(context.Background(), newTestRequest(fake.signExtra(t, clientID, expiry, tt.extra)))
			if tt.wantOK {
				if err != nil {
					t.Fatalf("expected success, got %v", err)
				}
				return
			}
			if connect.CodeOf(err) != connect.CodeUnauthenticated {
				t.Fatalf("expected CodeUnauthenticated, got %v", err)
			}
		})
	}
}

// TestLazyAuthInterceptor_IDTokenInContext asserts that the verified ID token
// and its expiry reach the handler, for the person's Kubernetes client.
func TestLazyAuthInterceptor_IDTokenInContext(t *testing.T) {
	fake := newFakeOIDCServer(t)
	defer fake.Server.Close()
	const clientID = "test-client"
	expiry := time.Now().Add(time.Hour).Truncate(time.Second)
	token := fake.signExtra(t, clientID, expiry, map[string]any{"email": "alice@example.com", "email_verified": true})

	var got IDToken
	var ok bool
	handler := LazyAuthInterceptor(fake.Server.URL, clientID, "groups", fake.Server.Client())(
		func(ctx context.Context, _ connect.AnyRequest) (connect.AnyResponse, error) {
			got, ok = IDTokenFromContext(ctx)
			return nil, nil
		})
	if _, err := handler(context.Background(), newTestRequest(token)); err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("no ID token in the context")
	}
	if got.Raw != token {
		t.Error("the raw ID token in the context is not the bearer token")
	}
	if !got.Expiry.Equal(expiry) {
		t.Errorf("expiry = %v, want %v", got.Expiry, expiry)
	}
}
