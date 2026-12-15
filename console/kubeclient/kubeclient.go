// Package kubeclient builds the Kubernetes clients the console calls the API
// with as the person, in the shadow and kubernetes authorization modes.
//
// The person's client sends their verified OIDC ID token as its bearer token
// to the holos-authenticator Backend, an Envoy ext_authz in front of the API
// server. The Backend validates the token (its aud is the console's client
// ID, and email_verified must be true) and impersonates the person, so the
// API server decides, and audits, every call as them.
package kubeclient

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/util/cache"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/holos-run/secrets-manager/console/rpc"
)

// MinRemaining is the least time an ID token must have left for the console
// to call the API with it. One RPC may make several calls, and a token that
// expires halfway through would fail it after part of the work is done; so a
// token with less left is refused before the first call. It is short of the
// 60 seconds before expiry at which oidc-client-ts, in the SPA, renews the
// tokens (accessTokenExpiringNotificationTimeInSeconds), so the renewed token
// arrives before the console starts refusing the old one: a longer cutoff
// would refuse every call between the two.
const MinRemaining = 15 * time.Second

var (
	// ErrNoToken is returned for a request that carries no verified ID token.
	ErrNoToken = errors.New("the request carries no verified ID token")
	// ErrTokenExpiring is returned for an ID token with less than
	// MinRemaining left.
	ErrTokenExpiring = errors.New("the ID token expires within 15 seconds; sign in again")
)

// Factory returns the Kubernetes clients of the person who made a request.
type Factory interface {
	// Clientset returns a client that calls the API as the person whose
	// verified ID token ctx carries (rpc.IDTokenFromContext).
	Clientset(ctx context.Context) (kubernetes.Interface, error)
	// Dynamic returns a dynamic client that calls the API as that person,
	// for the secrets manager's own resources, such as ScheduledGrants,
	// which have no typed client.
	Dynamic(ctx context.Context) (dynamic.Interface, error)
}

// clients are the clients of one ID token.
type clients struct {
	cs  kubernetes.Interface
	dyn dynamic.Interface
}

// Backend is the Factory of the console: its clients call the
// holos-authenticator Backend with the person's ID token. It caches each
// client by the SHA-256 of the token until the token expires, so the requests
// of a page load share one client; the clients share their connections, as
// client-go keys its transports by TLS configuration, not by bearer token. It
// keeps at most maxClients clients, and drops the least recently used past
// that. It caches no responses.
type Backend struct {
	config *rest.Config
	now    func() time.Time

	// mu makes the second lookup after a miss and the insert one step, so
	// two requests with one token keep one client. Clients are built
	// outside it.
	mu      sync.Mutex
	clients *cache.LRUExpireCache
}

// maxClients bounds the clients a Backend keeps: one for each ID token seen
// in its lifetime, at most.
const maxClients = 10000

// clockFunc is a cache.Clock.
type clockFunc func() time.Time

func (f clockFunc) Now() time.Time { return f() }

// NewBackend returns the Factory for the Backend at backendURL, an https
// URL, trusting the PEM CA bundle in caFile, or the system roots if caFile
// is empty.
func NewBackend(backendURL, caFile string) (*Backend, error) {
	if backendURL == "" {
		return nil, errors.New("the holos-authenticator Backend URL is required in the shadow and kubernetes authorization modes")
	}
	u, err := url.Parse(backendURL)
	if err != nil {
		return nil, fmt.Errorf("parsing the Backend URL: %w", err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("the Backend URL %q must be an https URL: it carries ID tokens", backendURL)
	}
	cfg := &rest.Config{
		Host:      backendURL,
		UserAgent: "secrets-manager-console",
		// Each person's client is their own; the API server's priority and
		// fairness limits them, not a client-side rate limiter per token.
		QPS:     50,
		Burst:   100,
		Timeout: 30 * time.Second,
	}
	if caFile != "" {
		ca, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("reading the Backend CA: %w", err)
		}
		cfg.CAData = ca
	}
	// Build one client now, so a bad CA bundle fails at start.
	if _, err := kubernetes.NewForConfig(cfg); err != nil {
		return nil, fmt.Errorf("configuring the Backend client: %w", err)
	}
	b := &Backend{config: cfg, now: time.Now}
	b.clients = cache.NewLRUExpireCacheWithClock(maxClients, clockFunc(func() time.Time { return b.now() }))
	return b, nil
}

// Clientset returns the client of the person whose ID token ctx carries. It
// returns ErrNoToken without one, and ErrTokenExpiring for a token with less
// than MinRemaining left.
func (b *Backend) Clientset(ctx context.Context) (kubernetes.Interface, error) {
	c, err := b.clientsOf(ctx)
	if err != nil {
		return nil, err
	}
	return c.cs, nil
}

// Dynamic returns the dynamic client of the person whose ID token ctx
// carries, as Clientset does their clientset. The two are kept together.
func (b *Backend) Dynamic(ctx context.Context) (dynamic.Interface, error) {
	c, err := b.clientsOf(ctx)
	if err != nil {
		return nil, err
	}
	return c.dyn, nil
}

func (b *Backend) clientsOf(ctx context.Context) (*clients, error) {
	token, ok := rpc.IDTokenFromContext(ctx)
	if !ok {
		return nil, ErrNoToken
	}
	now := b.now()
	if token.Expiry.Sub(now) < MinRemaining {
		return nil, ErrTokenExpiring
	}
	key := sha256.Sum256([]byte(token.Raw))
	if c, ok := b.clients.Get(key); ok {
		return c.(*clients), nil
	}

	cfg := rest.CopyConfig(b.config)
	cfg.BearerToken = token.Raw
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("building the person's Kubernetes client: %w", err)
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("building the person's dynamic Kubernetes client: %w", err)
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	// Another request with the token may have built them meanwhile.
	if c, ok := b.clients.Get(key); ok {
		return c.(*clients), nil
	}
	c := &clients{cs: cs, dyn: dyn}
	b.clients.Add(key, c, token.Expiry.Sub(now))
	return c, nil
}
