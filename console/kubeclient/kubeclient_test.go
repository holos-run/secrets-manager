package kubeclient

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/cache"

	"github.com/holos-run/secrets-manager/console/rpc"
)

// backend is a stand-in for the holos-authenticator Backend: a TLS server
// that records the bearer token of each request and answers a Namespace get.
type backend struct {
	*httptest.Server
	mu      sync.Mutex
	bearers []string
}

func newBackend(t *testing.T) (*backend, string) {
	t.Helper()
	b := &backend{}
	b.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		b.bearers = append(b.bearers, r.Header.Get("Authorization"))
		b.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(&corev1.Namespace{
			TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Namespace"},
			ObjectMeta: metav1.ObjectMeta{Name: "example"},
		})
	}))
	t.Cleanup(b.Close)
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.Certificate().Raw})
	if err := os.WriteFile(caFile, ca, 0o600); err != nil {
		t.Fatal(err)
	}
	return b, caFile
}

func withToken(raw string, expiry time.Time) context.Context {
	return rpc.ContextWithIDToken(context.Background(), rpc.IDToken{Raw: raw, Expiry: expiry})
}

func TestBackendClientset(t *testing.T) {
	b, caFile := newBackend(t)
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	f, err := NewBackend(b.URL, caFile)
	if err != nil {
		t.Fatal(err)
	}
	f.now = func() time.Time { return now }

	ctx := withToken("example-token-1", now.Add(time.Hour))
	cs, err := f.Clientset(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.CoreV1().Namespaces().Get(context.Background(), "example", metav1.GetOptions{}); err != nil {
		t.Fatalf("calling the Backend: %v", err)
	}
	b.mu.Lock()
	got := b.bearers
	b.mu.Unlock()
	if len(got) != 1 || got[0] != "Bearer example-token-1" {
		t.Errorf("the Backend saw Authorization %q, want the ID token as the bearer", got)
	}

	t.Run("cached per token", func(t *testing.T) {
		again, err := f.Clientset(withToken("example-token-1", now.Add(time.Hour)))
		if err != nil {
			t.Fatal(err)
		}
		if again != cs {
			t.Error("a second request with the same token built a new client")
		}
		other, err := f.Clientset(withToken("example-token-2", now.Add(time.Hour)))
		if err != nil {
			t.Fatal(err)
		}
		if other == cs {
			t.Error("another token got the first token's client")
		}
	})

	t.Run("no token", func(t *testing.T) {
		if _, err := f.Clientset(context.Background()); !errors.Is(err, ErrNoToken) {
			t.Errorf("err = %v, want ErrNoToken", err)
		}
	})

	t.Run("token expiring", func(t *testing.T) {
		for _, left := range []time.Duration{-time.Minute, 0, 14 * time.Second, MinRemaining - time.Nanosecond} {
			_, err := f.Clientset(withToken("example-token-3", now.Add(left)))
			if !errors.Is(err, ErrTokenExpiring) {
				t.Errorf("%v left: err = %v, want ErrTokenExpiring", left, err)
			}
		}
		// The SPA renews 60 seconds before expiry; a token it has not yet
		// replaced still works.
		for _, left := range []time.Duration{15 * time.Second, 30 * time.Second, time.Minute} {
			if _, err := f.Clientset(withToken("example-token-3", now.Add(left))); err != nil {
				t.Errorf("%v left: %v", left, err)
			}
		}
	})

	t.Run("cached client refused once the token is expiring", func(t *testing.T) {
		later := now.Add(59*time.Minute + 46*time.Second)
		f.now = func() time.Time { return later }
		defer func() { f.now = func() time.Time { return now } }()
		if _, err := f.Clientset(withToken("example-token-1", now.Add(time.Hour))); !errors.Is(err, ErrTokenExpiring) {
			t.Errorf("err = %v, want ErrTokenExpiring", err)
		}
	})

	t.Run("expired entries dropped", func(t *testing.T) {
		later := now.Add(2 * time.Hour)
		f.now = func() time.Time { return later }
		defer func() { f.now = func() time.Time { return now } }()
		if _, err := f.Clientset(withToken("example-token-4", later.Add(time.Hour))); err != nil {
			t.Fatal(err)
		}
		if keys := f.clients.Keys(); len(keys) != 1 {
			t.Errorf("%d clients cached, want only the live token's", len(keys))
		}
	})
}

// TestBackendClientsetBounded asserts that the cache keeps at most its size
// of clients, maxClients in the console, dropping the least recently used.
// TestBackendDynamic asserts that the dynamic client of a token sends it as
// its bearer, and is kept with the token's clientset.
func TestBackendDynamic(t *testing.T) {
	b, caFile := newBackend(t)
	f, err := NewBackend(b.URL, caFile)
	if err != nil {
		t.Fatal(err)
	}
	ctx := withToken("example-token-1", time.Now().Add(time.Hour))
	dyn, err := f.Dynamic(ctx)
	if err != nil {
		t.Fatal(err)
	}
	gvr := schema.GroupVersionResource{Version: "v1", Resource: "namespaces"}
	if _, err := dyn.Resource(gvr).Get(context.Background(), "example", metav1.GetOptions{}); err != nil {
		t.Fatalf("calling the Backend: %v", err)
	}
	b.mu.Lock()
	got := b.bearers
	b.mu.Unlock()
	if len(got) != 1 || got[0] != "Bearer example-token-1" {
		t.Errorf("the Backend saw Authorization %q, want the ID token as the bearer", got)
	}
	again, err := f.Dynamic(withToken("example-token-1", time.Now().Add(time.Hour)))
	if err != nil || again != dyn {
		t.Errorf("a second request with the same token got another dynamic client: %v", err)
	}
	if _, err := f.Dynamic(context.Background()); !errors.Is(err, ErrNoToken) {
		t.Errorf("Dynamic with no token: error = %v, want ErrNoToken", err)
	}
}

func TestBackendClientsetBounded(t *testing.T) {
	b, caFile := newBackend(t)
	f, err := NewBackend(b.URL, caFile)
	if err != nil {
		t.Fatal(err)
	}
	const size = 4
	f.clients = cache.NewLRUExpireCache(size)
	expiry := time.Now().Add(time.Hour)
	first, err := f.Clientset(withToken("example-token-0", expiry))
	if err != nil {
		t.Fatal(err)
	}
	second, err := f.Clientset(withToken("example-token-1", expiry))
	if err != nil {
		t.Fatal(err)
	}
	for i := 2; i < size; i++ {
		if _, err := f.Clientset(withToken(fmt.Sprintf("example-token-%d", i), expiry)); err != nil {
			t.Fatal(err)
		}
	}
	// Use the first token again, so the second is the least recently used.
	if again, err := f.Clientset(withToken("example-token-0", expiry)); err != nil || again != first {
		t.Fatalf("the first token's client was not kept: %v", err)
	}
	if _, err := f.Clientset(withToken("example-token-past-the-cap", expiry)); err != nil {
		t.Fatal(err)
	}
	if n := len(f.clients.Keys()); n != size {
		t.Errorf("%d clients cached, want %d", n, size)
	}
	if again, err := f.Clientset(withToken("example-token-0", expiry)); err != nil || again != first {
		t.Errorf("the most recently used client was dropped: %v", err)
	}
	if again, err := f.Clientset(withToken("example-token-1", expiry)); err != nil || again == second {
		t.Errorf("the least recently used client was kept past the cap: %v", err)
	}
}

// TestBackendClientsetConcurrent asserts that requests with one token at
// once all get one client.
func TestBackendClientsetConcurrent(t *testing.T) {
	b, caFile := newBackend(t)
	f, err := NewBackend(b.URL, caFile)
	if err != nil {
		t.Fatal(err)
	}
	ctx := withToken("example-token", time.Now().Add(time.Hour))
	got := make([]any, 16)
	var wg sync.WaitGroup
	for i := range got {
		wg.Go(func() {
			cs, err := f.Clientset(ctx)
			if err != nil {
				t.Error(err)
			}
			got[i] = cs
		})
	}
	wg.Wait()
	want, err := f.Clientset(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i, cs := range got {
		if cs != want {
			t.Errorf("request %d got a client of its own", i)
		}
	}
}

func TestNewBackend(t *testing.T) {
	if _, err := NewBackend("", ""); err == nil {
		t.Error("NewBackend accepted no URL")
	}
	if _, err := NewBackend("http://backend.example.test", ""); err == nil {
		t.Error("NewBackend accepted a plain HTTP URL")
	}
	if _, err := NewBackend("https://backend.example.test", filepath.Join(t.TempDir(), "missing.pem")); err == nil {
		t.Error("NewBackend accepted a missing CA file")
	}
	if _, err := NewBackend("https://backend.example.test", ""); err != nil {
		t.Errorf("NewBackend with the system roots: %v", err)
	}
}
