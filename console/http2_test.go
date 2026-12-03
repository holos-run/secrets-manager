package console

import (
	"crypto/tls"
	"net"
	"net/http"
	"testing"
)

// TestNewHTTPServerCleartextHTTP2 guards the cleartext HTTP/2 support that
// gRPC and ConnectRPC clients rely on behind a TLS-terminating ingress.
func TestNewHTTPServerCleartextHTTP2(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Proto", r.Proto)
	})
	srv := newHTTPServer("", handler)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	url := "http://" + ln.Addr().String() + "/"

	t.Run("prior knowledge HTTP/2", func(t *testing.T) {
		var protocols http.Protocols
		protocols.SetUnencryptedHTTP2(true)
		client := &http.Client{Transport: &http.Transport{Protocols: &protocols}}
		resp, err := client.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.ProtoMajor != 2 {
			t.Errorf("ProtoMajor = %d, want 2", resp.ProtoMajor)
		}
		if got := resp.Header.Get("X-Proto"); got != "HTTP/2.0" {
			t.Errorf("handler saw %q, want HTTP/2.0", got)
		}
	})

	t.Run("HTTP/1.1", func(t *testing.T) {
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{}}}
		resp, err := client.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.ProtoMajor != 1 {
			t.Errorf("ProtoMajor = %d, want 1", resp.ProtoMajor)
		}
	})
}
