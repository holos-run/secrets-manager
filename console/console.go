package console

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"io/fs"
	"log/slog"
	"math/big"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"connectrpc.com/grpcreflect"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"google.golang.org/protobuf/reflect/protoreflect"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"

	"github.com/holos-run/secrets-manager/console/authz"
	"github.com/holos-run/secrets-manager/console/bindings"
	"github.com/holos-run/secrets-manager/console/kubeclient"
	"github.com/holos-run/secrets-manager/console/oidc"
	"github.com/holos-run/secrets-manager/console/organizations"
	"github.com/holos-run/secrets-manager/console/projects"
	"github.com/holos-run/secrets-manager/console/resolver"
	"github.com/holos-run/secrets-manager/console/rpc"
	"github.com/holos-run/secrets-manager/console/secrets"
	consolev1 "github.com/holos-run/secrets-manager/gen/holos/console/v1"
	"github.com/holos-run/secrets-manager/gen/holos/console/v1/consolev1connect"
)

//go:embed all:dist
var uiFS embed.FS

// DefaultAppName is the product name shown when no operator override is configured.
const DefaultAppName = oidc.DefaultAppName

// Config holds the server configuration.
type Config struct {
	ListenAddr string
	CertFile   string
	KeyFile    string
	AppName    string

	// PlainHTTP disables TLS, listening on plain HTTP instead.
	// Use when running behind a TLS-terminating ingress or gateway.
	PlainHTTP bool

	// Origin is the public-facing base URL of the console.
	// Used to construct OIDC redirect URIs (e.g., redirect_uri, post_logout_redirect_uri).
	// When empty, redirect URIs are derived from Issuer for backward compatibility.
	// Example: "https://secrets-manager.home.jeffmccune.com"
	Origin string

	// Issuer is the OIDC issuer URL for token validation.
	// This also determines the embedded Dex issuer URL.
	// Example: "https://localhost:8443/dex"
	Issuer string

	// ClientID is the expected audience for tokens.
	// Default: "secrets-manager"
	ClientID string

	// IDTokenTTL is the lifetime of ID tokens.
	// Default: 1 hour
	IDTokenTTL time.Duration

	// RefreshTokenTTL is the absolute lifetime of refresh tokens.
	// After this duration, users must re-authenticate.
	// Default: 12 hours
	RefreshTokenTTL time.Duration

	// CACertFile is the path to a PEM-encoded CA certificate file.
	// When set, this CA is added to the TLS root CAs used by the server's
	// internal HTTP client (e.g., for OIDC discovery). This allows the server
	// to trust certificates signed by a custom CA such as mkcert.
	CACertFile string

	// NamespacePrefix is a global prefix prepended to all namespace names,
	// enabling multiple console instances (e.g., ci, qa, prod) in the same
	// Kubernetes cluster. Default: "" (empty, no global prefix).
	NamespacePrefix string

	// OrganizationPrefix is prepended to organization namespace names.
	// Default: "org-"
	OrganizationPrefix string

	// ProjectPrefix is prepended to project namespace names.
	// Default: "prj-"
	ProjectPrefix string

	// MetadataDomain is the domain portion of console-managed Kubernetes label
	// and annotation keys. Default: "holos.run".
	MetadataDomain string

	// DisableOrgCreation disables the implicit organization creation grant to all
	// authenticated principals. Explicit OrgCreatorUsers and OrgCreatorRoles are
	// still honored when this is true.
	DisableOrgCreation bool

	// OrgCreatorUsers is a list of email addresses allowed to create organizations.
	OrgCreatorUsers []string

	// OrgCreatorRoles is a list of OIDC role names allowed to create organizations.
	OrgCreatorRoles []string

	// RolesClaim is the OIDC ID token claim name for role memberships.
	// Default: "groups"
	RolesClaim string

	// EnableInsecureDex starts the built-in Dex OIDC provider with an
	// auto-login connector that authenticates users without credentials.
	// INSECURE: intended for local development only.
	EnableInsecureDex bool

	// LogHealthChecks enables logging of /healthz and /readyz requests.
	// Default: false (suppresses health check logging to reduce noise from Kubernetes probes).
	LogHealthChecks bool

	// AuthorizationMode is the highest authorization mode the console runs
	// in, the ceiling of the mode marker on the policy param. Default:
	// annotations, in which the console reads no marker.
	AuthorizationMode authz.Mode

	// KubernetesBackendURL is the https URL of the holos-authenticator
	// Backend the console calls the Kubernetes API through as the person, in
	// the shadow and kubernetes modes.
	KubernetesBackendURL string

	// KubernetesBackendCAFile is a PEM CA bundle that verifies the Backend's
	// certificate. Empty means the system roots.
	KubernetesBackendCAFile string

	// PolicyParam is the policy param ConfigMap, whose authorization-mode
	// annotation is the install's mode marker.
	PolicyParam types.NamespacedName

	// RequireEmailVerified refuses, in the kubernetes authorization mode, an
	// ID token whose email_verified claim is not the JSON boolean true, as
	// Unauthenticated. It mirrors the holos-authenticator Backend's
	// spec.oidc.requireEmailVerified, which refuses such a token on every
	// call made with it. It has no effect in the other modes.
	RequireEmailVerified bool

	// SubjectPrefix starts the Kubernetes user and group names of people, the
	// subjectPrefix of the policy param. In the kubernetes mode a grant the
	// console writes binds the User or Group of the prefix and the
	// lowercased email or role. Default: "oidc:".
	SubjectPrefix string
}

// DefaultPolicyParam is the policy param ConfigMap of config/policy, as the
// controller names it.
var DefaultPolicyParam = types.NamespacedName{Namespace: "secrets-manager", Name: "secrets-manager-policy"}

// markerInterval is how often the console reads the mode marker again in the
// shadow and kubernetes modes: a marker that goes down takes effect within it.
const markerInterval = 10 * time.Second

// authorizer returns the Authorizer of the configured mode, or nil in the
// annotations mode, where the console runs as it always has and reads no
// marker. In the shadow and kubernetes modes it reads the marker, keeps
// reading it until ctx is done, and builds the person's clients.
func (s *Server) authorizer(ctx context.Context, cs kubernetes.Interface) (*authz.Authorizer, error) {
	ceiling := s.cfg.AuthorizationMode
	if ceiling == "" || ceiling == authz.ModeAnnotations {
		authz.RecordMode(authz.ModeAnnotations)
		return nil, nil
	}
	if _, err := authz.ParseMode(string(ceiling)); err != nil {
		return nil, err
	}
	if cs == nil {
		return nil, fmt.Errorf("the %s authorization mode needs a Kubernetes cluster", ceiling)
	}
	if s.cfg.Issuer == "" || s.cfg.ClientID == "" {
		return nil, fmt.Errorf("the %s authorization mode needs an OIDC issuer and client ID", ceiling)
	}
	clients, err := kubeclient.NewBackend(s.cfg.KubernetesBackendURL, s.cfg.KubernetesBackendCAFile)
	if err != nil {
		return nil, err
	}
	marker := &authz.Marker{
		Client:     cs,
		Param:      s.cfg.PolicyParam,
		Annotation: s.cfg.MetadataDomain + "/authorization-mode",
	}
	modes, err := authz.NewModes(ctx, ceiling, marker)
	if err != nil {
		return nil, err
	}
	go modes.Run(ctx, markerInterval)
	slog.Info("authorization mode",
		slog.String("mode", string(modes.Mode())),
		slog.String("ceiling", string(ceiling)),
		slog.String("marker", s.cfg.PolicyParam.String()),
		slog.String("backend", s.cfg.KubernetesBackendURL),
	)
	authz.InitShadowMetrics(shadowRPCs()...)
	reviews := authz.NewReviewer()
	prefix := s.cfg.SubjectPrefix
	if prefix == "" {
		prefix = bindings.DefaultSubjectPrefix
	}
	return &authz.Authorizer{Modes: modes, Clients: clients, Reviews: reviews, Shadow: authz.NewShadow(reviews), SubjectPrefix: prefix}, nil
}

// shadowRPCs returns the methods of the organization, project and secret
// services, whose shadow counters start at zero (authz.InitShadowMetrics).
func shadowRPCs() []string {
	var rpcs []string
	for _, file := range []protoreflect.FileDescriptor{
		consolev1.File_holos_console_v1_organizations_proto,
		consolev1.File_holos_console_v1_projects_proto,
		consolev1.File_holos_console_v1_secrets_proto,
	} {
		services := file.Services()
		for i := range services.Len() {
			methods := services.Get(i).Methods()
			for j := range methods.Len() {
				rpcs = append(rpcs, string(methods.Get(j).Name()))
			}
		}
	}
	return rpcs
}

// requireVerifiedEmail returns when the auth interceptor refuses an ID token
// whose email is not verified, or nil if it never does. A Backend with
// spec.oidc.requireEmailVerified refuses such a token on every call, so in the
// kubernetes mode, where every call goes through it, the console refuses the
// token first, with one Unauthenticated rather than an error from each call.
// In the shadow mode the share annotations decide and the Backend is asked
// only beside them: the token is accepted, and the reviews the Backend
// refuses are counted as shadow errors.
func (s *Server) requireVerifiedEmail(authorizer *authz.Authorizer) func() bool {
	if authorizer == nil || !s.cfg.RequireEmailVerified {
		return nil
	}
	return func() bool { return authorizer.Mode() == authz.ModeKubernetes }
}

// OIDCConfig is the OIDC configuration injected into the frontend.
type OIDCConfig struct {
	Authority             string `json:"authority"`
	ClientID              string `json:"client_id"`
	RedirectURI           string `json:"redirect_uri"`
	PostLogoutRedirectURI string `json:"post_logout_redirect_uri"`
}

// AppConfig is the application configuration injected into the frontend.
type AppConfig struct {
	AppName string `json:"app_name"`
}

// deriveRedirectURI derives the OIDC redirect URI from the console origin.
func deriveRedirectURI(origin string) string {
	return strings.TrimSuffix(origin, "/") + "/pkce/verify"
}

// derivePostLogoutRedirectURI derives the post-logout redirect URI from the console origin.
func derivePostLogoutRedirectURI(origin string) string {
	return strings.TrimSuffix(origin, "/") + "/"
}

// Server represents the console server.
type Server struct {
	cfg   Config
	ready atomic.Bool
}

// New creates a new Server with the given configuration.
func New(cfg Config) *Server {
	return &Server{cfg: cfg}
}

// Serve starts the HTTPS server and blocks until the context is cancelled.
func (s *Server) Serve(ctx context.Context) error {
	if s.cfg.AppName == "" {
		s.cfg.AppName = DefaultAppName
	}

	// Apply defaults for namespace prefixes
	if s.cfg.OrganizationPrefix == "" {
		s.cfg.OrganizationPrefix = "org-"
	}
	if s.cfg.ProjectPrefix == "" {
		s.cfg.ProjectPrefix = "prj-"
	}
	if s.cfg.MetadataDomain == "" {
		s.cfg.MetadataDomain = resolver.DefaultMetadataDomain
	}
	if s.cfg.PolicyParam.Name == "" {
		s.cfg.PolicyParam = DefaultPolicyParam
	}
	if err := (&resolver.Resolver{MetadataDomain: s.cfg.MetadataDomain}).ValidateMetadataDomain(); err != nil {
		return fmt.Errorf("invalid metadata domain: %w", err)
	}

	// Load custom CA certificate pool for internal HTTP client (OIDC discovery, etc.)
	caPool, err := loadCACertPool(s.cfg.CACertFile)
	if err != nil {
		return fmt.Errorf("failed to load CA certificate: %w", err)
	}
	if caPool != nil {
		slog.Info("custom CA certificate loaded", "file", s.cfg.CACertFile)
	}
	internalClient := httpClientWithCA(caPool)

	mux := http.NewServeMux()

	// Health check endpoints for Kubernetes probes
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		if s.ready.Load() {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "not ready")
		}
	})

	// Initialize Kubernetes client for secrets (may be nil if no cluster available)
	k8sClientset, err := secrets.NewClientset()
	if err != nil {
		return fmt.Errorf("failed to create kubernetes client: %w", err)
	}

	authorizer, err := s.authorizer(ctx, k8sClientset)
	if err != nil {
		return fmt.Errorf("configuring authorization: %w", err)
	}

	// Configure ConnectRPC interceptors for public routes (no auth required)
	publicInterceptors := connect.WithInterceptors(
		rpc.MetricsInterceptor(),
		rpc.LoggingInterceptor(),
	)

	// Configure ConnectRPC interceptors for protected routes (auth required)
	// Note: The auth interceptor uses lazy verifier initialization since Dex
	// isn't running yet when we create the interceptor.
	var protectedInterceptors connect.Option
	if s.cfg.Issuer != "" && s.cfg.ClientID != "" {
		slog.Info("auth configured", "issuer", s.cfg.Issuer, "clientID", s.cfg.ClientID)
		var authOptions []rpc.AuthOption
		if required := s.requireVerifiedEmail(authorizer); required != nil {
			authOptions = append(authOptions, rpc.RequireVerifiedEmail(required))
		}
		protectedInterceptors = connect.WithInterceptors(
			rpc.MetricsInterceptor(),
			rpc.LoggingInterceptor(),
			rpc.LazyAuthInterceptor(s.cfg.Issuer, s.cfg.ClientID, s.cfg.RolesClaim, internalClient, authOptions...),
		)
	} else {
		// Fallback to public interceptors if auth not configured
		protectedInterceptors = publicInterceptors
	}

	// Register VersionService
	versionHandler := rpc.NewVersionHandler(rpc.VersionInfo{
		Version:      GetVersion(),
		GitCommit:    GitCommit,
		GitTreeState: GitTreeState,
		BuildDate:    BuildDate,
	})
	path, handler := consolev1connect.NewVersionServiceHandler(versionHandler, publicInterceptors)
	mux.Handle(path, handler)

	// Register services (protected - requires auth)
	if k8sClientset != nil {
		nsResolver := &resolver.Resolver{
			NamespacePrefix:    s.cfg.NamespacePrefix,
			OrganizationPrefix: s.cfg.OrganizationPrefix,
			ProjectPrefix:      s.cfg.ProjectPrefix,
			MetadataDomain:     s.cfg.MetadataDomain,
		}
		slog.Info("kubernetes client initialized")

		// Organization service (projectsK8s created first for linked-project precondition check)
		orgsK8s := organizations.NewK8sClient(k8sClientset, nsResolver)
		orgGrantResolver := organizations.NewOrgGrantResolver(orgsK8s)
		projectsK8s := projects.NewK8sClient(k8sClientset, nsResolver)
		orgsHandler := organizations.NewHandler(orgsK8s, projectsK8s, s.cfg.DisableOrgCreation, s.cfg.OrgCreatorUsers, s.cfg.OrgCreatorRoles).WithAuthorizer(authorizer)
		orgsPath, orgsHTTPHandler := consolev1connect.NewOrganizationServiceHandler(orgsHandler, protectedInterceptors)
		mux.Handle(orgsPath, orgsHTTPHandler)

		// Project service with org grant fallback
		projectsHandler := projects.NewHandler(projectsK8s, orgGrantResolver).WithAuthorizer(authorizer)
		projectsPath, projectsHTTPHandler := consolev1connect.NewProjectServiceHandler(projectsHandler, protectedInterceptors)
		mux.Handle(projectsPath, projectsHTTPHandler)

		// Secrets service with project grant fallback
		secretsK8s := secrets.NewK8sClient(k8sClientset, nsResolver)
		projectResolver := projects.NewProjectGrantResolver(projectsK8s)
		secretsHandler := secrets.NewProjectScopedHandler(secretsK8s, projectResolver).WithAuthorizer(authorizer)
		secretsPath, secretsHTTPHandler := consolev1connect.NewSecretsServiceHandler(secretsHandler, protectedInterceptors)
		mux.Handle(secretsPath, secretsHTTPHandler)
	} else {
		slog.Info("no kubernetes config available, using dummy-secret only")
		// Fallback: secrets handler without K8s (no resolvers)
		secretsHandler := secrets.NewProjectScopedHandler(nil, nil)
		secretsPath, secretsHTTPHandler := consolev1connect.NewSecretsServiceHandler(secretsHandler, protectedInterceptors)
		mux.Handle(secretsPath, secretsHTTPHandler)
	}

	// Register gRPC reflection for introspection (grpcurl, etc.).
	// These endpoints are intentionally unauthenticated. The API surface they
	// expose (service names, method signatures, message schemas) is public
	// information available in the proto/ source files and UI bundle.
	// See ADR 009 (docs/adrs/009-grpc-reflection-unauthenticated.md).
	reflector := grpcreflect.NewStaticReflector(
		consolev1connect.VersionServiceName,
		consolev1connect.SecretsServiceName,
		consolev1connect.ProjectServiceName,
		consolev1connect.OrganizationServiceName,
	)
	reflectPath, reflectHandler := grpcreflect.NewHandlerV1(reflector)
	mux.Handle(reflectPath, reflectHandler)
	reflectAlphaPath, reflectAlphaHandler := grpcreflect.NewHandlerV1Alpha(reflector)
	mux.Handle(reflectAlphaPath, reflectAlphaHandler)

	// Initialize embedded OIDC identity provider (Dex).
	// Only started when explicitly enabled via --enable-insecure-dex.
	if s.cfg.EnableInsecureDex && s.cfg.Issuer != "" {
		// Derive redirect URIs from origin
		redirectURI := deriveRedirectURI(s.cfg.Origin)

		// Also allow Vite dev server redirect URI for local development
		redirectURIs := []string{redirectURI}
		viteRedirectURI := "https://localhost:5173/pkce/verify"
		if redirectURI != viteRedirectURI {
			redirectURIs = append(redirectURIs, viteRedirectURI)
		}

		oidcHandler, err := oidc.NewHandler(ctx, oidc.Config{
			Issuer:          s.cfg.Issuer,
			ClientID:        s.cfg.ClientID,
			AppName:         s.cfg.AppName,
			RedirectURIs:    redirectURIs,
			Logger:          slog.Default(),
			IDTokenTTL:      s.cfg.IDTokenTTL,
			RefreshTokenTTL: s.cfg.RefreshTokenTTL,
		})
		if err != nil {
			return fmt.Errorf("failed to create OIDC handler: %w", err)
		}

		// Mount Dex at /dex/ - Dex handles the full path internally since issuer includes /dex
		mux.Handle("/dex/", oidcHandler)

		slog.Info("embedded OIDC provider mounted", "path", "/dex/", "issuer", s.cfg.Issuer)
	}

	// Prepare embedded UI files
	uiContent, err := fs.Sub(uiFS, "dist")
	if err != nil {
		return fmt.Errorf("failed to create sub filesystem: %w", err)
	}

	// Create OIDC config for frontend injection
	var oidcConfig *OIDCConfig
	if s.cfg.Issuer != "" {
		oidcConfig = &OIDCConfig{
			Authority:             s.cfg.Issuer,
			ClientID:              s.cfg.ClientID,
			RedirectURI:           deriveRedirectURI(s.cfg.Origin),
			PostLogoutRedirectURI: derivePostLogoutRedirectURI(s.cfg.Origin),
		}
	}

	uiHandler := newUIHandler(uiContent, oidcConfig, AppConfig{AppName: s.cfg.AppName})

	// Redirect /ui to / for backwards compatibility
	mux.HandleFunc("/ui", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/ui/", func(w http.ResponseWriter, r *http.Request) {
		target := strings.TrimPrefix(r.URL.Path, "/ui")
		if target == "" {
			target = "/"
		}
		http.Redirect(w, r, target, http.StatusMovedPermanently)
	})

	// Serve SPA at / (catch-all for frontend routes and static assets).
	// More specific patterns (/dex/, /healthz, ConnectRPC services) are
	// registered first and take priority in the Go default mux.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		uiHandler.ServeHTTP(w, r)
	})

	// Debug endpoint for OIDC investigation (insecure Dex mode only)
	if s.cfg.EnableInsecureDex && s.cfg.Issuer != "" {
		issuer := s.cfg.Issuer
		mux.HandleFunc("/api/debug/oidc", func(w http.ResponseWriter, r *http.Request) {
			handleDebugOIDC(w, r, issuer, internalClient)
		})
	}

	// Expose Prometheus metrics at /metrics
	mux.Handle("/metrics", promhttp.Handler())

	loggedHandler := logRequests(securityHeaders(mux, s.cfg.Origin, s.cfg.Issuer), s.cfg.LogHealthChecks)

	server := newHTTPServer(s.cfg.ListenAddr, loggedHandler)
	server.BaseContext = func(l net.Listener) context.Context {
		return ctx
	}

	// Configure TLS (skipped for plain HTTP)
	if !s.cfg.PlainHTTP {
		tlsConfig, err := s.tlsConfig()
		if err != nil {
			return fmt.Errorf("failed to configure TLS: %w", err)
		}
		server.TLSConfig = tlsConfig
	}

	// Mark server as ready before starting the listener
	s.ready.Store(true)

	// Start server
	scheme := "https"
	if s.cfg.PlainHTTP {
		scheme = "http"
	}
	slog.Info("starting server", "addr", s.cfg.ListenAddr, "scheme", scheme)
	slog.Info("ready", "version", GetVersion(), "url", s.cfg.Origin)

	errCh := make(chan error, 1)
	go func() {
		if s.cfg.PlainHTTP {
			errCh <- server.ListenAndServe()
		} else if s.cfg.CertFile != "" && s.cfg.KeyFile != "" {
			errCh <- server.ListenAndServeTLS(s.cfg.CertFile, s.cfg.KeyFile)
		} else {
			// Use auto-generated certificate
			listener, err := tls.Listen("tcp", s.cfg.ListenAddr, server.TLSConfig)
			if err != nil {
				errCh <- fmt.Errorf("failed to create TLS listener: %w", err)
				return
			}
			errCh <- server.Serve(listener)
		}
	}()

	select {
	case <-ctx.Done():
		slog.Info("shutting down server")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return server.Shutdown(shutdownCtx)
	case err := <-errCh:
		return err
	}
}

// newHTTPServer returns an http.Server that serves HTTP/1.1, HTTP/2 over TLS
// (negotiated by ALPN) and HTTP/2 over cleartext TCP with prior knowledge.
// gRPC and ConnectRPC clients need HTTP/2, and in --plain-http mode TLS ends at
// the ingress, so the cleartext listener has to speak it. The HTTP/1.1
// Upgrade: h2c handshake is not supported, and nothing in use sends it.
func newHTTPServer(addr string, handler http.Handler) *http.Server {
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	protocols.SetUnencryptedHTTP2(true)
	return &http.Server{
		Addr:      addr,
		Handler:   handler,
		Protocols: &protocols,
	}
}

type loggingResponseWriter struct {
	http.ResponseWriter
	statusCode int
	bytes      int
}

func (w *loggingResponseWriter) WriteHeader(statusCode int) {
	w.statusCode = statusCode
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *loggingResponseWriter) Write(data []byte) (int, error) {
	if w.statusCode == 0 {
		w.statusCode = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(data)
	w.bytes += n
	return n, err
}

func (w *loggingResponseWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *loggingResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	return hijacker.Hijack()
}

func (w *loggingResponseWriter) Push(target string, opts *http.PushOptions) error {
	pusher, ok := w.ResponseWriter.(http.Pusher)
	if !ok {
		return http.ErrNotSupported
	}
	return pusher.Push(target, opts)
}

func (w *loggingResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func logRequests(next http.Handler, logHealthChecks bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		writer := &loggingResponseWriter{ResponseWriter: w}

		next.ServeHTTP(writer, r)

		// Skip logging health check endpoints unless explicitly enabled.
		if !logHealthChecks && (r.URL.Path == "/healthz" || r.URL.Path == "/readyz") {
			return
		}

		status := writer.statusCode
		if status == 0 {
			status = http.StatusOK
		}

		remoteAddr := r.RemoteAddr
		if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			remoteAddr = host
		}

		timestamp := start.Format("02/Jan/2006:15:04:05 -0700")
		requestLine := fmt.Sprintf("%s %s %s", r.Method, r.URL.RequestURI(), r.Proto)
		referer := r.Referer()
		if referer == "" {
			referer = "-"
		}
		userAgent := r.UserAgent()
		if userAgent == "" {
			userAgent = "-"
		}

		logLine := fmt.Sprintf(
			`%s - - [%s] "%s" %d %d "%s" "%s"`,
			remoteAddr,
			timestamp,
			requestLine,
			status,
			writer.bytes,
			referer,
			userAgent,
		)
		slog.Info(logLine)
	})
}

type uiHandler struct {
	fs         fs.FS
	oidcConfig *OIDCConfig
	appConfig  AppConfig
}

type requestSecurityContextKey struct{}

type requestSecurityContext struct {
	issuerOrigin string
	nonce        func() (string, error)
}

func securityHeaders(next http.Handler, consoleOrigin, issuer string) http.Handler {
	issuerOrigin := externalOrigin(consoleOrigin, issuer)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if r.TLS != nil {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}

		w.Header().Set("Content-Security-Policy", contentSecurityPolicy("", issuerOrigin))

		securityContext := &requestSecurityContext{issuerOrigin: issuerOrigin}
		securityContext.nonce = sync.OnceValues(func() (string, error) {
			nonceBytes := make([]byte, 16)
			if _, err := rand.Read(nonceBytes); err != nil {
				return "", err
			}
			return base64.RawStdEncoding.EncodeToString(nonceBytes), nil
		})
		ctx := context.WithValue(r.Context(), requestSecurityContextKey{}, securityContext)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func contentSecurityPolicy(nonce, issuerOrigin string) string {
	scriptSource := "script-src 'self'"
	if nonce != "" {
		scriptSource += " 'nonce-" + nonce + "'"
	}
	connectSource := "connect-src 'self'"
	if issuerOrigin != "" {
		connectSource += " " + issuerOrigin
	}

	return strings.Join([]string{
		"default-src 'self'",
		"base-uri 'self'",
		"object-src 'none'",
		"frame-ancestors 'none'",
		scriptSource,
		connectSource,
		"font-src 'self'",
		"img-src 'self' data:",
		"style-src 'self' 'unsafe-inline'",
		"form-action 'self'",
	}, "; ")
}

func externalOrigin(consoleURL, externalURL string) string {
	consoleOrigin := parsedOrigin(consoleURL)
	externalOrigin := parsedOrigin(externalURL)
	if externalOrigin == "" || externalOrigin == consoleOrigin {
		return ""
	}
	return externalOrigin
}

func parsedOrigin(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed == nil {
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	if parsed.User != nil || (scheme != "https" && scheme != "http") || parsed.Host == "" {
		return ""
	}
	hostname := strings.ToLower(parsed.Hostname())
	if hostname == "" {
		return ""
	}
	port := parsed.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	host := hostname
	if port != "" {
		host = net.JoinHostPort(hostname, port)
	} else if strings.Contains(hostname, ":") {
		host = "[" + hostname + "]"
	}
	origin := scheme + "://" + host
	if strings.ContainsAny(origin, " \t\r\n;'\"") {
		return ""
	}
	return origin
}

func securityContextFromContext(ctx context.Context) (*requestSecurityContext, bool) {
	securityContext, _ := ctx.Value(requestSecurityContextKey{}).(*requestSecurityContext)
	return securityContext, securityContext != nil
}

func newUIHandler(uiContent fs.FS, oidcConfig *OIDCConfig, appConfig AppConfig) *uiHandler {
	if appConfig.AppName == "" {
		appConfig.AppName = DefaultAppName
	}
	return &uiHandler{fs: uiContent, oidcConfig: oidcConfig, appConfig: appConfig}
}

func (h *uiHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Serve index.html for root
	if r.URL.Path == "/" {
		h.serveIndex(w, r)
		return
	}

	// Try to serve as a static file (strip leading /)
	relativePath := strings.TrimPrefix(r.URL.Path, "/")
	if relativePath != "" && h.serveIfFile(w, r, relativePath) {
		return
	}

	// Fall back to index.html for SPA client-side routing
	h.serveIndex(w, r)
}

func (h *uiHandler) serveIndex(w http.ResponseWriter, r *http.Request) {
	securityContext, ok := securityContextFromContext(r.Context())
	if !ok {
		http.Error(w, "missing response security context", http.StatusInternalServerError)
		return
	}

	// Read index.html
	data, err := fs.ReadFile(h.fs, "index.html")
	if err != nil {
		http.NotFound(w, r)
		return
	}

	data = replaceHTMLTitle(data, h.appConfig.AppName)

	nonce, err := securityContext.nonce()
	if err != nil {
		http.Error(w, "failed to generate response nonce", http.StatusInternalServerError)
		return
	}
	nonceAttribute := ` nonce="` + html.EscapeString(nonce) + `"`
	w.Header().Set("Content-Security-Policy", contentSecurityPolicy(nonce, securityContext.issuerOrigin))
	w.Header().Set("Cache-Control", "no-store")

	appConfigJSON, err := json.Marshal(h.appConfig)
	if err == nil {
		script := fmt.Sprintf(`<script%s>window.__APP_CONFIG__=%s;</script>`, nonceAttribute, appConfigJSON)
		data = bytes.Replace(data, []byte("</head>"), []byte(script+"</head>"), 1)
	}

	// Inject OIDC config if available
	if h.oidcConfig != nil {
		configJSON, err := json.Marshal(h.oidcConfig)
		if err == nil {
			script := fmt.Sprintf(`<script%s>window.__OIDC_CONFIG__=%s;</script>`, nonceAttribute, configJSON)
			// Insert before </head>
			data = bytes.Replace(data, []byte("</head>"), []byte(script+"</head>"), 1)
		}
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(data)
}

func replaceHTMLTitle(data []byte, appName string) []byte {
	const openTag = "<title>"
	const closeTag = "</title>"

	start := bytes.Index(data, []byte(openTag))
	if start == -1 {
		return data
	}
	endOffset := bytes.Index(data[start+len(openTag):], []byte(closeTag))
	if endOffset == -1 {
		return data
	}
	end := start + len(openTag) + endOffset + len(closeTag)
	title := []byte(openTag + html.EscapeString(appName) + closeTag)

	replaced := make([]byte, 0, len(data)-end+start+len(title))
	replaced = append(replaced, data[:start]...)
	replaced = append(replaced, title...)
	replaced = append(replaced, data[end:]...)
	return replaced
}

func (h *uiHandler) serveIfFile(w http.ResponseWriter, r *http.Request, name string) bool {
	file, err := h.fs.Open(name)
	if err != nil {
		return false
	}
	defer func() { _ = file.Close() }()

	info, err := file.Stat()
	if err != nil || info.IsDir() {
		return false
	}

	h.serveFileWithInfo(w, r, name, file, info)
	return true
}

func (h *uiHandler) serveFileWithInfo(w http.ResponseWriter, r *http.Request, name string, file fs.File, info fs.FileInfo) {
	data, err := io.ReadAll(file)
	if err != nil {
		http.Error(w, "failed to read file", http.StatusInternalServerError)
		return
	}

	if contentType := mime.TypeByExtension(path.Ext(name)); contentType != "" {
		w.Header().Set("Content-Type", contentType)
	}

	http.ServeContent(w, r, name, info.ModTime(), bytes.NewReader(data))
}

// handleDebugOIDC returns debug information about OIDC configuration.
// Useful for troubleshooting OIDC issues like missing groups claims.
func handleDebugOIDC(w http.ResponseWriter, r *http.Request, issuer string, client *http.Client) {

	// Fetch the OIDC discovery document
	discoveryURL := issuer + "/.well-known/openid-configuration"
	resp, err := client.Get(discoveryURL)
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to fetch discovery document: %v", err), http.StatusInternalServerError)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	var discovery map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&discovery); err != nil {
		http.Error(w, fmt.Sprintf("Failed to parse discovery document: %v", err), http.StatusInternalServerError)
		return
	}

	// Add debug information
	debugInfo := map[string]interface{}{
		"discovery":         discovery,
		"configured_issuer": issuer,
		"notes": map[string]string{
			"scopes_supported": "Check if 'groups' is in scopes_supported. If not, Dex may not include groups in ID tokens.",
		},
	}

	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(debugInfo); err != nil {
		slog.Error("failed to encode OIDC debug response", "error", err)
	}
}

// tlsConfig returns the TLS configuration for the server.
func (s *Server) tlsConfig() (*tls.Config, error) {
	if s.cfg.CertFile != "" && s.cfg.KeyFile != "" {
		// Use provided certificate files
		return &tls.Config{
			MinVersion: tls.VersionTLS12,
		}, nil
	}

	// Generate self-signed certificate
	cert, err := generateSelfSignedCert()
	if err != nil {
		return nil, fmt.Errorf("failed to generate self-signed certificate: %w", err)
	}

	slog.Info("generated self-signed certificate")

	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}, nil
}

// loadCACertPool loads a PEM-encoded CA certificate file and returns a cert
// pool containing both the system roots and the custom CA. If caCertFile is
// empty, nil is returned (causing http.Transport to use system roots only).
func loadCACertPool(caCertFile string) (*x509.CertPool, error) {
	if caCertFile == "" {
		return nil, nil
	}
	pemData, err := os.ReadFile(caCertFile)
	if err != nil {
		return nil, fmt.Errorf("reading CA certificate: %w", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pemData) {
		return nil, fmt.Errorf("no valid certificates found in %s", caCertFile)
	}
	return pool, nil
}

// httpClientWithCA returns an *http.Client whose TLS config trusts the given
// CA pool. If pool is nil the returned client uses the default system roots.
func httpClientWithCA(pool *x509.CertPool) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}
}

// generateSelfSignedCert generates a self-signed TLS certificate.
func generateSelfSignedCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to generate private key: %w", err)
	}

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to generate serial number: %w", err)
	}

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{DefaultAppName},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to create certificate: %w", err)
	}

	return tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  priv,
		Leaf: &x509.Certificate{
			Raw: certDER,
		},
	}, nil
}
