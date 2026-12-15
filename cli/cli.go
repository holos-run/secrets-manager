package cli

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"k8s.io/apimachinery/pkg/types"

	"github.com/holos-run/secrets-manager/console"
	"github.com/holos-run/secrets-manager/console/authz"
	"github.com/holos-run/secrets-manager/controller"
)

var (
	listenAddr         string
	certFile           string
	keyFile            string
	caCertFile         string
	plainHTTP          bool
	appName            string
	origin             string
	issuer             string
	clientID           string
	idTokenTTL         string
	refreshTokenTTL    string
	namespacePrefix    string
	organizationPrefix string
	projectPrefix      string
	metadataDomain     string
	disableOrgCreation bool
	orgCreatorUsers    string
	orgCreatorRoles    string
	rolesClaim         string
	enableInsecureDex  bool
	logHealthChecks    bool
	logLevel           string

	authorizationMode       string
	kubernetesBackendURL    string
	kubernetesBackendCAFile string
	policyNamespace         string
	policyParam             string
	requireEmailVerified    bool
	subjectPrefix           string
)

// Command returns the root cobra command for the CLI.
func Command() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "secrets-manager",
		Short:   "Holos Secrets Manager serves the secrets management web interface",
		Version: console.GetVersion(),
		Args:    cobra.NoArgs,
		CompletionOptions: cobra.CompletionOptions{
			HiddenDefaultCmd: true,
		},
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			level, err := parseLogLevel(logLevel)
			if err != nil {
				return err
			}
			logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{
				Level: level,
			}))
			slog.SetDefault(logger)
			return nil
		},
		RunE: Run,
	}

	cmd.SetVersionTemplate("{{.Version}}\n")
	cmd.AddCommand(controllerCommand())
	cmd.AddCommand(migrateCommand())

	// Hide the help command
	cmd.SetHelpCommand(&cobra.Command{Hidden: true})
	cmd.PersistentFlags().BoolP("help", "h", false, "Print usage")
	cmd.PersistentFlags().Lookup("help").Hidden = true

	// Server flags
	cmd.Flags().StringVar(&listenAddr, "listen", ":8443", "Address to listen on")
	cmd.Flags().StringVar(&certFile, "cert", "", "TLS certificate file (auto-generated if empty)")
	cmd.Flags().StringVar(&keyFile, "key", "", "TLS key file (auto-generated if empty)")
	cmd.Flags().StringVar(&caCertFile, "ca-cert", "", "PEM-encoded CA certificate file to trust (e.g., mkcert CA root)")
	cmd.Flags().BoolVar(&plainHTTP, "plain-http", false, "Listen on plain HTTP instead of HTTPS")
	cmd.Flags().StringVar(&appName, "app-name", console.DefaultAppName, "Application name displayed in the web interface")

	// OIDC flags
	cmd.Flags().BoolVar(&enableInsecureDex, "enable-insecure-dex", false, "Enable the built-in Dex OIDC provider with auto-login (INSECURE: intended for local development only)")
	cmd.Flags().StringVar(&origin, "origin", "", "Public-facing base URL of the console for OIDC redirect URIs (e.g., https://secrets-manager.example.com)")
	cmd.Flags().StringVar(&issuer, "issuer", "", "OIDC issuer URL for token validation (e.g., https://idp.example.com/dex)")
	cmd.Flags().StringVar(&clientID, "client-id", "secrets-manager", "Expected audience for tokens")

	// Token TTL flags
	cmd.Flags().StringVar(&idTokenTTL, "id-token-ttl", "1h", "ID token lifetime (e.g., 1h, 15m, 30s for testing)")
	cmd.Flags().StringVar(&refreshTokenTTL, "refresh-token-ttl", "12h", "Refresh token absolute lifetime - forces re-authentication")

	// Namespace prefix flags
	cmd.Flags().StringVar(&namespacePrefix, "namespace-prefix", "holos-", "Global prefix for all namespace names (default \"holos-\"), enabling multi-instance isolation (e.g., prod-, ci-)")
	cmd.Flags().StringVar(&organizationPrefix, "organization-prefix", "org-", "Prefix for organization namespace names")
	cmd.Flags().StringVar(&projectPrefix, "project-prefix", "prj-", "Prefix for project namespace names")
	cmd.Flags().StringVar(&metadataDomain, "metadata-domain", "holos.run", "Domain part of all managed Kubernetes label and annotation keys")

	// Organization creation permission flags
	// In the kubernetes authorization mode RBAC decides who creates
	// organizations: whoever holos-org-creator and holos-namespace-creator
	// are bound to. These flags apply in the annotations and shadow modes.
	cmd.Flags().BoolVar(&disableOrgCreation, "disable-org-creation", false, "Disable the implicit organization creation grant to all authenticated principals (annotations and shadow modes; in the kubernetes mode the bindings of holos-org-creator decide)")
	cmd.Flags().StringVar(&orgCreatorUsers, "org-creator-users", "", "Comma-separated email addresses allowed to create organizations (annotations and shadow modes; in the kubernetes mode the bindings of holos-org-creator decide)")
	cmd.Flags().StringVar(&orgCreatorRoles, "org-creator-roles", "owner", "Comma-separated OIDC role names allowed to create organizations (annotations and shadow modes; in the kubernetes mode the bindings of holos-org-creator decide)")
	cmd.Flags().StringVar(&rolesClaim, "roles-claim", "groups", "OIDC ID token claim name for role memberships")

	// Authorization flags
	cmd.Flags().StringVar(&authorizationMode, "authorization-mode", string(authz.ModeAnnotations), "Highest authorization mode to run in: annotations, shadow or kubernetes. The console runs in the lesser of this and the authorization mode of the policy param, and refuses to start in kubernetes unless the param says kubernetes")
	cmd.Flags().StringVar(&kubernetesBackendURL, "kubernetes-backend-url", "", "https URL of the holos-authenticator Backend the console calls the Kubernetes API through as the person, with their ID token; required in the shadow and kubernetes modes")
	cmd.Flags().StringVar(&kubernetesBackendCAFile, "kubernetes-backend-ca-file", "", "PEM-encoded CA bundle to verify the Backend's certificate with (system roots if empty)")
	cmd.Flags().StringVar(&policyNamespace, "policy-namespace", controller.DefaultParam.Namespace, "Namespace of the policy param ConfigMap")
	cmd.Flags().StringVar(&policyParam, "policy-param", controller.DefaultParam.Name, "Name of the policy param ConfigMap, which carries the authorization mode marker")
	cmd.Flags().StringVar(&subjectPrefix, "subject-prefix", controller.DefaultSubjectPrefix, "Prefix of the Kubernetes user and group names of people, the subjectPrefix of the policy param: in the kubernetes mode a grant of a new Secret binds the User or Group of the prefix and the lowercased email or role")
	cmd.Flags().BoolVar(&requireEmailVerified, "require-email-verified", true, "In the kubernetes authorization mode, refuse an ID token whose email_verified claim is not true as Unauthenticated; set it as the holos-authenticator Backend's spec.oidc.requireEmailVerified is set")

	// Logging flags
	cmd.Flags().BoolVar(&logHealthChecks, "log-health-checks", false, "Log /healthz and /readyz requests (suppressed by default)")
	cmd.PersistentFlags().StringVar(&logLevel, "log-level", "info", "Log level (debug, info, warn, error)")

	return cmd
}

// deriveOrigin returns the public-facing base URL of the console.
// If origin is already set, returns it unchanged.
// Otherwise, derives from the listen address.
// The scheme is http when plainHTTP is true, https otherwise.
func deriveOrigin(listenAddr, origin string, plainHTTP bool) string {
	if origin != "" {
		return origin
	}

	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		if plainHTTP {
			return "http://localhost:8080"
		}
		return "https://localhost:8443"
	}

	if host == "" || host == "0.0.0.0" {
		host = "localhost"
	}

	scheme := "https"
	if plainHTTP {
		scheme = "http"
	}

	return fmt.Sprintf("%s://%s:%s", scheme, host, port)
}

// deriveIssuer returns the issuer URL based on the listen address.
// If issuer is already set, returns it unchanged.
// Otherwise, derives from listen address using the /dex path.
// The scheme is http when plainHTTP is true, https otherwise.
func deriveIssuer(listenAddr, issuer string, plainHTTP bool) string {
	if issuer != "" {
		return issuer
	}

	// Parse listen address to extract host and port
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		// Fallback if parsing fails
		if plainHTTP {
			return "http://localhost:8080/dex"
		}
		return "https://localhost:8443/dex"
	}

	// Use localhost if host is empty or 0.0.0.0
	if host == "" || host == "0.0.0.0" {
		host = "localhost"
	}

	scheme := "https"
	if plainHTTP {
		scheme = "http"
	}

	return fmt.Sprintf("%s://%s:%s/dex", scheme, host, port)
}

// parseLogLevel converts a string log level to slog.Level.
func parseLogLevel(level string) (slog.Level, error) {
	switch strings.ToLower(level) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("invalid log level %q: must be debug, info, warn, or error", level)
	}
}

// splitCSV splits a comma-separated string into a slice, trimming whitespace
// and omitting empty entries.
func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	result := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			result = append(result, p)
		}
	}
	return result
}

// Run serves as the Cobra run function for the root command.
func Run(cmd *cobra.Command, args []string) error {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	mode, err := authz.ParseMode(authorizationMode)
	if err != nil {
		return fmt.Errorf("invalid --authorization-mode: %w", err)
	}

	// Parse token TTL durations
	idTTL, err := time.ParseDuration(idTokenTTL)
	if err != nil {
		return fmt.Errorf("invalid --id-token-ttl: %w", err)
	}
	refreshTTL, err := time.ParseDuration(refreshTokenTTL)
	if err != nil {
		return fmt.Errorf("invalid --refresh-token-ttl: %w", err)
	}

	// Derive origin from listen address if not explicitly set
	derivedOrigin := deriveOrigin(listenAddr, origin, plainHTTP)

	// Only auto-derive the issuer when the built-in Dex provider is enabled.
	// An explicit --issuer is always honored (external OIDC provider).
	derivedIssuer := issuer
	if enableInsecureDex && issuer == "" {
		derivedIssuer = deriveIssuer(listenAddr, "", plainHTTP)
	}

	cfg := console.Config{
		ListenAddr:         listenAddr,
		CertFile:           certFile,
		KeyFile:            keyFile,
		CACertFile:         caCertFile,
		PlainHTTP:          plainHTTP,
		AppName:            appName,
		Origin:             derivedOrigin,
		Issuer:             derivedIssuer,
		ClientID:           clientID,
		EnableInsecureDex:  enableInsecureDex,
		IDTokenTTL:         idTTL,
		RefreshTokenTTL:    refreshTTL,
		NamespacePrefix:    namespacePrefix,
		OrganizationPrefix: organizationPrefix,
		ProjectPrefix:      projectPrefix,
		MetadataDomain:     metadataDomain,
		DisableOrgCreation: disableOrgCreation,
		OrgCreatorUsers:    splitCSV(orgCreatorUsers),
		OrgCreatorRoles:    splitCSV(orgCreatorRoles),
		RolesClaim:         rolesClaim,
		LogHealthChecks:    logHealthChecks,

		AuthorizationMode:       mode,
		KubernetesBackendURL:    kubernetesBackendURL,
		KubernetesBackendCAFile: kubernetesBackendCAFile,
		PolicyParam:             types.NamespacedName{Namespace: policyNamespace, Name: policyParam},
		RequireEmailVerified:    requireEmailVerified,
		SubjectPrefix:           subjectPrefix,
	}

	server := console.New(cfg)
	return server.Serve(ctx)
}
