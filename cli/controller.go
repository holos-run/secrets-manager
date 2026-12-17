package cli

import (
	"fmt"
	"log/slog"

	"github.com/go-logr/logr"
	"github.com/spf13/cobra"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/klog/v2"
	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/holos-run/secrets-manager/console/resolver"
	"github.com/holos-run/secrets-manager/controller"
	"github.com/holos-run/secrets-manager/migrate"
)

// controllerCommand returns the controller subcommand, which runs the
// secrets manager controller in the same binary and image as the console.
func controllerCommand() *cobra.Command {
	var (
		r                       resolver.Resolver
		subjectPrefix           string
		controllerUser          string
		consoleUser             string
		paramNamespace          string
		paramName               string
		metricsAddr             string
		probeAddr               string
		leaderElect             bool
		leaderElectionNamespace string
	)

	cmd := &cobra.Command{
		Use:   "controller",
		Short: "Run the controller that keeps the Kubernetes RBAC of organizations, projects and secrets",
		Long: `Run the secrets manager controller. It binds the creator of a new
organization or project owner, keeps the per-secret Roles of each Secret,
applies a project's default sharing to new Secrets, writes the RoleBinding of
a ScheduledGrant at notBefore, and deletes RoleBindings at their expires
annotation. In the shadow mode it also converts the share annotations of
organizations, projects and Secrets into RoleBindings and ScheduledGrants,
which are in force at once: the shadow mode is not a dry run. It writes only
when the authorization-mode annotation of the policy param is shadow or
kubernetes; it deletes expired RoleBindings in every mode.

Run it with the same --namespace-prefix, --organization-prefix,
--project-prefix and --metadata-domain as the console, and the values of the
policy param.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := r.ValidateMetadataDomain(); err != nil {
				return fmt.Errorf("invalid --metadata-domain: %w", err)
			}
			logger := logr.FromSlogHandler(slog.Default().Handler())
			ctrl.SetLogger(logger)
			klog.SetLogger(logger)
			cfg, err := ctrl.GetConfig()
			if err != nil {
				return err
			}
			return controller.Run(cmd.Context(), cfg, controller.Options{
				Config: controller.Config{
					Resolver:       &r,
					SubjectPrefix:  subjectPrefix,
					ControllerUser: controllerUser,
					ConsoleUser:    consoleUser,
					Param:          types.NamespacedName{Namespace: paramNamespace, Name: paramName},
				},
				MetricsBindAddress:      metricsAddr,
				HealthProbeBindAddress:  probeAddr,
				LeaderElection:          leaderElect,
				LeaderElectionNamespace: leaderElectionNamespace,
				NewMigration:            migrate.Setup,
			})
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&r.NamespacePrefix, "namespace-prefix", "holos-", "Global prefix for all namespace names, as the console's --namespace-prefix")
	flags.StringVar(&r.OrganizationPrefix, "organization-prefix", "org-", "Prefix for organization namespace names, as the console's --organization-prefix")
	flags.StringVar(&r.ProjectPrefix, "project-prefix", "prj-", "Prefix for project namespace names, as the console's --project-prefix")
	flags.StringVar(&r.MetadataDomain, "metadata-domain", resolver.DefaultMetadataDomain, "Domain part of all managed Kubernetes label and annotation keys, as the console's --metadata-domain")
	flags.StringVar(&subjectPrefix, "subject-prefix", controller.DefaultSubjectPrefix, "Prefix of the Kubernetes user and group names of people, the subjectPrefix of the policy param")
	flags.StringVar(&controllerUser, "controller-user", controller.DefaultControllerUser, "User name of the controller's ServiceAccount, the controllerServiceAccount of the policy param")
	flags.StringVar(&consoleUser, "console-user", controller.DefaultConsoleUser, "User name of the console's ServiceAccount, the consoleServiceAccount of the policy param, which the controller binds its rights on Secrets in each project")
	flags.StringVar(&paramNamespace, "policy-namespace", controller.DefaultParam.Namespace, "Namespace of the policy param ConfigMap")
	flags.StringVar(&paramName, "policy-param", controller.DefaultParam.Name, "Name of the policy param ConfigMap, which carries the authorization mode")
	flags.StringVar(&metricsAddr, "metrics-bind-address", ":8443", "Address to serve Prometheus metrics on over HTTPS, to clients authorized for get /metrics; 0 disables them")
	flags.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "Address to serve /healthz and /readyz on; 0 disables them")
	flags.BoolVar(&leaderElect, "leader-elect", true, "Run the reconcilers in one replica at a time, by leader election")
	flags.StringVar(&leaderElectionNamespace, "leader-election-namespace", controller.DefaultParam.Namespace, "Namespace of the leader election Lease")
	return cmd
}
