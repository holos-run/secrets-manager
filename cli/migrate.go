package cli

import (
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/holos-run/secrets-manager/controller"
	"github.com/holos-run/secrets-manager/migrate"
)

// migrateCommand returns the migrate subcommand, which reviews the move of
// an install from annotation grants to Kubernetes RBAC, and rolls it back.
func migrateCommand() *cobra.Command {
	var (
		dryRun         bool
		reverse        bool
		kubeconfig     string
		kubeContext    string
		paramNamespace string
		paramName      string
	)

	cmd := &cobra.Command{
		Use:   "migrate",
		Short: "Review the conversion of annotation grants to Kubernetes RBAC, or roll an install back to the shadow mode",
		Long: `Review the move of an install from the console's annotation grants to
Kubernetes RBAC, or roll it back.

An install is in one of three authorization modes, the authorization-mode
annotation of its policy param, secrets-manager/secrets-manager-policy:
annotations, shadow or kubernetes. In the shadow mode the controller converts
the share annotations of organizations, projects and Secrets into RoleBindings
and ScheduledGrants, and deletes them when a grant is removed. The shadow mode
is not a dry run: the annotations still decide what the console allows, but
the RoleBindings are in force at once for anyone who calls the Kubernetes API.
Entering the shadow mode is the change to approve.

--dry-run prints, as YAML grouped by Namespace, the objects the controller
writes in the shadow mode, each marked create, update, unchanged or delete
against the cluster, then every grant it skips, narrows or changes in meaning,
with the reason. It writes nothing. It runs with your kubeconfig, which needs
list on namespaces, secrets, roles, rolebindings and scheduledgrants, and get on
the policy param. It reads Secrets as metadata only, never their data.

--reverse rolls an install in the kubernetes mode back to the shadow mode. It
rebuilds the share annotations from the RoleBindings in force, whatever wrote
them, and the ScheduledGrants of the migration still to start, so grants made
in the kubernetes mode survive and a grant revoked after the move is not given
again, then sets the mode to shadow. A person's ScheduledGrant stays one, so
its requester is still checked when it starts. The creator of a Secret made in
the kubernetes mode, who read it by their project role, gets that role on the
Secret, so they keep reading it.
Run it as a cluster administrator: it writes the share annotations as the
console's ServiceAccount, impersonated, as the admission policies let only it
write them, so the console's ServiceAccount must hold patch on namespaces and
secrets (apply config/deploy/console/shadow first); and it writes the policy
param as you, which needs system:masters or holos-policy-param-writer. After
writing it reads RBAC again and writes what changed, until a pass changes
nothing, and only then sets the mode; stop writes to RBAC first. Before it
writes, it asks whether the console's ServiceAccount may patch every object it
changes, and if it may not, it names each one, writes nothing and exits
non-zero. With --dry-run it prints the annotation changes and the objects the
console may not patch, and writes nothing.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !dryRun && !reverse {
				return errors.New("the controller converts annotation grants in the shadow mode: " +
					"run migrate --dry-run to review what it writes, or migrate --reverse to roll back")
			}
			cfg, err := restConfig(kubeconfig, kubeContext)
			if err != nil {
				return err
			}
			c, err := client.New(cfg, client.Options{Scheme: controller.NewScheme()})
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			in, err := migrate.ReadInstall(ctx, c, types.NamespacedName{Namespace: paramNamespace, Name: paramName})
			if err != nil {
				return err
			}
			now := time.Now()
			out := cmd.OutOrStdout()
			if !reverse {
				return migrate.DryRun(ctx, c, in, now, out)
			}

			if !dryRun && in.Mode != controller.ModeKubernetes {
				return fmt.Errorf("%w: it is %s; migrate --reverse rolls back an install in the kubernetes mode",
					migrate.ErrNotKubernetes, in.Mode)
			}
			reversals, err := migrate.PlanReverse(ctx, c, in, now)
			if err != nil {
				return err
			}
			if err := migrate.WriteReverse(out, in, reversals, now, !dryRun); err != nil {
				return err
			}
			console, err := migrate.ConsoleClient(cfg, in)
			if err != nil {
				return err
			}
			if dryRun {
				return migrate.WriteConsoleRights(ctx, out, console, in, reversals)
			}
			if err := migrate.ApplyReverse(ctx, c, console, c, in, reversals, now, out); err != nil {
				return err
			}
			_, err = fmt.Fprintf(out, "# Wrote the share annotations, and set the authorization mode of %s to shadow.\n", in.Param)
			return err
		},
	}

	flags := cmd.Flags()
	flags.BoolVar(&dryRun, "dry-run", false, "Print what would be written, and write nothing")
	flags.BoolVar(&reverse, "reverse", false, "Rebuild the share annotations from RBAC, and set the authorization mode to shadow")
	flags.StringVar(&kubeconfig, "kubeconfig", "", "Path of the kubeconfig to use; by default $KUBECONFIG or ~/.kube/config")
	flags.StringVar(&kubeContext, "context", "", "Context of the kubeconfig to use")
	flags.StringVar(&paramNamespace, "policy-namespace", controller.DefaultParam.Namespace, "Namespace of the policy param ConfigMap")
	flags.StringVar(&paramName, "policy-param", controller.DefaultParam.Name, "Name of the policy param ConfigMap, which names the install and carries the authorization mode")
	return cmd
}

// restConfig returns the config of a kubeconfig and context, by the usual
// rules of kubectl.
func restConfig(kubeconfig, kubeContext string) (*rest.Config, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	rules.ExplicitPath = kubeconfig
	overrides := &clientcmd.ConfigOverrides{CurrentContext: kubeContext}
	return clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, overrides).ClientConfig()
}
