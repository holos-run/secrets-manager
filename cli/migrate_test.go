package cli

import (
	"strings"
	"testing"
)

func TestMigrateNeedsDryRunOrReverse(t *testing.T) {
	cmd := migrateCommand()
	cmd.SetArgs(nil)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "migrate --dry-run") {
		t.Errorf("want an error that points to --dry-run, got %v", err)
	}
}

func TestMigrateHelpSaysShadowIsNotADryRun(t *testing.T) {
	cmd := migrateCommand()
	if !strings.Contains(cmd.Long, "The shadow mode\nis not a dry run") {
		t.Errorf("want the help to say the shadow mode is not a dry run:\n%s", cmd.Long)
	}
	for _, flag := range []string{"dry-run", "reverse", "kubeconfig", "context", "policy-namespace", "policy-param"} {
		if cmd.Flags().Lookup(flag) == nil {
			t.Errorf("want the --%s flag", flag)
		}
	}
}
