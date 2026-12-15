package migrate

import (
	"context"
	"slices"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/utils/clock"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/holos-run/secrets-manager/console/secrets"
	"github.com/holos-run/secrets-manager/controller"
)

// TestRun runs the whole controller with the migration, as its
// ServiceAccount, and checks the conversion acts on the events of its
// watches: a grant the console writes is converted, a grant that starts at
// nbf is scheduled and written, and a grant removed is pruned.
func TestRun(t *testing.T) {
	requireEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	m, err := controller.NewManager(impersonating(controller.DefaultControllerUser), controller.Options{
		Config:                 testConfig,
		MetricsBindAddress:     "0",
		HealthProbeBindAddress: "0",
	})
	must(t, err)
	must(t, controller.Setup(m, testConfig, clock.RealClock{}, Setup))
	done := make(chan error, 1)
	go func() { done <- m.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("running the controller: %v", err)
		}
	})

	eventually := func(t *testing.T, namespace string, want []string) {
		t.Helper()
		var got []string
		err := wait.PollUntilContextTimeout(ctx, 100*time.Millisecond, 30*time.Second, true, func(context.Context) (bool, error) {
			got = grantsIn(t, namespace)
			return slices.Equal(got, want), nil
		})
		if err != nil {
			t.Fatalf("waiting for the grants of %s:\n got %v\nwant %v", namespace, got, want)
		}
	}

	org := newNamespace(t, organizationNamespace(uniqueName("acme"), shares(t,
		[]secrets.AnnotationGrant{
			{Principal: "alice@example.com", Role: "owner"},
			{Principal: "carol@example.com", Role: "viewer", Nbf: unix(time.Now().Add(-time.Minute))},
		}, nil)))
	eventually(t, org.Name, []string{
		"holos-org-owner User oidc:alice@example.com",
		"holos-org-viewer User oidc:carol@example.com",
	})

	must(t, as(t, consoleUser).Get(ctx, client.ObjectKeyFromObject(org), org))
	org.Annotations[domain+"/share-users"] = grantsJSON(t, secrets.AnnotationGrant{Principal: "alice@example.com", Role: "owner"})
	must(t, as(t, consoleUser).Update(ctx, org))
	eventually(t, org.Name, []string{"holos-org-owner User oidc:alice@example.com"})
}
