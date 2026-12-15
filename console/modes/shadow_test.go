package modes_test

import (
	"context"
	"errors"
	"testing"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/holos-run/secrets-manager/console/authz"
	"github.com/holos-run/secrets-manager/console/rpc"
	consolev1 "github.com/holos-run/secrets-manager/gen/holos/console/v1"
)

// metrics are the shadow mode's counters, summed over their RPCs.
type metrics struct {
	checks, errors float64
	// disagreements by direction and expected.
	disagreements map[disagreement]float64
}

// readMetrics reads the shadow mode's counters from the default registry.
// The tests of this package run one at a time, so the change across a
// request is the request's.
func readMetrics(t *testing.T) metrics {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	must(t, err)
	m := metrics{disagreements: map[disagreement]float64{}}
	for _, f := range families {
		for _, metric := range f.GetMetric() {
			v := metric.GetCounter().GetValue()
			switch f.GetName() {
			case "secrets_manager_authz_shadow_checks_total":
				m.checks += v
			case "secrets_manager_authz_shadow_errors_total":
				m.errors += v
			case "secrets_manager_authz_disagreements_total":
				var d disagreement
				for _, l := range metric.GetLabel() {
					switch l.GetName() {
					case "direction":
						d.direction = l.GetValue()
					case "expected":
						d.expected = l.GetValue() == "true"
					}
				}
				m.disagreements[d] += v
			}
		}
	}
	return m
}

// since is the change from before to m.
func (m metrics) since(before metrics) metrics {
	d := metrics{checks: m.checks - before.checks, errors: m.errors - before.errors, disagreements: map[disagreement]float64{}}
	for k, v := range m.disagreements {
		if n := v - before.disagreements[k]; n != 0 {
			d.disagreements[k] = n
		}
	}
	return d
}

// check checks that a request was compared, without an error, and that it
// counted the disagreement want, or none.
func (m metrics) check(t *testing.T, want *disagreement) {
	t.Helper()
	if m.checks == 0 {
		t.Error("the shadow mode asked RBAC nothing")
	}
	if m.errors != 0 {
		t.Errorf("the shadow mode counted %v errors", m.errors)
	}
	switch {
	case want == nil && len(m.disagreements) != 0:
		t.Errorf("disagreements = %v, want none", m.disagreements)
	case want != nil && (len(m.disagreements) != 1 || m.disagreements[*want] != 1):
		t.Errorf("disagreements = %v, want one %s expected=%v", m.disagreements, want.direction, want.expected)
	}
}

// unreachable is a person's client that cannot be had, as when the
// holos-authenticator Backend is down.
type unreachable struct{}

func (unreachable) Clientset(context.Context) (kubernetes.Interface, error) {
	return nil, errors.New("backend.example.test: connection refused")
}

func (unreachable) Dynamic(context.Context) (dynamic.Interface, error) {
	return nil, errors.New("backend.example.test: connection refused")
}

// TestShadowErrors checks that a shadow mode that cannot ask RBAC still
// decides by the share annotations, and counts the failure.
func TestShadowErrors(t *testing.T) {
	requireEnv(t)
	f := newFixture(t)
	c := newConsoleWith(t, authz.ModeShadow, unreachable{})
	before := readMetrics(t)

	resp, err := c.secrets.GetSecret(as(dave), connect.NewRequest(&consolev1.GetSecretRequest{Project: f.project, Name: "db"}))
	if err != nil {
		t.Fatalf("GetSecret: %v", err)
	}
	if got := string(resp.Msg.Data["password"]); got != "example-db" {
		t.Errorf("GetSecret = %q, want example-db", got)
	}
	_, err = c.secrets.GetSecret(as(carol), connect.NewRequest(&consolev1.GetSecretRequest{Project: f.project, Name: "db"}))
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("GetSecret as a project viewer: err = %v, want PermissionDenied", err)
	}

	c.shadow.Wait()
	got := readMetrics(t).since(before)
	if got.errors != 2 {
		t.Errorf("shadow errors = %v, want 2", got.errors)
	}
	if len(got.disagreements) != 0 {
		t.Errorf("disagreements = %v, want none", got.disagreements)
	}
}

// refused is the person's client of an ID token the holos-authenticator
// Backend does not accept, such as one whose email is not verified: every
// call is Unauthorized.
type refused struct{}

func (refused) Clientset(context.Context) (kubernetes.Interface, error) {
	cfg := rest.AnonymousClientConfig(adminConfig)
	cfg.BearerToken = "example-unverified-id-token"
	return kubernetes.NewForConfig(cfg)
}

func (refused) Dynamic(context.Context) (dynamic.Interface, error) {
	cfg := rest.AnonymousClientConfig(adminConfig)
	cfg.BearerToken = "example-unverified-id-token"
	return dynamic.NewForConfig(cfg)
}

// TestShadowUnverifiedEmail checks that in the shadow mode a token the
// Backend refuses, such as one whose email is not verified, leaves the share
// annotations' decisions as they are, and that each review it refuses is
// counted as a shadow error.
func TestShadowUnverifiedEmail(t *testing.T) {
	requireEnv(t)
	f := newFixture(t)
	c := newConsoleWith(t, authz.ModeShadow, refused{})
	before := readMetrics(t)

	ctx := as(dave)
	rpc.ClaimsFromContext(ctx).EmailVerified = false
	resp, err := c.secrets.GetSecret(ctx, connect.NewRequest(&consolev1.GetSecretRequest{Project: f.project, Name: "db"}))
	if err != nil {
		t.Fatalf("GetSecret: %v", err)
	}
	if got := string(resp.Msg.Data["password"]); got != "example-db" {
		t.Errorf("GetSecret = %q, want example-db", got)
	}
	ctx = as(carol)
	rpc.ClaimsFromContext(ctx).EmailVerified = false
	_, err = c.secrets.GetSecret(ctx, connect.NewRequest(&consolev1.GetSecretRequest{Project: f.project, Name: "db"}))
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("GetSecret as a project viewer: err = %v, want PermissionDenied", err)
	}

	c.shadow.Wait()
	got := readMetrics(t).since(before)
	if got.errors != 2 {
		t.Errorf("shadow errors = %v, want 2", got.errors)
	}
	if len(got.disagreements) != 0 {
		t.Errorf("disagreements = %v, want none", got.disagreements)
	}
}
