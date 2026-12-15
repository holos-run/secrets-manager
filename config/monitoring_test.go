package config_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"

	"github.com/holos-run/secrets-manager/console/authz"
)

// TestConsoleAlerts checks that config/monitoring applies the console's
// alerts, and that each names the metric the console exports, with the
// selectors the checklist's criteria need, a for duration and a severity.
func TestConsoleAlerts(t *testing.T) {
	const file = "console_prometheus_rule.yaml"
	data, err := os.ReadFile(filepath.Join("monitoring", "kustomization.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var k struct {
		Resources []string `json:"resources"`
	}
	if err := yaml.Unmarshal(data, &k); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(k.Resources, file) {
		t.Errorf("config/monitoring resources %v, want %s", k.Resources, file)
	}

	rules := readObjects[unstructured.Unstructured](t, "PrometheusRule", filepath.Join("monitoring", file))
	if len(rules) != 1 {
		t.Fatalf("want one PrometheusRule, got %d", len(rules))
	}
	alerts := map[string]map[string]any{}
	groups, _, _ := unstructured.NestedSlice(rules[0].Object, "spec", "groups")
	for _, g := range groups {
		rs, _, _ := unstructured.NestedSlice(g.(map[string]any), "rules")
		for _, r := range rs {
			alert, _, _ := unstructured.NestedString(r.(map[string]any), "alert")
			alerts[alert] = r.(map[string]any)
		}
	}

	for alert, want := range map[string][]string{
		"SecretsManagerUnexpectedAuthzDisagreements": {"increase(" + authz.DisagreementsMetric + `{expected="false"}[`, "> 0"},
		"SecretsManagerAuthzShadowErrors":            {"increase(" + authz.ShadowErrorsMetric + "[", "> 0"},
		"SecretsManagerAuthorizationModeChanging":    {authz.ModeChangingMetric + " > 0"},
	} {
		r, ok := alerts[alert]
		if !ok {
			t.Errorf("want alert %s, got %v", alert, alerts)
			continue
		}
		expr, _, _ := unstructured.NestedString(r, "expr")
		for _, w := range want {
			if !strings.Contains(expr, w) {
				t.Errorf("%s: want %q in %q", alert, w, expr)
			}
		}
		if f, _, _ := unstructured.NestedString(r, "for"); f == "" {
			t.Errorf("%s: want a for duration", alert)
		}
		if s, _, _ := unstructured.NestedString(r, "labels", "severity"); s != "warning" {
			t.Errorf("%s: severity %q, want warning", alert, s)
		}
		for _, a := range []string{"summary", "description"} {
			if v, _, _ := unstructured.NestedString(r, "annotations", a); v == "" {
				t.Errorf("%s: want a %s annotation", alert, a)
			}
		}
	}
}
