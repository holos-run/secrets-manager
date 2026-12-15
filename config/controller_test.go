package config_test

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/holos-run/secrets-manager/controller"
)

// TestControllerDefaults keeps the defaults of the controller's flags equal to
// the policy param and the deploy base, so a default install needs no flags.
func TestControllerDefaults(t *testing.T) {
	data := param(t)
	if data["controllerServiceAccount"] != controller.DefaultControllerUser {
		t.Errorf("param controllerServiceAccount %q, controller default %q", data["controllerServiceAccount"], controller.DefaultControllerUser)
	}
	if data["subjectPrefix"] != controller.DefaultSubjectPrefix {
		t.Errorf("param subjectPrefix %q, controller default %q", data["subjectPrefix"], controller.DefaultSubjectPrefix)
	}
	cm := readObjects[corev1.ConfigMap](t, "ConfigMap", filepath.Join("policy", "params.yaml"))[0]
	if cm.Namespace != controller.DefaultParam.Namespace || cm.Name != controller.DefaultParam.Name {
		t.Errorf("param %s/%s, controller default %s", cm.Namespace, cm.Name, controller.DefaultParam)
	}
}

// TestControllerDeployment checks the controller's Deployment runs two
// replicas of the controller subcommand as its ServiceAccount, electing a
// leader with a Lease its Role grants.
func TestControllerDeployment(t *testing.T) {
	dir := filepath.Join("deploy", "controller")
	deployments := readObjects[appsv1.Deployment](t, "Deployment", filepath.Join(dir, "deployment.yaml"))
	if len(deployments) != 1 {
		t.Fatalf("want one Deployment, got %d", len(deployments))
	}
	d := deployments[0]
	if d.Spec.Replicas == nil || *d.Spec.Replicas != 2 {
		t.Errorf("want 2 replicas, got %v", d.Spec.Replicas)
	}
	sa := readObjects[corev1.ServiceAccount](t, "ServiceAccount", filepath.Join(dir, "service_account.yaml"))[0]
	if d.Spec.Template.Spec.ServiceAccountName != sa.Name || d.Namespace != sa.Namespace {
		t.Errorf("want ServiceAccount %s/%s, got %s/%s", sa.Namespace, sa.Name, d.Namespace, d.Spec.Template.Spec.ServiceAccountName)
	}
	args := d.Spec.Template.Spec.Containers[0].Args
	if len(args) == 0 || args[0] != "controller" {
		t.Errorf("want the controller subcommand, got %v", args)
	}
	for _, want := range []string{"--leader-elect", "--leader-election-namespace=" + d.Namespace} {
		if !slices.Contains(args, want) {
			t.Errorf("want %s in %v", want, args)
		}
	}

	role := readObjects[rbacv1.Role](t, "Role", filepath.Join(dir, "role.yaml"))[0]
	if role.Namespace != d.Namespace || !slices.ContainsFunc(role.Rules, func(r rbacv1.PolicyRule) bool {
		return slices.Contains(r.APIGroups, "coordination.k8s.io") && slices.Contains(r.Resources, "leases")
	}) {
		t.Errorf("want Role %s to grant leases in %s", role.Name, d.Namespace)
	}
}

// TestControllerAlerts checks the alerts name the controller's gauge and the
// job of its Service.
func TestControllerAlerts(t *testing.T) {
	svc := readObjects[corev1.Service](t, "Service", filepath.Join("deploy", "controller", "service.yaml"))[0]
	rules := readObjects[unstructured.Unstructured](t, "PrometheusRule", filepath.Join("monitoring", "prometheus_rule.yaml"))
	if len(rules) != 1 {
		t.Fatalf("want one PrometheusRule, got %d", len(rules))
	}
	groups, _, _ := unstructured.NestedSlice(rules[0].Object, "spec", "groups")
	exprs := map[string]string{}
	for _, g := range groups {
		rs, _, _ := unstructured.NestedSlice(g.(map[string]any), "rules")
		for _, r := range rs {
			alert, _, _ := unstructured.NestedString(r.(map[string]any), "alert")
			expr, _, _ := unstructured.NestedString(r.(map[string]any), "expr")
			exprs[alert] = expr
		}
	}
	job := `job="` + svc.Name + `"`
	for alert, want := range map[string][]string{
		"SecretsManagerOverdueBindings":  {controller.OverdueBindingsMetric, job},
		"SecretsManagerControllerAbsent": {"absent(", job},
	} {
		expr, ok := exprs[alert]
		if !ok {
			t.Errorf("want alert %s, got %v", alert, exprs)
			continue
		}
		for _, w := range want {
			if !strings.Contains(expr, w) {
				t.Errorf("%s: want %q in %q", alert, w, expr)
			}
		}
	}
}
