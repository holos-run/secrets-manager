package config_test

import (
	"path/filepath"
	"slices"
	"strconv"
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

// TestControllerMetrics checks the controller serves metrics over HTTPS on
// the port its Service and the ServiceMonitor scrape with a bearer token, and
// holds the RBAC to review each scrape's token, and that a ClusterRole grants
// reading them.
func TestControllerMetrics(t *testing.T) {
	dir := filepath.Join("deploy", "controller")
	d := readObjects[appsv1.Deployment](t, "Deployment", filepath.Join(dir, "deployment.yaml"))[0]
	c := d.Spec.Template.Spec.Containers[0]
	var port corev1.ContainerPort
	for _, p := range c.Ports {
		if slices.Contains(c.Args, "--metrics-bind-address=:"+strconv.Itoa(int(p.ContainerPort))) {
			port = p
		}
	}
	if port.Name == "" {
		t.Fatalf("want a named container port for --metrics-bind-address in %v, got %+v", c.Args, c.Ports)
	}

	svc := readObjects[corev1.Service](t, "Service", filepath.Join(dir, "service.yaml"))[0]
	var svcPort string
	for _, p := range svc.Spec.Ports {
		if p.TargetPort.String() == port.Name {
			svcPort = p.Name
		}
	}
	if svcPort == "" {
		t.Fatalf("want a Service port to target %s, got %+v", port.Name, svc.Spec.Ports)
	}

	monitors := readObjects[unstructured.Unstructured](t, "ServiceMonitor", filepath.Join("monitoring", "service_monitor.yaml"))
	if len(monitors) != 1 {
		t.Fatalf("want one ServiceMonitor, got %d", len(monitors))
	}
	endpoints, _, _ := unstructured.NestedSlice(monitors[0].Object, "spec", "endpoints")
	if len(endpoints) != 1 {
		t.Fatalf("want one endpoint, got %d", len(endpoints))
	}
	ep := endpoints[0].(map[string]any)
	for field, want := range map[string]any{
		"port":            svcPort,
		"scheme":          "https",
		"bearerTokenFile": "/var/run/secrets/kubernetes.io/serviceaccount/token",
	} {
		if got := ep[field]; got != want {
			t.Errorf("ServiceMonitor endpoint %s: got %v, want %v", field, got, want)
		}
	}
	if skip, _, _ := unstructured.NestedBool(ep, "tlsConfig", "insecureSkipVerify"); !skip {
		t.Errorf("want the ServiceMonitor to skip verifying the self-signed certificate, got %v", ep["tlsConfig"])
	}

	grants := func(rules []rbacv1.PolicyRule, group, resource, verb string) bool {
		return slices.ContainsFunc(rules, func(r rbacv1.PolicyRule) bool {
			return slices.Contains(r.APIGroups, group) && slices.Contains(r.Resources, resource) && slices.Contains(r.Verbs, verb)
		})
	}
	role := readObjects[rbacv1.ClusterRole](t, "ClusterRole", filepath.Join(dir, "cluster_role.yaml"))[0]
	for _, review := range [][2]string{
		{"authentication.k8s.io", "tokenreviews"},
		{"authorization.k8s.io", "subjectaccessreviews"},
	} {
		if !grants(role.Rules, review[0], review[1], "create") {
			t.Errorf("want ClusterRole %s to grant create %s.%s", role.Name, review[1], review[0])
		}
	}

	readers := readObjects[rbacv1.ClusterRole](t, "ClusterRole", filepath.Join(dir, "metrics_reader_role.yaml"))
	if len(readers) != 1 || !slices.ContainsFunc(readers[0].Rules, func(r rbacv1.PolicyRule) bool {
		return slices.Contains(r.NonResourceURLs, "/metrics") && slices.Contains(r.Verbs, "get")
	}) {
		t.Errorf("want a ClusterRole that grants get /metrics, got %+v", readers)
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
