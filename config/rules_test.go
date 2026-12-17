package config_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/ext"
	"google.golang.org/protobuf/types/known/structpb"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"

	secretsv1alpha1 "github.com/holos-run/secrets-manager/api/secrets/v1alpha1"
	"github.com/holos-run/secrets-manager/controller"
)

// grants reports whether a rule grants verb on resource in group.
func grants(r rbacv1.PolicyRule, group, resource, verb string) bool {
	return len(r.ResourceNames) == 0 &&
		slices.Contains(r.APIGroups, group) &&
		slices.Contains(r.Resources, resource) &&
		slices.Contains(r.Verbs, verb)
}

// readObjects decodes the YAML documents of the files into objects of type T,
// keeping those of kind.
func readObjects[T any](t *testing.T, kind string, files ...string) []T {
	t.Helper()
	var objs []T
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		docs, err := decode(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		for _, doc := range docs {
			if doc.GetKind() != kind {
				continue
			}
			var obj T
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(doc.Object, &obj); err != nil {
				t.Fatalf("%s: %v", file, err)
			}
			objs = append(objs, obj)
		}
	}
	return objs
}

func policyVariable(t *testing.T, file, name string) string {
	t.Helper()
	policies := readObjects[admissionregistrationv1.ValidatingAdmissionPolicy](t, "ValidatingAdmissionPolicy", file)
	if len(policies) != 1 {
		t.Fatalf("%s: want one ValidatingAdmissionPolicy, got %d", file, len(policies))
	}
	for _, v := range policies[0].Spec.Variables {
		if v.Name == name {
			return v.Expression
		}
	}
	t.Fatalf("%s: no variable %s", file, name)
	return ""
}

// evaluate evaluates a CEL expression that needs no inputs, such as a map or
// list literal, and decodes the result into out.
func evaluate(t *testing.T, expression string, out any) {
	t.Helper()
	env, err := cel.NewEnv()
	if err != nil {
		t.Fatal(err)
	}
	ast, iss := env.Compile(expression)
	if iss.Err() != nil {
		t.Fatal(iss.Err())
	}
	prg, err := env.Program(ast)
	if err != nil {
		t.Fatal(err)
	}
	val, _, err := prg.Eval(map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	native, err := val.ConvertToNative(reflect.TypeFor[*structpb.Value]())
	if err != nil {
		t.Fatal(err)
	}
	data, err := native.(*structpb.Value).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, out); err != nil {
		t.Fatal(err)
	}
}

func rbacClusterRoles(t *testing.T) map[string]rbacv1.ClusterRole {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("rbac", "*_roles.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	roles := make(map[string]rbacv1.ClusterRole)
	for _, r := range readObjects[rbacv1.ClusterRole](t, "ClusterRole", files...) {
		roles[r.Name] = r
	}
	return roles
}

// permission is a [group, resource, verb] a role grants on every object of
// the resource.
type permission = [3]string

// expand returns every permission the rules grant.
func expand(t *testing.T, name string, rules []rbacv1.PolicyRule) map[permission]bool {
	t.Helper()
	perms := make(map[permission]bool)
	for _, r := range rules {
		if len(r.ResourceNames) > 0 || len(r.NonResourceURLs) > 0 {
			t.Fatalf("%s: the policy cannot check a rule with resourceNames or nonResourceURLs: %v", name, r)
		}
		for _, g := range r.APIGroups {
			for _, res := range r.Resources {
				for _, v := range r.Verbs {
					if g == "*" || res == "*" || v == "*" {
						t.Fatalf("%s: the policy cannot check a wildcard rule: %v", name, r)
					}
					perms[permission{g, res, v}] = true
				}
			}
		}
	}
	return perms
}

// scheduledGrantRoles returns the roles a ScheduledGrant may name, with the
// per-secret Roles as the controller writes them, within what the
// controller policy allows: get for a viewer, and update and patch too for an
// editor.
func scheduledGrantRoles(t *testing.T) map[string]rbacv1.ClusterRole {
	t.Helper()
	roles := make(map[string]rbacv1.ClusterRole)
	for name, role := range rbacClusterRoles(t) {
		if isBindable(name) {
			roles[name] = role
		}
	}
	roles["holos-secret-<hash>-viewer"] = rbacv1.ClusterRole{Rules: []rbacv1.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}},
	}}
	roles["holos-secret-<hash>-editor"] = rbacv1.ClusterRole{Rules: []rbacv1.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "update", "patch"}},
	}}
	return roles
}

// TestScheduledGrantChecks keeps the permissions the ScheduledGrant policy
// checks for each holos role equal to every permission the role grants in
// config/rbac, so holding them is holding the role, and keeps enough
// validations to check the longest list two at a time.
func TestScheduledGrantChecks(t *testing.T) {
	file := filepath.Join("policy", "scheduledgrant.yaml")
	var checks map[string][]permission
	evaluate(t, policyVariable(t, file, "checks"), &checks)

	roles := scheduledGrantRoles(t)
	longest := 0
	for name, role := range roles {
		want := expand(t, name, role.Rules)
		got := make(map[permission]bool)
		for _, c := range checks[name] {
			if got[c] {
				t.Errorf("%s: the policy checks %v twice", name, c)
			}
			got[c] = true
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: the policy checks %v, want every permission of the role, %v", name, checks[name], want)
		}
		longest = max(longest, len(checks[name]))
	}
	for name := range checks {
		if _, ok := roles[name]; !ok {
			t.Errorf("the policy checks %s, which config/rbac does not define", name)
		}
	}

	policy := readObjects[admissionregistrationv1.ValidatingAdmissionPolicy](t, "ValidatingAdmissionPolicy", file)[0]
	checked := make(map[int]bool)
	for _, v := range policy.Spec.Validations {
		for i := range longest + 1 {
			if strings.Contains(v.Expression, fmt.Sprintf(".check(variables.required[%d][2])", i)) {
				checked[i] = true
			}
		}
	}
	for i := range longest {
		if !checked[i] {
			t.Errorf("no validation checks permission %d of the required list, and %d roles grant more", i, longest)
		}
	}
	// The API server allows about 28 authorization checks for the policy.
	if longest > 26 {
		t.Errorf("a role grants %d permissions, more than the policy's cost budget can check", longest)
	}
}

// TestScheduledGrantChecksDistinct checks that no holos role passes the checks
// of another role unless it grants everything that role grants: no lower or
// other role can schedule a higher one.
func TestScheduledGrantChecksDistinct(t *testing.T) {
	var checks map[string][]permission
	evaluate(t, policyVariable(t, filepath.Join("policy", "scheduledgrant.yaml"), "checks"), &checks)
	roles := scheduledGrantRoles(t)
	for holder, hr := range roles {
		held := expand(t, holder, hr.Rules)
		for target, tr := range roles {
			if holder == target {
				continue
			}
			passes := !slices.ContainsFunc(checks[target], func(c permission) bool { return !held[c] })
			grantsAll := true
			for p := range expand(t, target, tr.Rules) {
				grantsAll = grantsAll && held[p]
			}
			if passes && !grantsAll {
				t.Errorf("a holder of %s passes the checks of %s without holding it", holder, target)
			}
		}
	}
	for _, c := range []struct{ holder, target string }{
		{"holos-project-editor", "holos-project-owner"},
		{"holos-project-viewer", "holos-project-editor"},
		{"holos-org-editor", "holos-org-owner"},
		{"holos-org-owner", "holos-project-owner"},
		{"holos-secret-<hash>-editor", "holos-project-editor"},
	} {
		held := expand(t, c.holder, roles[c.holder].Rules)
		if !slices.ContainsFunc(checks[c.target], func(p permission) bool { return !held[p] }) {
			t.Errorf("a holder of %s passes the checks of %s", c.holder, c.target)
		}
	}
}

// isBindable reports whether a ClusterRole of config/rbac is an organization
// or project role, which RoleBindings and ScheduledGrants may name.
func isBindable(name string) bool {
	return strings.HasPrefix(name, "holos-project-") ||
		(strings.HasPrefix(name, "holos-org-") && name != "holos-org-creator")
}

// TestHolosClusterRoleNames keeps the lists of bindable holos ClusterRoles in
// the controller and RoleBinding subjects policies, the controller's RBAC and
// the controller itself equal to the organization and project roles in
// config/rbac.
func TestHolosClusterRoleNames(t *testing.T) {
	var want []string
	for name := range rbacClusterRoles(t) {
		if isBindable(name) {
			want = append(want, name)
		}
	}
	sort.Strings(want)

	for _, file := range []string{"controller_rbac.yaml", "rolebinding_subjects.yaml", "rolebinding_update.yaml"} {
		var got []string
		evaluate(t, policyVariable(t, filepath.Join("policy", file), "holosClusterRoles"), &got)
		sort.Strings(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s holosClusterRoles: got %v, want %v", file, got, want)
		}
	}

	var bind []string
	controllerRoles := readObjects[rbacv1.ClusterRole](t, "ClusterRole", filepath.Join("deploy", "controller", "cluster_role.yaml"))
	for _, r := range controllerRoles[0].Rules {
		if slices.Contains(r.Resources, "clusterroles") && slices.Contains(r.Verbs, "bind") {
			bind = append(bind, r.ResourceNames...)
		}
	}
	sort.Strings(bind)
	// The controller also binds the console's Secrets ClusterRole, in each
	// project (controller.ConsoleSecretsReconciler).
	wantBind := append(slices.Clone(want), controller.ConsoleSecretsRole)
	sort.Strings(wantBind)
	if !slices.Equal(bind, wantBind) {
		t.Errorf("controller ClusterRole bind resourceNames: got %v, want %v", bind, wantBind)
	}
	consoleRoles := readObjects[rbacv1.ClusterRole](t, "ClusterRole",
		filepath.Join("deploy", "console", "annotations", "secrets_cluster_role.yaml"))
	if consoleRoles[0].Name != controller.ConsoleSecretsRole {
		t.Errorf("the console's Secrets ClusterRole is %s, want controller.ConsoleSecretsRole %s",
			consoleRoles[0].Name, controller.ConsoleSecretsRole)
	}
	var fenced string
	evaluate(t, policyVariable(t, filepath.Join("policy", "controller_rbac.yaml"), "consoleSecretsRole"), &fenced)
	if fenced != controller.ConsoleSecretsRole {
		t.Errorf("controller_rbac.yaml consoleSecretsRole: got %q, want %q", fenced, controller.ConsoleSecretsRole)
	}
	for _, file := range []string{"controller_rbac.yaml", "rolebinding_subjects.yaml"} {
		b, err := os.ReadFile(filepath.Join("policy", file))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "'"+controller.ConsoleSecretsRole+"'") {
			t.Errorf("%s must name %s", file, controller.ConsoleSecretsRole)
		}
	}

	got := controller.HolosClusterRoles()
	sort.Strings(got)
	if !slices.Equal(got, want) {
		t.Errorf("controller.HolosClusterRoles: got %v, want %v", got, want)
	}
}

// policyFiles returns the files of the policy base.
func policyFiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("policy", "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// param returns the data of the secrets-manager-policy ConfigMap.
func param(t *testing.T) map[string]string {
	t.Helper()
	cms := readObjects[corev1.ConfigMap](t, "ConfigMap", filepath.Join("policy", "params.yaml"))
	if len(cms) != 1 {
		t.Fatalf("params.yaml: want one ConfigMap, got %d", len(cms))
	}
	return cms[0].Data
}

// holosSelector is the label selector of organization and project
// Namespaces in the metadata domain.
func holosSelector(domain string) *metav1.LabelSelector {
	return &metav1.LabelSelector{
		MatchLabels: map[string]string{"app.kubernetes.io/managed-by": domain},
		MatchExpressions: []metav1.LabelSelectorRequirement{{
			Key:      domain + "/resource-type",
			Operator: metav1.LabelSelectorOpIn,
			Values:   []string{"organization", "project"},
		}},
	}
}

// TestParamBindingsScoped keeps a missing param from refusing requests the
// secrets manager does not police. The API server looks up a binding's param
// before it evaluates matchConditions, and the bindings deny when the param
// is missing, so the binding of a policy with a param that matches anything
// but the secrets manager's own resources must select organization and
// project Namespaces by their labels.
func TestParamBindingsScoped(t *testing.T) {
	files := policyFiles(t)
	policies := readObjects[admissionregistrationv1.ValidatingAdmissionPolicy](t, "ValidatingAdmissionPolicy", files...)
	bindings := make(map[string][]admissionregistrationv1.ValidatingAdmissionPolicyBinding)
	for _, b := range readObjects[admissionregistrationv1.ValidatingAdmissionPolicyBinding](t, "ValidatingAdmissionPolicyBinding", files...) {
		bindings[b.Spec.PolicyName] = append(bindings[b.Spec.PolicyName], b)
	}
	want := holosSelector(param(t)["metadataDomain"])

	for _, p := range policies {
		if len(bindings[p.Name]) == 0 {
			t.Errorf("%s: no binding", p.Name)
		}
		if p.Spec.ParamKind == nil {
			for _, b := range bindings[p.Name] {
				if b.Spec.ParamRef != nil {
					t.Errorf("%s: binding %s has a paramRef, but the policy has no paramKind", p.Name, b.Name)
				}
			}
			continue
		}
		ownOnly := true
		for _, r := range p.Spec.MatchConstraints.ResourceRules {
			if !slices.Equal(r.APIGroups, []string{secretsv1alpha1.GroupName}) {
				ownOnly = false
			}
		}
		for _, b := range bindings[p.Name] {
			if b.Spec.ParamRef == nil || b.Spec.ParamRef.ParameterNotFoundAction == nil ||
				*b.Spec.ParamRef.ParameterNotFoundAction != admissionregistrationv1.DenyAction {
				t.Errorf("%s: binding %s must deny when the param is missing", p.Name, b.Name)
			}
			if ownOnly {
				continue
			}
			m := b.Spec.MatchResources
			if m == nil {
				t.Errorf("%s: binding %s matches every Namespace", p.Name, b.Name)
				continue
			}
			selector := m.NamespaceSelector
			if m.ObjectSelector != nil && reflect.DeepEqual(m.ObjectSelector, want) {
				selector = m.ObjectSelector
			}
			if !reflect.DeepEqual(selector, want) {
				t.Errorf("%s: binding %s selects %v, want organization and project Namespaces, %v", p.Name, b.Name, selector, want)
			}
		}
	}
}

// TestHardcodedValues keeps the values the param-free policies name
// themselves equal to the param and to the deploy base.
func TestHardcodedValues(t *testing.T) {
	data := param(t)
	files := policyFiles(t)
	for _, p := range readObjects[admissionregistrationv1.ValidatingAdmissionPolicy](t, "ValidatingAdmissionPolicy", files...) {
		if p.Spec.ParamKind != nil {
			continue
		}
		for _, v := range p.Spec.Variables {
			if v.Name != "domain" {
				continue
			}
			var got string
			evaluate(t, v.Expression, &got)
			if got != data["metadataDomain"] {
				t.Errorf("%s: domain %q, want the param's metadataDomain %q", p.Name, got, data["metadataDomain"])
			}
		}
		if p.Name == "holos-secrets-manager-controller-rbac" {
			// The fence lets the controller bind the console's Secrets
			// ClusterRole only to a ServiceAccount of this Namespace.
			if !strings.HasPrefix(data["consoleServiceAccount"], "system:serviceaccount:secrets-manager:") {
				t.Errorf("%s names the secrets-manager Namespace, want the param's consoleServiceAccount %q in it",
					p.Name, data["consoleServiceAccount"])
			}
			if len(p.Spec.MatchConditions) != 1 ||
				!strings.Contains(p.Spec.MatchConditions[0].Expression, "'"+data["controllerServiceAccount"]+"'") {
				t.Errorf("%s: matchConditions %v must name the param's controllerServiceAccount %q",
					p.Name, p.Spec.MatchConditions, data["controllerServiceAccount"])
			}
		}
	}

	cm := readObjects[corev1.ConfigMap](t, "ConfigMap", filepath.Join("policy", "params.yaml"))[0]
	guard := readObjects[admissionregistrationv1.ValidatingAdmissionPolicy](t, "ValidatingAdmissionPolicy", filepath.Join("policy", "param_guard.yaml"))[0]
	if !slices.ContainsFunc(guard.Spec.MatchConditions, func(c admissionregistrationv1.MatchCondition) bool {
		return c.Expression == "request.name == '"+cm.Name+"'"
	}) {
		t.Errorf("%s: matchConditions %v must name the param %s", guard.Name, guard.Spec.MatchConditions, cm.Name)
	}
	guardBinding := readObjects[admissionregistrationv1.ValidatingAdmissionPolicyBinding](t, "ValidatingAdmissionPolicyBinding", filepath.Join("policy", "param_guard.yaml"))[0]
	if got := guardBinding.Spec.MatchResources.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"]; got != cm.Namespace {
		t.Errorf("%s: binding selects Namespace %q, want the param's %q", guard.Name, got, cm.Namespace)
	}

	sas := readObjects[corev1.ServiceAccount](t, "ServiceAccount",
		filepath.Join("deploy", "controller", "service_account.yaml"),
		filepath.Join("deploy", "console", "base", "service_account.yaml"))
	var users []string
	for _, sa := range sas {
		users = append(users, "system:serviceaccount:"+sa.Namespace+":"+sa.Name)
	}
	for _, key := range []string{"controllerServiceAccount", "consoleServiceAccount"} {
		if !slices.Contains(users, data[key]) {
			t.Errorf("param %s %q is none of the deploy ServiceAccounts %v", key, data[key], users)
		}
	}
}

// platformPolicies are the policy files that exempt the platform
// ServiceAccounts the param names, in the Namespaces it names.
var platformPolicies = []string{"namespace_create.yaml", "namespace_update.yaml", "secret.yaml"}

// TestPlatformVariables keeps the parsing of the param's
// platformServiceAccounts and platformNamespaces the same in every policy
// that reads them, and checks what each parses: names separated by commas or
// white space; for platformServiceAccounts, only ServiceAccount user names,
// system:serviceaccount:<namespace>:<name>. Other Unicode white space does not
// separate names, so a list that uses it names nothing it meant to.
func TestPlatformVariables(t *testing.T) {
	const (
		argocd    = "system:serviceaccount:argocd:argocd-application-controller"
		holos     = "system:serviceaccount:holos-system:holos-controller"
		orgNS     = "seabank-org-platform"
		projectNS = "seabank-prj-platform"
	)
	type parseCase struct {
		name  string
		value *string
		want  []string
	}
	for _, v := range []struct {
		name  string
		cases []parseCase
	}{
		{
			name: "platformServiceAccounts",
			cases: []parseCase{
				{name: "absent", want: []string{}},
				{name: "empty", value: ptr.To(""), want: []string{}},
				{name: "one", value: ptr.To(argocd), want: []string{argocd}},
				{name: "commas", value: ptr.To(argocd + "," + holos), want: []string{argocd, holos}},
				{name: "white space", value: ptr.To(" " + argocd + "\n\t" + holos + "\r\n"), want: []string{argocd, holos}},
				{name: "commas and white space", value: ptr.To(argocd + " ,\n" + holos + ",,"), want: []string{argocd, holos}},
				{
					name:  "people and other users ignored",
					value: ptr.To("oidc:alice@example.com system:admin " + argocd + " system:serviceaccounts system:serviceaccounts:argocd"),
					want:  []string{argocd},
				},
				{
					name:  "near misses ignored",
					value: ptr.To("system:serviceaccount:argocd system:serviceaccount:argocd:argocd-application-controller:extra System:serviceaccount:argocd:argocd-server " + holos),
					want:  []string{holos},
				},
				{name: "other unicode white space separates nothing", value: ptr.To(argocd + "\u00a0" + holos), want: []string{}},
			},
		},
		{
			name: "platformNamespaces",
			cases: []parseCase{
				{name: "absent", want: []string{}},
				{name: "empty", value: ptr.To(""), want: []string{}},
				{name: "one", value: ptr.To(orgNS), want: []string{orgNS}},
				{name: "commas", value: ptr.To(orgNS + "," + projectNS), want: []string{orgNS, projectNS}},
				{name: "white space", value: ptr.To(" " + orgNS + "\n\t" + projectNS + "\r\n"), want: []string{orgNS, projectNS}},
				{name: "commas and white space", value: ptr.To(orgNS + " ,\n" + projectNS + ",,"), want: []string{orgNS, projectNS}},
				{name: "other unicode white space separates nothing", value: ptr.To(orgNS + "\u00a0" + projectNS), want: []string{orgNS + "\u00a0" + projectNS}},
			},
		},
	} {
		t.Run(v.name, func(t *testing.T) {
			want := policyVariable(t, filepath.Join("policy", platformPolicies[0]), v.name)
			for _, file := range platformPolicies[1:] {
				if got := policyVariable(t, filepath.Join("policy", file), v.name); got != want {
					t.Errorf("%s %s:\n%s\nwant the same as %s:\n%s", file, v.name, got, platformPolicies[0], want)
				}
			}

			env, err := cel.NewEnv(cel.Variable("params", cel.DynType), ext.Strings(), cel.OptionalTypes())
			if err != nil {
				t.Fatal(err)
			}
			ast, iss := env.Compile(want)
			if iss.Err() != nil {
				t.Fatal(iss.Err())
			}
			prg, err := env.Program(ast)
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range v.cases {
				t.Run(tc.name, func(t *testing.T) {
					data := map[string]string{}
					if tc.value != nil {
						data[v.name] = *tc.value
					}
					val, _, err := prg.Eval(map[string]any{"params": map[string]any{"data": data}})
					if err != nil {
						t.Fatal(err)
					}
					native, err := val.ConvertToNative(reflect.TypeFor[[]string]())
					if err != nil {
						t.Fatal(err)
					}
					if got := native.([]string); !slices.Equal(got, tc.want) {
						t.Errorf("got %q, want %q", got, tc.want)
					}
				})
			}
		})
	}
}
