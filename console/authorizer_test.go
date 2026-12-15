package console

import (
	"context"
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/holos-run/secrets-manager/console/authz"
)

func policyParam(mode string) *corev1.ConfigMap {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
		Namespace:   DefaultPolicyParam.Namespace,
		Name:        DefaultPolicyParam.Name,
		Annotations: map[string]string{"holos.run/authorization-mode": mode},
	}}
}

func TestServerAuthorizer(t *testing.T) {
	base := Config{
		Issuer:               "https://issuer.example.com",
		ClientID:             "secrets-manager",
		MetadataDomain:       "holos.run",
		PolicyParam:          DefaultPolicyParam,
		KubernetesBackendURL: "https://backend.example.test",
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	t.Run("annotations reads nothing", func(t *testing.T) {
		cs := fake.NewClientset(policyParam("kubernetes"))
		a, err := New(base).authorizer(ctx, cs)
		if err != nil || a != nil {
			t.Fatalf("authorizer() = %v, %v; want nil, nil", a, err)
		}
		if n := len(cs.Actions()); n != 0 {
			t.Errorf("%d API calls in the annotations mode", n)
		}
	})

	tests := []struct {
		name    string
		mode    authz.Mode
		marker  string
		edit    func(*Config)
		noKube  bool
		want    authz.Mode
		wantErr bool
	}{
		{name: "kubernetes", mode: authz.ModeKubernetes, marker: "kubernetes", want: authz.ModeKubernetes},
		{name: "kubernetes ahead of the marker", mode: authz.ModeKubernetes, marker: "shadow", wantErr: true},
		{name: "shadow below the marker", mode: authz.ModeShadow, marker: "kubernetes", want: authz.ModeShadow},
		{name: "shadow above the marker", mode: authz.ModeShadow, marker: "annotations", want: authz.ModeAnnotations},
		{name: "no backend", mode: authz.ModeShadow, marker: "shadow", edit: func(c *Config) { c.KubernetesBackendURL = "" }, wantErr: true},
		{name: "plain http backend", mode: authz.ModeShadow, marker: "shadow", edit: func(c *Config) { c.KubernetesBackendURL = "http://backend.example.test" }, wantErr: true},
		{name: "no issuer", mode: authz.ModeShadow, marker: "shadow", edit: func(c *Config) { c.Issuer = "" }, wantErr: true},
		{name: "no cluster", mode: authz.ModeShadow, marker: "shadow", noKube: true, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := base
			cfg.AuthorizationMode = tt.mode
			if tt.edit != nil {
				tt.edit(&cfg)
			}
			var a *authz.Authorizer
			var err error
			if tt.noKube {
				a, err = New(cfg).authorizer(ctx, nil)
			} else {
				a, err = New(cfg).authorizer(ctx, fake.NewClientset(policyParam(tt.marker)))
			}
			if tt.wantErr {
				if err == nil {
					t.Fatalf("authorizer() succeeded in %s", a.Mode())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := a.Mode(); got != tt.want {
				t.Errorf("Mode() = %s, want %s", got, tt.want)
			}
			if a != nil && a.Shadow == nil {
				t.Error("the Authorizer has no Shadow to compare decisions with")
			}
		})
	}
}

// TestRequireVerifiedEmail asserts that the auth interceptor refuses an
// unverified email only in the kubernetes mode, and only with
// --require-email-verified: in the shadow mode the share annotations decide,
// so a token the Backend would refuse leaves their decisions as they are.
func TestRequireVerifiedEmail(t *testing.T) {
	tests := []struct {
		name     string
		mode     authz.Mode
		required bool
		want     bool
	}{
		{name: "kubernetes", mode: authz.ModeKubernetes, required: true, want: true},
		{name: "kubernetes, not required", mode: authz.ModeKubernetes},
		{name: "shadow", mode: authz.ModeShadow, required: true},
		{name: "annotations", mode: authz.ModeAnnotations, required: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := New(Config{RequireEmailVerified: tt.required})
			a := &authz.Authorizer{Modes: authz.StaticModes(tt.mode)}
			got := false
			if required := s.requireVerifiedEmail(a); required != nil {
				got = required()
			}
			if got != tt.want {
				t.Errorf("verified email required = %v, want %v", got, tt.want)
			}
		})
	}
	if New(Config{RequireEmailVerified: true}).requireVerifiedEmail(nil) != nil {
		t.Error("the annotations mode, with no Authorizer, requires a verified email")
	}
}

// TestShadowRPCs asserts that the RPCs whose shadow series start at zero
// include every RPC the handlers compare in the shadow mode.
func TestShadowRPCs(t *testing.T) {
	got := shadowRPCs()
	for _, rpc := range []string{
		"ListOrganizations", "GetOrganization", "GetOrganizationRaw", "CreateOrganization",
		"UpdateOrganization", "DeleteOrganization", "UpdateOrganizationSharing",
		"ListProjects", "GetProject", "GetProjectRaw", "CreateProject", "UpdateProject",
		"DeleteProject", "UpdateProjectSharing", "UpdateProjectDefaultSharing",
		"ListSecrets", "GetSecret", "GetSecretRaw", "CreateSecret", "UpdateSecret",
		"DeleteSecret", "UpdateSharing",
	} {
		if !slices.Contains(got, rpc) {
			t.Errorf("shadowRPCs() = %v, want %s", got, rpc)
		}
	}
}
