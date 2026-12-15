package modes_test

import (
	"context"
	"strings"
	"testing"

	"connectrpc.com/connect"

	"github.com/holos-run/secrets-manager/console/authz"
	"github.com/holos-run/secrets-manager/console/rbac"
	consolev1 "github.com/holos-run/secrets-manager/gen/holos/console/v1"
)

// modes are the authorization modes; the shadow mode decides as the
// annotations mode does.
var modes = []authz.Mode{authz.ModeAnnotations, authz.ModeShadow, authz.ModeKubernetes}

// decides returns the mode whose decisions mode makes.
func decides(mode authz.Mode) authz.Mode {
	if mode == authz.ModeShadow {
		return authz.ModeAnnotations
	}
	return mode
}

// TestMarkerAsConsole reads the mode marker as the console's ServiceAccount,
// with the RBAC config/deploy/console/base gives it.
func TestMarkerAsConsole(t *testing.T) {
	requireEnv(t)
	m := &authz.Marker{
		Client:     consoleClient(),
		Param:      typesParam(),
		Annotation: domain + "/authorization-mode",
	}
	got, err := m.Read(context.Background())
	if err != nil {
		t.Fatalf("reading the marker as the console: %v", err)
	}
	if got != authz.ModeAnnotations {
		t.Errorf("Read() = %s, want annotations, as config/policy installs it", got)
	}
}

func TestListOrganizations(t *testing.T) {
	f := newFixture(t)
	want := map[string]rbac.Role{
		alice: rbac.RoleOwner,
		bob:   rbac.RoleEditor,
		carol: rbac.RoleViewer,
		dave:  rbac.RoleUnspecified,
		erin:  rbac.RoleUnspecified,
		gina:  rbac.RoleUnspecified,
	}
	for _, mode := range modes {
		t.Run(string(mode), func(t *testing.T) {
			c := newConsole(t, mode)
			for person, role := range want {
				resp, err := c.organizations.ListOrganizations(as(person), connect.NewRequest(&consolev1.ListOrganizationsRequest{}))
				if err != nil {
					t.Fatalf("%s: %v", person, err)
				}
				var got *consolev1.Organization
				for _, o := range resp.Msg.Organizations {
					if o.Name == f.org {
						got = o
					}
				}
				if role == rbac.RoleUnspecified {
					if got != nil {
						t.Errorf("%s sees the organization", person)
					}
					continue
				}
				if got == nil {
					t.Errorf("%s does not see the organization", person)
					continue
				}
				if got.UserRole != role {
					t.Errorf("%s: role %s, want %s", person, got.UserRole, role)
				}
				if mode == authz.ModeKubernetes && len(got.UserGrants)+len(got.RoleGrants) > 0 {
					t.Errorf("%s: the organization carries the share annotations, which decide nothing in the kubernetes mode", person)
				}
			}
		})
	}
}

func TestListProjects(t *testing.T) {
	f := newFixture(t)
	want := []struct {
		person string
		roles  []string
		role   rbac.Role
	}{
		{alice, nil, rbac.RoleOwner},
		{bob, nil, rbac.RoleEditor},
		{carol, nil, rbac.RoleViewer},
		{frank, []string{platform}, rbac.RoleViewer},
		{dave, nil, rbac.RoleUnspecified},
		// The cluster's edit role makes erin no member of the project.
		{erin, nil, rbac.RoleUnspecified},
		{gina, nil, rbac.RoleUnspecified},
	}
	for _, mode := range modes {
		t.Run(string(mode), func(t *testing.T) {
			c := newConsole(t, mode)
			for _, w := range want {
				resp, err := c.projects.ListProjects(as(w.person, w.roles...), connect.NewRequest(&consolev1.ListProjectsRequest{Organization: f.org}))
				if err != nil {
					t.Fatalf("%s: %v", w.person, err)
				}
				var got *consolev1.Project
				for _, p := range resp.Msg.Projects {
					if p.Name != f.project {
						t.Errorf("%s: listed %s, of another organization", w.person, p.Name)
					}
					got = p
				}
				if w.role == rbac.RoleUnspecified {
					if got != nil {
						t.Errorf("%s sees the project", w.person)
					}
					continue
				}
				if got == nil {
					t.Errorf("%s does not see the project", w.person)
					continue
				}
				if got.UserRole != w.role {
					t.Errorf("%s: role %s, want %s", w.person, got.UserRole, w.role)
				}
				if got.Organization != f.org {
					t.Errorf("%s: organization %q, want %q", w.person, got.Organization, f.org)
				}
				if mode == authz.ModeKubernetes && len(got.UserGrants)+len(got.RoleGrants) > 0 {
					t.Errorf("%s: the project carries the share annotations, which decide nothing in the kubernetes mode", w.person)
				}
			}
		})
	}
}

func TestListSecrets(t *testing.T) {
	f := newFixture(t)
	// accessible maps the Secrets a person sees to whether they are
	// accessible; denied is the tier a PermissionDenied names.
	type want struct {
		accessible map[string]bool
		denied     string
	}
	all := map[string]bool{"db": true, "api": true}
	none := map[string]bool{"db": false, "api": false}
	tests := []struct {
		person string
		roles  []string
		modes  map[authz.Mode]want
	}{
		{person: alice, modes: map[authz.Mode]want{authz.ModeAnnotations: {accessible: all}, authz.ModeKubernetes: {accessible: all}}},
		{person: carol, modes: map[authz.Mode]want{authz.ModeAnnotations: {accessible: all}, authz.ModeKubernetes: {accessible: all}}},
		{person: frank, roles: []string{platform}, modes: map[authz.Mode]want{authz.ModeAnnotations: {accessible: all}, authz.ModeKubernetes: {accessible: all}}},
		// A grant on one Secret lists that Secret in the annotations mode;
		// in Kubernetes it is a get of one Secret, which lists nothing.
		{person: dave, modes: map[authz.Mode]want{
			authz.ModeAnnotations: {accessible: map[string]bool{"db": true, "api": false}},
			authz.ModeKubernetes:  {denied: "requires project viewer"},
		}},
		// The cluster's edit role lists and reads every Secret.
		{person: erin, modes: map[authz.Mode]want{authz.ModeAnnotations: {accessible: none}, authz.ModeKubernetes: {accessible: all}}},
		{person: gina, modes: map[authz.Mode]want{authz.ModeAnnotations: {accessible: none}, authz.ModeKubernetes: {denied: "requires project viewer"}}},
	}
	for _, mode := range modes {
		t.Run(string(mode), func(t *testing.T) {
			c := newConsole(t, mode)
			for _, tt := range tests {
				w := tt.modes[decides(mode)]
				resp, err := c.secrets.ListSecrets(as(tt.person, tt.roles...), connect.NewRequest(&consolev1.ListSecretsRequest{Project: f.project}))
				if w.denied != "" {
					if connect.CodeOf(err) != connect.CodePermissionDenied || !strings.Contains(err.Error(), w.denied) {
						t.Errorf("%s: err = %v, want PermissionDenied: %s", tt.person, err, w.denied)
					}
					continue
				}
				if err != nil {
					t.Errorf("%s: %v", tt.person, err)
					continue
				}
				got := map[string]bool{}
				for _, s := range resp.Msg.Secrets {
					got[s.Name] = s.Accessible
				}
				if len(got) != len(w.accessible) {
					t.Errorf("%s: listed %v, want %v", tt.person, got, w.accessible)
					continue
				}
				for name, accessible := range w.accessible {
					if a, ok := got[name]; !ok || a != accessible {
						t.Errorf("%s: %s accessible %v (listed %v), want %v", tt.person, name, a, ok, accessible)
					}
				}
			}
		})
	}
}
