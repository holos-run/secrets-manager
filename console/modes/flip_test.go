package modes_test

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/holos-run/secrets-manager/console/authz"
	consolev1 "github.com/holos-run/secrets-manager/gen/holos/console/v1"
)

// TestFlipWindow runs a console at the shadow ceiling while the marker says
// kubernetes, as between the marker's move and the console's rollout: it
// refuses every request that would write a grant the controller no longer
// converts, writes nothing for it, and serves every other request. It reads
// the marker before a grant change, so it refuses from the marker's move on,
// not from its next poll. Once the marker comes down it shares again.
func TestFlipWindow(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	setMarker(t, authz.ModeShadow)
	modes, err := authz.NewModes(ctx, authz.ModeShadow, &authz.Marker{
		Client:     consoleClient(),
		Param:      typesParam(),
		Annotation: domain + "/authorization-mode",
	})
	must(t, err)
	// The marker moves, and the console has not polled it since.
	setMarker(t, authz.ModeKubernetes)
	if modes.Changing() || modes.Mode() != authz.ModeShadow {
		t.Fatalf("Mode() = %s, Changing() = %v, want shadow and not yet changing", modes.Mode(), modes.Changing())
	}
	c := newConsole(t, authz.ModeShadow)
	c.authorizer.Modes = modes

	bobViewer := []*consolev1.ShareGrant{share(bob, consolev1.Role_ROLE_VIEWER)}
	ownGrant := []*consolev1.ShareGrant{share(alice, consolev1.Role_ROLE_OWNER)}
	newOrg, newProject := uniqueName("o"), uniqueName("p")
	refused := map[string]func(context.Context) error{
		"UpdateOrganizationSharing": func(ctx context.Context) error {
			_, err := c.organizations.UpdateOrganizationSharing(ctx, connect.NewRequest(&consolev1.UpdateOrganizationSharingRequest{Name: f.org, UserGrants: bobViewer}))
			return err
		},
		"UpdateProjectSharing": func(ctx context.Context) error {
			_, err := c.projects.UpdateProjectSharing(ctx, connect.NewRequest(&consolev1.UpdateProjectSharingRequest{Name: f.project, UserGrants: bobViewer}))
			return err
		},
		"UpdateSharing": func(ctx context.Context) error {
			_, err := c.secrets.UpdateSharing(ctx, connect.NewRequest(&consolev1.UpdateSharingRequest{Project: f.project, Name: "db", UserGrants: bobViewer}))
			return err
		},
		"CreateOrganization": func(ctx context.Context) error {
			_, err := c.organizations.CreateOrganization(ctx, connect.NewRequest(&consolev1.CreateOrganizationRequest{Name: newOrg}))
			return err
		},
		"CreateProject": func(ctx context.Context) error {
			_, err := c.projects.CreateProject(ctx, connect.NewRequest(&consolev1.CreateProjectRequest{Name: newProject, Organization: f.org}))
			return err
		},
		"CreateSecret shared with others": func(ctx context.Context) error {
			_, err := c.secrets.CreateSecret(ctx, connect.NewRequest(&consolev1.CreateSecretRequest{
				Project: f.project, Name: "shared", StringData: map[string]string{"k": "example"},
				UserGrants: append(ownGrant, bobViewer...),
			}))
			return err
		},
	}
	before := namespaceAnnotations(t, f)
	for name, do := range refused {
		t.Run(name, func(t *testing.T) {
			wantCode(t, name, do(as(alice)), connect.CodeFailedPrecondition, "the authorization mode is changing")
		})
	}
	if !modes.Changing() {
		t.Error("Changing() = false after the requests read the moved marker")
	}
	if after := namespaceAnnotations(t, f); after != before {
		t.Errorf("a refused request changed the share annotations:\nbefore %s\nafter  %s", before, after)
	}
	if _, err := admin.CoreV1().Secrets(f.projectNS).Get(ctx, "shared", metav1.GetOptions{}); err == nil {
		t.Error("a refused CreateSecret created the Secret")
	}
	for _, ns := range []string{testResolver.OrgNamespace(newOrg), testResolver.ProjectNamespace(newProject)} {
		if _, err := admin.CoreV1().Namespaces().Get(ctx, ns, metav1.GetOptions{}); err == nil {
			t.Errorf("a refused create created Namespace %s", ns)
		}
	}

	allowed := map[string]func(context.Context) error{
		"GetProject": func(ctx context.Context) error {
			_, err := c.projects.GetProject(ctx, connect.NewRequest(&consolev1.GetProjectRequest{Name: f.project}))
			return err
		},
		"ListSecrets": func(ctx context.Context) error {
			_, err := c.secrets.ListSecrets(ctx, connect.NewRequest(&consolev1.ListSecretsRequest{Project: f.project}))
			return err
		},
		"GetSecret": func(ctx context.Context) error {
			return getSecret("db")(ctx, c, f)
		},
		"UpdateSecret": func(ctx context.Context) error {
			return updateSecret("db")(ctx, c, f)
		},
		"CreateSecret with the creator's own grant": func(ctx context.Context) error {
			return createSecret(alice)(ctx, c, f)
		},
		"UpdateProjectDefaultSharing": func(ctx context.Context) error {
			_, err := c.projects.UpdateProjectDefaultSharing(ctx, connect.NewRequest(&consolev1.UpdateProjectDefaultSharingRequest{Name: f.project, DefaultUserGrants: bobViewer}))
			return err
		},
	}
	for name, do := range allowed {
		t.Run(name, func(t *testing.T) {
			if err := do(as(alice)); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		})
	}

	setMarker(t, authz.ModeShadow)
	must(t, modes.Refresh(ctx))
	if modes.Changing() {
		t.Fatal("Changing() after the marker came down to shadow")
	}
	if err := refused["UpdateProjectSharing"](as(alice)); err != nil {
		t.Errorf("UpdateProjectSharing after the marker came down: %v", err)
	}
}

// namespaceAnnotations returns the share annotations of the fixture's
// organization and project, and of its Secret db.
func namespaceAnnotations(t *testing.T, f *fixture) string {
	t.Helper()
	ctx := context.Background()
	var out string
	for _, name := range []string{f.orgNS, f.projectNS} {
		ns, err := admin.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
		must(t, err)
		out += name + " " + ns.Annotations[domain+"/share-users"] + "\n"
	}
	s, err := admin.CoreV1().Secrets(f.projectNS).Get(ctx, "db", metav1.GetOptions{})
	must(t, err)
	return out + "db " + s.Annotations[domain+"/share-users"]
}
