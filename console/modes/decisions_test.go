package modes_test

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	"github.com/holos-run/secrets-manager/console/authz"
	consolev1 "github.com/holos-run/secrets-manager/gen/holos/console/v1"
)

// decision is one request a person makes, and its outcome in each mode. The
// shadow mode decides as the annotations mode does.
type decision struct {
	name   string
	person string
	call   func(ctx context.Context, c *console, f *fixture) error
	// annotations and kubernetes are the codes of the outcome in each mode;
	// connect.Code(0) is success.
	annotations, kubernetes connect.Code
	// shadow is the disagreement the shadow mode counts, if any: its
	// direction, and whether the move to RBAC is expected to cause it.
	shadow *disagreement
}

type disagreement struct {
	direction string
	expected  bool
}

var (
	expectedMore   = &disagreement{authz.RBACAllowsMore, true}
	unexpectedMore = &disagreement{authz.RBACAllowsMore, false}
	expectedLess   = &disagreement{authz.RBACAllowsLess, true}
)

var decisions = []decision{
	{
		name: "project viewer reads a Secret", person: carol,
		call:        getSecret("db"),
		annotations: connect.CodePermissionDenied, kubernetes: 0,
		shadow: expectedMore,
	},
	{
		name: "edit role holder reads a Secret", person: erin,
		call:        getSecret("db"),
		annotations: connect.CodePermissionDenied, kubernetes: 0,
		shadow: unexpectedMore,
	},
	{name: "secret owner reads it", person: dave, call: getSecret("db")},
	{
		name: "secret owner reads another", person: dave, call: getSecret("api"),
		annotations: connect.CodePermissionDenied, kubernetes: connect.CodePermissionDenied,
	},
	{name: "project editor creates a Secret", person: bob, call: createSecret(bob)},
	{
		name: "stranger creates a Secret naming herself owner", person: gina, call: createSecret(gina),
		annotations: connect.CodePermissionDenied, kubernetes: connect.CodePermissionDenied,
	},
	{
		name: "project viewer creates a Secret naming herself owner", person: carol, call: createSecret(carol),
		annotations: connect.CodePermissionDenied, kubernetes: connect.CodePermissionDenied,
	},
	{
		name: "edit role holder creates a Secret", person: erin, call: createSecret(erin),
		annotations: connect.CodePermissionDenied, kubernetes: 0,
		shadow: unexpectedMore,
	},
	{name: "organization creator creates an organization", person: alice, call: createOrganization},
	{
		name: "anyone creates an organization", person: gina, call: createOrganization,
		annotations: 0, kubernetes: connect.CodePermissionDenied,
		shadow: expectedLess,
	},
	{name: "organization owner creates a project", person: alice, call: createProject},
	{
		name: "organization editor creates a project", person: bob, call: createProject,
		annotations: connect.CodePermissionDenied, kubernetes: connect.CodePermissionDenied,
	},
	{name: "project editor updates a Secret", person: bob, call: updateSecret("db")},
	{name: "secret owner updates it", person: dave, call: updateSecret("db")},
	{
		name: "project viewer updates a Secret", person: carol, call: updateSecret("db"),
		annotations: connect.CodePermissionDenied, kubernetes: connect.CodePermissionDenied,
	},
	{
		name: "secret owner deletes it", person: dave, call: deleteSecret("db"),
		annotations: 0, kubernetes: connect.CodePermissionDenied,
		shadow: expectedLess,
	},
	{
		name: "secret owner lists Secrets", person: dave,
		call: func(ctx context.Context, c *console, f *fixture) error {
			_, err := c.secrets.ListSecrets(ctx, connect.NewRequest(&consolev1.ListSecretsRequest{Project: f.project}))
			return err
		},
		annotations: 0, kubernetes: connect.CodePermissionDenied,
		shadow: expectedLess,
	},
	{
		name: "project editor deletes a Secret", person: bob, call: deleteSecret("db"),
		annotations: connect.CodePermissionDenied, kubernetes: connect.CodePermissionDenied,
	},
	{name: "project owner deletes a Secret", person: alice, call: deleteSecret("db")},
	{
		name: "project editor updates the project", person: bob,
		call: func(ctx context.Context, c *console, f *fixture) error {
			_, err := c.projects.UpdateProject(ctx, connect.NewRequest(&consolev1.UpdateProjectRequest{Name: f.project, Description: ptr.To("changed")}))
			return err
		},
		annotations: 0, kubernetes: connect.CodePermissionDenied,
		shadow: expectedLess,
	},
	{name: "project owner deletes the project", person: alice, call: deleteProject},
	{
		name: "project editor deletes the project", person: bob, call: deleteProject,
		annotations: connect.CodePermissionDenied, kubernetes: connect.CodePermissionDenied,
	},
	{
		name: "organization owner deletes it", person: alice,
		call: func(ctx context.Context, c *console, _ *fixture) error {
			// An organization of alice's without projects, which the
			// console refuses to delete.
			org := uniqueName("o")
			ns := organizationNamespace(org, map[string]string{
				domain + "/share-users": `[{"principal":"` + alice + `","role":"owner"}]`,
				domain + "/share-roles": "[]",
			})
			if _, err := consoleClient().CoreV1().Namespaces().Create(ctx, ns, metav1.CreateOptions{}); err != nil {
				return err
			}
			_, err := admin.RbacV1().RoleBindings(ns.Name).Create(ctx, &rbacv1.RoleBinding{
				ObjectMeta: metav1.ObjectMeta{Name: "test-owner"},
				RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "holos-org-owner"},
				Subjects:   []rbacv1.Subject{userSubject(alice)},
			}, metav1.CreateOptions{})
			if err != nil {
				return err
			}
			if err := waitAllowed(ctx, alice, authz.Namespace("delete", ns.Name)); err != nil {
				return err
			}
			_, err = c.organizations.DeleteOrganization(ctx, connect.NewRequest(&consolev1.DeleteOrganizationRequest{Name: org}))
			return err
		},
	},
	{
		name: "a stranger gets the project", person: gina,
		call: func(ctx context.Context, c *console, f *fixture) error {
			_, err := c.projects.GetProject(ctx, connect.NewRequest(&consolev1.GetProjectRequest{Name: f.project}))
			return err
		},
		annotations: connect.CodePermissionDenied, kubernetes: connect.CodePermissionDenied,
	},
	{
		name: "organization editor updates it", person: bob,
		call: updateOrganization,
	},
	{
		name: "organization viewer updates it", person: carol,
		call:        updateOrganization,
		annotations: connect.CodePermissionDenied, kubernetes: connect.CodePermissionDenied,
	},
	{
		name: "secret owner shares it", person: dave,
		call: func(ctx context.Context, c *console, f *fixture) error {
			_, err := c.secrets.UpdateSharing(ctx, connect.NewRequest(&consolev1.UpdateSharingRequest{
				Project: f.project, Name: "db",
				UserGrants: []*consolev1.ShareGrant{{Principal: dave, Role: consolev1.Role_ROLE_OWNER}},
			}))
			return err
		},
		annotations: 0, kubernetes: connect.CodeFailedPrecondition,
		shadow: expectedLess,
	},
}

func getSecret(name string) func(context.Context, *console, *fixture) error {
	return func(ctx context.Context, c *console, f *fixture) error {
		_, err := c.secrets.GetSecret(ctx, connect.NewRequest(&consolev1.GetSecretRequest{Project: f.project, Name: name}))
		return err
	}
}

// createSecret creates a Secret whose grants name the creator its owner, as
// the console's dialog does.
func createSecret(creator string) func(context.Context, *console, *fixture) error {
	return func(ctx context.Context, c *console, f *fixture) error {
		_, err := c.secrets.CreateSecret(ctx, connect.NewRequest(&consolev1.CreateSecretRequest{
			Project: f.project, Name: "new", StringData: map[string]string{"k": "example"},
			UserGrants: []*consolev1.ShareGrant{{Principal: creator, Role: consolev1.Role_ROLE_OWNER}},
		}))
		return err
	}
}

// createOrganization creates an organization, as the console's dialog does.
// In the kubernetes mode, with no controller to bind its creator, it is
// pending, which is no error.
func createOrganization(ctx context.Context, c *console, _ *fixture) error {
	_, err := c.organizations.CreateOrganization(ctx, connect.NewRequest(&consolev1.CreateOrganizationRequest{Name: uniqueName("o")}))
	return err
}

// createProject creates a project in the fixture's organization, as the
// console's dialog does.
func createProject(ctx context.Context, c *console, f *fixture) error {
	_, err := c.projects.CreateProject(ctx, connect.NewRequest(&consolev1.CreateProjectRequest{Name: uniqueName("p"), Organization: f.org}))
	return err
}

func updateSecret(name string) func(context.Context, *console, *fixture) error {
	return func(ctx context.Context, c *console, f *fixture) error {
		_, err := c.secrets.UpdateSecret(ctx, connect.NewRequest(&consolev1.UpdateSecretRequest{
			Project: f.project, Name: name, StringData: map[string]string{"password": "example-changed"},
		}))
		return err
	}
}

func deleteSecret(name string) func(context.Context, *console, *fixture) error {
	return func(ctx context.Context, c *console, f *fixture) error {
		_, err := c.secrets.DeleteSecret(ctx, connect.NewRequest(&consolev1.DeleteSecretRequest{Project: f.project, Name: name}))
		return err
	}
}

func deleteProject(ctx context.Context, c *console, f *fixture) error {
	_, err := c.projects.DeleteProject(ctx, connect.NewRequest(&consolev1.DeleteProjectRequest{Name: f.project}))
	return err
}

func updateOrganization(ctx context.Context, c *console, f *fixture) error {
	_, err := c.organizations.UpdateOrganization(ctx, connect.NewRequest(&consolev1.UpdateOrganizationRequest{Name: f.org, Description: ptr.To("changed")}))
	return err
}

// TestDecisions makes each request in each mode against a fixture of its
// own, and checks its outcome: the model's changes are the rows whose codes
// differ between the modes. In the shadow mode it also checks that RBAC was
// asked, and the disagreement it counted.
func TestDecisions(t *testing.T) {
	requireEnv(t)
	for _, mode := range modes {
		t.Run(string(mode), func(t *testing.T) {
			c := newConsole(t, mode)
			for _, d := range decisions {
				t.Run(d.name, func(t *testing.T) {
					f := newFixture(t)
					want := d.annotations
					if decides(mode) == authz.ModeKubernetes {
						want = d.kubernetes
					}
					before := readMetrics(t)
					err := d.call(as(d.person), c, f)
					switch {
					case want == 0 && err != nil:
						t.Errorf("err = %v, want success", err)
					case want != 0 && connect.CodeOf(err) != want:
						t.Errorf("err = %v, want %s", err, want)
					}
					if mode == authz.ModeShadow {
						c.shadow.Wait()
						readMetrics(t).since(before).check(t, d.shadow)
					}
				})
			}
		})
	}
}
