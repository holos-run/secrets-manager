package modes_test

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	"github.com/holos-run/secrets-manager/console/authz"
	"github.com/holos-run/secrets-manager/console/bindings"
	"github.com/holos-run/secrets-manager/console/rbac"
	"github.com/holos-run/secrets-manager/controller"
	consolev1 "github.com/holos-run/secrets-manager/gen/holos/console/v1"
)

const controllerUser = "system:serviceaccount:secrets-manager:secrets-manager-controller"

// setMarker sets the mode marker of the policy param until the test ends.
// The console's handlers in these tests run in a static mode; the
// controller reads the marker.
func setMarker(t *testing.T, mode authz.Mode) {
	t.Helper()
	ctx := context.Background()
	cms := admin.CoreV1().ConfigMaps(paramNS)
	cm, err := cms.Get(ctx, paramName, metav1.GetOptions{})
	must(t, err)
	before := cm.Annotations[domain+"/authorization-mode"]
	cm.Annotations[domain+"/authorization-mode"] = string(mode)
	_, err = cms.Update(ctx, cm, metav1.UpdateOptions{})
	must(t, err)
	t.Cleanup(func() {
		cm, err := cms.Get(ctx, paramName, metav1.GetOptions{})
		must(t, err)
		cm.Annotations[domain+"/authorization-mode"] = before
		_, err = cms.Update(ctx, cm, metav1.UpdateOptions{})
		must(t, err)
	})
}

// startController runs, until the test ends, the controller's reconcilers
// that finish what a person creates: NamespaceOwnerReconciler, which binds
// the creator of an organization or project its owner, and
// SecretRoleReconciler, which writes the per-secret Roles of a new Secret.
// They run as the controller's ServiceAccount, with its cache, in the
// kubernetes mode. A process may start it once: controller-runtime refuses a
// second controller of a name.
func startController(t *testing.T) {
	t.Helper()
	setMarker(t, authz.ModeKubernetes)
	conf := controller.Config{
		Resolver:       testResolver,
		SubjectPrefix:  bindings.DefaultSubjectPrefix,
		ControllerUser: controllerUser,
		ConsoleUser:    consoleUser,
		Param:          typesParam(),
	}
	cfg := impersonating(controllerUser, "system:serviceaccounts", "system:serviceaccounts:secrets-manager")
	m, err := controller.NewManager(cfg, controller.Options{Config: conf, MetricsBindAddress: "0", HealthProbeBindAddress: "0"})
	must(t, err)
	recorder := m.GetEventRecorder(controller.Name)
	for _, r := range []interface{ SetupWithManager(manager.Manager) error }{
		&controller.NamespaceOwnerReconciler{Config: conf, Client: m.GetClient(), APIReader: m.GetAPIReader(), Recorder: recorder},
		&controller.SecretRoleReconciler{Config: conf, Client: m.GetClient(), APIReader: m.GetAPIReader(), Recorder: recorder},
	} {
		must(t, r.SetupWithManager(m))
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("running the controller: %v", err)
		}
	})
}

func grantState(results []*consolev1.GrantResult) map[string]consolev1.GrantState {
	out := map[string]consolev1.GrantState{}
	for _, r := range results {
		out[r.Grant.Principal] = r.State
	}
	return out
}

// TestCreateAsPerson creates organizations, projects and Secrets in the
// kubernetes mode as the person: first with no controller running, when the
// creator is never bound owner and no per-secret Role is made, so each
// create answers pending, and a create sent again finds what the person
// created; then with the controller's reconcilers running, when the same
// requests finish, and a new create finishes within its wait.
func TestCreateAsPerson(t *testing.T) {
	f := newFixture(t)
	c := newConsole(t, authz.ModeKubernetes)
	ctx := context.Background()
	must(t, waitAllowed(ctx, alice, authz.Organization("create", "")))

	org := uniqueName("o")
	createOrg := func(person, name string, grants ...*consolev1.ShareGrant) (*consolev1.CreateOrganizationResponse, error) {
		resp, err := c.organizations.CreateOrganization(as(person), connect.NewRequest(&consolev1.CreateOrganizationRequest{
			Name: name, DisplayName: "Acme " + name, UserGrants: grants,
		}))
		if err != nil {
			return nil, err
		}
		return resp.Msg, nil
	}
	project := uniqueName("p")
	createProject := func(person, org string) (*consolev1.CreateProjectResponse, error) {
		resp, err := c.projects.CreateProject(as(person), connect.NewRequest(&consolev1.CreateProjectRequest{
			Name: project, Organization: org, Description: "made by " + person,
		}))
		if err != nil {
			return nil, err
		}
		return resp.Msg, nil
	}
	// alice owns the project: her own grant is skipped, the others are
	// written once the per-secret Roles exist.
	shared := &consolev1.CreateSecretRequest{
		Project: f.project, Name: "shared", StringData: map[string]string{"k": "example"},
		UserGrants: []*consolev1.ShareGrant{
			{Principal: alice, Role: consolev1.Role_ROLE_OWNER},
			{Principal: dave, Role: consolev1.Role_ROLE_VIEWER},
			{Principal: gina, Role: consolev1.Role_ROLE_OWNER},
		},
		RoleGrants: []*consolev1.ShareGrant{{Principal: "Ops", Role: consolev1.Role_ROLE_EDITOR}},
	}
	createShared := func() (*consolev1.CreateSecretResponse, error) {
		resp, err := c.secrets.CreateSecret(as(alice), connect.NewRequest(shared))
		if err != nil {
			return nil, err
		}
		return resp.Msg, nil
	}

	t.Run("organization pending", func(t *testing.T) {
		resp, err := createOrg(alice, org)
		must(t, err)
		if !resp.Pending || resp.Organization.GetName() != org || resp.Organization.GetDisplayName() != "Acme "+org ||
			resp.Organization.GetUserRole() != rbac.RoleUnspecified {
			t.Errorf("response = %v, want the organization pending", resp)
		}
		ns, err := admin.CoreV1().Namespaces().Get(ctx, testResolver.OrgNamespace(org), metav1.GetOptions{})
		must(t, err)
		if got := ns.Annotations[domain+"/creator"]; got != "oidc:"+alice {
			t.Errorf("creator = %q", got)
		}
		for _, key := range []string{domain + "/share-users", domain + "/share-roles"} {
			if _, ok := ns.Annotations[key]; ok {
				t.Errorf("the person wrote %s", key)
			}
		}

		// Sent again, it finds the organization she created.
		resp, err = createOrg(alice, org)
		must(t, err)
		if !resp.Pending || resp.Organization.GetName() != org {
			t.Errorf("sent again: response = %v, want the organization pending", resp)
		}
		// One she did not create is not hers. The API server authorizes and
		// admits a create before it looks for the name, so only those who
		// may create an organization learn that it exists.
		_, err = createOrg(alice, f.org)
		wantCode(t, alice, err, connect.CodeAlreadyExists, "already exists")
		// Nor is one of another display name.
		_, err = c.organizations.CreateOrganization(as(alice), connect.NewRequest(&consolev1.CreateOrganizationRequest{
			Name: org, DisplayName: "Other " + org,
		}))
		wantCode(t, alice, err, connect.CodeAlreadyExists, "already exists")
		_, err = createOrg(bob, org)
		wantCode(t, bob, err, connect.CodePermissionDenied, "requires organization creator")
		_, err = createOrg(gina, uniqueName("o"))
		wantCode(t, gina, err, connect.CodePermissionDenied, "requires organization creator")
		// Its grants wait for the controller to bind her owner: share it
		// again once it is set up.
		resp, err = createOrg(alice, uniqueName("o"), &consolev1.ShareGrant{Principal: alice, Role: consolev1.Role_ROLE_OWNER},
			&consolev1.ShareGrant{Principal: bob, Role: consolev1.Role_ROLE_VIEWER})
		must(t, err)
		want := map[string]consolev1.GrantState{alice: consolev1.GrantState_GRANT_STATE_SKIPPED, bob: consolev1.GrantState_GRANT_STATE_PENDING}
		if got := grantState(resp.UserGrantResults); !resp.Pending || !equalStates(got, want) {
			t.Errorf("grants = %v, pending %v; want %v, pending", got, resp.Pending, want)
		}
	})

	t.Run("project pending", func(t *testing.T) {
		resp, err := createProject(alice, f.org)
		must(t, err)
		if !resp.Pending || resp.Project.GetName() != project || resp.Project.GetOrganization() != f.org {
			t.Errorf("response = %v, want the project pending", resp)
		}
		resp, err = createProject(alice, f.org)
		must(t, err)
		if !resp.Pending {
			t.Errorf("sent again: response = %v, want the project pending", resp)
		}
		// One she did not create is not hers.
		_, err = c.projects.CreateProject(as(alice), connect.NewRequest(&consolev1.CreateProjectRequest{Name: f.project, Organization: f.org}))
		wantCode(t, alice, err, connect.CodeAlreadyExists, "already exists")
		// Nor is one of another description.
		_, err = c.projects.CreateProject(as(alice), connect.NewRequest(&consolev1.CreateProjectRequest{
			Name: project, Organization: f.org, Description: "made again",
		}))
		wantCode(t, alice, err, connect.CodeAlreadyExists, "already exists")
		// bob is an editor of the organization, not its owner.
		_, err = c.projects.CreateProject(as(bob), connect.NewRequest(&consolev1.CreateProjectRequest{Name: uniqueName("p"), Organization: f.org}))
		wantCode(t, bob, err, connect.CodePermissionDenied, "requires organization owner")
		_, err = c.projects.CreateProject(as(alice), connect.NewRequest(&consolev1.CreateProjectRequest{Name: uniqueName("p")}))
		wantCode(t, alice, err, connect.CodeInvalidArgument, "organization is required")
	})

	var sharedUID string
	t.Run("secret grants pending", func(t *testing.T) {
		resp, err := createShared()
		must(t, err)
		secret, err := admin.CoreV1().Secrets(f.projectNS).Get(ctx, "shared", metav1.GetOptions{})
		must(t, err)
		if resp.Uid != string(secret.UID) {
			t.Errorf("uid = %q, want the Secret's, %q", resp.Uid, secret.UID)
		}
		sharedUID = resp.Uid
		want := map[string]consolev1.GrantState{
			alice: consolev1.GrantState_GRANT_STATE_SKIPPED,
			dave:  consolev1.GrantState_GRANT_STATE_PENDING,
			gina:  consolev1.GrantState_GRANT_STATE_PENDING,
		}
		if got := grantState(resp.UserGrantResults); !resp.Pending || !equalStates(got, want) {
			t.Errorf("user grants = %v, pending %v; want %v, pending", got, resp.Pending, want)
		}
		if got := grantState(resp.RoleGrantResults); got["Ops"] != consolev1.GrantState_GRANT_STATE_PENDING {
			t.Errorf("role grants = %v, want Ops pending", got)
		}
		// The creator reads it at once.
		_, err = c.secrets.GetSecret(as(alice), connect.NewRequest(&consolev1.GetSecretRequest{Project: f.project, Name: "shared"}))
		must(t, err)
	})

	startController(t)
	c.authorizer.CreateWait = 20 * time.Second

	t.Run("organization finished", func(t *testing.T) {
		resp, err := createOrg(alice, org)
		must(t, err)
		if resp.Pending || resp.Organization.GetUserRole() != rbac.RoleOwner {
			t.Errorf("response = %v, want alice its owner", resp)
		}
		// The wait's answers are kept, not the denials of before it.
		got, err := c.organizations.GetOrganization(as(alice), connect.NewRequest(&consolev1.GetOrganizationRequest{Name: org}))
		must(t, err)
		if got.Msg.Organization.UserRole != rbac.RoleOwner {
			t.Errorf("GetOrganization role = %s, want owner", got.Msg.Organization.UserRole)
		}
	})

	t.Run("organization finished within the wait", func(t *testing.T) {
		name := uniqueName("o")
		resp, err := createOrg(alice, name, &consolev1.ShareGrant{Principal: bob, Role: consolev1.Role_ROLE_VIEWER})
		must(t, err)
		if resp.Pending || resp.Organization.GetUserRole() != rbac.RoleOwner {
			t.Errorf("response = %v, want alice its owner", resp)
		}
		// Once she is its owner, she writes its grants.
		if got := grantState(resp.UserGrantResults); got[bob] != consolev1.GrantState_GRANT_STATE_WRITTEN {
			t.Errorf("grants = %v, want bob written", got)
		}
		managedBinding(t, testResolver.OrgNamespace(name), bindings.GrantBindingName("holos-org-viewer", userSubject(bob)))
	})

	t.Run("project finished", func(t *testing.T) {
		resp, err := createProject(alice, f.org)
		must(t, err)
		if resp.Pending || resp.Project.GetUserRole() != rbac.RoleOwner {
			t.Errorf("response = %v, want alice its owner", resp)
		}
		// In another organization of hers it is not the project she
		// created.
		_, err = createProject(alice, org)
		wantCode(t, alice, err, connect.CodeAlreadyExists, "already exists")
	})

	t.Run("project finished within the wait", func(t *testing.T) {
		name := uniqueName("p")
		resp, err := c.projects.CreateProject(as(alice), connect.NewRequest(&consolev1.CreateProjectRequest{
			Name: name, Organization: f.org,
			RoleGrants: []*consolev1.ShareGrant{{Principal: platform, Role: consolev1.Role_ROLE_EDITOR}},
		}))
		must(t, err)
		if resp.Msg.Pending || resp.Msg.Project.GetUserRole() != rbac.RoleOwner {
			t.Errorf("response = %v, want alice its owner", resp.Msg)
		}
		if got := grantState(resp.Msg.RoleGrantResults); got[platform] != consolev1.GrantState_GRANT_STATE_WRITTEN {
			t.Errorf("grants = %v, want Platform written", got)
		}
		group := rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "oidc:platform"}
		managedBinding(t, testResolver.ProjectNamespace(name), bindings.GrantBindingName("holos-project-editor", group))
	})

	t.Run("secret grants finished", func(t *testing.T) {
		resp, err := createShared()
		must(t, err)
		want := map[string]consolev1.GrantState{
			alice: consolev1.GrantState_GRANT_STATE_SKIPPED,
			dave:  consolev1.GrantState_GRANT_STATE_WRITTEN,
			gina:  consolev1.GrantState_GRANT_STATE_WRITTEN,
		}
		if got := grantState(resp.UserGrantResults); resp.Pending || !equalStates(got, want) {
			t.Errorf("user grants = %v, pending %v; want %v", got, resp.Pending, want)
		}
		if got := grantState(resp.RoleGrantResults); got["Ops"] != consolev1.GrantState_GRANT_STATE_WRITTEN {
			t.Errorf("role grants = %v, want Ops written", got)
		}

		secret, err := admin.CoreV1().Secrets(f.projectNS).Get(ctx, "shared", metav1.GetOptions{})
		must(t, err)
		for _, tt := range []struct {
			kind, name, tier string
		}{
			{rbacv1.UserKind, "oidc:" + dave, bindings.SecretViewer},
			// An owner of a Secret is its editor.
			{rbacv1.UserKind, "oidc:" + gina, bindings.SecretEditor},
			{rbacv1.GroupKind, "oidc:ops", bindings.SecretEditor},
		} {
			subject := rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: tt.kind, Name: tt.name}
			role := bindings.SecretRoleName("shared", tt.tier)
			rb, err := admin.RbacV1().RoleBindings(f.projectNS).Get(ctx, bindings.SecretBindingName(role, subject), metav1.GetOptions{})
			if err != nil {
				t.Errorf("%s: %v", tt.name, err)
				continue
			}
			if rb.RoleRef.Name != role || len(rb.Subjects) != 1 || rb.Subjects[0] != subject {
				t.Errorf("%s: binding %v to %v", tt.name, rb.RoleRef, rb.Subjects)
			}
			if len(rb.OwnerReferences) != 1 || rb.OwnerReferences[0].UID != secret.UID {
				t.Errorf("%s: owners %v, want the Secret", tt.name, rb.OwnerReferences)
			}
		}

		// dave, who holds no project role, reads it by his grant.
		must(t, waitAllowed(ctx, dave, authz.Secret("get", f.projectNS, "shared")))
		_, err = c.secrets.GetSecret(as(dave), connect.NewRequest(&consolev1.GetSecretRequest{Project: f.project, Name: "shared"}))
		must(t, err)

		// Sent again by its UID, without its data, it finds them written.
		retry, err := c.secrets.CreateSecret(as(alice), connect.NewRequest(&consolev1.CreateSecretRequest{
			Project: f.project, Name: "shared", RetryUid: sharedUID,
			UserGrants: shared.UserGrants, RoleGrants: shared.RoleGrants,
		}))
		must(t, err)
		if got := grantState(retry.Msg.UserGrantResults); retry.Msg.Pending || !equalStates(got, want) {
			t.Errorf("sent again by its UID: user grants = %v, pending %v; want %v", got, retry.Msg.Pending, want)
		}
	})

	t.Run("secret deleted before it is sent again", func(t *testing.T) {
		req := &consolev1.CreateSecretRequest{Project: f.project, Name: uniqueName("s"), StringData: map[string]string{"k": "example"}}
		resp, err := c.secrets.CreateSecret(as(alice), connect.NewRequest(req))
		must(t, err)
		must(t, admin.CoreV1().Secrets(f.projectNS).Delete(ctx, req.Name, metav1.DeleteOptions{}))

		retry := &consolev1.CreateSecretRequest{Project: f.project, Name: req.Name, RetryUid: resp.Msg.Uid}
		_, err = c.secrets.CreateSecret(as(alice), connect.NewRequest(retry))
		wantCode(t, alice, err, connect.CodeNotFound, "deleted")
		if _, err := admin.CoreV1().Secrets(f.projectNS).Get(ctx, req.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Errorf("a create sent again by its UID made the Secret again: %v", err)
		}

		// Created again by another request, it is not the one of the UID.
		_, err = c.secrets.CreateSecret(as(alice), connect.NewRequest(req))
		must(t, err)
		_, err = c.secrets.CreateSecret(as(alice), connect.NewRequest(retry))
		wantCode(t, alice, err, connect.CodeNotFound, "deleted")
		// Nor is one of another creator.
		_, err = c.secrets.CreateSecret(as(bob), connect.NewRequest(&consolev1.CreateSecretRequest{
			Project: f.project, Name: "shared", RetryUid: sharedUID,
		}))
		wantCode(t, bob, err, connect.CodeNotFound, "deleted")
	})
}

func equalStates(got, want map[string]consolev1.GrantState) bool {
	if len(got) != len(want) {
		return false
	}
	for k, v := range want {
		if got[k] != v {
			return false
		}
	}
	return true
}

// TestCreateResponses checks the create responses of the annotations and
// shadow modes: never pending, the creator the owner, and no grant results,
// as every grant is written with the Secret.
func TestCreateResponses(t *testing.T) {
	f := newFixture(t)
	for _, mode := range []authz.Mode{authz.ModeAnnotations, authz.ModeShadow} {
		t.Run(string(mode), func(t *testing.T) {
			c := newConsole(t, mode)
			org := uniqueName("o")
			orgResp, err := c.organizations.CreateOrganization(as(alice, "owner"), connect.NewRequest(&consolev1.CreateOrganizationRequest{Name: org}))
			must(t, err)
			if orgResp.Msg.Pending || orgResp.Msg.Organization.GetUserRole() != rbac.RoleOwner || orgResp.Msg.Organization.GetName() != org {
				t.Errorf("CreateOrganization = %v", orgResp.Msg)
			}
			project := uniqueName("p")
			projResp, err := c.projects.CreateProject(as(alice), connect.NewRequest(&consolev1.CreateProjectRequest{Name: project, Organization: org}))
			must(t, err)
			if projResp.Msg.Pending || projResp.Msg.Project.GetUserRole() != rbac.RoleOwner || projResp.Msg.Project.GetName() != project {
				t.Errorf("CreateProject = %v", projResp.Msg)
			}
			secResp, err := c.secrets.CreateSecret(as(bob), connect.NewRequest(&consolev1.CreateSecretRequest{
				Project: f.project, Name: uniqueName("s"), StringData: map[string]string{"k": "example"},
				UserGrants: []*consolev1.ShareGrant{{Principal: dave, Role: consolev1.Role_ROLE_VIEWER}},
			}))
			must(t, err)
			if secResp.Msg.Pending || len(secResp.Msg.UserGrantResults)+len(secResp.Msg.RoleGrantResults) != 0 {
				t.Errorf("CreateSecret = %v", secResp.Msg)
			}
			// No create answers pending, so none is sent again.
			_, err = c.secrets.CreateSecret(as(bob), connect.NewRequest(&consolev1.CreateSecretRequest{
				Project: f.project, Name: secResp.Msg.Name, RetryUid: "example-uid",
			}))
			wantCode(t, bob, err, connect.CodeFailedPrecondition, "retry_uid")
			// The share annotations carry the grants, the creator's among
			// them as owner.
			s, err := admin.CoreV1().Secrets(f.projectNS).Get(context.Background(), secResp.Msg.Name, metav1.GetOptions{})
			must(t, err)
			if got := s.Annotations[domain+"/share-users"]; got == "" {
				t.Errorf("share-users = %q", got)
			}
			var ns *corev1.Namespace
			ns, err = admin.CoreV1().Namespaces().Get(context.Background(), testResolver.OrgNamespace(org), metav1.GetOptions{})
			must(t, err)
			if _, ok := ns.Annotations[domain+"/creator"]; ok {
				t.Errorf("the console's ServiceAccount wrote a creator annotation")
			}
		})
	}
}
