package modes_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/utils/ptr"

	"github.com/holos-run/secrets-manager/console/authz"
	"github.com/holos-run/secrets-manager/console/rbac"
	consolev1 "github.com/holos-run/secrets-manager/gen/holos/console/v1"
)

// wantCode fails the test unless err has the code and, if contains is set,
// a message that contains it and names no Kubernetes user or Namespace.
func wantCode(t *testing.T, who string, err error, code connect.Code, contains string) {
	t.Helper()
	if connect.CodeOf(err) != code {
		t.Errorf("%s: err = %v, want %s", who, err, code)
		return
	}
	if contains != "" && !strings.Contains(err.Error(), contains) {
		t.Errorf("%s: err = %v, want it to say %q", who, err, contains)
	}
	for _, leak := range []string{"oidc:", "holos-prj-", "holos-org-"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("%s: err = %v names %q", who, err, leak)
		}
	}
}

func TestSecretsAsPerson(t *testing.T) {
	f := newFixture(t)
	c := newConsole(t, authz.ModeKubernetes)
	ctx := context.Background()

	t.Run("get", func(t *testing.T) {
		for _, tt := range []struct {
			person, secret string
			roles          []string
		}{
			{person: carol, secret: "db"},
			{person: frank, secret: "api", roles: []string{platform}},
			{person: dave, secret: "db"},
			{person: erin, secret: "api"},
		} {
			resp, err := c.secrets.GetSecret(as(tt.person, tt.roles...), connect.NewRequest(&consolev1.GetSecretRequest{Project: f.project, Name: tt.secret}))
			if err != nil {
				t.Errorf("%s: %v", tt.person, err)
				continue
			}
			if got := string(resp.Msg.Data["password"]); got != "example-"+tt.secret {
				t.Errorf("%s: password %q", tt.person, got)
			}
		}
		_, err := c.secrets.GetSecret(as(dave), connect.NewRequest(&consolev1.GetSecretRequest{Project: f.project, Name: "api"}))
		wantCode(t, dave, err, connect.CodePermissionDenied, "requires project viewer")
		_, err = c.secrets.GetSecret(as(gina), connect.NewRequest(&consolev1.GetSecretRequest{Project: f.project, Name: "db"}))
		wantCode(t, gina, err, connect.CodePermissionDenied, "requires project viewer")
		_, err = c.secrets.GetSecret(as(carol), connect.NewRequest(&consolev1.GetSecretRequest{Project: f.project, Name: "missing"}))
		wantCode(t, carol, err, connect.CodeNotFound, `secret "missing" not found`)
	})

	t.Run("get raw", func(t *testing.T) {
		resp, err := c.secrets.GetSecretRaw(as(carol), connect.NewRequest(&consolev1.GetSecretRawRequest{Project: f.project, Name: "db"}))
		must(t, err)
		if !strings.Contains(resp.Msg.Raw, `"kind":"Secret"`) || !strings.Contains(resp.Msg.Raw, `"name":"db"`) {
			t.Errorf("raw = %s", resp.Msg.Raw)
		}
		_, err = c.secrets.GetSecretRaw(as(gina), connect.NewRequest(&consolev1.GetSecretRawRequest{Project: f.project, Name: "db"}))
		wantCode(t, gina, err, connect.CodePermissionDenied, "requires project viewer")
	})

	t.Run("create", func(t *testing.T) {
		// The dialog names the creator owner, which a project editor is
		// already more than in RBAC: nothing is written for it.
		resp, err := c.secrets.CreateSecret(as(bob), connect.NewRequest(&consolev1.CreateSecretRequest{
			Project:     f.project,
			Name:        "new",
			StringData:  map[string]string{"token": "example-new"},
			Description: ptr.To("made by bob"),
			UserGrants:  []*consolev1.ShareGrant{{Principal: bob, Role: consolev1.Role_ROLE_OWNER}},
		}))
		must(t, err)
		if resp.Msg.Pending || len(resp.Msg.UserGrantResults) != 1 ||
			resp.Msg.UserGrantResults[0].State != consolev1.GrantState_GRANT_STATE_SKIPPED {
			t.Errorf("response = %v, want the creator's grant skipped", resp.Msg)
		}
		s, err := admin.CoreV1().Secrets(f.projectNS).Get(ctx, "new", metav1.GetOptions{})
		must(t, err)
		if string(s.Data["token"]) != "example-new" {
			t.Errorf("data = %v", s.Data)
		}
		if s.Labels["app.kubernetes.io/managed-by"] != domain {
			t.Errorf("labels = %v", s.Labels)
		}
		if s.Annotations[domain+"/description"] != "made by bob" || s.Annotations[domain+"/creator"] != "oidc:"+bob {
			t.Errorf("annotations = %v", s.Annotations)
		}
		for _, key := range []string{domain + "/share-users", domain + "/share-roles"} {
			if _, ok := s.Annotations[key]; ok {
				t.Errorf("the person wrote %s", key)
			}
		}

		_, err = c.secrets.CreateSecret(as(carol), connect.NewRequest(&consolev1.CreateSecretRequest{
			Project: f.project, Name: "by-carol", StringData: map[string]string{"k": "v"},
		}))
		wantCode(t, carol, err, connect.CodePermissionDenied, "requires project editor")

		// A project editor may not write RoleBindings: the grant fails, the
		// Secret is created.
		resp, err = c.secrets.CreateSecret(as(bob), connect.NewRequest(&consolev1.CreateSecretRequest{
			Project: f.project, Name: "shared", StringData: map[string]string{"k": "v"},
			UserGrants: []*consolev1.ShareGrant{{Principal: gina, Role: consolev1.Role_ROLE_VIEWER}},
		}))
		must(t, err)
		if got := resp.Msg.UserGrantResults; resp.Msg.Pending || len(got) != 1 ||
			got[0].State != consolev1.GrantState_GRANT_STATE_FAILED || got[0].Message != "permission denied: requires project owner" {
			t.Errorf("response = %v, want gina's grant failed, needing a project owner", resp.Msg)
		}
		if _, err := admin.CoreV1().Secrets(f.projectNS).Get(ctx, "shared", metav1.GetOptions{}); err != nil {
			t.Errorf("the Secret of a failed grant: %v", err)
		}

		// Another editor, or other data, under the name is not a retry.
		_, err = c.secrets.CreateSecret(as(erin), connect.NewRequest(&consolev1.CreateSecretRequest{
			Project: f.project, Name: "shared", StringData: map[string]string{"k": "v"},
		}))
		wantCode(t, erin, err, connect.CodeAlreadyExists, `secret "shared" already exists`)
		_, err = c.secrets.CreateSecret(as(bob), connect.NewRequest(&consolev1.CreateSecretRequest{
			Project: f.project, Name: "shared", StringData: map[string]string{"k": "other"},
		}))
		wantCode(t, bob, err, connect.CodeAlreadyExists, `secret "shared" already exists`)
	})

	t.Run("create with default sharing", func(t *testing.T) {
		ns, err := consoleClient().CoreV1().Namespaces().Get(ctx, f.projectNS, metav1.GetOptions{})
		must(t, err)
		ns.Annotations[domain+"/default-share-roles"] = grants(t, grantOf(platform, "viewer"))
		ns, err = consoleClient().CoreV1().Namespaces().Update(ctx, ns, metav1.UpdateOptions{})
		must(t, err)
		// The controller applies the default sharing of a project it has
		// stamped to each Secret created after the stamp.
		ns.Annotations[domain+"/default-sharing-since"] = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
		_, err = kubernetes.NewForConfigOrDie(impersonating(controllerUser, "system:serviceaccounts", "system:serviceaccounts:secrets-manager")).
			CoreV1().Namespaces().Update(ctx, ns, metav1.UpdateOptions{})
		must(t, err)
		resp, err := c.secrets.CreateSecret(as(bob), connect.NewRequest(&consolev1.CreateSecretRequest{
			Project: f.project, Name: "defaulted", StringData: map[string]string{"k": "v"},
			RoleGrants: []*consolev1.ShareGrant{{Principal: platform, Role: consolev1.Role_ROLE_VIEWER}},
		}))
		must(t, err)
		if got := resp.Msg.RoleGrantResults; len(got) != 1 || got[0].State != consolev1.GrantState_GRANT_STATE_SKIPPED {
			t.Errorf("response = %v, want the default grant skipped, as the controller writes it", resp.Msg)
		}
	})

	t.Run("update", func(t *testing.T) {
		for _, person := range []string{bob, dave} {
			_, err := c.secrets.UpdateSecret(as(person), connect.NewRequest(&consolev1.UpdateSecretRequest{
				Project: f.project, Name: "db", StringData: map[string]string{"password": "example-by-" + person},
			}))
			if err != nil {
				t.Errorf("%s: %v", person, err)
				continue
			}
			s, err := admin.CoreV1().Secrets(f.projectNS).Get(ctx, "db", metav1.GetOptions{})
			must(t, err)
			if got := string(s.Data["password"]); got != "example-by-"+person {
				t.Errorf("%s: password %q", person, got)
			}
		}
		_, err := c.secrets.UpdateSecret(as(carol), connect.NewRequest(&consolev1.UpdateSecretRequest{
			Project: f.project, Name: "db", StringData: map[string]string{"password": "x"},
		}))
		wantCode(t, carol, err, connect.CodePermissionDenied, "requires project editor")
	})

	t.Run("get unmanaged", func(t *testing.T) {
		_, err := consoleClient().CoreV1().Secrets(f.projectNS).Create(ctx, plainSecret("plain-get"), metav1.CreateOptions{})
		must(t, err)
		// A project viewer may read every Secret of the Namespace in RBAC,
		// but the console shows only its own.
		_, err = c.secrets.GetSecret(as(carol), connect.NewRequest(&consolev1.GetSecretRequest{Project: f.project, Name: "plain-get"}))
		wantCode(t, carol, err, connect.CodeNotFound, `secret "plain-get" not found`)
		_, err = c.secrets.GetSecretRaw(as(carol), connect.NewRequest(&consolev1.GetSecretRawRequest{Project: f.project, Name: "plain-get"}))
		wantCode(t, carol, err, connect.CodeNotFound, `secret "plain-get" not found`)
	})

	t.Run("update unmanaged", func(t *testing.T) {
		_, err := consoleClient().CoreV1().Secrets(f.projectNS).Create(ctx, plainSecret("plain"), metav1.CreateOptions{})
		must(t, err)
		_, err = c.secrets.UpdateSecret(as(bob), connect.NewRequest(&consolev1.UpdateSecretRequest{
			Project: f.project, Name: "plain", StringData: map[string]string{"k": "v"},
		}))
		wantCode(t, bob, err, connect.CodeNotFound, `secret "plain" not found`)
	})

	t.Run("delete", func(t *testing.T) {
		for _, person := range []string{bob, dave} {
			_, err := c.secrets.DeleteSecret(as(person), connect.NewRequest(&consolev1.DeleteSecretRequest{Project: f.project, Name: "db"}))
			wantCode(t, person, err, connect.CodePermissionDenied, "requires project owner")
		}
		_, err := c.secrets.DeleteSecret(as(alice), connect.NewRequest(&consolev1.DeleteSecretRequest{Project: f.project, Name: "db"}))
		must(t, err)
		if _, err := admin.CoreV1().Secrets(f.projectNS).Get(ctx, "db", metav1.GetOptions{}); err == nil {
			t.Error("db is still there")
		}
	})

	t.Run("sharing", func(t *testing.T) {
		_, err := c.secrets.UpdateSharing(as(alice), connect.NewRequest(&consolev1.UpdateSharingRequest{
			Project: f.project, Name: "api", UserGrants: []*consolev1.ShareGrant{{Principal: carol, Role: consolev1.Role_ROLE_VIEWER}},
		}))
		wantCode(t, alice, err, connect.CodeFailedPrecondition, "RoleBinding")
	})
}

func TestProjectsAsPerson(t *testing.T) {
	f := newFixture(t)
	c := newConsole(t, authz.ModeKubernetes)
	ctx := context.Background()

	t.Run("get", func(t *testing.T) {
		for _, tt := range []struct {
			person string
			roles  []string
			want   rbac.Role
		}{
			{person: alice, want: rbac.RoleOwner},
			{person: bob, want: rbac.RoleEditor},
			{person: carol, want: rbac.RoleViewer},
			{person: frank, roles: []string{platform}, want: rbac.RoleViewer},
		} {
			resp, err := c.projects.GetProject(as(tt.person, tt.roles...), connect.NewRequest(&consolev1.GetProjectRequest{Name: f.project}))
			if err != nil {
				t.Errorf("%s: %v", tt.person, err)
				continue
			}
			if resp.Msg.Project.UserRole != tt.want || resp.Msg.Project.Organization != f.org {
				t.Errorf("%s: role %s, organization %q", tt.person, resp.Msg.Project.UserRole, resp.Msg.Project.Organization)
			}
		}
		_, err := c.projects.GetProject(as(gina), connect.NewRequest(&consolev1.GetProjectRequest{Name: f.project}))
		wantCode(t, gina, err, connect.CodePermissionDenied, "requires project viewer")

		raw, err := c.projects.GetProjectRaw(as(carol), connect.NewRequest(&consolev1.GetProjectRawRequest{Name: f.project}))
		must(t, err)
		if !strings.Contains(raw.Msg.Raw, `"kind":"Namespace"`) {
			t.Errorf("raw = %s", raw.Msg.Raw)
		}
	})

	t.Run("update", func(t *testing.T) {
		_, err := c.projects.UpdateProject(as(bob), connect.NewRequest(&consolev1.UpdateProjectRequest{Name: f.project, DisplayName: ptr.To("by bob")}))
		wantCode(t, bob, err, connect.CodePermissionDenied, "requires project owner")
		_, err = c.projects.UpdateProject(as(alice), connect.NewRequest(&consolev1.UpdateProjectRequest{Name: f.project, DisplayName: ptr.To("by alice")}))
		must(t, err)
		ns, err := admin.CoreV1().Namespaces().Get(ctx, f.projectNS, metav1.GetOptions{})
		must(t, err)
		if got := ns.Annotations[domain+"/display-name"]; got != "by alice" {
			t.Errorf("display name %q", got)
		}
	})

	t.Run("default sharing", func(t *testing.T) {
		req := &consolev1.UpdateProjectDefaultSharingRequest{
			Name:              f.project,
			DefaultUserGrants: []*consolev1.ShareGrant{{Principal: carol, Role: consolev1.Role_ROLE_EDITOR}},
		}
		_, err := c.projects.UpdateProjectDefaultSharing(as(bob), connect.NewRequest(req))
		wantCode(t, bob, err, connect.CodePermissionDenied, "requires project owner")
		resp, err := c.projects.UpdateProjectDefaultSharing(as(alice), connect.NewRequest(req))
		must(t, err)
		if resp.Msg.Project.UserRole != rbac.RoleOwner || len(resp.Msg.Project.DefaultUserGrants) != 1 {
			t.Errorf("project = %v", resp.Msg.Project)
		}
	})

	t.Run("sharing", func(t *testing.T) {
		_, err := c.projects.UpdateProjectSharing(as(alice), connect.NewRequest(&consolev1.UpdateProjectSharingRequest{Name: f.project}))
		wantCode(t, alice, err, connect.CodeFailedPrecondition, "RoleBinding")
	})

	t.Run("delete", func(t *testing.T) {
		for _, person := range []string{bob, carol} {
			_, err := c.projects.DeleteProject(as(person), connect.NewRequest(&consolev1.DeleteProjectRequest{Name: f.project}))
			wantCode(t, person, err, connect.CodePermissionDenied, "requires project owner")
		}
		_, err := c.projects.DeleteProject(as(alice), connect.NewRequest(&consolev1.DeleteProjectRequest{Name: f.project}))
		must(t, err)
		ns, err := admin.CoreV1().Namespaces().Get(ctx, f.projectNS, metav1.GetOptions{})
		must(t, err)
		if ns.DeletionTimestamp == nil {
			t.Error("the project Namespace is not being deleted")
		}
	})
}

func TestOrganizationsAsPerson(t *testing.T) {
	f := newFixture(t)
	c := newConsole(t, authz.ModeKubernetes)

	t.Run("get", func(t *testing.T) {
		resp, err := c.organizations.GetOrganization(as(carol), connect.NewRequest(&consolev1.GetOrganizationRequest{Name: f.org}))
		must(t, err)
		if resp.Msg.Organization.UserRole != rbac.RoleViewer {
			t.Errorf("role %s", resp.Msg.Organization.UserRole)
		}
		_, err = c.organizations.GetOrganization(as(gina), connect.NewRequest(&consolev1.GetOrganizationRequest{Name: f.org}))
		wantCode(t, gina, err, connect.CodePermissionDenied, "requires organization viewer")
		raw, err := c.organizations.GetOrganizationRaw(as(alice), connect.NewRequest(&consolev1.GetOrganizationRawRequest{Name: f.org}))
		must(t, err)
		if !strings.Contains(raw.Msg.Raw, `"kind":"Namespace"`) {
			t.Errorf("raw = %s", raw.Msg.Raw)
		}
	})

	t.Run("update", func(t *testing.T) {
		_, err := c.organizations.UpdateOrganization(as(carol), connect.NewRequest(&consolev1.UpdateOrganizationRequest{Name: f.org, Description: ptr.To("by carol")}))
		wantCode(t, carol, err, connect.CodePermissionDenied, "requires organization editor")
		_, err = c.organizations.UpdateOrganization(as(bob), connect.NewRequest(&consolev1.UpdateOrganizationRequest{Name: f.org, Description: ptr.To("by bob")}))
		must(t, err)
	})

	t.Run("delete", func(t *testing.T) {
		// Whether an organization has projects is told only to those who
		// may delete it.
		for _, person := range []string{bob, carol, gina} {
			_, err := c.organizations.DeleteOrganization(as(person), connect.NewRequest(&consolev1.DeleteOrganizationRequest{Name: f.org}))
			wantCode(t, person, err, connect.CodePermissionDenied, "requires organization owner")
		}
		_, err := c.organizations.DeleteOrganization(as(alice), connect.NewRequest(&consolev1.DeleteOrganizationRequest{Name: f.org}))
		wantCode(t, alice, err, connect.CodeFailedPrecondition, "linked project")

		empty := uniqueName("o")
		_, err = consoleClient().CoreV1().Namespaces().Create(context.Background(), organizationNamespace(empty, nil), metav1.CreateOptions{})
		must(t, err)
		bind(t, testResolver.OrgNamespace(empty), "ClusterRole", "holos-org-owner", userSubject(alice))
		bind(t, testResolver.OrgNamespace(empty), "ClusterRole", "holos-org-editor", userSubject(bob))
		must(t, waitAllowed(context.Background(), alice, authz.Namespace("delete", testResolver.OrgNamespace(empty))))
		_, err = c.organizations.DeleteOrganization(as(bob), connect.NewRequest(&consolev1.DeleteOrganizationRequest{Name: empty}))
		wantCode(t, bob, err, connect.CodePermissionDenied, "requires organization owner")
		_, err = c.organizations.DeleteOrganization(as(alice), connect.NewRequest(&consolev1.DeleteOrganizationRequest{Name: empty}))
		must(t, err)
	})

	t.Run("sharing", func(t *testing.T) {
		_, err := c.organizations.UpdateOrganizationSharing(as(alice), connect.NewRequest(&consolev1.UpdateOrganizationSharingRequest{Name: f.org}))
		wantCode(t, alice, err, connect.CodeFailedPrecondition, "RoleBinding")
	})
}
