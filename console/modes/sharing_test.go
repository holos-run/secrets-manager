package modes_test

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"

	"github.com/holos-run/secrets-manager/console/authz"
	"github.com/holos-run/secrets-manager/console/bindings"
	"github.com/holos-run/secrets-manager/console/rbac"
	"github.com/holos-run/secrets-manager/console/sharing"
	consolev1 "github.com/holos-run/secrets-manager/gen/holos/console/v1"
)

// More people of the sharing tests.
const (
	// henry, ivy and jill hold nothing, until someone shares with them.
	henry = "henry@example.com"
	ivy   = "ivy@example.com"
	jill  = "jill@example.com"
	// kim is a project editor who may also write RoleBindings, by a Role an
	// administrator made with kubectl: she shares what she holds.
	kim = "kim@example.com"
	// nina owns the project and nothing of its organization.
	nina = "nina@example.com"
)

func share(principal string, role consolev1.Role) *consolev1.ShareGrant {
	return &consolev1.ShareGrant{Principal: principal, Role: role}
}

// byPrincipal returns the grants by principal.
func byPrincipal(grants []*consolev1.ShareGrant) map[string]*consolev1.ShareGrant {
	out := map[string]*consolev1.ShareGrant{}
	for _, g := range grants {
		out[g.Principal] = g
	}
	return out
}

// managedBinding returns the RoleBinding of a name, and fails the test if
// it is not there or does not carry the console's managed-by label.
func managedBinding(t *testing.T, namespace, name string) *rbacv1.RoleBinding {
	t.Helper()
	rb, err := admin.RbacV1().RoleBindings(namespace).Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("RoleBinding %s: %v", name, err)
	}
	if rb.Labels["app.kubernetes.io/managed-by"] != domain {
		t.Errorf("RoleBinding %s labels = %v, want the managed-by label", name, rb.Labels)
	}
	return rb
}

// TestShareProject shares a project in the kubernetes mode, as its owner
// and as others.
func TestShareProject(t *testing.T) {
	f := newFixture(t)
	c := newConsole(t, authz.ModeKubernetes)
	ctx := context.Background()
	start, end := time.Now().Add(24*time.Hour).Truncate(time.Second), time.Now().Add(48*time.Hour).Truncate(time.Second)
	later := &consolev1.ShareGrant{Principal: ivy, Role: consolev1.Role_ROLE_VIEWER, Nbf: ptrTo(start.Unix()), Exp: ptrTo(end.Unix())}
	get := func(person string) *consolev1.Project {
		t.Helper()
		resp, err := c.projects.GetProject(as(person), connect.NewRequest(&consolev1.GetProjectRequest{Name: f.project}))
		must(t, err)
		return resp.Msg.Project
	}
	save := func(person string, users ...*consolev1.ShareGrant) (*consolev1.UpdateProjectSharingResponse, error) {
		resp, err := c.projects.UpdateProjectSharing(as(person), connect.NewRequest(&consolev1.UpdateProjectSharingRequest{
			Name: f.project, UserGrants: users,
		}))
		if err != nil {
			return nil, err
		}
		return resp.Msg, nil
	}

	t.Run("owner reads every grant", func(t *testing.T) {
		// An administrator bound a ServiceAccount, which is no person.
		bind(t, f.projectNS, "ClusterRole", "holos-project-viewer",
			rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: f.projectNS, Name: "ci"})
		p := get(alice)
		if p.GrantsHidden || p.UserRole != rbac.RoleOwner {
			t.Fatalf("project = %v, want its grants shown to its owner", p)
		}
		users := byPrincipal(p.UserGrants)
		// The fixture's bindings were made by an administrator: read-only.
		for principal, role := range map[string]consolev1.Role{
			alice: consolev1.Role_ROLE_OWNER, bob: consolev1.Role_ROLE_EDITOR, carol: consolev1.Role_ROLE_VIEWER,
		} {
			if g := users[principal]; g == nil || g.Role != role || !g.ReadOnly {
				t.Errorf("grant of %s = %v, want %s read-only", principal, g, role)
			}
		}
		// erin holds the cluster's edit role, which is no holos role.
		if g := users[erin]; g != nil {
			t.Errorf("grant of erin = %v, want none", g)
		}
		if g := users[f.projectNS+"/ci"]; g == nil || g.SubjectKind != rbacv1.ServiceAccountKind || !g.ReadOnly {
			t.Errorf("grant of the ServiceAccount = %v, want it read-only, with its kind", g)
		}
		if roles := byPrincipal(p.RoleGrants); roles["platform"].GetRole() != consolev1.Role_ROLE_VIEWER {
			t.Errorf("role grants = %v, want platform, without the subject prefix", p.RoleGrants)
		}
	})

	t.Run("others see their own role", func(t *testing.T) {
		for person, role := range map[string]rbac.Role{bob: rbac.RoleEditor, carol: rbac.RoleViewer} {
			p := get(person)
			if !p.GrantsHidden || len(p.UserGrants)+len(p.RoleGrants) != 0 || p.UserRole != role {
				t.Errorf("%s: project = %v, want only their role, %s", person, p, role)
			}
		}
	})

	t.Run("owner shares", func(t *testing.T) {
		resp, err := save(alice,
			share(henry, consolev1.Role_ROLE_EDITOR),
			&consolev1.ShareGrant{Principal: jill, Role: consolev1.Role_ROLE_VIEWER, Exp: ptrTo(end.Unix())},
			later,
		)
		must(t, err)
		want := map[string]consolev1.GrantState{
			henry: consolev1.GrantState_GRANT_STATE_WRITTEN,
			jill:  consolev1.GrantState_GRANT_STATE_WRITTEN,
			ivy:   consolev1.GrantState_GRANT_STATE_WRITTEN,
		}
		if got := grantState(resp.UserGrantResults); !equalStates(got, want) {
			t.Errorf("results = %v, want %v", got, want)
		}
		managedBinding(t, f.projectNS, bindings.GrantBindingName("holos-project-editor", userSubject(henry)))
		rb := managedBinding(t, f.projectNS, bindings.GrantBindingName("holos-project-viewer", userSubject(jill)))
		if got := rb.Annotations[domain+"/expires"]; got != end.UTC().Format(time.RFC3339) {
			t.Errorf("jill's expiry = %q, want %s", got, end.UTC().Format(time.RFC3339))
		}
		sg, err := scheduledGrants(t, f.projectNS).Get(ctx, bindings.ScheduledGrantName("holos-project-viewer", userSubject(ivy), start, &end), metav1.GetOptions{})
		must(t, err)
		if sg.GetAnnotations()[domain+"/creator"] != "oidc:"+alice {
			t.Errorf("ScheduledGrant annotations = %v, want alice its creator", sg.GetAnnotations())
		}

		// The unmanaged grants survive a save that does not name them.
		users := byPrincipal(get(alice).UserGrants)
		for _, principal := range []string{alice, bob, carol} {
			if g := users[principal]; g == nil || !g.ReadOnly {
				t.Errorf("grant of %s = %v, want it kept, read-only", principal, g)
			}
		}
		if g := users[henry]; g == nil || g.ReadOnly || g.Role != consolev1.Role_ROLE_EDITOR {
			t.Errorf("grant of henry = %v, want editor, managed", g)
		}
		if g := users[ivy]; g == nil || g.GetNbf() != start.Unix() || g.GetExp() != end.Unix() {
			t.Errorf("grant of ivy = %v, want it scheduled", g)
		}
		must(t, waitAllowed(ctx, henry, authz.Secret("update", f.projectNS, "db")))
	})

	t.Run("owner changes and removes grants", func(t *testing.T) {
		resp, err := save(alice,
			// henry's expiry changes, jill's grant is gone, ivy's is kept.
			&consolev1.ShareGrant{Principal: henry, Role: consolev1.Role_ROLE_EDITOR, Exp: ptrTo(end.Unix())},
			later,
		)
		must(t, err)
		want := map[string]consolev1.GrantState{
			henry: consolev1.GrantState_GRANT_STATE_WRITTEN,
			ivy:   consolev1.GrantState_GRANT_STATE_WRITTEN,
			jill:  consolev1.GrantState_GRANT_STATE_REMOVED,
		}
		if got := grantState(resp.UserGrantResults); !equalStates(got, want) {
			t.Errorf("results = %v, want %v", got, want)
		}
		rb := managedBinding(t, f.projectNS, bindings.GrantBindingName("holos-project-editor", userSubject(henry)))
		if got := rb.Annotations[domain+"/expires"]; got != end.UTC().Format(time.RFC3339) {
			t.Errorf("henry's expiry = %q, want %s", got, end.UTC().Format(time.RFC3339))
		}
		users := byPrincipal(resp.Project.UserGrants)
		if users[jill] != nil || users[henry] == nil || users[bob] == nil {
			t.Errorf("grants after the save = %v", resp.Project.UserGrants)
		}

		// Cancelling ivy's ScheduledGrant deletes it.
		resp, err = save(alice, &consolev1.ShareGrant{Principal: henry, Role: consolev1.Role_ROLE_EDITOR, Exp: ptrTo(end.Unix())})
		must(t, err)
		if got := grantState(resp.UserGrantResults); got[ivy] != consolev1.GrantState_GRANT_STATE_REMOVED {
			t.Errorf("results = %v, want ivy's grant removed", got)
		}
		list, err := scheduledGrants(t, f.projectNS).List(ctx, metav1.ListOptions{})
		must(t, err)
		if len(list.Items) != 0 {
			t.Errorf("ScheduledGrants = %d, want ivy's deleted", len(list.Items))
		}
	})

	t.Run("editors and viewers may not share", func(t *testing.T) {
		for _, tc := range []struct{ person, want string }{
			{bob, "requires project owner"},
			{carol, "requires project owner"},
			// erin holds only the cluster's edit role, and gina nothing:
			// neither may read the project.
			{erin, "requires project viewer"},
			{gina, "requires project viewer"},
		} {
			_, err := save(tc.person, share(gina, consolev1.Role_ROLE_VIEWER))
			wantCode(t, tc.person, err, connect.CodePermissionDenied, tc.want)
		}
	})

	t.Run("a person shares only what they hold", func(t *testing.T) {
		// kim edits the project and may write its RoleBindings: the API
		// server lets her bind the roles she holds, and no other.
		_, err := admin.RbacV1().Roles(f.projectNS).Create(ctx, &rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{Name: "test-sharer"},
			Rules: []rbacv1.PolicyRule{
				{APIGroups: []string{rbacv1.GroupName}, Resources: []string{"rolebindings"}, Verbs: []string{"get", "list", "create", "delete"}},
				{APIGroups: []string{"secrets.holos.run"}, Resources: []string{"scheduledgrants"}, Verbs: []string{"list"}},
			},
		}, metav1.CreateOptions{})
		must(t, err)
		bind(t, f.projectNS, "Role", "test-sharer", userSubject(kim))
		bind(t, f.projectNS, "ClusterRole", "holos-project-editor", userSubject(kim))
		must(t, waitAllowed(ctx, kim, authz.RoleBindings("create", f.projectNS)))

		existing := get(alice)
		users := append(existing.UserGrants, share(jill, consolev1.Role_ROLE_EDITOR), share(gina, consolev1.Role_ROLE_OWNER))
		resp, err := save(kim, users...)
		must(t, err)
		got := grantState(resp.UserGrantResults)
		if got[jill] != consolev1.GrantState_GRANT_STATE_WRITTEN || got[gina] != consolev1.GrantState_GRANT_STATE_FAILED {
			t.Errorf("results = %v, want jill written and gina failed", got)
		}
		for _, r := range resp.UserGrantResults {
			if r.Grant.Principal == gina && r.Message != "permission denied: requires project owner" {
				t.Errorf("gina's result = %q", r.Message)
			}
		}
	})
}

// TestShareOwnGrant changes and removes an owner's own grant as that owner.
func TestShareOwnGrant(t *testing.T) {
	f := newFixture(t)
	c := newConsole(t, authz.ModeKubernetes)
	ctx := context.Background()
	end := time.Now().Add(48 * time.Hour).Truncate(time.Second)
	save := func(person string, users ...*consolev1.ShareGrant) *consolev1.UpdateProjectSharingResponse {
		t.Helper()
		resp, err := c.projects.UpdateProjectSharing(as(person), connect.NewRequest(&consolev1.UpdateProjectSharingRequest{
			Name: f.project, UserGrants: users,
		}))
		must(t, err)
		return resp.Msg
	}
	owner := bindings.GrantBindingName("holos-project-owner", userSubject(henry))

	// alice makes henry an owner, and jill a viewer.
	save(alice, share(henry, consolev1.Role_ROLE_OWNER), share(jill, consolev1.Role_ROLE_VIEWER))
	must(t, waitAllowed(ctx, henry, authz.RoleBindings("create", f.projectNS)))
	uid := managedBinding(t, f.projectNS, owner).UID

	for _, tt := range []struct {
		name string
		exp  *int64
		want string
	}{
		{"henry sets an expiry on his own grant", ptrTo(end.Unix()), end.UTC().Format(time.RFC3339)},
		{"henry removes it", nil, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resp := save(henry,
				&consolev1.ShareGrant{Principal: henry, Role: consolev1.Role_ROLE_OWNER, Exp: tt.exp},
				share(jill, consolev1.Role_ROLE_VIEWER))
			want := map[string]consolev1.GrantState{henry: consolev1.GrantState_GRANT_STATE_WRITTEN, jill: consolev1.GrantState_GRANT_STATE_WRITTEN}
			if got := grantState(resp.UserGrantResults); !equalStates(got, want) {
				t.Errorf("results = %v, want %v", resp.UserGrantResults, want)
			}
			rb := managedBinding(t, f.projectNS, owner)
			if rb.UID != uid || rb.Annotations[domain+"/expires"] != tt.want {
				t.Errorf("henry's binding = %v, want the same binding with expires %q", rb.ObjectMeta, tt.want)
			}
			// He is still an owner: he reads the grants.
			if p := resp.Project; p.GrantsHidden || p.UserRole != rbac.RoleOwner {
				t.Errorf("project = %v, want henry still its owner", p)
			}
		})
	}

	t.Run("henry removes himself and jill", func(t *testing.T) {
		resp := save(henry)
		want := map[string]consolev1.GrantState{henry: consolev1.GrantState_GRANT_STATE_REMOVED, jill: consolev1.GrantState_GRANT_STATE_REMOVED}
		if got := grantState(resp.UserGrantResults); !equalStates(got, want) {
			t.Errorf("results = %v, want %v", resp.UserGrantResults, want)
		}
		for _, principal := range []string{henry, jill} {
			for _, role := range []string{"holos-project-owner", "holos-project-viewer"} {
				name := bindings.GrantBindingName(role, userSubject(principal))
				if _, err := admin.RbacV1().RoleBindings(f.projectNS).Get(ctx, name, metav1.GetOptions{}); err == nil {
					t.Errorf("RoleBinding %s is still there", name)
				}
			}
		}
		if p := resp.Project; !p.GrantsHidden || p.UserRole != rbac.RoleUnspecified {
			t.Errorf("project = %v, want henry no longer a member", p)
		}
	})
}

// TestShareOrganization shares an organization as its owner and as others.
func TestShareOrganization(t *testing.T) {
	f := newFixture(t)
	c := newConsole(t, authz.ModeKubernetes)
	bind(t, f.projectNS, "ClusterRole", "holos-project-owner", userSubject(nina))
	must(t, waitAllowed(context.Background(), nina, authz.RoleBindings("create", f.projectNS)))
	save := func(person string, users ...*consolev1.ShareGrant) (*consolev1.UpdateOrganizationSharingResponse, error) {
		resp, err := c.organizations.UpdateOrganizationSharing(as(person), connect.NewRequest(&consolev1.UpdateOrganizationSharingRequest{
			Name: f.org, UserGrants: users,
		}))
		if err != nil {
			return nil, err
		}
		return resp.Msg, nil
	}

	resp, err := save(alice, share(henry, consolev1.Role_ROLE_OWNER))
	must(t, err)
	if got := grantState(resp.UserGrantResults); got[henry] != consolev1.GrantState_GRANT_STATE_WRITTEN {
		t.Errorf("results = %v, want henry written", got)
	}
	managedBinding(t, f.orgNS, bindings.GrantBindingName("holos-org-owner", userSubject(henry)))
	if g := byPrincipal(resp.Organization.UserGrants)[henry]; g.GetRole() != consolev1.Role_ROLE_OWNER || g.ReadOnly {
		t.Errorf("henry's grant = %v", g)
	}

	// An organization editor may not share it, and a project owner who
	// holds nothing of the organization may not even read it.
	for _, tc := range []struct{ person, want string }{
		{bob, "requires organization owner"},
		{nina, "requires organization viewer"},
	} {
		_, err := save(tc.person, share(gina, consolev1.Role_ROLE_OWNER))
		wantCode(t, tc.person, err, connect.CodePermissionDenied, tc.want)
	}
	get, err := c.organizations.GetOrganization(as(bob), connect.NewRequest(&consolev1.GetOrganizationRequest{Name: f.org}))
	must(t, err)
	if o := get.Msg.Organization; !o.GrantsHidden || len(o.UserGrants) != 0 || o.UserRole != rbac.RoleEditor {
		t.Errorf("bob's organization = %v, want only his role", o)
	}
}

// TestShareSecret shares a Secret as the project's owner and as others.
func TestShareSecret(t *testing.T) {
	f := newFixture(t)
	c := newConsole(t, authz.ModeKubernetes)
	ctx := context.Background()
	// The per-secret Roles of api, as the controller writes them.
	for tier, verbs := range map[string][]string{bindings.SecretViewer: {"get"}, bindings.SecretEditor: {"get", "update", "patch"}} {
		_, err := admin.RbacV1().Roles(f.projectNS).Create(ctx, &rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{Name: bindings.SecretRoleName("api", tier)},
			Rules:      []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, ResourceNames: []string{"api"}, Verbs: verbs}},
		}, metav1.CreateOptions{})
		must(t, err)
	}
	save := func(person string, users ...*consolev1.ShareGrant) (*consolev1.UpdateSharingResponse, error) {
		resp, err := c.secrets.UpdateSharing(as(person), connect.NewRequest(&consolev1.UpdateSharingRequest{
			Project: f.project, Name: "api", UserGrants: users,
		}))
		if err != nil {
			return nil, err
		}
		return resp.Msg, nil
	}

	resp, err := save(alice, share(henry, consolev1.Role_ROLE_VIEWER), share(ivy, consolev1.Role_ROLE_OWNER))
	must(t, err)
	want := map[string]consolev1.GrantState{henry: consolev1.GrantState_GRANT_STATE_WRITTEN, ivy: consolev1.GrantState_GRANT_STATE_WRITTEN}
	if got := grantState(resp.UserGrantResults); !equalStates(got, want) {
		t.Errorf("results = %v, want %v", got, want)
	}
	if msg := resp.UserGrantResults[1].Message; msg != sharing.MsgAsEditor {
		t.Errorf("ivy's message = %q, want %q", msg, sharing.MsgAsEditor)
	}
	editor := bindings.SecretRoleName("api", bindings.SecretEditor)
	rb := managedBinding(t, f.projectNS, bindings.SecretBindingName(editor, userSubject(ivy)))
	if len(rb.OwnerReferences) != 1 || rb.OwnerReferences[0].Name != "api" {
		t.Errorf("ivy's binding owners = %v, want the Secret", rb.OwnerReferences)
	}
	must(t, waitAllowed(ctx, ivy, authz.Secret("update", f.projectNS, "api")))

	list := func(person string) map[string]*consolev1.SecretMetadata {
		t.Helper()
		resp, err := c.secrets.ListSecrets(as(person), connect.NewRequest(&consolev1.ListSecretsRequest{Project: f.project}))
		must(t, err)
		out := map[string]*consolev1.SecretMetadata{}
		for _, s := range resp.Msg.Secrets {
			out[s.Name] = s
		}
		return out
	}
	api := list(alice)["api"]
	if api.GrantsHidden || api.UserRole != rbac.RoleOwner {
		t.Fatalf("alice's api = %v, want its grants", api)
	}
	users := byPrincipal(api.UserGrants)
	if users[henry].GetRole() != consolev1.Role_ROLE_VIEWER || users[ivy].GetRole() != consolev1.Role_ROLE_EDITOR {
		t.Errorf("api's grants = %v, want henry viewer and ivy editor", api.UserGrants)
	}
	if db := list(alice)["db"]; len(db.UserGrants) != 0 {
		t.Errorf("db's grants = %v, want none of api's", db.UserGrants)
	}
	if api := list(bob)["api"]; !api.GrantsHidden || len(api.UserGrants) != 0 || api.UserRole != rbac.RoleEditor {
		t.Errorf("bob's api = %v, want only his role", api)
	}

	// A project editor, and an editor of the Secret, may not share it.
	for _, person := range []string{bob, ivy} {
		_, err := save(person, share(gina, consolev1.Role_ROLE_VIEWER))
		wantCode(t, person, err, connect.CodePermissionDenied, "requires project owner")
	}

	// kim edits the project and may write its RoleBindings: she shares the
	// Secret, and is told her role, editor.
	_, err = admin.RbacV1().Roles(f.projectNS).Create(ctx, &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Name: "test-sharer"},
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{rbacv1.GroupName}, Resources: []string{"rolebindings"}, Verbs: []string{"get", "list", "create", "delete"}},
			{APIGroups: []string{"secrets.holos.run"}, Resources: []string{"scheduledgrants"}, Verbs: []string{"list"}},
		},
	}, metav1.CreateOptions{})
	must(t, err)
	bind(t, f.projectNS, "Role", "test-sharer", userSubject(kim))
	bind(t, f.projectNS, "ClusterRole", "holos-project-editor", userSubject(kim))
	must(t, waitAllowed(ctx, kim, authz.RoleBindings("create", f.projectNS)))
	resp, err = save(kim, share(henry, consolev1.Role_ROLE_VIEWER), share(ivy, consolev1.Role_ROLE_OWNER), share(jill, consolev1.Role_ROLE_VIEWER))
	must(t, err)
	if got := grantState(resp.UserGrantResults); got[jill] != consolev1.GrantState_GRANT_STATE_WRITTEN {
		t.Errorf("results = %v, want jill written", got)
	}
	if role := resp.Metadata.UserRole; role != rbac.RoleEditor {
		t.Errorf("kim's role = %v, want editor", role)
	}

	// Removed, the grant is gone.
	resp, err = save(alice, share(henry, consolev1.Role_ROLE_VIEWER))
	must(t, err)
	if got := grantState(resp.UserGrantResults); got[ivy] != consolev1.GrantState_GRANT_STATE_REMOVED {
		t.Errorf("results = %v, want ivy's grant removed", got)
	}
	if role := resp.Metadata.UserRole; role != rbac.RoleOwner {
		t.Errorf("alice's role = %v, want owner", role)
	}
}

// scheduledGrants returns an administrator's client of the ScheduledGrants
// of a Namespace.
func scheduledGrants(t *testing.T, namespace string) dynamic.ResourceInterface {
	t.Helper()
	dyn, err := dynamic.NewForConfig(adminConfig)
	must(t, err)
	return dyn.Resource(sharing.ScheduledGrants).Namespace(namespace)
}

func ptrTo[T any](v T) *T { return &v }
