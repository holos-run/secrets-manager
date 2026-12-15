package sharing

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	secretsv1alpha1 "github.com/holos-run/secrets-manager/api/secrets/v1alpha1"
	"github.com/holos-run/secrets-manager/console/bindings"
	"github.com/holos-run/secrets-manager/console/resolver"
	consolev1 "github.com/holos-run/secrets-manager/gen/holos/console/v1"
)

const ns = "holos-prj-api"

var (
	config = Config{
		Resolver:      &resolver.Resolver{NamespacePrefix: "holos-", OrganizationPrefix: "org-", ProjectPrefix: "prj-", MetadataDomain: "holos.run"},
		SubjectPrefix: "oidc:",
	}
	project = Target{Namespace: ns}
	db      = &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "db", UID: "uid-db"}}
	now     = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	managed = map[string]string{"app.kubernetes.io/managed-by": "holos.run"}
)

func user(email string) rbacv1.Subject {
	return rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "oidc:" + email}
}

func binding(name, role string, labels, annotations map[string]string, subjects ...rbacv1.Subject) rbacv1.RoleBinding {
	return rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: types.UID("uid-" + name), Labels: labels, Annotations: annotations},
		RoleRef:    clusterRole(role),
		Subjects:   subjects,
	}
}

func TestTargetRoleRef(t *testing.T) {
	for _, tt := range []struct {
		target Target
		role   string
		want   string
		ok     bool
	}{
		{project, "viewer", "holos-project-viewer", true},
		{project, "OWNER", "holos-project-owner", true},
		{Target{Namespace: "holos-org-acme", Organization: true}, "editor", "holos-org-editor", true},
		{Target{Namespace: ns, Secret: db}, "owner", bindings.SecretRoleName("db", "editor"), true},
		{Target{Namespace: ns, Secret: db}, "viewer", bindings.SecretRoleName("db", "viewer"), true},
		{project, "unspecified", "", false},
		{project, "admin", "", false},
	} {
		ref, ok := tt.target.RoleRef(tt.role)
		if ok != tt.ok || ref.Name != tt.want {
			t.Errorf("RoleRef(%q) = %q, %v, want %q, %v", tt.role, ref.Name, ok, tt.want, tt.ok)
		}
		if ok && tt.target.role(ref) == "" {
			t.Errorf("role(%q) is not a role of the target", ref.Name)
		}
	}
}

func TestGrants(t *testing.T) {
	exp := now.Add(time.Hour)
	expires := map[string]string{"holos.run/expires": exp.Format(time.RFC3339)}
	sg := func(name string, status secretsv1alpha1.ScheduledGrantStatus) secretsv1alpha1.ScheduledGrant {
		return secretsv1alpha1.ScheduledGrant{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Labels: managed},
			Spec: secretsv1alpha1.ScheduledGrantSpec{
				Subject: user(name + "@example.com"), RoleRef: clusterRole("holos-project-viewer"),
				NotBefore: metav1.NewTime(now.Add(time.Hour)),
			},
			Status: status,
		}
	}
	dbViewer := bindings.SecretRoleName("db", "viewer")
	objs := &Objects{
		RoleBindings: []rbacv1.RoleBinding{
			binding("a", "holos-project-owner", managed, expires, user("alice@example.com")),
			binding("b", "holos-project-editor", nil, nil, user("bob@example.com")),
			binding("c", "holos-project-viewer", managed, nil, user("carol@example.com"), user("dave@example.com")),
			binding("d", "holos-project-viewer", nil, map[string]string{"holos.run/source": "creator"},
				rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Name: "ci", Namespace: ns},
				rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "oidc:ops"}),
			binding("e", "edit", managed, nil, user("erin@example.com")),
			// Subjects that are no people: read-only, with their kind.
			binding("h", "holos-project-viewer", managed, nil,
				rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "system:authenticated"}),
			binding("i", "holos-project-editor", managed, nil,
				rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "ivan@example.com"}),
			binding("f", "holos-org-owner", managed, nil, user("frank@example.com")),
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "g", Labels: managed},
				RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: dbViewer},
				Subjects:   []rbacv1.Subject{user("gina@example.com")},
			},
		},
		ScheduledGrants: []secretsv1alpha1.ScheduledGrant{
			sg("waiting", secretsv1alpha1.ScheduledGrantStatus{}),
			sg("written", secretsv1alpha1.ScheduledGrantStatus{RoleBinding: &secretsv1alpha1.RoleBindingReference{Name: "x"}}),
			// One that ended without its RoleBinding is shown read-only
			// with why; one revoked or expired is not.
			sg("denied", endedStatus("Denied", "the requester no longer holds the role")),
			sg("invalid", endedStatus("Invalid", "")),
			sg("revoked", endedStatus("Revoked", "the RoleBinding was deleted")),
			sg("expired", endedStatus("Expired", "")),
		},
	}

	users, roles := Proto(config.Grants(objs, project))
	got := map[string]*consolev1.ShareGrant{}
	for _, g := range append(users, roles...) {
		got[g.Principal] = g
	}
	want := map[string]struct {
		role        consolev1.Role
		readOnly    bool
		nbf, exp    bool
		subjectKind string
	}{
		"alice@example.com":    {consolev1.Role_ROLE_OWNER, false, false, true, ""},
		"bob@example.com":      {consolev1.Role_ROLE_EDITOR, true, false, false, ""},
		"carol@example.com":    {consolev1.Role_ROLE_VIEWER, true, false, false, ""},
		"dave@example.com":     {consolev1.Role_ROLE_VIEWER, true, false, false, ""},
		"ops":                  {consolev1.Role_ROLE_VIEWER, true, false, false, ""},
		ns + "/ci":             {consolev1.Role_ROLE_VIEWER, true, false, false, "ServiceAccount"},
		"system:authenticated": {consolev1.Role_ROLE_VIEWER, true, false, false, "Group"},
		"ivan@example.com":     {consolev1.Role_ROLE_EDITOR, true, false, false, "User"},
		"waiting@example.com":  {consolev1.Role_ROLE_VIEWER, false, true, false, ""},
		"denied@example.com":   {consolev1.Role_ROLE_VIEWER, true, true, false, ""},
		"invalid@example.com":  {consolev1.Role_ROLE_VIEWER, true, true, false, ""},
	}
	if len(got) != len(want) || len(users)+len(roles) != len(want) {
		t.Fatalf("grants = %v, want those of %v", got, want)
	}
	for principal, w := range want {
		g := got[principal]
		if g == nil || g.Role != w.role || g.ReadOnly != w.readOnly || (g.Nbf != nil) != w.nbf || (g.Exp != nil) != w.exp ||
			g.SubjectKind != w.subjectKind {
			t.Errorf("grant of %s = %v, want %+v", principal, g, w)
		}
	}
	for principal, status := range map[string]string{
		"waiting@example.com": "",
		"denied@example.com":  "Denied: the requester no longer holds the role",
		"invalid@example.com": "Invalid",
	} {
		if g := got[principal]; g.GetStatus() != status {
			t.Errorf("status of %s = %q, want %q", principal, g.GetStatus(), status)
		}
	}
	if g := got["alice@example.com"]; g.GetExp() != exp.Unix() {
		t.Errorf("exp = %d, want %d", g.GetExp(), exp.Unix())
	}
	var roleNames []string
	for _, g := range roles {
		roleNames = append(roleNames, g.Principal)
	}
	if want := []string{"ops", "system:authenticated"}; !slices.Equal(roleNames, want) {
		t.Errorf("role grants = %v, want %v", roleNames, want)
	}

	secret := config.Grants(objs, Target{Namespace: ns, Secret: db})
	if len(secret) != 1 || secret[0].Principal != "gina@example.com" || secret[0].Role != "viewer" {
		t.Errorf("grants of db = %v, want gina as viewer", secret)
	}
	// A binding of an earlier Secret of the name is not the Secret's.
	objs.RoleBindings[8].OwnerReferences = []metav1.OwnerReference{bindings.SecretOwnerReference("db", "uid-earlier", false)}
	if secret := config.Grants(objs, Target{Namespace: ns, Secret: db}); len(secret) != 0 {
		t.Errorf("grants of db = %v, want none of an earlier Secret", secret)
	}
}

// endedStatus returns the status of a ScheduledGrant the controller ended
// for a reason.
func endedStatus(reason, message string) secretsv1alpha1.ScheduledGrantStatus {
	return secretsv1alpha1.ScheduledGrantStatus{Conditions: []metav1.Condition{
		{Type: "Granted", Status: metav1.ConditionFalse, Reason: reason, Message: message},
	}}
}

// writer returns a Writer of the target with fake clients holding objs.
func writer(t *testing.T, target Target, objs ...runtime.Object) (*Writer, *fake.Clientset, *dynamicfake.FakeDynamicClient) {
	t.Helper()
	cs := fake.NewClientset(objs...)
	scheme := runtime.NewScheme()
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme,
		map[schema.GroupVersionResource]string{ScheduledGrants: "ScheduledGrantList"})
	return &Writer{
		Config: config, CS: cs, Dynamic: dyn, Target: target, Need: "project owner", Now: now, Action: "test_grant",
		user: &authenticationv1.UserInfo{Username: "oidc:alice@example.com", Groups: []string{"oidc:ops", "system:authenticated"}},
	}, cs, dyn
}

func grantOf(principal string, role consolev1.Role) *consolev1.ShareGrant {
	return &consolev1.ShareGrant{Principal: principal, Role: role}
}

func states(results []*consolev1.GrantResult) map[string]consolev1.GrantState {
	out := map[string]consolev1.GrantState{}
	for _, r := range results {
		out[r.Grant.Principal] = r.State
	}
	return out
}

func TestSave(t *testing.T) {
	ctx := context.Background()
	alice, bob, carol := user("alice@example.com"), user("bob@example.com"), user("carol@example.com")
	name := func(role string, s rbacv1.Subject) string { return bindings.GrantBindingName(role, s) }
	exp1, exp2 := now.Add(time.Hour), now.Add(2*time.Hour)
	at := func(t time.Time) *int64 { return ptr.To(t.Unix()) }
	expires := func(t time.Time) map[string]string {
		return map[string]string{"holos.run/expires": t.Format(time.RFC3339)}
	}

	existing := []runtime.Object{
		// alice owns the project, by the controller's creator binding.
		ptr.To(binding("holos-project-owner-creator", "holos-project-owner", nil,
			map[string]string{"holos.run/source": "creator"}, alice)),
		// bob is an editor until exp1, by the console.
		ptr.To(binding(name("holos-project-editor", bob), "holos-project-editor", managed, expires(exp1), bob)),
		// carol is a viewer, by kubectl.
		ptr.To(binding("carol-viewer", "holos-project-viewer", nil, nil, carol)),
	}

	for _, tt := range []struct {
		name  string
		users []*consolev1.ShareGrant
		// want is the state of each principal's result.
		want map[string]consolev1.GrantState
		// bindings are the RoleBindings there after, by name, with their
		// expiry, "" for none.
		bindings  map[string]string
		scheduled int
	}{
		{
			name:  "nothing changes",
			users: []*consolev1.ShareGrant{grantOf("alice@example.com", consolev1.Role_ROLE_OWNER), {Principal: "bob@example.com", Role: consolev1.Role_ROLE_EDITOR, Exp: at(exp1)}, grantOf("carol@example.com", consolev1.Role_ROLE_VIEWER)},
			want:  map[string]consolev1.GrantState{"alice@example.com": consolev1.GrantState_GRANT_STATE_WRITTEN, "bob@example.com": consolev1.GrantState_GRANT_STATE_WRITTEN, "carol@example.com": consolev1.GrantState_GRANT_STATE_WRITTEN},
			bindings: map[string]string{
				"holos-project-owner-creator":     "",
				name("holos-project-editor", bob): exp1.Format(time.RFC3339),
				"carol-viewer":                    "",
			},
		},
		{
			name:     "removing every grant keeps the one the console does not manage",
			users:    nil,
			want:     map[string]consolev1.GrantState{"alice@example.com": consolev1.GrantState_GRANT_STATE_REMOVED, "bob@example.com": consolev1.GrantState_GRANT_STATE_REMOVED},
			bindings: map[string]string{"carol-viewer": ""},
		},
		{
			name: "a new grant and a new expiry",
			users: []*consolev1.ShareGrant{
				grantOf("alice@example.com", consolev1.Role_ROLE_OWNER),
				{Principal: "Bob@Example.com", Role: consolev1.Role_ROLE_EDITOR, Exp: at(exp2)},
				grantOf("dave@example.com", consolev1.Role_ROLE_VIEWER),
			},
			want: map[string]consolev1.GrantState{"alice@example.com": consolev1.GrantState_GRANT_STATE_WRITTEN, "Bob@Example.com": consolev1.GrantState_GRANT_STATE_WRITTEN, "dave@example.com": consolev1.GrantState_GRANT_STATE_WRITTEN},
			bindings: map[string]string{
				"holos-project-owner-creator":                          "",
				name("holos-project-editor", bob):                      exp2.Format(time.RFC3339),
				"carol-viewer":                                         "",
				name("holos-project-viewer", user("dave@example.com")): "",
			},
		},
		{
			name: "a role changed is a grant written and one removed",
			users: []*consolev1.ShareGrant{
				grantOf("alice@example.com", consolev1.Role_ROLE_OWNER),
				grantOf("bob@example.com", consolev1.Role_ROLE_VIEWER),
			},
			want: map[string]consolev1.GrantState{"alice@example.com": consolev1.GrantState_GRANT_STATE_WRITTEN, "bob@example.com": consolev1.GrantState_GRANT_STATE_REMOVED},
			bindings: map[string]string{
				"holos-project-owner-creator":     "",
				name("holos-project-viewer", bob): "",
				"carol-viewer":                    "",
			},
		},
		{
			name: "a grant that starts later is a ScheduledGrant",
			users: []*consolev1.ShareGrant{
				grantOf("alice@example.com", consolev1.Role_ROLE_OWNER),
				{Principal: "bob@example.com", Role: consolev1.Role_ROLE_EDITOR, Exp: at(exp1)},
				{Principal: "erin@example.com", Role: consolev1.Role_ROLE_VIEWER, Nbf: at(exp1), Exp: at(exp2)},
				// One that has started is a RoleBinding.
				{Principal: "gina@example.com", Role: consolev1.Role_ROLE_VIEWER, Nbf: at(now.Add(-time.Hour))},
			},
			want: map[string]consolev1.GrantState{
				"alice@example.com": consolev1.GrantState_GRANT_STATE_WRITTEN, "bob@example.com": consolev1.GrantState_GRANT_STATE_WRITTEN,
				"erin@example.com": consolev1.GrantState_GRANT_STATE_WRITTEN, "gina@example.com": consolev1.GrantState_GRANT_STATE_WRITTEN,
			},
			bindings: map[string]string{
				"holos-project-owner-creator":                          "",
				name("holos-project-editor", bob):                      exp1.Format(time.RFC3339),
				"carol-viewer":                                         "",
				name("holos-project-viewer", user("gina@example.com")): "",
			},
			scheduled: 1,
		},
		{
			name: "grants that cannot be written",
			users: []*consolev1.ShareGrant{
				grantOf("alice@example.com", consolev1.Role_ROLE_OWNER),
				{Principal: "bob@example.com", Role: consolev1.Role_ROLE_EDITOR, Exp: at(exp1)},
				{Principal: "old@example.com", Role: consolev1.Role_ROLE_VIEWER, Exp: at(now.Add(-time.Hour))},
				grantOf("", consolev1.Role_ROLE_VIEWER),
				grantOf("two words", consolev1.Role_ROLE_VIEWER),
				grantOf("nobody@example.com", consolev1.Role_ROLE_UNSPECIFIED),
				{Principal: "never@example.com", Role: consolev1.Role_ROLE_VIEWER, Nbf: at(exp2), Exp: at(exp1)},
			},
			want: map[string]consolev1.GrantState{
				"alice@example.com": consolev1.GrantState_GRANT_STATE_WRITTEN, "bob@example.com": consolev1.GrantState_GRANT_STATE_WRITTEN,
				"old@example.com": consolev1.GrantState_GRANT_STATE_SKIPPED, "": consolev1.GrantState_GRANT_STATE_FAILED,
				"two words": consolev1.GrantState_GRANT_STATE_FAILED, "nobody@example.com": consolev1.GrantState_GRANT_STATE_FAILED,
				"never@example.com": consolev1.GrantState_GRANT_STATE_FAILED,
			},
			bindings: map[string]string{
				"holos-project-owner-creator":     "",
				name("holos-project-editor", bob): exp1.Format(time.RFC3339),
				"carol-viewer":                    "",
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w, cs, dyn := writer(t, project, existing...)
			rbs, err := cs.RbacV1().RoleBindings(ns).List(ctx, metav1.ListOptions{})
			if err != nil {
				t.Fatal(err)
			}
			grants := config.Grants(&Objects{RoleBindings: rbs.Items}, project)
			users, roles := w.Save(ctx, tt.users, nil, grants)
			if len(roles) != 0 {
				t.Errorf("role results = %v, want none", roles)
			}
			if got := states(users); !maps.Equal(got, tt.want) {
				t.Errorf("results = %v, want %v", got, tt.want)
			}
			for i, r := range users[:len(tt.users)] {
				if r.Grant != tt.users[i] {
					t.Errorf("result %d is of %v, want the request's grant %v", i, r.Grant, tt.users[i])
				}
			}

			rbs, err = cs.RbacV1().RoleBindings(ns).List(ctx, metav1.ListOptions{})
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]string{}
			for _, rb := range rbs.Items {
				got[rb.Name] = rb.Annotations["holos.run/expires"]
				if _, ok := tt.bindings[rb.Name]; ok && rb.Name != "carol-viewer" && rb.Name != "holos-project-owner-creator" &&
					rb.Labels["app.kubernetes.io/managed-by"] != "holos.run" {
					t.Errorf("RoleBinding %s has no managed-by label", rb.Name)
				}
			}
			if !maps.Equal(got, tt.bindings) {
				t.Errorf("RoleBindings = %v, want %v", got, tt.bindings)
			}

			list, err := dyn.Resource(ScheduledGrants).Namespace(ns).List(ctx, metav1.ListOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if len(list.Items) != tt.scheduled {
				t.Fatalf("ScheduledGrants = %d, want %d", len(list.Items), tt.scheduled)
			}
			for _, item := range list.Items {
				checkScheduled(t, item, exp1, exp2)
			}
		})
	}
}

// TestSaveExpiry checks that a grant whose expiry changes is patched in
// place, at the UID and resource version read, and never deleted, so the
// grant, and the access of an owner who changes their own, is never gone.
func TestSaveExpiry(t *testing.T) {
	ctx := context.Background()
	alice := user("alice@example.com")
	name := bindings.GrantBindingName("holos-project-owner", alice)
	exp1, exp2 := now.Add(time.Hour), now.Add(2*time.Hour)
	for _, tt := range []struct {
		name string
		from map[string]string
		exp  *int64
		want string
	}{
		{"set", nil, ptr.To(exp1.Unix()), exp1.Format(time.RFC3339)},
		{"changed", map[string]string{"holos.run/expires": exp1.Format(time.RFC3339)}, ptr.To(exp2.Unix()), exp2.Format(time.RFC3339)},
		{"removed", map[string]string{"holos.run/expires": exp1.Format(time.RFC3339), "example.com/note": "kept"}, nil, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rb := binding(name, "holos-project-owner", managed, tt.from, alice)
			rb.ResourceVersion = "7"
			w, cs, _ := writer(t, project, &rb)
			cs.PrependReactor("delete", "rolebindings", func(action k8stesting.Action) (bool, runtime.Object, error) {
				t.Errorf("deleted %v, want the binding patched in place", action)
				return true, nil, nil
			})
			grants := config.Grants(&Objects{RoleBindings: []rbacv1.RoleBinding{rb}}, project)
			users, _ := w.Save(ctx, []*consolev1.ShareGrant{{Principal: "alice@example.com", Role: consolev1.Role_ROLE_OWNER, Exp: tt.exp}}, nil, grants)
			if len(users) != 1 || users[0].State != consolev1.GrantState_GRANT_STATE_WRITTEN {
				t.Fatalf("results = %v, want alice's grant written", users)
			}
			var patch []byte
			for _, a := range cs.Actions() {
				if p, ok := a.(k8stesting.PatchAction); ok {
					patch = p.GetPatch()
				}
			}
			var got struct {
				Metadata struct {
					UID             types.UID `json:"uid"`
					ResourceVersion string    `json:"resourceVersion"`
				} `json:"metadata"`
			}
			if err := json.Unmarshal(patch, &got); err != nil {
				t.Fatalf("patch %s: %v", patch, err)
			}
			if got.Metadata.UID != rb.UID || got.Metadata.ResourceVersion != "7" {
				t.Errorf("patch %s, want the UID and resource version read", patch)
			}
			after, err := cs.RbacV1().RoleBindings(ns).Get(ctx, name, metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if after.Annotations["holos.run/expires"] != tt.want || after.UID != rb.UID {
				t.Errorf("binding = %+v, want expires %q, patched in place", after.ObjectMeta, tt.want)
			}
			if tt.from["example.com/note"] != "" && after.Annotations["example.com/note"] != "kept" {
				t.Errorf("annotations = %v, want the others kept", after.Annotations)
			}
		})
	}
}

// TestSaveCase checks that a grant of the request matches a managed binding
// whose subject is not lowercased, which the console keeps, and patches.
func TestSaveCase(t *testing.T) {
	ctx := context.Background()
	exp := now.Add(time.Hour)
	mixed := rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "oidc:Dave@Example.com"}
	for _, tt := range []struct {
		name string
		exp  *int64
		want string
	}{
		{"kept", nil, ""},
		{"expiry changed", ptr.To(exp.Unix()), exp.Format(time.RFC3339)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rb := binding("dave-viewer", "holos-project-viewer", managed, nil, mixed)
			w, cs, _ := writer(t, project, &rb)
			grants := config.Grants(&Objects{RoleBindings: []rbacv1.RoleBinding{rb}}, project)
			users, _ := w.Save(ctx, []*consolev1.ShareGrant{{Principal: "Dave@Example.com", Role: consolev1.Role_ROLE_VIEWER, Exp: tt.exp}}, nil, grants)
			if got := states(users); !maps.Equal(got, map[string]consolev1.GrantState{"Dave@Example.com": consolev1.GrantState_GRANT_STATE_WRITTEN}) {
				t.Fatalf("results = %v, want dave's grant kept", users)
			}
			rbs, err := cs.RbacV1().RoleBindings(ns).List(ctx, metav1.ListOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if len(rbs.Items) != 1 || rbs.Items[0].Name != "dave-viewer" || rbs.Items[0].Annotations["holos.run/expires"] != tt.want {
				t.Errorf("RoleBindings = %v, want dave-viewer alone, expires %q", rbs.Items, tt.want)
			}
		})
	}
}

// TestSaveCancelWritten checks that cancelling a ScheduledGrant also removes
// the RoleBinding the controller wrote of it since the save read it, and no
// other binding of the name.
func TestSaveCancelWritten(t *testing.T) {
	ctx := context.Background()
	start := now.Add(time.Hour)
	subject := user("erin@example.com")
	name := bindings.ScheduledGrantName("holos-project-viewer", subject, start, nil)
	for _, tt := range []struct {
		name   string
		source string
		want   bool
	}{
		{"written of the grant", "uid-sg", false},
		{"of another source", "uid-other", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rb := binding(bindings.ScheduledGrantBindingName(name), "holos-project-viewer", nil,
				map[string]string{"holos.run/source": tt.source}, subject)
			w, cs, dyn := writer(t, project, &rb)
			sg := secretsv1alpha1.ScheduledGrant{
				ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: "uid-sg", Labels: managed},
				Spec:       secretsv1alpha1.ScheduledGrantSpec{Subject: subject, RoleRef: clusterRole("holos-project-viewer"), NotBefore: metav1.NewTime(start)},
			}
			sg.SetGroupVersionKind(secretsv1alpha1.SchemeGroupVersion.WithKind("ScheduledGrant"))
			obj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&sg)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := dyn.Resource(ScheduledGrants).Namespace(ns).Create(ctx, &unstructured.Unstructured{Object: obj}, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
			// The save read the ScheduledGrant before the controller wrote
			// its binding.
			grants := config.Grants(&Objects{ScheduledGrants: []secretsv1alpha1.ScheduledGrant{sg}}, project)
			users, _ := w.Save(ctx, nil, nil, grants)
			if got := states(users); got["erin@example.com"] != consolev1.GrantState_GRANT_STATE_REMOVED {
				t.Fatalf("results = %v, want erin's grant removed", users)
			}
			_, err = cs.RbacV1().RoleBindings(ns).Get(ctx, rb.Name, metav1.GetOptions{})
			if kept := err == nil; kept != tt.want {
				t.Errorf("binding kept = %v, want %v (err %v)", kept, tt.want, err)
			}
		})
	}
}

// TestSaveScheduledEnded checks that a grant whose ScheduledGrant is there
// and ended fails with why, and is not counted as written, also when the
// save read it.
func TestSaveScheduledEnded(t *testing.T) {
	ctx := context.Background()
	start := now.Add(time.Hour)
	subject := user("erin@example.com")
	request := []*consolev1.ShareGrant{{Principal: "erin@example.com", Role: consolev1.Role_ROLE_VIEWER, Nbf: ptr.To(start.Unix())}}
	for _, tt := range []struct {
		name   string
		status secretsv1alpha1.ScheduledGrantStatus
		want   consolev1.GrantState
		msg    string
	}{
		{"waiting", secretsv1alpha1.ScheduledGrantStatus{}, consolev1.GrantState_GRANT_STATE_WRITTEN, ""},
		{"denied", endedStatus("Denied", "no longer holds it"), consolev1.GrantState_GRANT_STATE_FAILED, "ended, Denied: no longer holds it"},
		{"revoked", endedStatus("Revoked", ""), consolev1.GrantState_GRANT_STATE_FAILED, "ended, Revoked"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w, _, dyn := writer(t, project)
			sg := secretsv1alpha1.ScheduledGrant{
				ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: bindings.ScheduledGrantName("holos-project-viewer", subject, start, nil), Labels: managed},
				Spec:       secretsv1alpha1.ScheduledGrantSpec{Subject: subject, RoleRef: clusterRole("holos-project-viewer"), NotBefore: metav1.NewTime(start)},
				Status:     tt.status,
			}
			sg.SetGroupVersionKind(secretsv1alpha1.SchemeGroupVersion.WithKind("ScheduledGrant"))
			obj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&sg)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := dyn.Resource(ScheduledGrants).Namespace(ns).Create(ctx, &unstructured.Unstructured{Object: obj}, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
			for _, existing := range [][]Grant{nil, config.Grants(&Objects{ScheduledGrants: []secretsv1alpha1.ScheduledGrant{sg}}, project)} {
				users, _ := w.Save(ctx, request, nil, existing)
				if len(users) != 1 || users[0].State != tt.want || !strings.Contains(users[0].Message, tt.msg) {
					t.Errorf("results = %v, want %v with %q", users, tt.want, tt.msg)
				}
			}
		})
	}
}

// TestWriteNotFound checks what a grant becomes when the API server answers
// NotFound: of a Secret, its per-secret Role is not made yet; of an
// organization or project, the role or the Namespace is missing.
func TestWriteNotFound(t *testing.T) {
	ctx := context.Background()
	for _, tt := range []struct {
		name   string
		target Target
		state  consolev1.GrantState
		msg    string
	}{
		{"Secret", Target{Namespace: ns, Secret: db}, consolev1.GrantState_GRANT_STATE_PENDING, MsgRoleWait},
		{"project", project, consolev1.GrantState_GRANT_STATE_FAILED, "not found"},
		{"organization", Target{Namespace: "holos-org-acme", Organization: true}, consolev1.GrantState_GRANT_STATE_FAILED, "not found"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w, cs, _ := writer(t, tt.target)
			cs.PrependReactor("create", "rolebindings", func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: rbacv1.GroupName, Resource: "clusterroles"}, "x")
			})
			users, _ := w.Save(ctx, []*consolev1.ShareGrant{grantOf("dave@example.com", consolev1.Role_ROLE_VIEWER)}, nil, nil)
			if len(users) != 1 || users[0].State != tt.state || !strings.Contains(users[0].Message, tt.msg) {
				t.Errorf("results = %v, want %v with %q", users, tt.state, tt.msg)
			}
			if tt.state == consolev1.GrantState_GRANT_STATE_FAILED && users[0].Message == MsgRoleWait {
				t.Errorf("message = %q, of a per-secret Role", users[0].Message)
			}
		})
	}
}

// TestOwnLast checks that a save removes the person's own grants last.
func TestOwnLast(t *testing.T) {
	w, _, _ := writer(t, project)
	group := func(name string) rbacv1.Subject {
		return rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "oidc:" + name}
	}
	for _, tt := range []struct {
		name     string
		subjects []rbacv1.Subject
		want     []string
	}{
		{"none of the person's", []rbacv1.Subject{user("bob@example.com"), group("dev")}, []string{"oidc:bob@example.com", "oidc:dev"}},
		{"the person's user", []rbacv1.Subject{user("alice@example.com"), user("bob@example.com"), user("carol@example.com")},
			[]string{"oidc:bob@example.com", "oidc:carol@example.com", "oidc:alice@example.com"}},
		{"one of the person's groups", []rbacv1.Subject{group("ops"), user("alice@example.com"), group("dev")},
			[]string{"oidc:dev", "oidc:ops", "oidc:alice@example.com"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var removals []*Grant
			for _, s := range tt.subjects {
				removals = append(removals, &Grant{subject: s})
			}
			var got []string
			for _, g := range w.ownLast(context.Background(), removals) {
				got = append(got, g.subject.Name)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("order = %v, want %v", got, tt.want)
			}
		})
	}
}

func checkScheduled(t *testing.T, item unstructured.Unstructured, nbf, exp time.Time) {
	t.Helper()
	var sg secretsv1alpha1.ScheduledGrant
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(item.Object, &sg); err != nil {
		t.Fatal(err)
	}
	subject := user("erin@example.com")
	if want := bindings.ScheduledGrantName("holos-project-viewer", subject, nbf, &exp); sg.Name != want {
		t.Errorf("name = %s, want %s", sg.Name, want)
	}
	if sg.Spec.Subject != subject || sg.Spec.RoleRef != clusterRole("holos-project-viewer") ||
		!sg.Spec.NotBefore.Equal(&metav1.Time{Time: nbf}) || sg.Spec.Expires == nil || !sg.Spec.Expires.Equal(&metav1.Time{Time: exp}) {
		t.Errorf("spec = %+v", sg.Spec)
	}
	if sg.Annotations["holos.run/creator"] != "oidc:alice@example.com" ||
		sg.Annotations["holos.run/creator-groups"] != `["oidc:ops","system:authenticated"]` ||
		sg.Labels["app.kubernetes.io/managed-by"] != "holos.run" {
		t.Errorf("metadata = %+v", sg.ObjectMeta)
	}
}

// TestSaveSecret checks the grants of a Secret: an owner grant is its
// editor's, and its objects are owned by the Secret.
func TestSaveSecret(t *testing.T) {
	ctx := context.Background()
	target := Target{Namespace: ns, Secret: db}
	w, cs, _ := writer(t, target)
	users, _ := w.Save(ctx, []*consolev1.ShareGrant{grantOf("dave@example.com", consolev1.Role_ROLE_OWNER)}, nil, nil)
	if len(users) != 1 || users[0].State != consolev1.GrantState_GRANT_STATE_WRITTEN || users[0].Message != MsgAsEditor {
		t.Fatalf("results = %v, want dave written as editor", users)
	}
	role := bindings.SecretRoleName("db", "editor")
	rb, err := cs.RbacV1().RoleBindings(ns).Get(ctx, bindings.SecretBindingName(role, user("dave@example.com")), metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if rb.RoleRef.Name != role || len(rb.OwnerReferences) != 1 || rb.OwnerReferences[0].UID != db.UID {
		t.Errorf("RoleBinding = %+v", rb)
	}
}

// result is the state and message of a GrantResult.
type result struct {
	State   consolev1.GrantState
	Message string
}

func TestCreate(t *testing.T) {
	ctx := context.Background()
	users := []*consolev1.ShareGrant{
		grantOf("Alice@example.com", consolev1.Role_ROLE_OWNER),
		grantOf("bob@example.com", consolev1.Role_ROLE_EDITOR),
		grantOf("", consolev1.Role_ROLE_VIEWER),
	}
	bob := bindings.GrantBindingName("holos-project-editor", user("bob@example.com"))
	for _, tt := range []struct {
		name  string
		owner bool
		// want is the state and message of each principal's result.
		want    map[string]result
		written bool
	}{
		{
			name: "pending",
			want: map[string]result{
				"Alice@example.com": {State: consolev1.GrantState_GRANT_STATE_SKIPPED, Message: MsgCreator},
				"bob@example.com":   {State: consolev1.GrantState_GRANT_STATE_PENDING, Message: MsgOwnerPending},
				"":                  {State: consolev1.GrantState_GRANT_STATE_FAILED},
			},
		},
		{
			name:  "owner",
			owner: true,
			want: map[string]result{
				"Alice@example.com": {State: consolev1.GrantState_GRANT_STATE_SKIPPED, Message: MsgCreator},
				"bob@example.com":   {State: consolev1.GrantState_GRANT_STATE_WRITTEN},
				"":                  {State: consolev1.GrantState_GRANT_STATE_FAILED},
			},
			written: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w, cs, _ := writer(t, project)
			got, roles := w.Create(ctx, "alice@example.com", users, nil, tt.owner)
			if len(roles) != 0 {
				t.Errorf("role results = %v, want none", roles)
			}
			if len(got) != len(users) {
				t.Fatalf("results = %v, want one for each grant", got)
			}
			for _, r := range got {
				want := tt.want[r.Grant.Principal]
				if r.State != want.State {
					t.Errorf("%q: state = %v, want %v", r.Grant.Principal, r.State, want.State)
				}
				if want.Message != "" && r.Message != want.Message {
					t.Errorf("%q: message = %q, want %q", r.Grant.Principal, r.Message, want.Message)
				}
			}
			_, err := cs.RbacV1().RoleBindings(ns).Get(ctx, bob, metav1.GetOptions{})
			if written := err == nil; written != tt.written {
				t.Errorf("bob's binding written = %v, want %v (err %v)", written, tt.written, err)
			}
		})
	}
}

func TestHidden(t *testing.T) {
	gr := schema.GroupResource{Group: rbacv1.GroupName, Resource: "rolebindings"}
	backend := apierrors.NewGenericServerResponse(403, "get", gr, "", "refused", 0, true)
	for _, tt := range []struct {
		name string
		err  error
		want bool
	}{
		{"none", nil, false},
		{"forbidden", apierrors.NewForbidden(gr, "", errors.New("no")), true},
		{"the backend refused", backend, false},
		{"not found", apierrors.NewNotFound(gr, "x"), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := Hidden(tt.err); got != tt.want {
				t.Errorf("Hidden(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}
