package migrate

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	secretsv1alpha1 "github.com/holos-run/secrets-manager/api/secrets/v1alpha1"
	"github.com/holos-run/secrets-manager/console/bindings"
	"github.com/holos-run/secrets-manager/console/resolver"
	"github.com/holos-run/secrets-manager/console/secrets"
	"github.com/holos-run/secrets-manager/controller"
)

const domain = "holos.run"

var testConfig = controller.Config{
	Resolver:       &resolver.Resolver{NamespacePrefix: "holos-", OrganizationPrefix: "org-", ProjectPrefix: "prj-", MetadataDomain: domain},
	SubjectPrefix:  controller.DefaultSubjectPrefix,
	ControllerUser: controller.DefaultControllerUser,
	Param:          controller.DefaultParam,
}

// unix returns a pointer to the Unix time of t.
func unix(t time.Time) *int64 {
	u := t.Unix()
	return &u
}

// grantsJSON returns the annotation value of grants.
func grantsJSON(t *testing.T, grants ...secrets.AnnotationGrant) string {
	t.Helper()
	b, err := json.Marshal(grants)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func namespace(name, resourceType string, annotations map[string]string) *corev1.Namespace {
	return &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: name,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": domain,
				domain + "/resource-type":      resourceType,
			},
			Annotations: annotations,
		},
	}
}

func secretMeta(namespace, name string, annotations map[string]string) metav1.PartialObjectMetadata {
	m := controller.SecretMetadata()
	m.Namespace = namespace
	m.Name = name
	m.UID = types.UID("uid-" + name)
	m.Labels = map[string]string{"app.kubernetes.io/managed-by": domain}
	m.Annotations = annotations
	return *m
}

// binding is what a test checks of a RoleBinding.
type binding struct {
	role, kind, subject, expires string
}

func (b binding) String() string {
	return fmt.Sprintf("%s %s %s expires=%q", b.role, b.kind, b.subject, b.expires)
}

func bindingsOf(objs *Objects) []binding {
	var out []binding
	for _, rb := range objs.RoleBindings {
		out = append(out, binding{rb.RoleRef.Name, rb.Subjects[0].Kind, rb.Subjects[0].Name, rb.Annotations[domain+"/expires"]})
	}
	slices.SortFunc(out, func(a, b binding) int { return strings.Compare(a.String(), b.String()) })
	return out
}

func TestConvert(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	later := now.Add(24 * time.Hour)
	earlier := now.Add(-time.Hour)
	expiresLater := later.Format(time.RFC3339)
	c := &Converter{Config: testConfig}
	dbViewer := bindings.SecretRoleName("db", bindings.SecretViewer)
	dbEditor := bindings.SecretRoleName("db", bindings.SecretEditor)

	for name, tc := range map[string]struct {
		resourceType string
		users, roles []secrets.AnnotationGrant
		// secretUsers are the share-users of Secret db, in a project.
		secretUsers []secrets.AnnotationGrant
		want        []binding
		wantGrants  int
		findings    []string
	}{
		"organization tiers": {
			resourceType: "organization",
			users: []secrets.AnnotationGrant{
				{Principal: "alice@example.com", Role: "owner"},
				{Principal: "bob@example.com", Role: "editor"},
				{Principal: "carol@example.com", Role: "viewer"},
			},
			roles: []secrets.AnnotationGrant{{Principal: "platform", Role: "owner"}},
			want: []binding{
				{"holos-org-editor", "User", "oidc:bob@example.com", ""},
				{"holos-org-owner", "Group", "oidc:platform", ""},
				{"holos-org-owner", "User", "oidc:alice@example.com", ""},
				{"holos-org-viewer", "User", "oidc:carol@example.com", ""},
			},
		},
		"project tiers": {
			resourceType: "project",
			users: []secrets.AnnotationGrant{
				{Principal: "alice@example.com", Role: "owner"},
				{Principal: "bob@example.com", Role: "EDITOR"},
			},
			roles: []secrets.AnnotationGrant{{Principal: "dev", Role: "viewer"}},
			want: []binding{
				{"holos-project-editor", "User", "oidc:bob@example.com", ""},
				{"holos-project-owner", "User", "oidc:alice@example.com", ""},
				{"holos-project-viewer", "Group", "oidc:dev", ""},
			},
			findings: []string{
				"changed alice@example.com owner: holos-project-owner",
				"changed bob@example.com EDITOR: holos-project-editor",
				"changed dev viewer: holos-project-viewer",
			},
		},
		"secret tiers, owner narrowed to editor": {
			resourceType: "project",
			secretUsers: []secrets.AnnotationGrant{
				{Principal: "alice@example.com", Role: "owner"},
				{Principal: "bob@example.com", Role: "editor"},
				{Principal: "carol@example.com", Role: "viewer"},
			},
			want: []binding{
				{dbEditor, "User", "oidc:alice@example.com", ""},
				{dbEditor, "User", "oidc:bob@example.com", ""},
				{dbViewer, "User", "oidc:carol@example.com", ""},
			},
			findings: []string{"narrowed alice@example.com owner: editor"},
		},
		"principals lowercased": {
			resourceType: "organization",
			users:        []secrets.AnnotationGrant{{Principal: "Alice@Example.COM", Role: "viewer"}},
			roles:        []secrets.AnnotationGrant{{Principal: "Platform-Team", Role: "viewer"}},
			want: []binding{
				{"holos-org-viewer", "Group", "oidc:platform-team", ""},
				{"holos-org-viewer", "User", "oidc:alice@example.com", ""},
			},
			findings: []string{
				"changed Alice@Example.COM viewer: lowercased",
				"changed Platform-Team viewer: lowercased",
			},
		},
		"case variants merged, the later expiry kept": {
			resourceType: "organization",
			users: []secrets.AnnotationGrant{
				{Principal: "alice@example.com", Role: "viewer", Exp: unix(later)},
				{Principal: "ALICE@example.com", Role: "viewer"},
			},
			want:     []binding{{"holos-org-viewer", "User", "oidc:alice@example.com", ""}},
			findings: []string{"changed ALICE@example.com viewer: lowercased"},
		},
		"expiry": {
			resourceType: "organization",
			users: []secrets.AnnotationGrant{
				{Principal: "alice@example.com", Role: "viewer", Exp: unix(later)},
				{Principal: "bob@example.com", Role: "viewer", Exp: unix(earlier)},
				{Principal: "carol@example.com", Role: "viewer", Exp: unix(now)},
			},
			want: []binding{{"holos-org-viewer", "User", "oidc:alice@example.com", expiresLater}},
			findings: []string{
				"skipped bob@example.com viewer: expired",
				"skipped carol@example.com viewer: expired",
			},
		},
		"not before": {
			resourceType: "organization",
			users: []secrets.AnnotationGrant{
				{Principal: "alice@example.com", Role: "viewer", Nbf: unix(later)},
				{Principal: "bob@example.com", Role: "viewer", Nbf: unix(earlier), Exp: unix(later)},
				{Principal: "carol@example.com", Role: "viewer", Nbf: unix(later), Exp: unix(later)},
			},
			wantGrants: 2,
			findings:   []string{"skipped carol@example.com viewer: never in force"},
		},
		"times outside the years 0000 to 9999": {
			resourceType: "organization",
			users: []secrets.AnnotationGrant{
				{Principal: "alice@example.com", Role: "viewer", Nbf: unix(time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC))},
				{Principal: "bob@example.com", Role: "viewer", Nbf: unix(time.Date(-1, 1, 1, 0, 0, 0, 0, time.UTC)), Exp: unix(later)},
				{Principal: "carol@example.com", Role: "viewer", Exp: unix(time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC))},
				{Principal: "dave@example.com", Role: "viewer", Nbf: unix(earlier), Exp: unix(time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC))},
			},
			wantGrants: 1,
			findings: []string{
				"skipped alice@example.com viewer: nbf",
				"skipped bob@example.com viewer: nbf",
				"skipped carol@example.com viewer: exp",
			},
		},
		"unmappable principals and roles": {
			resourceType: "organization",
			users: []secrets.AnnotationGrant{
				{Principal: "", Role: "viewer"},
				{Principal: "alice @example.com", Role: "viewer"},
				{Principal: "bob@example.com\n", Role: "viewer"},
				{Principal: "carol@example.com", Role: "admin"},
			},
			findings: []string{
				"skipped  viewer: empty",
				"skipped alice @example.com viewer: white space",
				"skipped bob@example.com\n viewer: white space",
				"skipped carol@example.com admin: unknown role",
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			nsName := "holos-org-acme"
			if tc.resourceType == "project" {
				nsName = "holos-prj-api"
			}
			annotations := map[string]string{}
			if tc.users != nil {
				annotations[domain+"/share-users"] = grantsJSON(t, tc.users...)
			}
			if tc.roles != nil {
				annotations[domain+"/share-roles"] = grantsJSON(t, tc.roles...)
			}
			var secretList []metav1.PartialObjectMetadata
			if tc.secretUsers != nil {
				secretList = append(secretList, secretMeta(nsName, "db", map[string]string{
					domain + "/share-users": grantsJSON(t, tc.secretUsers...),
				}))
			}

			objs := c.Convert(namespace(nsName, tc.resourceType, annotations), secretList, now)

			if got := bindingsOf(objs); !slices.Equal(got, tc.want) {
				t.Errorf("bindings:\n got %v\nwant %v", got, tc.want)
			}
			if len(objs.ScheduledGrants) != tc.wantGrants {
				t.Errorf("want %d ScheduledGrants, got %d", tc.wantGrants, len(objs.ScheduledGrants))
			}
			for _, want := range tc.findings {
				if !slices.ContainsFunc(objs.Findings, func(f Finding) bool { return strings.HasPrefix(f.Short(), want) }) {
					t.Errorf("want a finding %q, got %v", want, objs.Findings)
				}
			}
			for _, f := range objs.Findings {
				if f.Action == Skipped || f.Action == Narrowed {
					if !slices.ContainsFunc(tc.findings, func(want string) bool { return strings.HasPrefix(f.Short(), want) }) {
						t.Errorf("unexpected finding %q", f.Short())
					}
				}
			}
		})
	}
}

func TestConvertObjects(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	later := now.Add(24 * time.Hour)
	c := &Converter{Config: testConfig}

	t.Run("bindings carry the migration provenance and a stable name", func(t *testing.T) {
		ns := namespace("holos-prj-api", "project", map[string]string{
			domain + "/share-users": grantsJSON(t, secrets.AnnotationGrant{Principal: "alice@example.com", Role: "viewer", Exp: unix(later)}),
		})
		objs := c.Convert(ns, nil, now)
		again := c.Convert(ns, nil, now.Add(time.Hour))
		if len(objs.RoleBindings) != 1 || len(again.RoleBindings) != 1 {
			t.Fatalf("want one binding, got %d and %d", len(objs.RoleBindings), len(again.RoleBindings))
		}
		rb := objs.RoleBindings[0]
		if rb.Name != again.RoleBindings[0].Name {
			t.Errorf("want a stable name, got %s and %s", rb.Name, again.RoleBindings[0].Name)
		}
		if !strings.HasPrefix(rb.Name, "migration-holos-project-viewer-") {
			t.Errorf("want a name for the role, got %s", rb.Name)
		}
		for k, want := range map[string]string{
			domain + "/granted-by": controller.DefaultControllerUser,
			domain + "/source":     controller.SourceMigration,
			domain + "/expires":    later.Format(time.RFC3339),
		} {
			if got := rb.Annotations[k]; got != want {
				t.Errorf("%s: got %q, want %q", k, got, want)
			}
		}
		if got := rb.Labels["app.kubernetes.io/managed-by"]; got != domain {
			t.Errorf("want the managed-by label, got %q", got)
		}
		if rb.Namespace != "holos-prj-api" || len(rb.OwnerReferences) != 0 {
			t.Errorf("want a binding in the project with no owner, got %s %+v", rb.Namespace, rb.OwnerReferences)
		}
		if objs.Next.IsZero() || !objs.Next.Equal(later) {
			t.Errorf("want the next change at the expiry, got %v", objs.Next)
		}
	})

	t.Run("per-secret bindings are owned by the Secret", func(t *testing.T) {
		ns := namespace("holos-prj-api", "project", nil)
		s := secretMeta(ns.Name, "db", map[string]string{
			domain + "/share-roles": grantsJSON(t, secrets.AnnotationGrant{Principal: "dev", Role: "viewer"}),
		})
		objs := c.Convert(ns, []metav1.PartialObjectMetadata{s}, now)
		if len(objs.RoleBindings) != 1 {
			t.Fatalf("want one binding, got %d", len(objs.RoleBindings))
		}
		rb := objs.RoleBindings[0]
		want := bindings.SecretOwnerReference(s.Name, s.UID, false)
		if len(rb.OwnerReferences) != 1 || rb.OwnerReferences[0].UID != want.UID || *rb.OwnerReferences[0].BlockOwnerDeletion {
			t.Errorf("want the binding owned by the Secret, not blocking its deletion, got %+v", rb.OwnerReferences)
		}
		if rb.RoleRef != (rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: bindings.SecretRoleName("db", bindings.SecretViewer)}) {
			t.Errorf("want the viewer Role of db, got %+v", rb.RoleRef)
		}
	})

	t.Run("a grant that starts later is a ScheduledGrant of the controller", func(t *testing.T) {
		ns := namespace("holos-org-acme", "organization", map[string]string{
			domain + "/share-users": grantsJSON(t, secrets.AnnotationGrant{Principal: "alice@example.com", Role: "editor", Nbf: unix(later), Exp: unix(later.Add(time.Hour))}),
		})
		objs := c.Convert(ns, nil, now)
		if len(objs.RoleBindings) != 0 || len(objs.ScheduledGrants) != 1 {
			t.Fatalf("want one ScheduledGrant and no binding, got %d and %d", len(objs.ScheduledGrants), len(objs.RoleBindings))
		}
		sg := objs.ScheduledGrants[0]
		if !c.IsMigrationGrant(sg) {
			t.Errorf("want a ScheduledGrant of the migration source, got %v", sg.Annotations)
		}
		if !sg.Spec.NotBefore.Time.Equal(later) || sg.Spec.Expires == nil || !sg.Spec.Expires.Time.Equal(later.Add(time.Hour)) {
			t.Errorf("want notBefore and expires of the grant, got %+v", sg.Spec)
		}
		if sg.Spec.RoleRef.Name != "holos-org-editor" || sg.Spec.Subject.Name != "oidc:alice@example.com" {
			t.Errorf("want holos-org-editor to alice, got %+v", sg.Spec)
		}
		// The same grant converted again, once it has started, is the same
		// ScheduledGrant: its kind does not change with time.
		again := c.Convert(ns, nil, later.Add(time.Minute))
		if len(again.ScheduledGrants) != 1 || again.ScheduledGrants[0].Name != sg.Name {
			t.Errorf("want the same ScheduledGrant after notBefore, got %+v", again.ScheduledGrants)
		}
	})

	t.Run("an annotation that is not JSON is skipped", func(t *testing.T) {
		ns := namespace("holos-org-acme", "organization", map[string]string{domain + "/share-users": "{"})
		objs := c.Convert(ns, nil, now)
		if len(objs.RoleBindings) != 0 || len(objs.Findings) != 1 || objs.Findings[0].Action != Skipped {
			t.Errorf("want the annotation skipped, got %+v", objs)
		}
	})

	t.Run("other Namespaces and Secrets are not converted", func(t *testing.T) {
		grants := map[string]string{domain + "/share-users": grantsJSON(t, secrets.AnnotationGrant{Principal: "alice@example.com", Role: "viewer"})}
		other := namespace("default", "project", grants)
		other.Labels = nil
		if objs := c.Convert(other, nil, now); len(objs.RoleBindings) != 0 {
			t.Errorf("want nothing in a Namespace that is not a project, got %d", len(objs.RoleBindings))
		}
		org := namespace("holos-org-acme", "organization", nil)
		if objs := c.Convert(org, []metav1.PartialObjectMetadata{secretMeta(org.Name, "db", grants)}, now); len(objs.RoleBindings) != 0 {
			t.Errorf("want no Secret grants in an organization, got %d", len(objs.RoleBindings))
		}
		ns := namespace("holos-prj-api", "project", nil)
		unmanaged := secretMeta(ns.Name, "db", grants)
		unmanaged.Labels = nil
		if objs := c.Convert(ns, []metav1.PartialObjectMetadata{unmanaged}, now); len(objs.RoleBindings) != 0 {
			t.Errorf("want no grants of a Secret without the managed-by label, got %d", len(objs.RoleBindings))
		}
	})
}

// TestConvertNameCollision forces two grants under one name, as a collision
// of the hash would: the second is a conflict, and is not merged into the
// first.
func TestConvertNameCollision(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	c := &Converter{Config: testConfig}
	tgt := target{namespaceType: "organization", namespace: "holos-org-acme", object: "Namespace holos-org-acme"}
	ref := clusterRole("holos-org-viewer")
	alice := rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "oidc:alice@example.com"}
	mallory := rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "oidc:mallory@example.com"}
	conflicts := func(objs *Objects) int {
		n := 0
		for _, f := range objs.Findings {
			if f.Action == Conflict && strings.Contains(f.String(), "mallory") {
				n++
			}
		}
		return n
	}

	t.Run("RoleBinding", func(t *testing.T) {
		cv := conversion{Converter: c, now: now, objs: &Objects{Namespace: tgt.namespace},
			bindings: map[string]*rbacv1.RoleBinding{}, grants: map[string]*secretsv1alpha1.ScheduledGrant{}}
		cv.binding(tgt, ref, alice, nil)
		// mallory's grant collides with alice's.
		cv.bindingNamed(tgt, BindingName(ref.Name, alice), ref, mallory, nil)
		objs := cv.finish()
		if len(objs.RoleBindings) != 1 || objs.RoleBindings[0].Subjects[0] != alice {
			t.Errorf("want alice's binding only, got %+v", objs.RoleBindings)
		}
		if conflicts(objs) != 1 {
			t.Errorf("want a conflict, got %v", objs.Findings)
		}
	})

	t.Run("ScheduledGrant", func(t *testing.T) {
		cv := conversion{Converter: c, now: now, objs: &Objects{Namespace: tgt.namespace},
			bindings: map[string]*rbacv1.RoleBinding{}, grants: map[string]*secretsv1alpha1.ScheduledGrant{}}
		cv.scheduledGrant(tgt, ref, alice, now, nil)
		var name string
		for n := range cv.grants {
			name = n
		}
		cv.scheduledGrantNamed(tgt, name, ref, mallory, now, nil)
		objs := cv.finish()
		if len(objs.ScheduledGrants) != 1 || objs.ScheduledGrants[0].Spec.Subject != alice {
			t.Errorf("want alice's ScheduledGrant only, got %+v", objs.ScheduledGrants)
		}
		if conflicts(objs) != 1 {
			t.Errorf("want a conflict, got %v", objs.Findings)
		}
	})

	t.Run("names hold 128 bits of the hash", func(t *testing.T) {
		name := BindingName(ref.Name, alice)
		if got := len(strings.TrimPrefix(name, "migration-holos-org-viewer-")); got != 32 {
			t.Errorf("want 32 hex digits, got %d in %s", got, name)
		}
	})
}
