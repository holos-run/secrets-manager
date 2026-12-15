package config_test

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	platformKey = "platformServiceAccounts"
	// platformUser is the platform ServiceAccount the tests name in the
	// param, as a distribution names Argo CD's application controller.
	platformUser = "system:serviceaccount:argocd:argocd-application-controller"
	// grace is a person the tests name in the param too, which a list of
	// ServiceAccounts ignores.
	grace = "oidc:grace@example.com"
)

// setPlatformServiceAccounts sets the platformServiceAccounts of the param,
// or removes it when value is nil, and waits until the API server admits
// requests with it. named says whether value names platformUser. probe
// succeeds only while the param names platformUser, so the param is first
// set to name it, and then to value, for each write to change the answer.
func setPlatformServiceAccounts(t *testing.T, value *string, named bool, probe func() error) {
	t.Helper()
	ctx := context.Background()
	write := func(v *string) {
		cm := &corev1.ConfigMap{}
		if err := admin.Get(ctx, objectKey(installNamespace, paramName), cm); err != nil {
			t.Fatal(err)
		}
		if v == nil {
			delete(cm.Data, platformKey)
		} else {
			cm.Data[platformKey] = *v
		}
		if err := admin.Update(ctx, cm); err != nil {
			t.Fatal(err)
		}
	}
	if !named {
		write(ptr.To(platformUser))
		poll(t, func() bool { return probe() == nil })
	}
	write(value)
	poll(t, func() bool { return (probe() == nil) == named })
}

// TestPlatformServiceAccounts checks the exemptions of the platform
// ServiceAccounts the param names: they write the share and default sharing
// annotations of organization and project Namespaces, create them with no
// creator, and set the owners and finalizers of Namespaces and Secrets, as the
// console's ServiceAccount may. Every other rule holds for them as for a
// person, and a ServiceAccount or person the param does not name gets
// nothing, nor does anyone when the list is empty or absent.
func TestPlatformServiceAccounts(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()

	// platformRole grants what Argo CD's application controller holds through
	// its wildcard rules, as far as the cases need, but not update
	// projects.secrets.holos.run, which a project's owners hold.
	platformRole := &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{Name: uniqueName("platform")},
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{""}, Resources: []string{"namespaces", "secrets"}, Verbs: []string{"get", "create", "update"}},
			{APIGroups: []string{rbacv1.GroupName}, Resources: []string{"rolebindings"}, Verbs: []string{"create"}},
			{APIGroups: []string{rbacv1.GroupName}, Resources: []string{"clusterroles"}, Verbs: []string{"bind"}, ResourceNames: []string{"holos-project-viewer"}},
			{APIGroups: []string{"secrets.holos.run"}, Resources: []string{"organizations", "projects"}, Verbs: []string{"create"}},
		},
	}
	requireAllowed(t, admin.Create(ctx, platformRole))
	users := []string{platformUser, automationUser, grace}
	for _, user := range users {
		requireAllowed(t, admin.Create(ctx, &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: uniqueName("platform")},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: platformRole.Name},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: user}},
		}))
	}

	// probe changes the share annotations of a project, which only the
	// console and the platform ServiceAccounts may.
	probeFixture := newFixture(t)
	probe := func() error {
		ns := &corev1.Namespace{}
		if err := admin.Get(ctx, objectKey("", probeFixture.projectNamespace), ns); err != nil {
			return err
		}
		ns.Annotations[domain+"/share-roles"] = `[{"principal":"platform","role":"viewer"}]`
		return as(t, platformUser).Update(ctx, ns, client.DryRunAll)
	}
	original := &corev1.ConfigMap{}
	if err := admin.Get(ctx, objectKey(installNamespace, paramName), original); err != nil {
		t.Fatal(err)
	}
	if original.Data[platformKey] != "" {
		t.Fatalf("the installed param names platform ServiceAccounts: %q", original.Data[platformKey])
	}
	var restore *string
	if v, ok := original.Data[platformKey]; ok {
		restore = &v
	}
	t.Cleanup(func() { setPlatformServiceAccounts(t, restore, false, probe) })

	// updateProject applies change to the project Namespace of a new
	// fixture, and updates it with c.
	updateProject := func(t *testing.T, c client.Client, change func(ns *corev1.Namespace)) error {
		t.Helper()
		f := newFixture(t)
		ns := &corev1.Namespace{}
		if err := admin.Get(ctx, objectKey("", f.projectNamespace), ns); err != nil {
			t.Fatal(err)
		}
		change(ns)
		return c.Update(ctx, ns)
	}
	// organization returns an organization Namespace with no creator.
	organization := func() *corev1.Namespace {
		ns := organizationNamespace(uniqueName("platform"), "")
		ns.Annotations = map[string]string{}
		return ns
	}
	// ownerReference names an object that need not exist.
	ownerReference := metav1.OwnerReference{
		APIVersion: "v1",
		Kind:       "ConfigMap",
		Name:       "example",
		UID:        "00000000-0000-0000-0000-000000000000",
	}

	cases := []struct {
		name string
		do   func(t *testing.T, user string) error
		// policy refuses a user the param does not name a platform
		// ServiceAccount, with message.
		policy, message string
		// platformToo: the policy refuses a platform ServiceAccount too.
		platformToo bool
	}{
		{
			name: "share annotations of a project",
			do: func(t *testing.T, user string) error {
				return updateProject(t, as(t, user), func(ns *corev1.Namespace) {
					ns.Annotations[domain+"/share-roles"] = `[{"principal":"platform","role":"owner"}]`
					ns.Annotations[domain+"/share-users"] = `[{"principal":"carol@example.com","role":"viewer"}]`
				})
			},
			policy: namespaceUpdate, message: "share annotations are written only by the console",
		},
		{
			name: "default sharing of a project",
			do: func(t *testing.T, user string) error {
				return updateProject(t, as(t, user), func(ns *corev1.Namespace) {
					ns.Annotations[domain+"/default-share-roles"] = `[{"principal":"platform","role":"viewer"}]`
				})
			},
			policy: namespaceUpdate, message: "default sharing annotations of a project are written only by its owners",
		},
		{
			name: "other metadata of a project",
			do: func(t *testing.T, user string) error {
				return updateProject(t, as(t, user), func(ns *corev1.Namespace) {
					ns.Annotations["argocd.argoproj.io/tracking-id"] = "platform:/Namespace:/" + ns.Name
					ns.Labels["app.kubernetes.io/instance"] = "platform"
				})
			},
			policy: namespaceUpdate, message: "a person may change only the display name",
		},
		{
			name: "controller marker of a project",
			do: func(t *testing.T, user string) error {
				return updateProject(t, as(t, user), func(ns *corev1.Namespace) {
					ns.Annotations[domain+"/owner-bound"] = "true"
				})
			},
			policy: namespaceUpdate, message: "are controller markers", platformToo: true,
		},
		{
			name: "creator of a project",
			do: func(t *testing.T, user string) error {
				return updateProject(t, as(t, user), func(ns *corev1.Namespace) {
					ns.Annotations[creatorAnnotation] = user
				})
			},
			policy: namespaceUpdate, message: "creator annotation of a Namespace cannot be", platformToo: true,
		},
		{
			name: "holos labels of a project",
			do: func(t *testing.T, user string) error {
				return updateProject(t, as(t, user), func(ns *corev1.Namespace) {
					ns.Labels[organizationLabel] = uniqueName("other")
				})
			},
			policy: namespaceUpdate, message: "holos labels of a Namespace cannot be", platformToo: true,
		},
		{
			name: "organization with share annotations and no creator",
			do: func(t *testing.T, user string) error {
				ns := organization()
				ns.Annotations[domain+"/share-roles"] = `[{"principal":"platform","role":"owner"}]`
				return as(t, user).Create(ctx, ns)
			},
			policy: namespaceCreate, message: "not " + domain + "/share-roles",
		},
		{
			name: "organization without a creator",
			do: func(t *testing.T, user string) error {
				return as(t, user).Create(ctx, organization())
			},
			policy: namespaceCreate, message: "must carry the creator annotation",
		},
		{
			name: "organization with a finalizer",
			do: func(t *testing.T, user string) error {
				ns := organization()
				ns.Finalizers = []string{"example.com/hold"}
				return as(t, user).Create(ctx, ns)
			},
			policy: namespaceCreate, message: "ownerReferences or metadata.finalizers",
		},
		{
			name: "organization with its creator",
			do: func(t *testing.T, user string) error {
				return as(t, user).Create(ctx, organizationNamespace(uniqueName("platform"), user))
			},
		},
		{
			name: "organization created for someone else",
			do: func(t *testing.T, user string) error {
				return as(t, user).Create(ctx, organizationNamespace(uniqueName("platform"), alice))
			},
			policy: namespaceCreate, message: "must carry the creator annotation", platformToo: true,
		},
		{
			name: "organization with a controller marker",
			do: func(t *testing.T, user string) error {
				ns := organization()
				ns.Annotations[domain+"/owner-bound"] = "true"
				return as(t, user).Create(ctx, ns)
			},
			policy: namespaceCreate, message: "not " + domain + "/owner-bound", platformToo: true,
		},
		{
			name: "organization named unlike its label",
			do: func(t *testing.T, user string) error {
				ns := organizationNamespace(uniqueName("platform"), user)
				ns.Name = "holos-org-" + uniqueName("other")
				return as(t, user).Create(ctx, ns)
			},
			policy: namespaceCreate, message: "must be named", platformToo: true,
		},
		{
			name: "project with default sharing and no creator",
			do: func(t *testing.T, user string) error {
				f := newFixture(t)
				ns := projectNamespace(uniqueName("platform"), f.org, "")
				ns.Annotations = map[string]string{domain + "/default-share-roles": `[{"principal":"platform","role":"viewer"}]`}
				return as(t, user).Create(ctx, ns)
			},
			policy: namespaceCreate, message: "not " + domain + "/default-share-roles",
		},
		{
			name: "secret with an owner",
			do: func(t *testing.T, user string) error {
				s := newSecret(newFixture(t).projectNamespace)
				s.OwnerReferences = []metav1.OwnerReference{ownerReference}
				return as(t, user).Create(ctx, s)
			},
			policy: secretPolicy, message: "ownerReferences or finalizers",
		},
		{
			name: "finalizer added to a secret",
			do: func(t *testing.T, user string) error {
				s := newSecret(newFixture(t).projectNamespace)
				requireAllowed(t, as(t, user).Create(ctx, s))
				s.Finalizers = []string{"example.com/hold"}
				return as(t, user).Update(ctx, s)
			},
			policy: secretPolicy, message: "ownerReferences or finalizers",
		},
		{
			name: "secret with share annotations",
			do: func(t *testing.T, user string) error {
				s := newSecret(newFixture(t).projectNamespace)
				s.Annotations = map[string]string{domain + "/share-users": `[{"principal":"carol@example.com","role":"viewer"}]`}
				return as(t, user).Create(ctx, s)
			},
			policy: secretPolicy, message: "share annotations are written only by the console", platformToo: true,
		},
		{
			name: "secret of another creator",
			do: func(t *testing.T, user string) error {
				s := newSecret(newFixture(t).projectNamespace)
				s.Annotations = map[string]string{creatorAnnotation: alice}
				return as(t, user).Create(ctx, s)
			},
			policy: secretPolicy, message: "creator annotation of a Secret must equal", platformToo: true,
		},
		{
			name: "service account token",
			do: func(t *testing.T, user string) error {
				s := newSecret(newFixture(t).projectNamespace)
				s.Type = corev1.SecretTypeServiceAccountToken
				s.Annotations = map[string]string{corev1.ServiceAccountNameKey: "default"}
				s.StringData = nil
				return as(t, user).Create(ctx, s)
			},
			policy: secretPolicy, message: "service-account-token Secrets are not allowed", platformToo: true,
		},
		{
			name: "holos role bound to a ServiceAccount",
			do: func(t *testing.T, user string) error {
				rb := roleBinding(newFixture(t).projectNamespace, "ClusterRole", "holos-project-viewer", "")
				rb.Subjects = []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "default", Name: "default"}}
				return as(t, user).Create(ctx, rb)
			},
			policy: subjectsPolicy, message: "may bind a holos role only to Users and Groups", platformToo: true,
		},
		{
			name: "binding with provenance",
			do: func(t *testing.T, user string) error {
				rb := roleBinding(newFixture(t).projectNamespace, "ClusterRole", "holos-project-viewer", carol)
				rb.Annotations = map[string]string{domain + "/source": "creator"}
				return as(t, user).Create(ctx, rb)
			},
			policy: provenancePolicy, message: "granted-by and source annotations", platformToo: true,
		},
	}

	for _, setting := range []struct {
		name  string
		value *string
		named bool
	}{
		{name: "absent"},
		{name: "empty", value: ptr.To("")},
		{
			name:  "named",
			value: ptr.To("\n  " + grace + ",system:serviceaccount:example:first\n\t" + platformUser + " ,\n"),
			named: true,
		},
	} {
		t.Run(setting.name, func(t *testing.T) {
			setPlatformServiceAccounts(t, setting.value, setting.named, probe)
			for _, user := range users {
				platform := setting.named && user == platformUser
				t.Run(strings.TrimPrefix(user, "system:serviceaccount:"), func(t *testing.T) {
					for _, tc := range cases {
						t.Run(tc.name, func(t *testing.T) {
							err := tc.do(t, user)
							if tc.policy == "" || platform && !tc.platformToo {
								requireAllowed(t, err)
							} else {
								requireDenied(t, err, tc.policy, tc.message)
							}
						})
					}
				})
			}
		})
	}
}
