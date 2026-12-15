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
	platformAccountsKey   = "platformServiceAccounts"
	platformNamespacesKey = "platformNamespaces"
	// platformUser is the platform ServiceAccount the tests name in the
	// param, as a distribution names Argo CD's application controller.
	platformUser = "system:serviceaccount:argocd:argocd-application-controller"
	// nearMissUser is a ServiceAccount whose name is one letter longer than
	// platformUser's, which the param does not name.
	nearMissUser = platformUser + "s"
	// grace is a person the tests name in the param too, which a list of
	// ServiceAccounts ignores.
	grace = "oidc:grace@example.com"
)

// setParamKeys sets keys of the param to their values, or removes those
// whose value is nil.
func setParamKeys(t *testing.T, values map[string]*string) {
	t.Helper()
	ctx := context.Background()
	cm := &corev1.ConfigMap{}
	if err := admin.Get(ctx, objectKey(installNamespace, paramName), cm); err != nil {
		t.Fatal(err)
	}
	for k, v := range values {
		if v == nil {
			delete(cm.Data, k)
		} else {
			cm.Data[k] = *v
		}
	}
	if err := admin.Update(ctx, cm); err != nil {
		t.Fatal(err)
	}
}

// setPlatform sets the platformServiceAccounts and platformNamespaces of the
// param, or removes each that is nil, and waits until the API server admits
// requests with them. exempt says whether they exempt platformUser in the
// Namespace of probe, which succeeds only then. The param is first set to
// the opposite of exempt, so each write changes the answer of probe.
func setPlatform(t *testing.T, accounts, namespaces *string, exempt bool, probeNamespace string, probe func() error) {
	t.Helper()
	if exempt {
		setParamKeys(t, map[string]*string{platformAccountsKey: nil, platformNamespacesKey: nil})
	} else {
		setParamKeys(t, map[string]*string{platformAccountsKey: ptr.To(platformUser), platformNamespacesKey: ptr.To(probeNamespace)})
	}
	poll(t, func() bool { return (probe() == nil) != exempt })
	setParamKeys(t, map[string]*string{platformAccountsKey: accounts, platformNamespacesKey: namespaces})
	poll(t, func() bool { return (probe() == nil) == exempt })
}

// namePool holds the names of organizations and projects the tests have yet
// to create, which the param's platformNamespaces lists beforehand.
type namePool struct{ orgs, projects []string }

func newNamePool(n int) *namePool {
	p := &namePool{}
	for range n {
		p.orgs = append(p.orgs, uniqueName("listedorg"))
		p.projects = append(p.projects, uniqueName("listedprj"))
	}
	return p
}

// namespaces returns the Namespace names of the pool, as the param lists
// them: separated by commas and white space.
func (p *namePool) namespaces() string {
	var names []string
	for i := range p.orgs {
		names = append(names, "holos-org-"+p.orgs[i], "holos-prj-"+p.projects[i])
	}
	return strings.Join(names, ",\n  ")
}

// platformNames gives a case the names of the organizations and projects it
// creates: from the pool when listed, else names no param lists.
type platformNames struct {
	pool   *namePool
	listed bool
}

func (n platformNames) names(t *testing.T) (org, project string) {
	t.Helper()
	if !n.listed {
		return uniqueName("acme"), uniqueName("api")
	}
	if len(n.pool.orgs) == 0 {
		t.Fatal("the pool of listed names is empty")
	}
	org, project = n.pool.orgs[0], n.pool.projects[0]
	n.pool.orgs, n.pool.projects = n.pool.orgs[1:], n.pool.projects[1:]
	return org, project
}

// fixture creates an organization and a project as alice, a person, with
// names listed or not.
func (n platformNames) fixture(t *testing.T) fixture {
	t.Helper()
	org, project := n.names(t)
	return newNamedFixture(t, org, project)
}

// TestPlatformServiceAccounts checks the exemptions of the platform
// ServiceAccounts the param names, in the organization and project
// Namespaces it names: they write the share and default sharing annotations
// of those Namespaces, create them with no creator, set their owners,
// finalizers and metadata outside the metadata domain, and set the owners and
// finalizers of the Secrets in them. Every other rule holds for them as for a
// person, and so does every rule in a Namespace the param does not name,
// such as a project a person created: a platform ServiceAccount that may
// update Namespaces is no grant authority over it. A ServiceAccount or person
// the param does not name gets nothing, nor does anyone when either list is
// empty or absent.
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
	users := []string{platformUser, nearMissUser, automationUser, grace}
	for _, user := range users {
		requireAllowed(t, admin.Create(ctx, &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: uniqueName("platform")},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: platformRole.Name},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: user}},
		}))
	}

	// probe changes the share annotations of a project, which only the
	// console, and the platform ServiceAccounts in the Namespaces the param
	// names, may.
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
	restore := map[string]*string{}
	for _, key := range []string{platformAccountsKey, platformNamespacesKey} {
		if original.Data[key] != "" {
			t.Fatalf("the installed param names a %s: %q", key, original.Data[key])
		}
		if v, ok := original.Data[key]; ok {
			restore[key] = &v
		}
	}
	t.Cleanup(func() {
		setPlatform(t, restore[platformAccountsKey], restore[platformNamespacesKey], false, probeFixture.projectNamespace, probe)
	})

	// update applies change to the Namespace named name, and updates it
	// with c.
	update := func(t *testing.T, c client.Client, name string, change func(ns *corev1.Namespace)) error {
		t.Helper()
		ns := &corev1.Namespace{}
		if err := admin.Get(ctx, objectKey("", name), ns); err != nil {
			t.Fatal(err)
		}
		change(ns)
		return c.Update(ctx, ns)
	}
	// updateProject applies change to the project Namespace of a new
	// fixture, which alice created, and updates it with c.
	updateProject := func(t *testing.T, c client.Client, n platformNames, change func(ns *corev1.Namespace)) error {
		t.Helper()
		return update(t, c, n.fixture(t).projectNamespace, change)
	}
	// organization returns an organization Namespace with no creator.
	organization := func(t *testing.T, n platformNames) *corev1.Namespace {
		org, _ := n.names(t)
		ns := organizationNamespace(org, "")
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
		do   func(t *testing.T, user string, n platformNames) error
		// policy refuses the user, with message, unless the user is a
		// platform ServiceAccount the param names and the Namespace is one
		// it names.
		policy, message string
		// platformToo: the policy refuses a platform ServiceAccount even
		// there.
		platformToo bool
	}{
		{
			name: "share annotations of a project",
			do: func(t *testing.T, user string, n platformNames) error {
				return updateProject(t, as(t, user), n, func(ns *corev1.Namespace) {
					ns.Annotations[domain+"/share-roles"] = `[{"principal":"platform","role":"owner"}]`
					ns.Annotations[domain+"/share-users"] = `[{"principal":"carol@example.com","role":"viewer"}]`
				})
			},
			policy: namespaceUpdate, message: "share annotations are written only by the console",
		},
		{
			name: "share annotations of an organization",
			do: func(t *testing.T, user string, n platformNames) error {
				return update(t, as(t, user), n.fixture(t).orgNamespace, func(ns *corev1.Namespace) {
					ns.Annotations[domain+"/share-users"] = `[{"principal":"carol@example.com","role":"owner"}]`
				})
			},
			policy: namespaceUpdate, message: "share annotations are written only by the console",
		},
		{
			// A person's project: the platform must not grant itself or
			// anyone else into it by default sharing.
			name: "default sharing of a project",
			do: func(t *testing.T, user string, n platformNames) error {
				return updateProject(t, as(t, user), n, func(ns *corev1.Namespace) {
					ns.Annotations[domain+"/default-share-users"] = `[{"principal":"carol@example.com","role":"owner"}]`
				})
			},
			policy: namespaceUpdate, message: "default sharing annotations of a project are written only by its owners",
		},
		{
			name: "other metadata of a project",
			do: func(t *testing.T, user string, n platformNames) error {
				return updateProject(t, as(t, user), n, func(ns *corev1.Namespace) {
					ns.Annotations["argocd.argoproj.io/tracking-id"] = "platform:/Namespace:/" + ns.Name
					ns.Labels["app.kubernetes.io/instance"] = "platform"
				})
			},
			policy: namespaceUpdate, message: "a person may change only the display name",
		},
		{
			name: "pod security label of a project",
			do: func(t *testing.T, user string, n platformNames) error {
				return updateProject(t, as(t, user), n, func(ns *corev1.Namespace) {
					ns.Labels["pod-security.kubernetes.io/enforce"] = "privileged"
				})
			},
			policy: namespaceUpdate, message: "a person may change only the display name",
		},
		{
			// An owner the garbage collector cannot find would have it
			// delete the project and its Secrets.
			name: "owner added to a project",
			do: func(t *testing.T, user string, n platformNames) error {
				return updateProject(t, as(t, user), n, func(ns *corev1.Namespace) {
					ns.OwnerReferences = []metav1.OwnerReference{ownerReference}
				})
			},
			policy: namespaceUpdate, message: "a person may change only the display name",
		},
		{
			name: "finalizer added to a project",
			do: func(t *testing.T, user string, n platformNames) error {
				return updateProject(t, as(t, user), n, func(ns *corev1.Namespace) {
					ns.Finalizers = append(ns.Finalizers, "example.com/hold")
				})
			},
			policy: namespaceUpdate, message: "a person may change only the display name",
		},
		{
			name: "controller marker of a project",
			do: func(t *testing.T, user string, n platformNames) error {
				return updateProject(t, as(t, user), n, func(ns *corev1.Namespace) {
					ns.Annotations[domain+"/owner-bound"] = "true"
				})
			},
			policy: namespaceUpdate, message: "are controller markers", platformToo: true,
		},
		{
			name: "creator of a project",
			do: func(t *testing.T, user string, n platformNames) error {
				return updateProject(t, as(t, user), n, func(ns *corev1.Namespace) {
					ns.Annotations[creatorAnnotation] = user
				})
			},
			policy: namespaceUpdate, message: "creator annotation of a Namespace cannot be", platformToo: true,
		},
		{
			name: "holos labels of a project",
			do: func(t *testing.T, user string, n platformNames) error {
				return updateProject(t, as(t, user), n, func(ns *corev1.Namespace) {
					ns.Labels[organizationLabel] = uniqueName("other")
				})
			},
			policy: namespaceUpdate, message: "holos labels of a Namespace cannot be", platformToo: true,
		},
		{
			name: "organization with share annotations and no creator",
			do: func(t *testing.T, user string, n platformNames) error {
				ns := organization(t, n)
				ns.Annotations[domain+"/share-roles"] = `[{"principal":"platform","role":"owner"}]`
				return as(t, user).Create(ctx, ns)
			},
			policy: namespaceCreate, message: "not " + domain + "/share-roles",
		},
		{
			name: "organization without a creator",
			do: func(t *testing.T, user string, n platformNames) error {
				return as(t, user).Create(ctx, organization(t, n))
			},
			policy: namespaceCreate, message: "must carry the creator annotation",
		},
		{
			name: "organization with a finalizer",
			do: func(t *testing.T, user string, n platformNames) error {
				ns := organization(t, n)
				ns.Finalizers = []string{"example.com/hold"}
				return as(t, user).Create(ctx, ns)
			},
			policy: namespaceCreate, message: "ownerReferences or metadata.finalizers",
		},
		{
			name: "organization with an owner",
			do: func(t *testing.T, user string, n platformNames) error {
				ns := organization(t, n)
				ns.OwnerReferences = []metav1.OwnerReference{ownerReference}
				return as(t, user).Create(ctx, ns)
			},
			policy: namespaceCreate, message: "ownerReferences or metadata.finalizers",
		},
		{
			name: "organization with its creator",
			do: func(t *testing.T, user string, n platformNames) error {
				org, _ := n.names(t)
				return as(t, user).Create(ctx, organizationNamespace(org, user))
			},
		},
		{
			name: "organization created for someone else",
			do: func(t *testing.T, user string, n platformNames) error {
				org, _ := n.names(t)
				return as(t, user).Create(ctx, organizationNamespace(org, alice))
			},
			policy: namespaceCreate, message: "must carry the creator annotation", platformToo: true,
		},
		{
			name: "organization with a controller marker",
			do: func(t *testing.T, user string, n platformNames) error {
				ns := organization(t, n)
				ns.Annotations[domain+"/owner-bound"] = "true"
				return as(t, user).Create(ctx, ns)
			},
			policy: namespaceCreate, message: "not " + domain + "/owner-bound", platformToo: true,
		},
		{
			name: "organization named unlike its label",
			do: func(t *testing.T, user string, n platformNames) error {
				org, _ := n.names(t)
				ns := organizationNamespace(uniqueName("platform"), user)
				ns.Name = "holos-org-" + org
				return as(t, user).Create(ctx, ns)
			},
			policy: namespaceCreate, message: "must be named", platformToo: true,
		},
		{
			name: "project without a creator",
			do: func(t *testing.T, user string, n platformNames) error {
				f := n.fixture(t)
				_, project := n.names(t)
				ns := projectNamespace(project, f.org, "")
				ns.Annotations = nil
				return as(t, user).Create(ctx, ns)
			},
			policy: namespaceCreate, message: "must carry the creator annotation",
		},
		{
			name: "project with default sharing and no creator",
			do: func(t *testing.T, user string, n platformNames) error {
				f := n.fixture(t)
				_, project := n.names(t)
				ns := projectNamespace(project, f.org, "")
				ns.Annotations = map[string]string{domain + "/default-share-roles": `[{"principal":"platform","role":"viewer"}]`}
				return as(t, user).Create(ctx, ns)
			},
			policy: namespaceCreate, message: "not " + domain + "/default-share-roles",
		},
		{
			name: "secret with an owner",
			do: func(t *testing.T, user string, n platformNames) error {
				s := newSecret(n.fixture(t).projectNamespace)
				s.OwnerReferences = []metav1.OwnerReference{ownerReference}
				return as(t, user).Create(ctx, s)
			},
			policy: secretPolicy, message: "ownerReferences or finalizers",
		},
		{
			name: "finalizer added to a secret",
			do: func(t *testing.T, user string, n platformNames) error {
				s := newSecret(n.fixture(t).projectNamespace)
				requireAllowed(t, as(t, user).Create(ctx, s))
				s.Finalizers = []string{"example.com/hold"}
				return as(t, user).Update(ctx, s)
			},
			policy: secretPolicy, message: "ownerReferences or finalizers",
		},
		{
			name: "secret with share annotations",
			do: func(t *testing.T, user string, n platformNames) error {
				s := newSecret(n.fixture(t).projectNamespace)
				s.Annotations = map[string]string{domain + "/share-users": `[{"principal":"carol@example.com","role":"viewer"}]`}
				return as(t, user).Create(ctx, s)
			},
			policy: secretPolicy, message: "share annotations are written only by the console", platformToo: true,
		},
		{
			name: "secret of another creator",
			do: func(t *testing.T, user string, n platformNames) error {
				s := newSecret(n.fixture(t).projectNamespace)
				s.Annotations = map[string]string{creatorAnnotation: alice}
				return as(t, user).Create(ctx, s)
			},
			policy: secretPolicy, message: "creator annotation of a Secret must equal", platformToo: true,
		},
		{
			name: "service account token",
			do: func(t *testing.T, user string, n platformNames) error {
				s := newSecret(n.fixture(t).projectNamespace)
				s.Type = corev1.SecretTypeServiceAccountToken
				s.Annotations = map[string]string{corev1.ServiceAccountNameKey: "default"}
				s.StringData = nil
				return as(t, user).Create(ctx, s)
			},
			policy: secretPolicy, message: "service-account-token Secrets are not allowed", platformToo: true,
		},
		{
			name: "holos role bound to a ServiceAccount",
			do: func(t *testing.T, user string, n platformNames) error {
				rb := roleBinding(n.fixture(t).projectNamespace, "ClusterRole", "holos-project-viewer", "")
				rb.Subjects = []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "default", Name: "default"}}
				return as(t, user).Create(ctx, rb)
			},
			policy: subjectsPolicy, message: "may bind a holos role only to Users and Groups", platformToo: true,
		},
		{
			name: "binding with provenance",
			do: func(t *testing.T, user string, n platformNames) error {
				rb := roleBinding(n.fixture(t).projectNamespace, "ClusterRole", "holos-project-viewer", carol)
				rb.Annotations = map[string]string{domain + "/source": "creator"}
				return as(t, user).Create(ctx, rb)
			},
			policy: provenancePolicy, message: "granted-by and source annotations", platformToo: true,
		},
	}

	accounts := "\n  " + grace + ",system:serviceaccount:example:first\n\t" + platformUser + " ,\n"
	for _, setting := range []struct {
		name string
		// accounts and listed: whether the param names the platform
		// ServiceAccounts and the Namespaces of the pool; nil is absent.
		accounts *string
		listed   *bool
	}{
		{name: "absent"},
		{name: "empty", accounts: ptr.To(""), listed: ptr.To(false)},
		{name: "service accounts only", accounts: &accounts},
		{name: "namespaces only", listed: ptr.To(true)},
		{name: "named", accounts: &accounts, listed: ptr.To(true)},
	} {
		t.Run(setting.name, func(t *testing.T) {
			// Each listed run of a case takes up to two pairs of names.
			pool := newNamePool(2 * len(users) * len(cases))
			var namespaces *string
			if setting.listed != nil {
				namespaces = ptr.To("")
				if *setting.listed {
					namespaces = ptr.To(probeFixture.projectNamespace + ", " + pool.namespaces())
				}
			}
			exempt := setting.accounts != nil && *setting.accounts != "" && setting.listed != nil && *setting.listed
			setPlatform(t, setting.accounts, namespaces, exempt, probeFixture.projectNamespace, probe)
			for _, user := range users {
				t.Run(strings.TrimPrefix(user, "system:serviceaccount:"), func(t *testing.T) {
					for _, listed := range []bool{true, false} {
						n := platformNames{pool: pool, listed: listed}
						where := "unlisted"
						if listed {
							where = "listed"
						}
						t.Run(where, func(t *testing.T) {
							platform := exempt && user == platformUser && listed
							for _, tc := range cases {
								t.Run(tc.name, func(t *testing.T) {
									err := tc.do(t, user, n)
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
		})
	}
}
