package config_test

import (
	"context"
	"strings"
	"testing"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	controllerRBACPolicy = "holos-secrets-manager-controller-rbac"
	provenancePolicy     = "holos-secrets-manager-rolebinding-provenance"
	subjectsPolicy       = "holos-secrets-manager-rolebinding-subjects"
	updatePolicy         = "holos-secrets-manager-rolebinding-update"
)

func secretRole(namespace, name string, resourceNames []string, verbs ...string) *rbacv1.Role {
	return &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Rules: []rbacv1.PolicyRule{{
			APIGroups:     []string{""},
			Resources:     []string{"secrets"},
			ResourceNames: resourceNames,
			Verbs:         verbs,
		}},
	}
}

func roleBinding(namespace, kind, role, user string) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: uniqueName("binding")},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: kind, Name: role},
		Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: user}},
	}
}

func TestControllerRBAC(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()

	t.Run("per-secret role in a project", func(t *testing.T) {
		f := newFixture(t)
		r := secretRole(f.projectNamespace, "holos-secret-0123abcd-editor", []string{"example"}, "get", "update", "patch")
		requireAllowed(t, as(t, controllerUser).Create(ctx, r))
	})

	t.Run("role outside holos namespaces denied", func(t *testing.T) {
		r := secretRole("default", "holos-secret-0123abcd-viewer", []string{"example"}, "get")
		requireDenied(t, as(t, controllerUser).Create(ctx, r), controllerRBACPolicy, "only in organization and project Namespaces")
	})

	t.Run("role on two secrets denied", func(t *testing.T) {
		f := newFixture(t)
		r := secretRole(f.projectNamespace, "holos-secret-0123abcd-viewer", []string{"one", "two"}, "get")
		requireDenied(t, as(t, controllerUser).Create(ctx, r), controllerRBACPolicy, "writes only per-secret Roles")
	})

	t.Run("role on every secret denied", func(t *testing.T) {
		f := newFixture(t)
		r := secretRole(f.projectNamespace, "holos-secret-0123abcd-viewer", nil, "get")
		requireDenied(t, as(t, controllerUser).Create(ctx, r), controllerRBACPolicy, "writes only per-secret Roles")
	})

	t.Run("role with list denied", func(t *testing.T) {
		f := newFixture(t)
		r := secretRole(f.projectNamespace, "holos-secret-0123abcd-viewer", []string{"example"}, "get", "list")
		requireDenied(t, as(t, controllerUser).Create(ctx, r), controllerRBACPolicy, "writes only per-secret Roles")
	})

	t.Run("role with another name denied", func(t *testing.T) {
		f := newFixture(t)
		r := secretRole(f.projectNamespace, "example", []string{"example"}, "get")
		requireDenied(t, as(t, controllerUser).Create(ctx, r), controllerRBACPolicy, "writes only per-secret Roles")
	})

	t.Run("binding to a holos role in a project", func(t *testing.T) {
		f := newFixture(t)
		rb := roleBinding(f.projectNamespace, "ClusterRole", "holos-project-viewer", carol)
		requireAllowed(t, as(t, controllerUser).Create(ctx, rb))
		requireAllowed(t, as(t, controllerUser).Delete(ctx, rb))
	})

	t.Run("binding outside holos namespaces denied", func(t *testing.T) {
		rb := roleBinding("default", "ClusterRole", "holos-project-viewer", carol)
		requireDenied(t, as(t, controllerUser).Create(ctx, rb), controllerRBACPolicy, "only in organization and project Namespaces")
	})

	t.Run("binding to another role denied", func(t *testing.T) {
		f := newFixture(t)
		requireAllowed(t, admin.Create(ctx, secretRole(f.projectNamespace, "example", []string{"example"}, "get")))
		rb := roleBinding(f.projectNamespace, "Role", "example", carol)
		requireDenied(t, as(t, controllerUser).Create(ctx, rb), controllerRBACPolicy, "only RoleBindings to a holos ClusterRole")
	})

	t.Run("delete of another binding denied", func(t *testing.T) {
		f := newFixture(t)
		requireAllowed(t, admin.Create(ctx, secretRole(f.projectNamespace, "example", []string{"example"}, "get")))
		rb := roleBinding(f.projectNamespace, "Role", "example", carol)
		requireAllowed(t, admin.Create(ctx, rb))
		requireDenied(t, as(t, controllerUser).Delete(ctx, rb), controllerRBACPolicy, "only RoleBindings to a holos ClusterRole")
	})
}

func TestRoleBindingProvenance(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()

	t.Run("owner shares the project", func(t *testing.T) {
		f := newFixture(t)
		requireAllowed(t, as(t, alice).Create(ctx, roleBinding(f.projectNamespace, "ClusterRole", "holos-project-viewer", carol)))
	})

	t.Run("owner shares what they do not hold", func(t *testing.T) {
		f := newFixture(t)
		err := as(t, alice).Create(ctx, roleBinding(f.projectNamespace, "ClusterRole", "cluster-admin", carol))
		if err == nil {
			t.Fatal("want the escalation check to refuse a binding to cluster-admin")
		}
	})

	t.Run("granted-by denied for a person", func(t *testing.T) {
		f := newFixture(t)
		rb := roleBinding(f.projectNamespace, "ClusterRole", "holos-project-viewer", carol)
		rb.Annotations = map[string]string{domain + "/granted-by": bob}
		requireDenied(t, as(t, alice).Create(ctx, rb), provenancePolicy, "granted-by and source annotations")
	})

	t.Run("source denied for a person", func(t *testing.T) {
		f := newFixture(t)
		rb := roleBinding(f.projectNamespace, "ClusterRole", "holos-project-viewer", carol)
		rb.Annotations = map[string]string{domain + "/source": "migration"}
		requireDenied(t, as(t, alice).Create(ctx, rb), provenancePolicy, "granted-by and source annotations")
	})

	t.Run("provenance allowed for the controller", func(t *testing.T) {
		f := newFixture(t)
		rb := roleBinding(f.projectNamespace, "ClusterRole", "holos-project-viewer", carol)
		rb.Annotations = map[string]string{domain + "/granted-by": alice, domain + "/source": "creator"}
		requireAllowed(t, as(t, controllerUser).Create(ctx, rb))
	})
}

// TestRoleBindingUpdate checks that a person changes a RoleBinding of a
// holos role in place only in its expiry, and only of a role they hold.
func TestRoleBindingUpdate(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()
	const (
		expires = domain + "/expires"
		message = "only in its " + expires + " annotation"
	)
	// shared returns a RoleBinding alice shared with carol, with the
	// console's managed-by label and an expiry.
	shared := func(t *testing.T, namespace, role string) *rbacv1.RoleBinding {
		t.Helper()
		rb := roleBinding(namespace, "ClusterRole", role, carol)
		rb.Labels = map[string]string{managedByLabel: domain}
		rb.Annotations = map[string]string{expires: "2099-01-01T00:00:00Z"}
		requireAllowed(t, as(t, alice).Create(ctx, rb))
		return rb
	}
	patch := func(user string, rb *rbacv1.RoleBinding, change func(*rbacv1.RoleBinding)) error {
		changed := rb.DeepCopy()
		change(changed)
		return as(t, user).Patch(ctx, changed, client.MergeFrom(rb))
	}

	for _, tt := range []struct {
		name   string
		change func(*rbacv1.RoleBinding)
		// policies are those that may refuse the change, none if it is
		// allowed.
		policies []string
	}{
		{name: "expiry changed", change: func(rb *rbacv1.RoleBinding) { rb.Annotations[expires] = "2098-01-01T00:00:00Z" }},
		{name: "expiry removed", change: func(rb *rbacv1.RoleBinding) { delete(rb.Annotations, expires) }},
		{name: "label added", policies: []string{updatePolicy},
			change: func(rb *rbacv1.RoleBinding) { rb.Labels["example.com/team"] = "platform" }},
		{name: "managed-by label removed", policies: []string{updatePolicy},
			change: func(rb *rbacv1.RoleBinding) { delete(rb.Labels, managedByLabel) }},
		{name: "other annotation added", policies: []string{updatePolicy},
			change: func(rb *rbacv1.RoleBinding) { rb.Annotations["example.com/note"] = "x" }},
		{name: "source annotation added", policies: []string{updatePolicy, provenancePolicy},
			change: func(rb *rbacv1.RoleBinding) { rb.Annotations[domain+"/source"] = "migration" }},
		{name: "subject changed", policies: []string{updatePolicy},
			change: func(rb *rbacv1.RoleBinding) { rb.Subjects[0].Name = bob }},
		{name: "subject added", policies: []string{updatePolicy},
			change: func(rb *rbacv1.RoleBinding) {
				rb.Subjects = append(rb.Subjects, rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: bob})
			}},
		{name: "owner added", policies: []string{updatePolicy},
			change: func(rb *rbacv1.RoleBinding) {
				rb.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1", Kind: "Secret", Name: "db", UID: "0123"}}
			}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			for _, rb := range []*rbacv1.RoleBinding{
				shared(t, f.projectNamespace, "holos-project-viewer"),
				shared(t, f.orgNamespace, "holos-org-viewer"),
			} {
				err := patch(alice, rb, tt.change)
				switch {
				case len(tt.policies) == 0:
					requireAllowed(t, err)
				case len(tt.policies) == 1:
					requireDenied(t, err, tt.policies[0], message)
				default:
					requireDeniedByOneOf(t, err, tt.policies, "")
				}
			}
		})
	}

	t.Run("only by those who hold the role", func(t *testing.T) {
		// carol views the project and may patch its RoleBindings, by a
		// Role an administrator made: the API server's escalation check
		// refuses her a change of a binding of a role she does not hold.
		f := newFixture(t)
		bind(t, f.projectNamespace, carol, "holos-project-viewer")
		requireAllowed(t, admin.Create(ctx, &rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{Namespace: f.projectNamespace, Name: "binding-patcher"},
			Rules: []rbacv1.PolicyRule{{
				APIGroups: []string{rbacv1.GroupName},
				Resources: []string{"rolebindings"},
				Verbs:     []string{"get", "patch"},
			}},
		}))
		requireAllowed(t, admin.Create(ctx, &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: f.projectNamespace, Name: "binding-patcher"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "binding-patcher"},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: carol}},
		}))
		owner := roleBinding(f.projectNamespace, "ClusterRole", "holos-project-owner", bob)
		requireAllowed(t, as(t, alice).Create(ctx, owner))
		viewer := shared(t, f.projectNamespace, "holos-project-viewer")

		err := patch(carol, owner, func(rb *rbacv1.RoleBinding) {
			rb.Annotations = map[string]string{expires: "2098-01-01T00:00:00Z"}
		})
		if !apierrors.IsForbidden(err) || !strings.Contains(err.Error(), "not currently held") {
			t.Fatalf("want the escalation check to refuse carol, got: %v", err)
		}
		requireAllowed(t, patch(carol, viewer, func(rb *rbacv1.RoleBinding) { rb.Annotations[expires] = "2098-01-01T00:00:00Z" }))
	})

	t.Run("editors may not patch", func(t *testing.T) {
		f := newFixture(t)
		bind(t, f.projectNamespace, bob, "holos-project-editor")
		rb := shared(t, f.projectNamespace, "holos-project-viewer")
		err := patch(bob, rb, func(rb *rbacv1.RoleBinding) { delete(rb.Annotations, expires) })
		if !apierrors.IsForbidden(err) {
			t.Fatalf("want Forbidden, got: %v", err)
		}
	})

	t.Run("any change allowed for the controller", func(t *testing.T) {
		f := newFixture(t)
		rb := shared(t, f.projectNamespace, "holos-project-viewer")
		requireAllowed(t, patch(controllerUser, rb, func(rb *rbacv1.RoleBinding) {
			rb.Labels["example.com/team"] = "platform"
			rb.Annotations[domain+"/source"] = "migration"
		}))
	})
}

func TestRoleBindingSubjects(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()
	const message = "only to Users and Groups whose names start with oidc:"

	for _, subject := range []rbacv1.Subject{
		{Kind: rbacv1.ServiceAccountKind, Name: "default", Namespace: "default"},
		{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "system:authenticated"},
		{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "system:serviceaccounts"},
		{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "system:serviceaccount:default:default"},
		{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: "carol@example.com"},
	} {
		t.Run(subject.Kind+" "+subject.Name+" denied for a person", func(t *testing.T) {
			f := newFixture(t)
			rb := roleBinding(f.projectNamespace, "ClusterRole", "holos-project-viewer", carol)
			rb.Subjects = append(rb.Subjects, subject)
			requireDenied(t, as(t, alice).Create(ctx, rb), subjectsPolicy, message)
		})
	}

	t.Run("organization role to a ServiceAccount denied for a person", func(t *testing.T) {
		f := newFixture(t)
		rb := roleBinding(f.orgNamespace, "ClusterRole", "holos-org-viewer", carol)
		rb.Subjects = []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "default", Namespace: f.orgNamespace}}
		requireDenied(t, as(t, alice).Create(ctx, rb), subjectsPolicy, message)
	})

	t.Run("adding a ServiceAccount by update denied for a person", func(t *testing.T) {
		// henry owns the project and may update RoleBindings, which the
		// holos roles do not grant.
		const henry = "oidc:henry@example.com"
		f := newFixture(t)
		bind(t, f.projectNamespace, henry, "holos-project-owner")
		requireAllowed(t, admin.Create(ctx, &rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{Namespace: f.projectNamespace, Name: "binding-updater"},
			Rules: []rbacv1.PolicyRule{{
				APIGroups: []string{rbacv1.GroupName},
				Resources: []string{"rolebindings"},
				Verbs:     []string{"update"},
			}},
		}))
		requireAllowed(t, admin.Create(ctx, &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: f.projectNamespace, Name: "binding-updater"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "binding-updater"},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: henry}},
		}))
		rb := roleBinding(f.projectNamespace, "ClusterRole", "holos-project-viewer", carol)
		requireAllowed(t, as(t, alice).Create(ctx, rb))
		rb.Annotations = map[string]string{domain + "/expires": "2099-01-01T00:00:00Z"}
		requireAllowed(t, as(t, henry).Update(ctx, rb))
		// holos-secrets-manager-rolebinding-update refuses the change too.
		rb.Subjects = append(rb.Subjects, rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Name: "default", Namespace: f.projectNamespace})
		requireDeniedByOneOf(t, as(t, henry).Update(ctx, rb), []string{subjectsPolicy, updatePolicy}, "")
	})

	t.Run("group subject allowed", func(t *testing.T) {
		f := newFixture(t)
		rb := roleBinding(f.projectNamespace, "ClusterRole", "holos-project-editor", carol)
		rb.Subjects = append(rb.Subjects, rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "oidc:platform-team"})
		requireAllowed(t, as(t, alice).Create(ctx, rb))
	})

	t.Run("ServiceAccount allowed for the cluster admin and the controller", func(t *testing.T) {
		f := newFixture(t)
		rb := roleBinding(f.projectNamespace, "ClusterRole", "holos-project-viewer", carol)
		rb.Subjects = []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "default", Namespace: f.projectNamespace}}
		requireAllowed(t, admin.Create(ctx, rb))
		rb = roleBinding(f.projectNamespace, "ClusterRole", "holos-project-viewer", carol)
		rb.Subjects = []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "default", Namespace: f.projectNamespace}}
		requireAllowed(t, as(t, controllerUser).Create(ctx, rb))
	})

	t.Run("binding to another role allowed", func(t *testing.T) {
		// Only holos roles are the secrets manager's to police; the API
		// server's escalation check still applies.
		f := newFixture(t)
		requireAllowed(t, admin.Create(ctx, secretRole(f.projectNamespace, "example", []string{"example"}, "get")))
		rb := roleBinding(f.projectNamespace, "Role", "example", carol)
		rb.Subjects = []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "default", Namespace: f.projectNamespace}}
		requireAllowed(t, as(t, alice).Create(ctx, rb))
	})
}

// TestConsoleReviewsNoOne checks that the console's ServiceAccount, with the
// rules of every authorization mode installed, cannot ask what another
// person may do: the shadow mode asks with a SelfSubjectAccessReview as the
// person, which needs no rule.
func TestConsoleReviewsNoOne(t *testing.T) {
	requireEnv(t)
	review := &authorizationv1.SubjectAccessReview{
		Spec: authorizationv1.SubjectAccessReviewSpec{
			User: "oidc:someone@example.com",
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Verb: "get", Version: "v1", Resource: "secrets", Namespace: "default",
			},
		},
	}
	err := as(t, consoleUser).Create(context.Background(), review)
	if !apierrors.IsForbidden(err) {
		t.Fatalf("creating a SubjectAccessReview as the console: err = %v, want Forbidden", err)
	}
}

// TestNamespaceDelete checks that an owner of a project or organization may
// delete its Namespace, and only its own: a RoleBinding grants verbs on the
// Namespace object of its Namespace alone. Editors and viewers may not, and
// organization roles do not reach the organization's projects (ADR 007).
func TestNamespaceDelete(t *testing.T) {
	requireEnv(t)
	ctx := context.Background()
	const dave = "oidc:dave@example.com"

	deleteAs := func(user, name string) error {
		return as(t, user).Delete(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}})
	}
	requireForbidden := func(t *testing.T, err error) {
		t.Helper()
		if !apierrors.IsForbidden(err) {
			t.Fatalf("want Forbidden, got: %v", err)
		}
	}

	t.Run("project", func(t *testing.T) {
		f := newFixture(t)
		other := newFixture(t)
		bind(t, f.projectNamespace, bob, "holos-project-editor")
		bind(t, f.projectNamespace, carol, "holos-project-viewer")
		bind(t, other.projectNamespace, dave, "holos-project-owner")

		requireForbidden(t, deleteAs(bob, f.projectNamespace))
		requireForbidden(t, deleteAs(carol, f.projectNamespace))
		requireForbidden(t, deleteAs(dave, f.projectNamespace))
		requireAllowed(t, deleteAs(alice, f.projectNamespace))
		requireAllowed(t, deleteAs(dave, other.projectNamespace))
	})

	t.Run("organization", func(t *testing.T) {
		f := newFixture(t)
		other := newFixture(t)
		bind(t, f.orgNamespace, bob, "holos-org-editor")
		bind(t, f.orgNamespace, carol, "holos-org-viewer")
		bind(t, other.orgNamespace, dave, "holos-org-owner")

		requireForbidden(t, deleteAs(bob, f.orgNamespace))
		requireForbidden(t, deleteAs(carol, f.orgNamespace))
		requireForbidden(t, deleteAs(dave, f.orgNamespace))
		// An organization owner owns none of its projects.
		requireForbidden(t, deleteAs(dave, other.projectNamespace))
		requireAllowed(t, deleteAs(alice, f.orgNamespace))
		requireAllowed(t, deleteAs(dave, other.orgNamespace))
	})
}
