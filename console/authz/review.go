package authz

import (
	"context"
	"fmt"

	"golang.org/x/sync/errgroup"
	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/holos-run/secrets-manager/console/rbac"
)

// Group is the API group of the virtual resources of config/rbac:
// organizations and projects, the membership markers, which no API serves
// and RBAC alone grants.
const Group = "secrets.holos.run"

// Secret is the question of a verb on a Secret, or on every Secret of a
// Namespace when name is empty.
func Secret(verb, namespace, name string) authorizationv1.ResourceAttributes {
	return authorizationv1.ResourceAttributes{Verb: verb, Version: "v1", Resource: "secrets", Namespace: namespace, Name: name}
}

// Namespace is the question of a verb on the Namespace object itself, which
// a RoleBinding in the Namespace can grant, as the API server asks it: the
// Namespace's name is both its namespace and its name.
func Namespace(verb, namespace string) authorizationv1.ResourceAttributes {
	return authorizationv1.ResourceAttributes{Verb: verb, Version: "v1", Resource: "namespaces", Namespace: namespace, Name: namespace}
}

// Namespaces is the question of a verb on Namespaces, of no Namespace, such
// as create.
func Namespaces(verb string) authorizationv1.ResourceAttributes {
	return authorizationv1.ResourceAttributes{Verb: verb, Version: "v1", Resource: "namespaces"}
}

// Project is the question of a verb on projects.secrets.holos.run in a
// Namespace: get marks a project's members, update its owners, and create in
// an organization Namespace those who may create a project in it.
func Project(verb, namespace string) authorizationv1.ResourceAttributes {
	return authorizationv1.ResourceAttributes{Verb: verb, Group: Group, Resource: "projects", Namespace: namespace}
}

// Organization is the question of a verb on organizations.secrets.holos.run:
// get in an organization Namespace marks its members, and create, of no
// Namespace, those who may create an organization.
func Organization(verb, namespace string) authorizationv1.ResourceAttributes {
	return authorizationv1.ResourceAttributes{Verb: verb, Group: Group, Resource: "organizations", Namespace: namespace}
}

// RoleBindings is the question of a verb on the RoleBindings of a Namespace:
// sharing is writing them.
func RoleBindings(verb, namespace string) authorizationv1.ResourceAttributes {
	return authorizationv1.ResourceAttributes{Verb: verb, Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "rolebindings", Namespace: namespace}
}

// Allowed asks the API server, as the person cs calls it as, whether every
// one of attrs is allowed, with a SelfSubjectAccessReview each. It stops at
// the first denied.
func Allowed(ctx context.Context, cs kubernetes.Interface, attrs ...authorizationv1.ResourceAttributes) (bool, error) {
	for _, a := range attrs {
		review := &authorizationv1.SelfSubjectAccessReview{
			Spec: authorizationv1.SelfSubjectAccessReviewSpec{ResourceAttributes: &a},
		}
		got, err := cs.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, review, metav1.CreateOptions{})
		if err != nil {
			return false, fmt.Errorf("reviewing %s %s: %w", a.Verb, a.Resource, err)
		}
		if !got.Status.Allowed {
			return false, nil
		}
	}
	return true, nil
}

// tiers are the questions that tell the tiers of config/rbac apart, from the
// highest: each is granted by its tier and those above it, and by none
// below.
type tiers struct {
	member, editor, owner func(namespace string) authorizationv1.ResourceAttributes
}

// projectTiers: every holos-project role gets projects.secrets.holos.run; an
// editor also creates Secrets; only an owner updates
// projects.secrets.holos.run, which the admission policy checks before an
// owner changes default sharing.
var projectTiers = tiers{
	member: func(ns string) authorizationv1.ResourceAttributes { return Project("get", ns) },
	editor: func(ns string) authorizationv1.ResourceAttributes { return Secret("create", ns, "") },
	owner:  func(ns string) authorizationv1.ResourceAttributes { return Project("update", ns) },
}

// organizationTiers: every holos-org role gets
// organizations.secrets.holos.run; an editor also updates the Namespace; only
// an owner creates projects.secrets.holos.run in it, which the admission
// policy checks before it admits a project of the organization.
var organizationTiers = tiers{
	member: func(ns string) authorizationv1.ResourceAttributes { return Organization("get", ns) },
	editor: func(ns string) authorizationv1.ResourceAttributes { return Namespace("update", ns) },
	owner:  func(ns string) authorizationv1.ResourceAttributes { return Project("create", ns) },
}

// role returns the person's tier in a Namespace, or rbac.RoleUnspecified if
// they are not a member. Membership is reviewed first: a role such as the
// cluster's edit or admin, bound in the Namespace, makes no one a member.
func (t tiers) role(ctx context.Context, cs kubernetes.Interface, ns string) (rbac.Role, error) {
	member, err := Allowed(ctx, cs, t.member(ns))
	if err != nil || !member {
		return rbac.RoleUnspecified, err
	}
	owner, err := Allowed(ctx, cs, t.owner(ns))
	if err != nil {
		return rbac.RoleUnspecified, err
	}
	if owner {
		return rbac.RoleOwner, nil
	}
	editor, err := Allowed(ctx, cs, t.editor(ns))
	if err != nil {
		return rbac.RoleUnspecified, err
	}
	if editor {
		return rbac.RoleEditor, nil
	}
	return rbac.RoleViewer, nil
}

// ProjectRole returns the person's role in a project Namespace, by the
// questions that tell the holos-project roles apart, or rbac.RoleUnspecified
// if they are not a member of the project.
func ProjectRole(ctx context.Context, cs kubernetes.Interface, namespace string) (rbac.Role, error) {
	return projectTiers.role(ctx, cs, namespace)
}

// OrganizationRole returns the person's role in an organization Namespace,
// by the questions that tell the holos-org roles apart, or
// rbac.RoleUnspecified if they are not a member of the organization.
func OrganizationRole(ctx context.Context, cs kubernetes.Interface, namespace string) (rbac.Role, error) {
	return organizationTiers.role(ctx, cs, namespace)
}

// reviewConcurrency bounds the reviews one list asks at once.
const reviewConcurrency = 8

// roles returns the role of each Namespace, asking for up to
// reviewConcurrency of them at once.
func roles(ctx context.Context, cs kubernetes.Interface, t tiers, namespaces []string) ([]rbac.Role, error) {
	out := make([]rbac.Role, len(namespaces))
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(reviewConcurrency)
	for i, ns := range namespaces {
		g.Go(func() error {
			role, err := t.role(ctx, cs, ns)
			out[i] = role
			return err
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	return out, nil
}

// ProjectRoles returns the person's role in each project Namespace, as
// ProjectRole does.
func ProjectRoles(ctx context.Context, cs kubernetes.Interface, namespaces []string) ([]rbac.Role, error) {
	return roles(ctx, cs, projectTiers, namespaces)
}

// OrganizationRoles returns the person's role in each organization
// Namespace, as OrganizationRole does.
func OrganizationRoles(ctx context.Context, cs kubernetes.Interface, namespaces []string) ([]rbac.Role, error) {
	return roles(ctx, cs, organizationTiers, namespaces)
}
