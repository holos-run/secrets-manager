package authz

import (
	"context"
	"crypto/sha256"
	"fmt"
	"time"

	"golang.org/x/sync/errgroup"
	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/cache"
	"k8s.io/client-go/kubernetes"

	"github.com/holos-run/secrets-manager/console/rbac"
	"github.com/holos-run/secrets-manager/console/rpc"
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

const (
	// ReviewTTL is how long a Reviewer keeps the answer of a review, allowed
	// or denied, for one ID token. A list of organizations or projects asks
	// up to three reviews of each Namespace, so a page that lists them again
	// and again asks the API server once in this window. It is the window in
	// which a revoked membership may still list a Namespace's name and role
	// badge; it never reads a Secret or decides a write, which the API server
	// decides as the person on every call.
	ReviewTTL = 30 * time.Second
	// reviewCacheSize bounds the answers a Reviewer keeps, of every ID token
	// together; past it the least recently used is dropped.
	reviewCacheSize = 10000
	// reviewConcurrency bounds the reviews one list asks at once.
	reviewConcurrency = 8
	// PendingTTL is how long a Reviewer keeps no denial of a question in a
	// Namespace a person created and is not yet bound in (Reviewer.Pending).
	PendingTTL = 5 * time.Minute
)

// Reviewer asks SelfSubjectAccessReviews as a person and keeps each answer
// for ReviewTTL, by the SHA-256 of the person's ID token and the question,
// as the API server's webhook authorizer caches its answers. A request whose
// context carries no ID token is asked every time. A nil *Reviewer caches
// nothing.
type Reviewer struct {
	answers *cache.LRUExpireCache
	ttl     time.Duration
}

// NewReviewer returns a Reviewer.
func NewReviewer() *Reviewer {
	return newReviewer(cache.NewLRUExpireCache(reviewCacheSize))
}

func newReviewer(answers *cache.LRUExpireCache) *Reviewer {
	return &Reviewer{answers: answers, ttl: ReviewTTL}
}

// reviewKey is a question of one ID token. The questions this package asks
// set no field or label selector.
type reviewKey struct {
	token       [sha256.Size]byte
	namespace   string
	verb        string
	group       string
	version     string
	resource    string
	subresource string
	name        string
}

// pendingKey marks a Namespace of one ID token as pending.
type pendingKey struct {
	token     [sha256.Size]byte
	namespace string
}

// key returns the key of a question of the person whose ID token hash is.
func key(hash [sha256.Size]byte, a authorizationv1.ResourceAttributes) reviewKey {
	return reviewKey{
		token:       hash,
		namespace:   a.Namespace,
		verb:        a.Verb,
		group:       a.Group,
		version:     a.Version,
		resource:    a.Resource,
		subresource: a.Subresource,
		name:        a.Name,
	}
}

// Allowed is the package's Allowed, with the answers kept for ReviewTTL.
// Errors are not kept.
func (r *Reviewer) Allowed(ctx context.Context, cs kubernetes.Interface, attrs ...authorizationv1.ResourceAttributes) (bool, error) {
	token, ok := rpc.IDTokenFromContext(ctx)
	if r == nil || !ok {
		return Allowed(ctx, cs, attrs...)
	}
	hash := sha256.Sum256([]byte(token.Raw))
	for _, a := range attrs {
		k := key(hash, a)
		if v, ok := r.answers.Get(k); ok {
			if !v.(bool) {
				return false, nil
			}
			continue
		}
		allowed, err := Allowed(ctx, cs, a)
		if err != nil {
			return false, err
		}
		if _, pending := r.answers.Get(pendingKey{hash, a.Namespace}); allowed || !pending {
			r.answers.Add(k, allowed, r.ttl)
		}
		if !allowed {
			return false, nil
		}
	}
	return true, nil
}

// Pending notes that the person created a Namespace and the controller has
// not bound them in it yet: for PendingTTL, Allowed keeps no denial of a
// question in it, and Pending drops those it keeps of the questions of the
// tiers, so the Namespace is listed, with the person's role, as soon as the
// controller binds them, not up to ReviewTTL later.
func (r *Reviewer) Pending(ctx context.Context, namespace string) {
	token, ok := rpc.IDTokenFromContext(ctx)
	if r == nil || !ok {
		return
	}
	hash := sha256.Sum256([]byte(token.Raw))
	r.answers.Add(pendingKey{hash, namespace}, true, PendingTTL)
	for _, t := range []tiers{projectTiers, organizationTiers} {
		for _, q := range []func(string) authorizationv1.ResourceAttributes{t.member, t.editor, t.owner} {
			if v, ok := r.answers.Get(key(hash, q(namespace))); ok && !v.(bool) {
				r.answers.Remove(key(hash, q(namespace)))
			}
		}
	}
}

// Forget drops the answers kept of the questions of the tiers in a
// Namespace for the person, so the next asks the API server: their role
// there changed, such as when they shared it and removed their own grant.
func (r *Reviewer) Forget(ctx context.Context, namespace string) {
	token, ok := rpc.IDTokenFromContext(ctx)
	if r == nil || !ok {
		return
	}
	hash := sha256.Sum256([]byte(token.Raw))
	for _, t := range []tiers{projectTiers, organizationTiers} {
		for _, q := range []func(string) authorizationv1.ResourceAttributes{t.member, t.editor, t.owner} {
			r.answers.Remove(key(hash, q(namespace)))
		}
	}
}

// fresh is the package's Allowed, asked of the API server whatever answers
// are kept. It keeps the answers that allow, in place of a denial kept from
// before, and never keeps a denial: a person waiting for the controller to
// grant them a role must not be refused it for ReviewTTL once it has.
func (r *Reviewer) fresh(ctx context.Context, cs kubernetes.Interface, attrs ...authorizationv1.ResourceAttributes) (bool, error) {
	token, ok := rpc.IDTokenFromContext(ctx)
	if r == nil || !ok {
		return Allowed(ctx, cs, attrs...)
	}
	hash := sha256.Sum256([]byte(token.Raw))
	for _, a := range attrs {
		allowed, err := Allowed(ctx, cs, a)
		if err != nil || !allowed {
			return false, err
		}
		r.answers.Add(key(hash, a), true, r.ttl)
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
func (r *Reviewer) role(ctx context.Context, cs kubernetes.Interface, t tiers, ns string) (rbac.Role, error) {
	member, err := r.Allowed(ctx, cs, t.member(ns))
	if err != nil || !member {
		return rbac.RoleUnspecified, err
	}
	owner, err := r.Allowed(ctx, cs, t.owner(ns))
	if err != nil {
		return rbac.RoleUnspecified, err
	}
	if owner {
		return rbac.RoleOwner, nil
	}
	editor, err := r.Allowed(ctx, cs, t.editor(ns))
	if err != nil {
		return rbac.RoleUnspecified, err
	}
	if editor {
		return rbac.RoleEditor, nil
	}
	return rbac.RoleViewer, nil
}

// roles returns the role of each Namespace, asking for up to
// reviewConcurrency of them at once.
func (r *Reviewer) roles(ctx context.Context, cs kubernetes.Interface, t tiers, namespaces []string) ([]rbac.Role, error) {
	out := make([]rbac.Role, len(namespaces))
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(reviewConcurrency)
	for i, ns := range namespaces {
		g.Go(func() error {
			role, err := r.role(ctx, cs, t, ns)
			out[i] = role
			return err
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	return out, nil
}

// ProjectRole returns the person's role in a project Namespace, by the
// questions that tell the holos-project roles apart, or rbac.RoleUnspecified
// if they are not a member of the project.
func (r *Reviewer) ProjectRole(ctx context.Context, cs kubernetes.Interface, namespace string) (rbac.Role, error) {
	return r.role(ctx, cs, projectTiers, namespace)
}

// OrganizationRole returns the person's role in an organization Namespace,
// by the questions that tell the holos-org roles apart, or
// rbac.RoleUnspecified if they are not a member of the organization.
func (r *Reviewer) OrganizationRole(ctx context.Context, cs kubernetes.Interface, namespace string) (rbac.Role, error) {
	return r.role(ctx, cs, organizationTiers, namespace)
}

// ProjectRoles returns the person's role in each project Namespace, as
// ProjectRole does.
func (r *Reviewer) ProjectRoles(ctx context.Context, cs kubernetes.Interface, namespaces []string) ([]rbac.Role, error) {
	return r.roles(ctx, cs, projectTiers, namespaces)
}

// AwaitProjectOwner waits up to timeout, as Await does, for the person to
// hold the owner tier of a project Namespace, such as once the controller
// has bound its creator owner. It asks the reviews of the tier without the
// kept answers, and keeps those that allow. It reports false, and no error,
// if the person does not hold it when timeout passes.
func (r *Reviewer) AwaitProjectOwner(ctx context.Context, cs kubernetes.Interface, namespace string, timeout time.Duration) (bool, error) {
	return r.awaitOwner(ctx, cs, projectTiers, namespace, timeout)
}

// AwaitOrganizationOwner is AwaitProjectOwner of an organization Namespace.
func (r *Reviewer) AwaitOrganizationOwner(ctx context.Context, cs kubernetes.Interface, namespace string, timeout time.Duration) (bool, error) {
	return r.awaitOwner(ctx, cs, organizationTiers, namespace, timeout)
}

func (r *Reviewer) awaitOwner(ctx context.Context, cs kubernetes.Interface, t tiers, ns string, timeout time.Duration) (bool, error) {
	return Await(ctx, timeout, func(ctx context.Context) (bool, error) {
		return r.fresh(ctx, cs, t.member(ns), t.owner(ns))
	})
}

// OrganizationRoles returns the person's role in each organization
// Namespace, as OrganizationRole does.
func (r *Reviewer) OrganizationRoles(ctx context.Context, cs kubernetes.Interface, namespaces []string) ([]rbac.Role, error) {
	return r.roles(ctx, cs, organizationTiers, namespaces)
}
