package secrets

import (
	"context"
	"log/slog"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	"github.com/holos-run/secrets-manager/console/rpc"
	"github.com/holos-run/secrets-manager/console/sharing"
	consolev1 "github.com/holos-run/secrets-manager/gen/holos/console/v1"
)

// grantWriter writes the grants of a new Secret in the kubernetes mode, as
// the person: each a RoleBinding of the Secret's per-secret viewer or editor
// Role, or a ScheduledGrant of one for a grant that starts later, named and
// owned as the controller names and owns those it writes (sharing.Writer).
//
// The API server lets a person bind a Role only if it exists and they hold
// every permission of it, and only where they may write RoleBindings: a
// project owner. The controller makes the Roles once the Secret exists, so a
// grant waits for them, and one the API server refuses fails alone; neither
// fails the create.
type grantWriter struct {
	h      *Handler
	w      *sharing.Writer
	claims *rpc.Claims
	// retry is true when the Secret was there before the request, which
	// sends a create again: its grants are written whatever the project's
	// default sharing is now, which may not be what the controller applied
	// when the Secret was created.
	retry   bool
	changes []*sharing.Change
}

// newGrantWriter returns the grantWriter of a new Secret of a project.
func (h *Handler) newGrantWriter(cs kubernetes.Interface, dyn dynamic.Interface, claims *rpc.Claims, secret *corev1.Secret, project string, now time.Time, retry bool) *grantWriter {
	return &grantWriter{
		h:      h,
		claims: claims,
		retry:  retry,
		w: &sharing.Writer{
			Config:  sharing.Config{Resolver: h.k8s.Resolver, SubjectPrefix: h.authz.SubjectPrefix},
			CS:      cs,
			Dynamic: dyn,
			Target:  sharing.Target{Namespace: secret.Namespace, Secret: secret},
			Scope:   h.scope(project),
			Need:    needOwner,
			Now:     now,
			Action:  "secret_grant",
			Audit: []slog.Attr{
				slog.String("resource_type", auditResourceType),
				slog.String("secret", secret.Name),
				slog.String("project", project),
				slog.String("sub", claims.Sub),
				slog.String("email", claims.Email),
			},
		},
	}
}

// The messages of the results of grants.
const (
	msgCreator = "the creator's project role already holds more than a grant of the Secret"
	msgDefault = "a default grant of the project, which the controller applies to every new Secret"
)

// plan returns a result for each grant of the request, in order, and keeps
// the changes to write. The creator's own grant is skipped: their project
// role holds more than a per-secret Role. So is, on a new Secret, a grant
// identical to one of the project's default grants the controller applies
// to it: it writes the same RoleBinding.
func (g *grantWriter) plan(ctx context.Context, users, roles []*consolev1.ShareGrant) (userResults, roleResults []*consolev1.GrantResult) {
	var defaultUsers, defaultRoles []AnnotationGrant
	if len(users)+len(roles) > 0 && !g.retry {
		var err error
		defaultUsers, defaultRoles, err = g.h.defaultGrantsAsPerson(ctx, g.w.CS, g.w.Target.Secret)
		if err != nil {
			// Without them every grant is written as the person asked.
			slog.WarnContext(ctx, "reading the default sharing of a project as the person",
				slog.String("namespace", g.w.Target.Namespace), slog.Any("error", err))
		}
	}
	for _, sg := range users {
		userResults = append(userResults, g.planOne(rbacv1.UserKind, sg, defaultUsers))
	}
	for _, sg := range roles {
		roleResults = append(roleResults, g.planOne(rbacv1.GroupKind, sg, defaultRoles))
	}
	return userResults, roleResults
}

func (g *grantWriter) planOne(kind string, sg *consolev1.ShareGrant, defaults []AnnotationGrant) *consolev1.GrantResult {
	grant := AnnotationGrant{Principal: sg.Principal, Role: sharing.RoleName(sg.Role), Nbf: sg.Nbf, Exp: sg.Exp}
	skip := func(msg string) *consolev1.GrantResult {
		return &consolev1.GrantResult{Grant: sg, State: consolev1.GrantState_GRANT_STATE_SKIPPED, Message: msg}
	}
	switch {
	case kind == rbacv1.UserKind && strings.EqualFold(sg.Principal, g.claims.Email):
		return skip(msgCreator)
	case containsGrant(defaults, grant):
		return skip(msgDefault)
	}
	c := g.w.Change(kind, sg)
	g.changes = append(g.changes, c)
	return c.Result
}

// write writes the planned changes, again with a backoff while a Role is
// missing, up to timeout, and reports whether any grant is still pending.
func (g *grantWriter) write(ctx context.Context, timeout time.Duration) bool {
	return g.w.Write(ctx, g.changes, timeout)
}

// grantsOnlyAnnotationsCarry reports whether a new Secret's grants, in
// the annotations or shadow mode, hold one that only its share annotations
// would carry, which the kubernetes mode would write as a RoleBinding: a
// grant that has not expired, other than the creator's own user grant,
// which their project role holds more than, and other than a grant
// identical to a default grant of the project, which the controller applies
// to a new Secret in the kubernetes mode. In the flip window such a grant
// would be lost (authz.GrantsLost).
func grantsOnlyAnnotationsCarry(creator string, users, roles, defaultUsers, defaultRoles []AnnotationGrant, now time.Time) bool {
	carries := func(grants, defaults []AnnotationGrant, user bool) bool {
		for _, g := range grants {
			switch {
			case g.Exp != nil && *g.Exp <= now.Unix():
			case user && strings.EqualFold(g.Principal, creator):
			case containsGrant(defaults, g):
			default:
				return true
			}
		}
		return false
	}
	return carries(users, defaultUsers, true) || carries(roles, defaultRoles, false)
}
