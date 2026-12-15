package secrets

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"connectrpc.com/connect"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/holos-run/secrets-manager/console/authz"
	"github.com/holos-run/secrets-manager/console/bindings"
	"github.com/holos-run/secrets-manager/console/rpc"
	consolev1 "github.com/holos-run/secrets-manager/gen/holos/console/v1"
)

// grantWriter writes the grants of a new Secret in the kubernetes mode, as
// the person: each a RoleBinding of the Secret's per-secret viewer or editor
// Role, named and owned as the controller names and owns those it writes.
//
// The API server lets a person bind a Role only if it exists and they hold
// every permission of it, and only where they may write RoleBindings: a
// project owner. The controller makes the Roles once the Secret exists, so a
// grant waits for them, and one the API server refuses fails alone; neither
// fails the create.
type grantWriter struct {
	h       *Handler
	cs      kubernetes.Interface
	claims  *rpc.Claims
	secret  *corev1.Secret
	project string
	prefix  string
	now     time.Time
	// retry is true when the Secret was there before the request, which
	// sends a create again: its grants are written whatever the project's
	// default sharing is now, which may not be what the controller applied
	// when the Secret was created.
	retry  bool
	writes []*grantWrite
}

// grantWrite is a RoleBinding to write, and the result of its grant.
type grantWrite struct {
	result  *consolev1.GrantResult
	binding *rbacv1.RoleBinding
	note    string
}

// The messages of the results of grants.
const (
	msgCreator  = "the creator's project role already holds more than a grant of the Secret"
	msgDefault  = "a default grant of the project, which the controller applies to every new Secret"
	msgExpired  = "expired"
	msgLater    = "a grant that starts later is not available in the kubernetes authorization mode yet"
	msgPending  = "waiting for the controller to make the Secret's roles; send the request again to write it"
	msgEarlier  = "waiting for the garbage collector to delete the binding of an earlier Secret of the name; send the request again to write it"
	msgAsEditor = "written as editor of the Secret: deleting and sharing a Secret are for the project's owners"
)

// plan returns a result for each grant of the request, in order, and keeps
// the RoleBindings to write. The creator's own grant is skipped: their
// project role holds more than a per-secret Role. So is an expired grant,
// and, on a new Secret, a grant identical to one of the project's default
// grants the controller applies to it: it writes the same RoleBinding.
func (g *grantWriter) plan(ctx context.Context, users, roles []*consolev1.ShareGrant) (userResults, roleResults []*consolev1.GrantResult) {
	var defaultUsers, defaultRoles []AnnotationGrant
	if len(users)+len(roles) > 0 && !g.retry {
		var err error
		defaultUsers, defaultRoles, err = g.h.defaultGrantsAsPerson(ctx, g.cs, g.secret)
		if err != nil {
			// Without them every grant is written as the person asked.
			slog.WarnContext(ctx, "reading the default sharing of a project as the person",
				slog.String("project", g.project), slog.Any("error", err))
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
	result := &consolev1.GrantResult{Grant: sg}
	end := func(state consolev1.GrantState, msg string) *consolev1.GrantResult {
		result.State = state
		result.Message = msg
		return result
	}
	role := roleName(sg.Role)
	grant := AnnotationGrant{Principal: sg.Principal, Role: role, Nbf: sg.Nbf, Exp: sg.Exp}
	switch {
	case kind == rbacv1.UserKind && strings.EqualFold(sg.Principal, g.claims.Email):
		return end(consolev1.GrantState_GRANT_STATE_SKIPPED, msgCreator)
	case containsGrant(defaults, grant):
		return end(consolev1.GrantState_GRANT_STATE_SKIPPED, msgDefault)
	case sg.Exp != nil && *sg.Exp <= g.now.Unix():
		return end(consolev1.GrantState_GRANT_STATE_SKIPPED, msgExpired)
	case sg.Nbf != nil && *sg.Nbf > g.now.Unix():
		return end(consolev1.GrantState_GRANT_STATE_FAILED, msgLater)
	}
	tier := bindings.SecretTier(role)
	if tier == "" {
		return end(consolev1.GrantState_GRANT_STATE_FAILED, fmt.Sprintf("unknown role %q: a grant is viewer, editor or owner", role))
	}
	subject, err := bindings.Subject(g.prefix, kind, sg.Principal)
	if err != nil {
		return end(consolev1.GrantState_GRANT_STATE_FAILED, err.Error())
	}

	ref := rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: bindings.SecretRoleName(g.secret.Name, tier)}
	rb := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       g.secret.Namespace,
			Name:            bindings.SecretBindingName(ref.Name, subject),
			OwnerReferences: []metav1.OwnerReference{bindings.SecretOwnerReference(g.secret.Name, g.secret.UID, false)},
		},
		RoleRef:  ref,
		Subjects: []rbacv1.Subject{subject},
	}
	if sg.Exp != nil {
		rb.Annotations = map[string]string{
			g.h.k8s.Resolver.ExpiresAnnotation(): time.Unix(*sg.Exp, 0).UTC().Format(time.RFC3339),
		}
	}
	w := &grantWrite{result: result, binding: rb}
	if role == "owner" {
		w.note = msgAsEditor
	}
	g.writes = append(g.writes, w)
	return end(consolev1.GrantState_GRANT_STATE_PENDING, msgPending)
}

// write writes the planned RoleBindings, again with a backoff while a Role
// is missing, up to timeout, and reports whether any grant is still
// pending.
func (g *grantWriter) write(ctx context.Context, timeout time.Duration) bool {
	if len(g.writes) == 0 {
		return false
	}
	// The only error Await returns is that of ctx, the request's: the
	// grants not written stay pending.
	_, _ = authz.Await(ctx, timeout, func(ctx context.Context) (bool, error) {
		done := true
		for _, w := range g.writes {
			if w.result.State != consolev1.GrantState_GRANT_STATE_PENDING {
				continue
			}
			g.settle(ctx, w, bindings.Write(ctx, g.cs, w.binding, g.h.k8s.Resolver.ExpiresAnnotation()))
			done = done && w.result.State != consolev1.GrantState_GRANT_STATE_PENDING
		}
		return done, nil
	})
	pending := false
	for _, w := range g.writes {
		pending = pending || w.result.State == consolev1.GrantState_GRANT_STATE_PENDING
	}
	return pending
}

// settle sets the result of a grant from the error of writing its
// RoleBinding. A missing Role, a binding of the name of an earlier Secret of
// the name, which the garbage collector deletes, and a busy or unreachable
// API leave it pending. A refusal, such as a person who may not write
// RoleBindings or bind the Role, or an admission policy, whose message it
// keeps, fails it, and so does a binding of the name that is not the
// grant's, such as one of another expiry.
func (g *grantWriter) settle(ctx context.Context, w *grantWrite, err error) {
	principal := w.result.Grant.Principal
	fail := func(msg string) {
		w.result.State = consolev1.GrantState_GRANT_STATE_FAILED
		w.result.Message = msg
	}
	switch {
	case err == nil:
		w.result.State = consolev1.GrantState_GRANT_STATE_WRITTEN
		w.result.Message = w.note
		slog.InfoContext(ctx, "secret grant written",
			slog.String("action", "secret_grant"),
			slog.String("resource_type", auditResourceType),
			slog.String("authorization_mode", string(authz.ModeKubernetes)),
			slog.String("secret", g.secret.Name),
			slog.String("project", g.project),
			slog.String("rolebinding", w.binding.Name),
			slog.String("role", w.binding.RoleRef.Name),
			slog.String("principal", principal),
			slog.String("sub", g.claims.Sub),
			slog.String("email", g.claims.Email),
		)
		return
	case errors.Is(err, bindings.ErrOtherExpiry):
		fail(fmt.Sprintf("a binding of this role to %s already exists with another expiry", principal))
		return
	case errors.Is(err, bindings.ErrOtherBinding):
		fail(fmt.Sprintf("a RoleBinding of the name of the grant to %s already exists, and binds another role or other subjects", principal))
		return
	case apierrors.IsAlreadyExists(err):
		w.result.Message = msgEarlier
		return
	}
	if msg, ok := authz.AdmissionDenial(err, g.h.scope(g.project)); ok {
		fail(msg)
		return
	}
	what := fmt.Sprintf("the grant to %s", principal)
	var cerr *connect.Error
	if !errors.As(authz.KubeError(err, g.h.scope(g.project), what, needOwner), &cerr) {
		return
	}
	switch cerr.Code() {
	case connect.CodePermissionDenied, connect.CodeInvalidArgument, connect.CodeInternal:
		fail(cerr.Message())
	}
}

// roleName returns the console role name of a proto Role: viewer, editor or
// owner.
func roleName(r consolev1.Role) string {
	return strings.ToLower(strings.TrimPrefix(r.String(), "ROLE_"))
}
