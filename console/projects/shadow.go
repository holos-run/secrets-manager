package projects

import (
	"context"

	authorizationv1 "k8s.io/api/authorization/v1"

	"github.com/holos-run/secrets-manager/console/authz"
	"github.com/holos-run/secrets-manager/console/rbac"
	"github.com/holos-run/secrets-manager/console/rpc"
)

// shadow asks RBAC, in the shadow mode, the question of a decision the share
// annotations made about a project request: allowed is their decision,
// projUsers and projRoles the project's grants it used, and annotationsTier
// and rbacTier the lowest project role that allows the request under the
// share annotations and under config/rbac, which tell an expected
// disagreement. In any other mode it does nothing.
func (h *Handler) shadow(ctx context.Context, mode authz.Mode, method, name string, attr authorizationv1.ResourceAttributes, allowed bool, claims *rpc.Claims, projUsers, projRoles map[string]string, annotationsTier, rbacTier rbac.Role) {
	if mode != authz.ModeShadow {
		return
	}
	role := rbac.BestRoleFromGrants(claims.Email, claims.Roles, projUsers, projRoles)
	h.authz.Compare(ctx, mode, authz.Check{
		RPC:        method,
		Namespace:  attr.Namespace,
		Name:       name,
		Attributes: []authorizationv1.ResourceAttributes{attr},
		Allowed:    allowed,
	}.Expect(role, annotationsTier, rbacTier))
}
