package organizations

import (
	"context"

	authorizationv1 "k8s.io/api/authorization/v1"

	"github.com/holos-run/secrets-manager/console/authz"
	"github.com/holos-run/secrets-manager/console/rbac"
	"github.com/holos-run/secrets-manager/console/rpc"
)

// shadow asks RBAC, in the shadow mode, the question of a decision the share
// annotations made about an organization request: allowed is their decision,
// orgUsers and orgRoles the organization's grants it used, and annotationsTier
// and rbacTier the lowest organization role that allows the request under the
// share annotations and under config/rbac, which tell an expected
// disagreement. In any other mode it does nothing.
func (h *Handler) shadow(ctx context.Context, mode authz.Mode, method, name string, attr authorizationv1.ResourceAttributes, allowed bool, claims *rpc.Claims, orgUsers, orgRoles map[string]string, annotationsTier, rbacTier rbac.Role) {
	if mode != authz.ModeShadow {
		return
	}
	role := rbac.BestRoleFromGrants(claims.Email, claims.Roles, orgUsers, orgRoles)
	h.authz.Compare(ctx, mode, authz.Check{
		RPC:        method,
		Namespace:  attr.Namespace,
		Name:       name,
		Attributes: []authorizationv1.ResourceAttributes{attr},
		Allowed:    allowed,
	}.Expect(role, annotationsTier, rbacTier))
}
