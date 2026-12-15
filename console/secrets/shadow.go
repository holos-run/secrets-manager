package secrets

import (
	"context"

	authorizationv1 "k8s.io/api/authorization/v1"

	"github.com/holos-run/secrets-manager/console/authz"
	"github.com/holos-run/secrets-manager/console/rbac"
	"github.com/holos-run/secrets-manager/console/rpc"
)

// shadow asks RBAC, in the shadow mode, the question of a decision the share
// annotations made about a Secret request: allowed is their decision, and
// projUsers and projRoles the project's grants it used. In any other mode it
// does nothing.
//
// A disagreement is expected when the move to RBAC causes it, which the
// person's role on the project tells. The project roles of config/rbac read
// and list every Secret of the project for a viewer, write for an editor and
// delete and share for an owner, where the share annotations cascade only
// list, write, and delete and share, and the per-secret Roles carry a
// Secret's own grants to get and update it, but never to delete or share it.
// So RBAC allowing more is expected when the project role reaches the tier
// of the verb, and allowing less when it does not and the per-secret Roles
// do not carry the verb. A create is decided by the project role alone under
// both, as no grant of a Secret that does not exist yet can allow it, so a
// disagreement about one is expected only where the project role allows it,
// and RBAC allowing less never is.
func (h *Handler) shadow(ctx context.Context, mode authz.Mode, method, name string, attr authorizationv1.ResourceAttributes, allowed bool, claims *rpc.Claims, projUsers, projRoles map[string]string) {
	if mode != authz.ModeShadow {
		return
	}
	projRole := rbac.BestRoleFromGrants(claims.Email, claims.Roles, projUsers, projRoles)
	reaches := rbac.RoleLevel(projRole) >= rbac.RoleLevel(secretTier(attr))
	carried := attr.Name != "" && attr.Resource == "secrets" && (attr.Verb == "get" || attr.Verb == "update")
	create := attr.Resource == "secrets" && attr.Verb == "create"
	h.authz.Compare(ctx, mode, authz.Check{
		RPC:        method,
		Namespace:  attr.Namespace,
		Name:       name,
		Attributes: []authorizationv1.ResourceAttributes{attr},
		Allowed:    allowed,
		ExpectMore: reaches,
		ExpectLess: !reaches && !carried && !create,
	})
}

// secretTier is the lowest project role of config/rbac that grants attr.
func secretTier(attr authorizationv1.ResourceAttributes) rbac.Role {
	if attr.Resource != "secrets" {
		// Sharing: only a project owner writes RoleBindings.
		return rbac.RoleOwner
	}
	switch attr.Verb {
	case "get", "list", "watch":
		return rbac.RoleViewer
	case "create", "update", "patch":
		return rbac.RoleEditor
	default:
		return rbac.RoleOwner
	}
}
