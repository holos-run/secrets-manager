package organizations

import (
	"context"
	"log/slog"

	"connectrpc.com/connect"
	corev1 "k8s.io/api/core/v1"

	"github.com/holos-run/secrets-manager/console/authz"
	"github.com/holos-run/secrets-manager/console/rbac"
	"github.com/holos-run/secrets-manager/console/rpc"
	consolev1 "github.com/holos-run/secrets-manager/gen/holos/console/v1"
)

// The kubernetes authorization mode: the console calls the API as the
// person, and the API server decides. The share annotations decide nothing,
// so an Organization carries no grants from them.

// WithAuthorizer sets how the handler authorizes requests in the shadow and
// kubernetes modes. Without one it runs in the annotations mode.
func (h *Handler) WithAuthorizer(a *authz.Authorizer) *Handler {
	h.authz = a
	return h
}

// listOrganizationsAsPerson lists the organization Namespaces with the
// console's ServiceAccount, which reads no Secret, and keeps those the person
// is a member of: those where a SelfSubjectAccessReview of get
// organizations.secrets.holos.run, as the person, is allowed. The same
// reviews give the person's role.
func (h *Handler) listOrganizationsAsPerson(ctx context.Context, claims *rpc.Claims) (*connect.Response[consolev1.ListOrganizationsResponse], error) {
	cs, err := h.authz.Clientset(ctx)
	if err != nil {
		return nil, err
	}
	allOrgs, err := h.k8s.ListOrganizations(ctx)
	if err != nil {
		return nil, mapK8sError(err)
	}
	roles, err := authz.OrganizationRoles(ctx, cs, namespaceNames(allOrgs))
	if err != nil {
		return nil, authz.KubeError(err, "organizations", "organization viewer")
	}
	var result []*consolev1.Organization
	for i, ns := range allOrgs {
		if roles[i] == rbac.RoleUnspecified {
			continue
		}
		result = append(result, buildOrganization(h.k8s, ns, nil, nil, roles[i]))
	}

	slog.InfoContext(ctx, "organizations listed",
		slog.String("action", "organization_list"),
		slog.String("resource_type", auditResourceType),
		slog.String("authorization_mode", string(authz.Kubernetes)),
		slog.String("sub", claims.Sub),
		slog.String("email", claims.Email),
		slog.Int("total", len(result)),
	)
	return connect.NewResponse(&consolev1.ListOrganizationsResponse{Organizations: result}), nil
}

func namespaceNames(namespaces []*corev1.Namespace) []string {
	names := make([]string, len(namespaces))
	for i, ns := range namespaces {
		names[i] = ns.Name
	}
	return names
}
