package projects

import (
	"context"
	"log/slog"

	"connectrpc.com/connect"

	"github.com/holos-run/secrets-manager/console/authz"
	"github.com/holos-run/secrets-manager/console/rbac"
	"github.com/holos-run/secrets-manager/console/rpc"
	consolev1 "github.com/holos-run/secrets-manager/gen/holos/console/v1"
)

// The kubernetes authorization mode: the console calls the API as the
// person, and the API server decides. The share annotations decide nothing,
// so a Project carries no grants from them; its default sharing, which the
// controller applies to new Secrets in this mode, it still carries.
// Organizations never cascade to their projects (ADR 007), so the person's
// role is their role in the project alone.

// WithAuthorizer sets how the handler authorizes requests in the shadow and
// kubernetes modes. Without one it runs in the annotations mode.
func (h *Handler) WithAuthorizer(a *authz.Authorizer) *Handler {
	h.authz = a
	return h
}

// listProjectsAsPerson lists the project Namespaces with the console's
// ServiceAccount, which reads no Secret, and keeps those the person is a
// member of: those where a SelfSubjectAccessReview of get
// projects.secrets.holos.run, as the person, is allowed. The same reviews
// give the person's role.
func (h *Handler) listProjectsAsPerson(ctx context.Context, claims *rpc.Claims, org string) (*connect.Response[consolev1.ListProjectsResponse], error) {
	cs, err := h.authz.Clientset(ctx)
	if err != nil {
		return nil, err
	}
	allProjects, err := h.k8s.ListProjects(ctx, org)
	if err != nil {
		return nil, mapK8sError(err)
	}
	names := make([]string, len(allProjects))
	for i, ns := range allProjects {
		names[i] = ns.Name
	}
	roles, err := authz.ProjectRoles(ctx, cs, names)
	if err != nil {
		return nil, authz.KubeError(err, "projects", "project viewer")
	}
	var result []*consolev1.Project
	for i, ns := range allProjects {
		if roles[i] == rbac.RoleUnspecified {
			continue
		}
		result = append(result, h.buildProject(ns, nil, nil, roles[i]))
	}

	slog.InfoContext(ctx, "projects listed",
		slog.String("action", "project_list"),
		slog.String("resource_type", auditResourceType),
		slog.String("authorization_mode", string(authz.Kubernetes)),
		slog.String("organization", org),
		slog.String("sub", claims.Sub),
		slog.String("email", claims.Email),
		slog.Int("total", len(result)),
	)
	return connect.NewResponse(&consolev1.ListProjectsResponse{Projects: result}), nil
}
