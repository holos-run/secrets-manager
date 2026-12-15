package projects

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	"connectrpc.com/connect"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"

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
	roles, err := h.authz.Reviews.ProjectRoles(ctx, cs, names)
	if err != nil {
		return nil, authz.KubeError(err, authz.Scope{}, "projects", "project viewer")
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
		slog.String("authorization_mode", string(authz.ModeKubernetes)),
		slog.String("organization", org),
		slog.String("sub", claims.Sub),
		slog.String("email", claims.Email),
		slog.Int("total", len(result)),
	)
	return connect.NewResponse(&consolev1.ListProjectsResponse{Projects: result}), nil
}

// The roles a Forbidden needs, as the person is told.
const (
	needViewer = "project viewer"
	needOwner  = "project owner"
)

var (
	// errSharingUnavailable is the answer to a request to share a project in
	// the kubernetes mode: a grant there is a RoleBinding, which the console
	// does not write yet.
	errSharingUnavailable = connect.NewError(connect.CodeFailedPrecondition,
		errors.New("sharing a project from the console is not available in the kubernetes authorization mode yet: project owners grant access with RoleBindings"))
	// errCreateUnavailable is the answer to a request to create a project in
	// the kubernetes mode.
	errCreateUnavailable = connect.NewError(connect.CodeUnimplemented,
		errors.New("creating a project from the console is not available in the kubernetes authorization mode yet"))
)

func projectName(name string) string { return fmt.Sprintf("project %q", name) }

// scope is the Namespace of a project, as KubeError shows it to the person.
func (h *Handler) scope(name string) authz.Scope {
	return authz.Scope{Namespace: h.k8s.Resolver.ProjectNamespace(name), Name: projectName(name)}
}

// asPerson returns the person's client and a K8sClient that calls the API
// as them.
func (h *Handler) asPerson(ctx context.Context) (kubernetes.Interface, *K8sClient, error) {
	cs, err := h.authz.Clientset(ctx)
	if err != nil {
		return nil, nil, err
	}
	return cs, NewK8sClient(cs, h.k8s.Resolver), nil
}

// getProjectAsPerson gets a project Namespace as the person, and their role
// in it.
func (h *Handler) getProjectAsPerson(ctx context.Context, claims *rpc.Claims, name, action string) (*corev1.Namespace, rbac.Role, error) {
	cs, k8s, err := h.asPerson(ctx)
	if err != nil {
		return nil, rbac.RoleUnspecified, err
	}
	ns, err := k8s.GetProject(ctx, name)
	if err != nil {
		err = authz.KubeError(err, h.scope(name), projectName(name), needViewer)
		if connect.CodeOf(err) == connect.CodePermissionDenied {
			h.audit(ctx, slog.LevelWarn, "project access denied", action+"_denied", claims, name, "")
		}
		return nil, rbac.RoleUnspecified, err
	}
	role, err := h.authz.Reviews.ProjectRole(ctx, cs, ns.Name)
	if err != nil {
		return nil, rbac.RoleUnspecified, authz.KubeError(err, h.scope(name), projectName(name), needViewer)
	}
	h.audit(ctx, slog.LevelInfo, "project accessed", action, claims, name, GetOrganization(h.k8s.Resolver, ns))
	return ns, role, nil
}

func (h *Handler) getProjectRawAsPerson(ctx context.Context, claims *rpc.Claims, name string) (*connect.Response[consolev1.GetProjectRawResponse], error) {
	ns, _, err := h.getProjectAsPerson(ctx, claims, name, "project_raw")
	if err != nil {
		return nil, err
	}
	ns.APIVersion = "v1"
	ns.Kind = "Namespace"
	raw, err := json.Marshal(ns)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("marshaling namespace to JSON: %w", err))
	}
	return connect.NewResponse(&consolev1.GetProjectRawResponse{Raw: string(raw)}), nil
}

// updateProjectAsPerson updates the display name and description as the
// person: a project owner may, as holos-project-owner alone updates the
// Namespace.
func (h *Handler) updateProjectAsPerson(ctx context.Context, claims *rpc.Claims, msg *consolev1.UpdateProjectRequest) (*connect.Response[consolev1.UpdateProjectResponse], error) {
	_, k8s, err := h.asPerson(ctx)
	if err != nil {
		return nil, err
	}
	ns, err := k8s.UpdateProject(ctx, msg.Name, msg.DisplayName, msg.Description)
	if err != nil {
		return nil, authz.KubeError(err, h.scope(msg.Name), projectName(msg.Name), needOwner)
	}
	h.audit(ctx, slog.LevelInfo, "project updated", "project_update", claims, msg.Name, GetOrganization(h.k8s.Resolver, ns))
	return connect.NewResponse(&consolev1.UpdateProjectResponse{}), nil
}

// updateProjectDefaultSharingAsPerson writes the project's default sharing
// as the person: a project owner may, as the admission policy lets only
// holders of update projects.secrets.holos.run change it. The controller
// applies it to each new Secret in this mode.
func (h *Handler) updateProjectDefaultSharingAsPerson(ctx context.Context, claims *rpc.Claims, msg *consolev1.UpdateProjectDefaultSharingRequest) (*connect.Response[consolev1.UpdateProjectDefaultSharingResponse], error) {
	cs, k8s, err := h.asPerson(ctx)
	if err != nil {
		return nil, err
	}
	updated, err := k8s.UpdateProjectDefaultSharing(ctx, msg.Name,
		shareGrantsToAnnotations(msg.DefaultUserGrants), shareGrantsToAnnotations(msg.DefaultRoleGrants))
	if err != nil {
		return nil, authz.KubeError(err, h.scope(msg.Name), projectName(msg.Name), needOwner)
	}
	role, err := h.authz.Reviews.ProjectRole(ctx, cs, updated.Name)
	if err != nil {
		return nil, authz.KubeError(err, h.scope(msg.Name), projectName(msg.Name), needViewer)
	}
	h.audit(ctx, slog.LevelInfo, "project default sharing updated", "project_default_sharing_update", claims, msg.Name, GetOrganization(h.k8s.Resolver, updated))
	return connect.NewResponse(&consolev1.UpdateProjectDefaultSharingResponse{
		Project: h.buildProject(updated, nil, nil, role),
	}), nil
}

// deleteProjectAsPerson deletes a project Namespace as the person: a
// project owner may, as holos-project-owner deletes the Namespace it is
// bound in.
func (h *Handler) deleteProjectAsPerson(ctx context.Context, claims *rpc.Claims, name string) (*connect.Response[consolev1.DeleteProjectResponse], error) {
	_, k8s, err := h.asPerson(ctx)
	if err != nil {
		return nil, err
	}
	if err := k8s.DeleteProject(ctx, name); err != nil {
		return nil, authz.KubeError(err, h.scope(name), projectName(name), needOwner)
	}
	h.audit(ctx, slog.LevelInfo, "project deleted", "project_delete", claims, name, "")
	return connect.NewResponse(&consolev1.DeleteProjectResponse{}), nil
}

// audit logs an action on a project in the kubernetes mode.
func (h *Handler) audit(ctx context.Context, level slog.Level, msg, action string, claims *rpc.Claims, project, org string) {
	slog.Log(ctx, level, msg,
		slog.String("action", action),
		slog.String("resource_type", auditResourceType),
		slog.String("authorization_mode", string(authz.ModeKubernetes)),
		slog.String("project", project),
		slog.String("organization", org),
		slog.String("sub", claims.Sub),
		slog.String("email", claims.Email),
	)
}
