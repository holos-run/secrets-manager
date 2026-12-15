package projects

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"connectrpc.com/connect"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"

	"github.com/holos-run/secrets-manager/console/authz"
	"github.com/holos-run/secrets-manager/console/rbac"
	"github.com/holos-run/secrets-manager/console/rpc"
	"github.com/holos-run/secrets-manager/console/secrets"
	consolev1 "github.com/holos-run/secrets-manager/gen/holos/console/v1"
	"github.com/holos-run/secrets-manager/gen/holos/console/v1/consolev1connect"
)

const auditResourceType = "project"

// OrgResolver resolves organization-level grants for access checks.
type OrgResolver interface {
	GetOrgGrants(ctx context.Context, org string) (users, roles map[string]string, err error)
}

// Handler implements the ProjectService.
type Handler struct {
	consolev1connect.UnimplementedProjectServiceHandler
	k8s         *K8sClient
	orgResolver OrgResolver
	authz       *authz.Authorizer
}

// NewHandler creates a new ProjectService handler.
func NewHandler(k8s *K8sClient, orgResolver OrgResolver) *Handler {
	return &Handler{k8s: k8s, orgResolver: orgResolver}
}

// ListProjects returns all projects the user has access to.
func (h *Handler) ListProjects(
	ctx context.Context,
	req *connect.Request[consolev1.ListProjectsRequest],
) (*connect.Response[consolev1.ListProjectsResponse], error) {
	claims := rpc.ClaimsFromContext(ctx)
	if claims == nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("authentication required"))
	}
	mode := h.authz.Mode()
	if mode == authz.ModeKubernetes {
		return h.listProjectsAsPerson(ctx, claims, req.Msg.Organization)
	}

	allProjects, err := h.k8s.ListProjects(ctx, req.Msg.Organization)
	if err != nil {
		return nil, mapK8sError(err)
	}

	now := time.Now()
	var result []*consolev1.Project
	var checks []authz.Check
	for _, ns := range allProjects {
		shareUsers, _ := GetShareUsers(h.k8s.Resolver, ns)
		shareRoles, _ := GetShareRoles(h.k8s.Resolver, ns)
		activeUsers := secrets.ActiveGrantsMap(shareUsers, now)
		activeRoles := secrets.ActiveGrantsMap(shareRoles, now)

		// Check project-level grants
		listed := CheckProjectListAccess(claims.Email, claims.Roles, activeUsers, activeRoles) == nil ||
			h.checkAccessWithOrg(claims.Email, claims.Roles, activeUsers, activeRoles, rbac.PermissionProjectsList) == nil
		if mode == authz.ModeShadow {
			// The membership question the kubernetes mode asks of each project.
			role := rbac.BestRoleFromGrants(claims.Email, claims.Roles, activeUsers, activeRoles)
			checks = append(checks, authz.Check{
				RPC:        "ListProjects",
				Namespace:  ns.Name,
				Attributes: []authorizationv1.ResourceAttributes{authz.Project("get", ns.Name)},
				Allowed:    listed,
			}.Expect(role, rbac.RoleViewer, rbac.RoleViewer))
		}
		if !listed {
			continue
		}

		userRole := h.bestRoleWithOrg(claims.Email, claims.Roles, activeUsers, activeRoles, ns)
		result = append(result, h.buildProject(ns, shareUsers, shareRoles, userRole))
	}

	h.authz.Compare(ctx, mode, checks...)

	slog.InfoContext(ctx, "projects listed",
		slog.String("action", "project_list"),
		slog.String("resource_type", auditResourceType),
		slog.String("organization", req.Msg.Organization),
		slog.String("sub", claims.Sub),
		slog.String("email", claims.Email),
		slog.Int("total", len(result)),
	)

	return connect.NewResponse(&consolev1.ListProjectsResponse{
		Projects: result,
	}), nil
}

// GetProject retrieves a project by name.
func (h *Handler) GetProject(
	ctx context.Context,
	req *connect.Request[consolev1.GetProjectRequest],
) (*connect.Response[consolev1.GetProjectResponse], error) {
	if req.Msg.Name == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("project name is required"))
	}

	claims := rpc.ClaimsFromContext(ctx)
	if claims == nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("authentication required"))
	}

	mode := h.authz.Mode()
	if mode == authz.ModeKubernetes {
		ns, role, err := h.getProjectAsPerson(ctx, claims, req.Msg.Name, "project_read")
		if err != nil {
			return nil, err
		}
		p := h.buildProject(ns, nil, nil, role)
		cs, err := h.authz.Clientset(ctx)
		if err != nil {
			return nil, err
		}
		if err := h.withGrants(ctx, p, cs, req.Msg.Name); err != nil {
			return nil, err
		}
		return connect.NewResponse(&consolev1.GetProjectResponse{Project: p}), nil
	}

	ns, err := h.k8s.GetProject(ctx, req.Msg.Name)
	if err != nil {
		return nil, mapK8sError(err)
	}

	shareUsers, _ := GetShareUsers(h.k8s.Resolver, ns)
	shareRoles, _ := GetShareRoles(h.k8s.Resolver, ns)
	now := time.Now()
	activeUsers := secrets.ActiveGrantsMap(shareUsers, now)
	activeRoles := secrets.ActiveGrantsMap(shareRoles, now)

	org := GetOrganization(h.k8s.Resolver, ns)
	err = h.checkAccessWithOrg(claims.Email, claims.Roles, activeUsers, activeRoles, rbac.PermissionProjectsRead)
	h.shadow(ctx, mode, "GetProject", req.Msg.Name, authz.Namespace("get", ns.Name), err == nil, claims, activeUsers, activeRoles, rbac.RoleViewer, rbac.RoleViewer)
	if err != nil {
		slog.WarnContext(ctx, "project access denied",
			slog.String("action", "project_read_denied"),
			slog.String("resource_type", auditResourceType),
			slog.String("project", req.Msg.Name),
			slog.String("organization", org),
			slog.String("sub", claims.Sub),
			slog.String("email", claims.Email),
		)
		return nil, err
	}

	userRole := h.bestRoleWithOrg(claims.Email, claims.Roles, activeUsers, activeRoles, ns)

	slog.InfoContext(ctx, "project accessed",
		slog.String("action", "project_read"),
		slog.String("resource_type", auditResourceType),
		slog.String("project", req.Msg.Name),
		slog.String("organization", org),
		slog.String("sub", claims.Sub),
		slog.String("email", claims.Email),
	)

	return connect.NewResponse(&consolev1.GetProjectResponse{
		Project: h.buildProject(ns, shareUsers, shareRoles, userRole),
	}), nil
}

// CreateProject creates a new project.
func (h *Handler) CreateProject(
	ctx context.Context,
	req *connect.Request[consolev1.CreateProjectRequest],
) (*connect.Response[consolev1.CreateProjectResponse], error) {
	if req.Msg.Name == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("project name is required"))
	}

	claims := rpc.ClaimsFromContext(ctx)
	if claims == nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("authentication required"))
	}

	mode := h.authz.Mode()
	if mode == authz.ModeKubernetes {
		return h.createProjectAsPerson(ctx, claims, req.Msg)
	}
	// Check create access: user must be owner on at least one existing project
	// or have owner grant on the organization
	allProjects, err := h.k8s.ListProjects(ctx, "")
	if err != nil {
		return nil, mapK8sError(err)
	}
	// Owning any project, or owning the organization, lets a person create
	// a project in the organization.
	byProject := CheckProjectCreateAccess(h.k8s.Resolver, claims.Email, claims.Roles, allProjects) == nil
	var byOrg error
	if !byProject || mode == authz.ModeShadow {
		orgUsers, orgRoles := h.resolveOrgGrants(ctx, req.Msg.Organization)
		byOrg = rbac.CheckAccessGrants(claims.Email, claims.Roles, orgUsers, orgRoles, rbac.PermissionProjectsCreate)
	}
	if mode == authz.ModeShadow && req.Msg.Organization != "" {
		// config/rbac lets only an owner of the organization create a
		// project in it, who also holds holos-namespace-creator, so owning
		// a project alone is an expected disagreement.
		orgNS := h.k8s.Resolver.OrgNamespace(req.Msg.Organization)
		h.authz.Compare(ctx, mode, authz.Check{
			RPC:        "CreateProject",
			Namespace:  orgNS,
			Name:       req.Msg.Name,
			Attributes: []authorizationv1.ResourceAttributes{authz.Namespaces("create"), authz.Project("create", orgNS)},
			Allowed:    byProject || byOrg == nil,
			ExpectLess: byOrg != nil,
		})
	}
	if !byProject {
		if err := byOrg; err != nil {
			slog.WarnContext(ctx, "project create denied",
				slog.String("action", "project_create_denied"),
				slog.String("resource_type", auditResourceType),
				slog.String("project", req.Msg.Name),
				slog.String("organization", req.Msg.Organization),
				slog.String("sub", claims.Sub),
				slog.String("email", claims.Email),
			)
			return nil, err
		}
	}

	// Convert proto grants to annotation grants
	shareUsers := shareGrantsToAnnotations(req.Msg.UserGrants)
	shareRoles := shareGrantsToAnnotations(req.Msg.RoleGrants)

	// Ensure creator is included as owner
	shareUsers = ensureCreatorOwner(shareUsers, claims.Email)

	// The creator owns a new project by its share annotations, which the
	// controller no longer converts in the flip window: refuse the create.
	if err := h.authz.GrantWrites(ctx, mode); err != nil {
		slog.WarnContext(ctx, "project create refused while the authorization mode changes",
			slog.String("action", "project_create_refused"),
			slog.String("resource_type", auditResourceType),
			slog.String("project", req.Msg.Name),
			slog.String("organization", req.Msg.Organization),
			slog.String("sub", claims.Sub),
			slog.String("email", claims.Email),
			slog.String("code", connect.CodeOf(err).String()),
		)
		return nil, err
	}

	created, err := h.k8s.CreateProject(ctx, req.Msg.Name, req.Msg.DisplayName, req.Msg.Description, req.Msg.Organization, shareUsers, shareRoles)
	if err != nil {
		return nil, mapK8sError(err)
	}

	slog.InfoContext(ctx, "project created",
		slog.String("action", "project_create"),
		slog.String("resource_type", auditResourceType),
		slog.String("project", req.Msg.Name),
		slog.String("organization", req.Msg.Organization),
		slog.String("sub", claims.Sub),
		slog.String("email", claims.Email),
	)

	return connect.NewResponse(&consolev1.CreateProjectResponse{
		Name:    req.Msg.Name,
		Project: h.buildProject(created, shareUsers, shareRoles, rbac.RoleOwner),
	}), nil
}

// UpdateProject updates project metadata.
func (h *Handler) UpdateProject(
	ctx context.Context,
	req *connect.Request[consolev1.UpdateProjectRequest],
) (*connect.Response[consolev1.UpdateProjectResponse], error) {
	if req.Msg.Name == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("project name is required"))
	}

	claims := rpc.ClaimsFromContext(ctx)
	if claims == nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("authentication required"))
	}
	mode := h.authz.Mode()
	if mode == authz.ModeKubernetes {
		return h.updateProjectAsPerson(ctx, claims, req.Msg)
	}

	ns, err := h.k8s.GetProject(ctx, req.Msg.Name)
	if err != nil {
		return nil, mapK8sError(err)
	}

	shareUsers, _ := GetShareUsers(h.k8s.Resolver, ns)
	shareRoles, _ := GetShareRoles(h.k8s.Resolver, ns)
	now := time.Now()
	activeUsers := secrets.ActiveGrantsMap(shareUsers, now)
	activeRoles := secrets.ActiveGrantsMap(shareRoles, now)

	org := GetOrganization(h.k8s.Resolver, ns)
	err = h.checkAccessWithOrg(claims.Email, claims.Roles, activeUsers, activeRoles, rbac.PermissionProjectsWrite)
	h.shadow(ctx, mode, "UpdateProject", req.Msg.Name, authz.Namespace("update", ns.Name), err == nil, claims, activeUsers, activeRoles, rbac.RoleEditor, rbac.RoleOwner)
	if err != nil {
		slog.WarnContext(ctx, "project update denied",
			slog.String("action", "project_update_denied"),
			slog.String("resource_type", auditResourceType),
			slog.String("project", req.Msg.Name),
			slog.String("organization", org),
			slog.String("sub", claims.Sub),
			slog.String("email", claims.Email),
		)
		return nil, err
	}

	if _, err := h.k8s.UpdateProject(ctx, req.Msg.Name, req.Msg.DisplayName, req.Msg.Description); err != nil {
		return nil, mapK8sError(err)
	}

	slog.InfoContext(ctx, "project updated",
		slog.String("action", "project_update"),
		slog.String("resource_type", auditResourceType),
		slog.String("project", req.Msg.Name),
		slog.String("organization", org),
		slog.String("sub", claims.Sub),
		slog.String("email", claims.Email),
	)

	return connect.NewResponse(&consolev1.UpdateProjectResponse{}), nil
}

// DeleteProject deletes a managed namespace.
func (h *Handler) DeleteProject(
	ctx context.Context,
	req *connect.Request[consolev1.DeleteProjectRequest],
) (*connect.Response[consolev1.DeleteProjectResponse], error) {
	if req.Msg.Name == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("project name is required"))
	}

	claims := rpc.ClaimsFromContext(ctx)
	if claims == nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("authentication required"))
	}
	mode := h.authz.Mode()
	if mode == authz.ModeKubernetes {
		return h.deleteProjectAsPerson(ctx, claims, req.Msg.Name)
	}

	ns, err := h.k8s.GetProject(ctx, req.Msg.Name)
	if err != nil {
		return nil, mapK8sError(err)
	}

	shareUsers, _ := GetShareUsers(h.k8s.Resolver, ns)
	shareRoles, _ := GetShareRoles(h.k8s.Resolver, ns)
	now := time.Now()
	activeUsers := secrets.ActiveGrantsMap(shareUsers, now)
	activeRoles := secrets.ActiveGrantsMap(shareRoles, now)

	org := GetOrganization(h.k8s.Resolver, ns)
	err = h.checkAccessWithOrg(claims.Email, claims.Roles, activeUsers, activeRoles, rbac.PermissionProjectsDelete)
	h.shadow(ctx, mode, "DeleteProject", req.Msg.Name, authz.Namespace("delete", ns.Name), err == nil, claims, activeUsers, activeRoles, rbac.RoleOwner, rbac.RoleOwner)
	if err != nil {
		slog.WarnContext(ctx, "project delete denied",
			slog.String("action", "project_delete_denied"),
			slog.String("resource_type", auditResourceType),
			slog.String("project", req.Msg.Name),
			slog.String("organization", org),
			slog.String("sub", claims.Sub),
			slog.String("email", claims.Email),
		)
		return nil, err
	}

	if err := h.k8s.DeleteProject(ctx, req.Msg.Name); err != nil {
		return nil, mapK8sError(err)
	}

	slog.InfoContext(ctx, "project deleted",
		slog.String("action", "project_delete"),
		slog.String("resource_type", auditResourceType),
		slog.String("project", req.Msg.Name),
		slog.String("organization", org),
		slog.String("sub", claims.Sub),
		slog.String("email", claims.Email),
	)

	return connect.NewResponse(&consolev1.DeleteProjectResponse{}), nil
}

// UpdateProjectSharing updates the sharing grants on a project.
func (h *Handler) UpdateProjectSharing(
	ctx context.Context,
	req *connect.Request[consolev1.UpdateProjectSharingRequest],
) (*connect.Response[consolev1.UpdateProjectSharingResponse], error) {
	if req.Msg.Name == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("project name is required"))
	}

	claims := rpc.ClaimsFromContext(ctx)
	if claims == nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("authentication required"))
	}
	mode := h.authz.Mode()
	if mode == authz.ModeKubernetes {
		return h.updateProjectSharingAsPerson(ctx, claims, req.Msg)
	}

	ns, err := h.k8s.GetProject(ctx, req.Msg.Name)
	if err != nil {
		return nil, mapK8sError(err)
	}

	shareUsers, _ := GetShareUsers(h.k8s.Resolver, ns)
	shareRoles, _ := GetShareRoles(h.k8s.Resolver, ns)
	now := time.Now()
	activeUsers := secrets.ActiveGrantsMap(shareUsers, now)
	activeRoles := secrets.ActiveGrantsMap(shareRoles, now)

	org := GetOrganization(h.k8s.Resolver, ns)
	err = h.checkAccessWithOrg(claims.Email, claims.Roles, activeUsers, activeRoles, rbac.PermissionProjectsAdmin)
	h.shadow(ctx, mode, "UpdateProjectSharing", req.Msg.Name, authz.RoleBindings("create", ns.Name), err == nil, claims, activeUsers, activeRoles, rbac.RoleOwner, rbac.RoleOwner)
	if err != nil {
		slog.WarnContext(ctx, "project sharing update denied",
			slog.String("action", "project_sharing_denied"),
			slog.String("resource_type", auditResourceType),
			slog.String("project", req.Msg.Name),
			slog.String("organization", org),
			slog.String("sub", claims.Sub),
			slog.String("email", claims.Email),
		)
		return nil, err
	}

	newShareUsers := shareGrantsToAnnotations(req.Msg.UserGrants)
	newShareRoles := shareGrantsToAnnotations(req.Msg.RoleGrants)

	if err := h.authz.GrantWrites(ctx, mode); err != nil {
		slog.WarnContext(ctx, "project sharing update refused while the authorization mode changes",
			slog.String("action", "project_sharing_refused"),
			slog.String("resource_type", auditResourceType),
			slog.String("project", req.Msg.Name),
			slog.String("organization", org),
			slog.String("sub", claims.Sub),
			slog.String("email", claims.Email),
			slog.String("code", connect.CodeOf(err).String()),
		)
		return nil, err
	}

	updated, err := h.k8s.UpdateProjectSharing(ctx, req.Msg.Name, newShareUsers, newShareRoles)
	if err != nil {
		return nil, mapK8sError(err)
	}

	slog.InfoContext(ctx, "project sharing updated",
		slog.String("action", "project_sharing_update"),
		slog.String("resource_type", auditResourceType),
		slog.String("project", req.Msg.Name),
		slog.String("organization", org),
		slog.String("sub", claims.Sub),
		slog.String("email", claims.Email),
	)

	updatedUsers, _ := GetShareUsers(h.k8s.Resolver, updated)
	updatedRoles, _ := GetShareRoles(h.k8s.Resolver, updated)
	updatedActiveUsers := secrets.ActiveGrantsMap(updatedUsers, now)
	updatedActiveGroups := secrets.ActiveGrantsMap(updatedRoles, now)
	userRole := rbac.BestRoleFromGrants(claims.Email, claims.Roles, updatedActiveUsers, updatedActiveGroups)

	return connect.NewResponse(&consolev1.UpdateProjectSharingResponse{
		Project: h.buildProject(updated, updatedUsers, updatedRoles, userRole),
	}), nil
}

// UpdateProjectDefaultSharing updates the default sharing grants on a project.
func (h *Handler) UpdateProjectDefaultSharing(
	ctx context.Context,
	req *connect.Request[consolev1.UpdateProjectDefaultSharingRequest],
) (*connect.Response[consolev1.UpdateProjectDefaultSharingResponse], error) {
	if req.Msg.Name == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("project name is required"))
	}

	claims := rpc.ClaimsFromContext(ctx)
	if claims == nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("authentication required"))
	}
	mode := h.authz.Mode()
	if mode == authz.ModeKubernetes {
		return h.updateProjectDefaultSharingAsPerson(ctx, claims, req.Msg)
	}

	ns, err := h.k8s.GetProject(ctx, req.Msg.Name)
	if err != nil {
		return nil, mapK8sError(err)
	}

	shareUsers, _ := GetShareUsers(h.k8s.Resolver, ns)
	shareRoles, _ := GetShareRoles(h.k8s.Resolver, ns)
	now := time.Now()
	activeUsers := secrets.ActiveGrantsMap(shareUsers, now)
	activeRoles := secrets.ActiveGrantsMap(shareRoles, now)

	org := GetOrganization(h.k8s.Resolver, ns)
	err = h.checkAccessWithOrg(claims.Email, claims.Roles, activeUsers, activeRoles, rbac.PermissionProjectsAdmin)
	h.shadow(ctx, mode, "UpdateProjectDefaultSharing", req.Msg.Name, authz.Project("update", ns.Name), err == nil, claims, activeUsers, activeRoles, rbac.RoleOwner, rbac.RoleOwner)
	if err != nil {
		slog.WarnContext(ctx, "project default sharing update denied",
			slog.String("action", "project_default_sharing_denied"),
			slog.String("resource_type", auditResourceType),
			slog.String("project", req.Msg.Name),
			slog.String("organization", org),
			slog.String("sub", claims.Sub),
			slog.String("email", claims.Email),
		)
		return nil, err
	}

	newDefaultUsers := shareGrantsToAnnotations(req.Msg.DefaultUserGrants)
	newDefaultRoles := shareGrantsToAnnotations(req.Msg.DefaultRoleGrants)

	updated, err := h.k8s.UpdateProjectDefaultSharing(ctx, req.Msg.Name, newDefaultUsers, newDefaultRoles)
	if err != nil {
		return nil, mapK8sError(err)
	}

	slog.InfoContext(ctx, "project default sharing updated",
		slog.String("action", "project_default_sharing_update"),
		slog.String("resource_type", auditResourceType),
		slog.String("project", req.Msg.Name),
		slog.String("organization", org),
		slog.String("sub", claims.Sub),
		slog.String("email", claims.Email),
	)

	updatedShareUsers, _ := GetShareUsers(h.k8s.Resolver, updated)
	updatedShareRoles, _ := GetShareRoles(h.k8s.Resolver, updated)
	updatedActiveUsers := secrets.ActiveGrantsMap(updatedShareUsers, now)
	updatedActiveRoles := secrets.ActiveGrantsMap(updatedShareRoles, now)
	userRole := rbac.BestRoleFromGrants(claims.Email, claims.Roles, updatedActiveUsers, updatedActiveRoles)

	return connect.NewResponse(&consolev1.UpdateProjectDefaultSharingResponse{
		Project: h.buildProject(updated, updatedShareUsers, updatedShareRoles, userRole),
	}), nil
}

// GetProjectRaw retrieves the full Kubernetes Namespace object as verbatim JSON.
func (h *Handler) GetProjectRaw(
	ctx context.Context,
	req *connect.Request[consolev1.GetProjectRawRequest],
) (*connect.Response[consolev1.GetProjectRawResponse], error) {
	if req.Msg.Name == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("project name is required"))
	}

	claims := rpc.ClaimsFromContext(ctx)
	if claims == nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("authentication required"))
	}
	mode := h.authz.Mode()
	if mode == authz.ModeKubernetes {
		return h.getProjectRawAsPerson(ctx, claims, req.Msg.Name)
	}

	ns, err := h.k8s.GetProject(ctx, req.Msg.Name)
	if err != nil {
		return nil, mapK8sError(err)
	}

	shareUsers, _ := GetShareUsers(h.k8s.Resolver, ns)
	shareRoles, _ := GetShareRoles(h.k8s.Resolver, ns)
	now := time.Now()
	activeUsers := secrets.ActiveGrantsMap(shareUsers, now)
	activeRoles := secrets.ActiveGrantsMap(shareRoles, now)

	org := GetOrganization(h.k8s.Resolver, ns)
	err = h.checkAccessWithOrg(claims.Email, claims.Roles, activeUsers, activeRoles, rbac.PermissionProjectsRead)
	h.shadow(ctx, mode, "GetProjectRaw", req.Msg.Name, authz.Namespace("get", ns.Name), err == nil, claims, activeUsers, activeRoles, rbac.RoleViewer, rbac.RoleViewer)
	if err != nil {
		slog.WarnContext(ctx, "project raw access denied",
			slog.String("action", "project_raw_denied"),
			slog.String("resource_type", auditResourceType),
			slog.String("project", req.Msg.Name),
			slog.String("organization", org),
			slog.String("sub", claims.Sub),
			slog.String("email", claims.Email),
		)
		return nil, err
	}

	slog.InfoContext(ctx, "project raw accessed",
		slog.String("action", "project_raw"),
		slog.String("resource_type", auditResourceType),
		slog.String("project", req.Msg.Name),
		slog.String("organization", org),
		slog.String("sub", claims.Sub),
		slog.String("email", claims.Email),
	)

	// Set apiVersion and kind (not populated by client-go on fetched objects)
	ns.APIVersion = "v1"
	ns.Kind = "Namespace"

	raw, err := json.Marshal(ns)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("marshaling namespace to JSON: %w", err))
	}

	return connect.NewResponse(&consolev1.GetProjectRawResponse{
		Raw: string(raw),
	}), nil
}

// buildProject creates a Project proto message from a namespace.
func (h *Handler) buildProject(ns interface{ GetName() string }, shareUsers, shareRoles []secrets.AnnotationGrant, userRole rbac.Role) *consolev1.Project {
	p := &consolev1.Project{
		UserGrants: annotationGrantsToProto(shareUsers),
		RoleGrants: annotationGrantsToProto(shareRoles),
		UserRole:   consolev1.Role(userRole),
	}

	// Type-assert to get annotations and labels for metadata
	type annotated interface {
		GetAnnotations() map[string]string
	}
	type labeled interface {
		GetLabels() map[string]string
	}
	if a, ok := ns.(annotated); ok {
		annotations := a.GetAnnotations()
		if annotations != nil {
			p.DisplayName = annotations[h.k8s.Resolver.DisplayNameAnnotation()]
			p.Description = annotations[h.k8s.Resolver.DescriptionAnnotation()]
		}
		// Populate default sharing grants from annotations
		if nsTyped, ok := ns.(*corev1.Namespace); ok {
			if defaultUsers, err := GetDefaultShareUsers(h.k8s.Resolver, nsTyped); err == nil {
				p.DefaultUserGrants = annotationGrantsToProto(defaultUsers)
			}
			if defaultRoles, err := GetDefaultShareRoles(h.k8s.Resolver, nsTyped); err == nil {
				p.DefaultRoleGrants = annotationGrantsToProto(defaultRoles)
			}
		}
	}
	if l, ok := ns.(labeled); ok {
		labels := l.GetLabels()
		if labels != nil {
			p.Organization = labels[h.k8s.Resolver.OrganizationLabel()]
			p.Name = labels[h.k8s.Resolver.ProjectLabel()]
		}
	}
	// Fallback: derive project name from namespace if label is missing (pre-label namespaces)
	if p.Name == "" {
		name, err := h.k8s.Resolver.ProjectFromNamespace(ns.GetName())
		if err != nil {
			slog.Warn("project namespace missing label and prefix mismatch",
				slog.String("namespace", ns.GetName()),
				slog.String("label", h.k8s.Resolver.ProjectLabel()),
				slog.Any("error", err),
			)
		} else {
			p.Name = name
			slog.Warn("project namespace missing label, falling back to namespace parsing",
				slog.String("namespace", ns.GetName()),
				slog.String("label", h.k8s.Resolver.ProjectLabel()),
			)
		}
	}

	return p
}

// resolveOrgGrants returns the active grant maps for the given organization.
// Returns nil maps if no org resolver is configured or org is empty.
func (h *Handler) resolveOrgGrants(ctx context.Context, org string) (map[string]string, map[string]string) {
	if h.orgResolver == nil || org == "" {
		return nil, nil
	}
	users, roles, err := h.orgResolver.GetOrgGrants(ctx, org)
	if err != nil {
		slog.WarnContext(ctx, "failed to resolve org grants",
			slog.String("organization", org),
			slog.Any("error", err),
		)
		return nil, nil
	}
	return users, roles
}

// checkAccessWithOrg checks project-level grants. Organization grants do not
// cascade to project operations (see docs/adrs/007-org-grants-no-cascade.md).
func (h *Handler) checkAccessWithOrg(
	email string,
	roles []string,
	projUsers, projRoles map[string]string,
	permission rbac.Permission,
) error {
	if err := rbac.CheckAccessGrants(email, roles, projUsers, projRoles, permission); err == nil {
		return nil
	}
	return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("RBAC: authorization denied"))
}

// bestRoleWithOrg returns the best role from project grants and org grants.
func (h *Handler) bestRoleWithOrg(email string, roles []string, projUsers, projRoles map[string]string, ns *corev1.Namespace) rbac.Role {
	projRole := rbac.BestRoleFromGrants(email, roles, projUsers, projRoles)
	orgUsers, orgRoles := h.resolveOrgGrants(context.Background(), GetOrganization(h.k8s.Resolver, ns))
	orgRole := rbac.BestRoleFromGrants(email, roles, orgUsers, orgRoles)
	if rbac.RoleLevel(orgRole) > rbac.RoleLevel(projRole) {
		return orgRole
	}
	return projRole
}

// shareGrantsToAnnotations converts proto ShareGrant slices to annotation grants.
func shareGrantsToAnnotations(grants []*consolev1.ShareGrant) []secrets.AnnotationGrant {
	result := make([]secrets.AnnotationGrant, 0, len(grants))
	for _, g := range grants {
		if g.Principal != "" {
			ag := secrets.AnnotationGrant{
				Principal: g.Principal,
				Role:      strings.ToLower(g.Role.String()[len("ROLE_"):]),
			}
			if g.Nbf != nil {
				nbf := *g.Nbf
				ag.Nbf = &nbf
			}
			if g.Exp != nil {
				exp := *g.Exp
				ag.Exp = &exp
			}
			result = append(result, ag)
		}
	}
	return secrets.DeduplicateGrants(result)
}

// annotationGrantsToProto converts annotation grants to proto ShareGrant slices.
func annotationGrantsToProto(grants []secrets.AnnotationGrant) []*consolev1.ShareGrant {
	result := make([]*consolev1.ShareGrant, 0, len(grants))
	for _, g := range grants {
		sg := &consolev1.ShareGrant{
			Principal: g.Principal,
			Role:      protoRoleFromString(g.Role),
		}
		if g.Nbf != nil {
			nbf := *g.Nbf
			sg.Nbf = &nbf
		}
		if g.Exp != nil {
			exp := *g.Exp
			sg.Exp = &exp
		}
		result = append(result, sg)
	}
	return result
}

func protoRoleFromString(s string) consolev1.Role {
	switch strings.ToLower(s) {
	case "viewer":
		return consolev1.Role_ROLE_VIEWER
	case "editor":
		return consolev1.Role_ROLE_EDITOR
	case "owner":
		return consolev1.Role_ROLE_OWNER
	default:
		return consolev1.Role_ROLE_UNSPECIFIED
	}
}

// ensureCreatorOwner ensures the creator email is in the share-users list as owner.
func ensureCreatorOwner(shareUsers []secrets.AnnotationGrant, email string) []secrets.AnnotationGrant {
	emailLower := strings.ToLower(email)
	for _, g := range shareUsers {
		if strings.ToLower(g.Principal) == emailLower && strings.ToLower(g.Role) == "owner" {
			return shareUsers
		}
	}
	return append(shareUsers, secrets.AnnotationGrant{Principal: email, Role: "owner"})
}

// mapK8sError converts Kubernetes API errors to ConnectRPC errors.
func mapK8sError(err error) error {
	if errors.IsNotFound(err) {
		return connect.NewError(connect.CodeNotFound, err)
	}
	if errors.IsAlreadyExists(err) {
		return connect.NewError(connect.CodeAlreadyExists, err)
	}
	if errors.IsForbidden(err) {
		return connect.NewError(connect.CodePermissionDenied, err)
	}
	if errors.IsUnauthorized(err) {
		return connect.NewError(connect.CodeUnauthenticated, err)
	}
	if errors.IsBadRequest(err) {
		return connect.NewError(connect.CodeInvalidArgument, err)
	}
	// Check for "not managed by" errors from our K8s layer
	if strings.Contains(err.Error(), "not managed by") {
		return connect.NewError(connect.CodeNotFound, err)
	}
	return connect.NewError(connect.CodeInternal, err)
}
