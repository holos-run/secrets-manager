package organizations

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

const auditResourceType = "organization"

// ProjectLister checks for projects linked to an organization.
type ProjectLister interface {
	ListProjects(ctx context.Context, org string) ([]*corev1.Namespace, error)
}

// Handler implements the OrganizationService.
type Handler struct {
	consolev1connect.UnimplementedOrganizationServiceHandler
	k8s             *K8sClient
	projectLister   ProjectLister
	disableCreation bool
	creatorUsers    []string
	creatorRoles    []string
	authz           *authz.Authorizer
}

// NewHandler creates a new OrganizationService handler.
// disableCreation disables the implicit organization creation grant to all
// authenticated principals. When true, only explicit creatorUsers and
// creatorRoles are allowed to create organizations.
func NewHandler(k8s *K8sClient, projectLister ProjectLister, disableCreation bool, creatorUsers, creatorRoles []string) *Handler {
	return &Handler{k8s: k8s, projectLister: projectLister, disableCreation: disableCreation, creatorUsers: creatorUsers, creatorRoles: creatorRoles}
}

// ListOrganizations returns all organizations the user has access to.
func (h *Handler) ListOrganizations(
	ctx context.Context,
	req *connect.Request[consolev1.ListOrganizationsRequest],
) (*connect.Response[consolev1.ListOrganizationsResponse], error) {
	claims := rpc.ClaimsFromContext(ctx)
	if claims == nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("authentication required"))
	}
	mode := h.authz.Mode()
	if mode == authz.ModeKubernetes {
		return h.listOrganizationsAsPerson(ctx, claims)
	}

	allOrgs, err := h.k8s.ListOrganizations(ctx)
	if err != nil {
		return nil, mapK8sError(err)
	}

	now := time.Now()
	var result []*consolev1.Organization
	var checks []authz.Check
	for _, ns := range allOrgs {
		shareUsers, _ := GetShareUsers(h.k8s.resolver, ns)
		shareRoles, _ := GetShareRoles(h.k8s.resolver, ns)
		activeUsers := secrets.ActiveGrantsMap(shareUsers, now)
		activeRoles := secrets.ActiveGrantsMap(shareRoles, now)

		listed := CheckOrgListAccess(claims.Email, claims.Roles, activeUsers, activeRoles) == nil
		userRole := rbac.BestRoleFromGrants(claims.Email, claims.Roles, activeUsers, activeRoles)
		if mode == authz.ModeShadow {
			// The membership question the kubernetes mode asks of each
			// organization.
			checks = append(checks, authz.Check{
				RPC:        "ListOrganizations",
				Namespace:  ns.Name,
				Attributes: []authorizationv1.ResourceAttributes{authz.Organization("get", ns.Name)},
				Allowed:    listed,
			}.Expect(userRole, rbac.RoleViewer, rbac.RoleViewer))
		}
		if !listed {
			continue
		}

		result = append(result, buildOrganization(h.k8s, ns, shareUsers, shareRoles, userRole))
	}

	h.authz.Compare(ctx, mode, checks...)

	slog.InfoContext(ctx, "organizations listed",
		slog.String("action", "organization_list"),
		slog.String("resource_type", auditResourceType),
		slog.String("sub", claims.Sub),
		slog.String("email", claims.Email),
		slog.Int("total", len(result)),
	)

	return connect.NewResponse(&consolev1.ListOrganizationsResponse{
		Organizations: result,
	}), nil
}

// GetOrganization retrieves an organization by name.
func (h *Handler) GetOrganization(
	ctx context.Context,
	req *connect.Request[consolev1.GetOrganizationRequest],
) (*connect.Response[consolev1.GetOrganizationResponse], error) {
	if req.Msg.Name == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("organization name is required"))
	}

	claims := rpc.ClaimsFromContext(ctx)
	if claims == nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("authentication required"))
	}
	mode := h.authz.Mode()
	if mode == authz.ModeKubernetes {
		ns, role, err := h.getOrganizationAsPerson(ctx, claims, req.Msg.Name, "organization_read")
		if err != nil {
			return nil, err
		}
		org := buildOrganization(h.k8s, ns, nil, nil, role)
		cs, err := h.authz.Clientset(ctx)
		if err != nil {
			return nil, err
		}
		if err := h.withGrants(ctx, org, cs, req.Msg.Name); err != nil {
			return nil, err
		}
		return connect.NewResponse(&consolev1.GetOrganizationResponse{Organization: org}), nil
	}

	ns, err := h.k8s.GetOrganization(ctx, req.Msg.Name)
	if err != nil {
		return nil, mapK8sError(err)
	}

	shareUsers, _ := GetShareUsers(h.k8s.resolver, ns)
	shareRoles, _ := GetShareRoles(h.k8s.resolver, ns)
	now := time.Now()
	activeUsers := secrets.ActiveGrantsMap(shareUsers, now)
	activeRoles := secrets.ActiveGrantsMap(shareRoles, now)

	err = CheckOrgReadAccess(claims.Email, claims.Roles, activeUsers, activeRoles)
	h.shadow(ctx, mode, "GetOrganization", req.Msg.Name, authz.Namespace("get", ns.Name), err == nil, claims, activeUsers, activeRoles, rbac.RoleViewer, rbac.RoleViewer)
	if err != nil {
		slog.WarnContext(ctx, "organization access denied",
			slog.String("action", "organization_read_denied"),
			slog.String("resource_type", auditResourceType),
			slog.String("organization", req.Msg.Name),
			slog.String("sub", claims.Sub),
			slog.String("email", claims.Email),
		)
		return nil, err
	}

	userRole := rbac.BestRoleFromGrants(claims.Email, claims.Roles, activeUsers, activeRoles)

	slog.InfoContext(ctx, "organization accessed",
		slog.String("action", "organization_read"),
		slog.String("resource_type", auditResourceType),
		slog.String("organization", req.Msg.Name),
		slog.String("sub", claims.Sub),
		slog.String("email", claims.Email),
	)

	return connect.NewResponse(&consolev1.GetOrganizationResponse{
		Organization: buildOrganization(h.k8s, ns, shareUsers, shareRoles, userRole),
	}), nil
}

// CreateOrganization creates a new organization.
func (h *Handler) CreateOrganization(
	ctx context.Context,
	req *connect.Request[consolev1.CreateOrganizationRequest],
) (*connect.Response[consolev1.CreateOrganizationResponse], error) {
	if req.Msg.Name == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("organization name is required"))
	}

	claims := rpc.ClaimsFromContext(ctx)
	if claims == nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("authentication required"))
	}
	mode := h.authz.Mode()
	if mode == authz.ModeKubernetes {
		return h.createOrganizationAsPerson(ctx, claims, req.Msg)
	}
	// Implicit grant: all authenticated principals can create orgs unless disabled.
	// Explicit grants via --org-creator-users/--org-creator-roles always apply.
	creator := h.isOrgCreator(claims.Email, claims.Roles)
	if mode == authz.ModeShadow {
		// config/rbac lets a holder of holos-org-creator and
		// holos-namespace-creator create an organization: the implicit grant
		// has no counterpart unless they are bound to every person.
		h.authz.Compare(ctx, mode, authz.Check{
			RPC:        "CreateOrganization",
			Name:       req.Msg.Name,
			Attributes: []authorizationv1.ResourceAttributes{authz.Namespaces("create"), authz.Organization("create", "")},
			Allowed:    !h.disableCreation || creator,
			ExpectLess: !creator,
		})
	}
	if h.disableCreation && !creator {
		slog.WarnContext(ctx, "organization create denied",
			slog.String("action", "organization_create_denied"),
			slog.String("resource_type", auditResourceType),
			slog.String("organization", req.Msg.Name),
			slog.String("sub", claims.Sub),
			slog.String("email", claims.Email),
		)
		return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("RBAC: not authorized to create organizations"))
	}

	shareUsers := shareGrantsToAnnotations(req.Msg.UserGrants)
	shareRoles := shareGrantsToAnnotations(req.Msg.RoleGrants)

	// Ensure creator is included as owner
	shareUsers = ensureCreatorOwner(shareUsers, claims.Email)

	// The creator owns a new organization by its share annotations, which the
	// controller no longer converts in the flip window: refuse the create.
	if err := h.authz.GrantWrites(ctx, mode); err != nil {
		slog.WarnContext(ctx, "organization create refused while the authorization mode changes",
			slog.String("action", "organization_create_refused"),
			slog.String("resource_type", auditResourceType),
			slog.String("organization", req.Msg.Name),
			slog.String("sub", claims.Sub),
			slog.String("email", claims.Email),
			slog.String("code", connect.CodeOf(err).String()),
		)
		return nil, err
	}

	created, err := h.k8s.CreateOrganization(ctx, req.Msg.Name, req.Msg.DisplayName, req.Msg.Description, shareUsers, shareRoles)
	if err != nil {
		return nil, mapK8sError(err)
	}

	slog.InfoContext(ctx, "organization created",
		slog.String("action", "organization_create"),
		slog.String("resource_type", auditResourceType),
		slog.String("organization", req.Msg.Name),
		slog.String("sub", claims.Sub),
		slog.String("email", claims.Email),
	)

	return connect.NewResponse(&consolev1.CreateOrganizationResponse{
		Name:         req.Msg.Name,
		Organization: buildOrganization(h.k8s, created, shareUsers, shareRoles, rbac.RoleOwner),
	}), nil
}

// UpdateOrganization updates organization metadata.
func (h *Handler) UpdateOrganization(
	ctx context.Context,
	req *connect.Request[consolev1.UpdateOrganizationRequest],
) (*connect.Response[consolev1.UpdateOrganizationResponse], error) {
	if req.Msg.Name == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("organization name is required"))
	}

	claims := rpc.ClaimsFromContext(ctx)
	if claims == nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("authentication required"))
	}
	mode := h.authz.Mode()
	if mode == authz.ModeKubernetes {
		return h.updateOrganizationAsPerson(ctx, claims, req.Msg)
	}

	ns, err := h.k8s.GetOrganization(ctx, req.Msg.Name)
	if err != nil {
		return nil, mapK8sError(err)
	}

	shareUsers, _ := GetShareUsers(h.k8s.resolver, ns)
	shareRoles, _ := GetShareRoles(h.k8s.resolver, ns)
	now := time.Now()
	activeUsers := secrets.ActiveGrantsMap(shareUsers, now)
	activeRoles := secrets.ActiveGrantsMap(shareRoles, now)

	err = CheckOrgWriteAccess(claims.Email, claims.Roles, activeUsers, activeRoles)
	h.shadow(ctx, mode, "UpdateOrganization", req.Msg.Name, authz.Namespace("update", ns.Name), err == nil, claims, activeUsers, activeRoles, rbac.RoleEditor, rbac.RoleEditor)
	if err != nil {
		slog.WarnContext(ctx, "organization update denied",
			slog.String("action", "organization_update_denied"),
			slog.String("resource_type", auditResourceType),
			slog.String("organization", req.Msg.Name),
			slog.String("sub", claims.Sub),
			slog.String("email", claims.Email),
		)
		return nil, err
	}

	if _, err := h.k8s.UpdateOrganization(ctx, req.Msg.Name, req.Msg.DisplayName, req.Msg.Description); err != nil {
		return nil, mapK8sError(err)
	}

	slog.InfoContext(ctx, "organization updated",
		slog.String("action", "organization_update"),
		slog.String("resource_type", auditResourceType),
		slog.String("organization", req.Msg.Name),
		slog.String("sub", claims.Sub),
		slog.String("email", claims.Email),
	)

	return connect.NewResponse(&consolev1.UpdateOrganizationResponse{}), nil
}

// DeleteOrganization deletes a managed organization.
func (h *Handler) DeleteOrganization(
	ctx context.Context,
	req *connect.Request[consolev1.DeleteOrganizationRequest],
) (*connect.Response[consolev1.DeleteOrganizationResponse], error) {
	if req.Msg.Name == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("organization name is required"))
	}

	claims := rpc.ClaimsFromContext(ctx)
	if claims == nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("authentication required"))
	}
	mode := h.authz.Mode()
	if mode == authz.ModeKubernetes {
		return h.deleteOrganizationAsPerson(ctx, claims, req.Msg.Name)
	}

	ns, err := h.k8s.GetOrganization(ctx, req.Msg.Name)
	if err != nil {
		return nil, mapK8sError(err)
	}

	shareUsers, _ := GetShareUsers(h.k8s.resolver, ns)
	shareRoles, _ := GetShareRoles(h.k8s.resolver, ns)
	now := time.Now()
	activeUsers := secrets.ActiveGrantsMap(shareUsers, now)
	activeRoles := secrets.ActiveGrantsMap(shareRoles, now)

	err = CheckOrgDeleteAccess(claims.Email, claims.Roles, activeUsers, activeRoles)
	h.shadow(ctx, mode, "DeleteOrganization", req.Msg.Name, authz.Namespace("delete", ns.Name), err == nil, claims, activeUsers, activeRoles, rbac.RoleOwner, rbac.RoleOwner)
	if err != nil {
		slog.WarnContext(ctx, "organization delete denied",
			slog.String("action", "organization_delete_denied"),
			slog.String("resource_type", auditResourceType),
			slog.String("organization", req.Msg.Name),
			slog.String("sub", claims.Sub),
			slog.String("email", claims.Email),
		)
		return nil, err
	}

	if err := h.checkNoProjects(ctx, req.Msg.Name); err != nil {
		return nil, err
	}

	if err := h.k8s.DeleteOrganization(ctx, req.Msg.Name); err != nil {
		return nil, mapK8sError(err)
	}

	slog.InfoContext(ctx, "organization deleted",
		slog.String("action", "organization_delete"),
		slog.String("resource_type", auditResourceType),
		slog.String("organization", req.Msg.Name),
		slog.String("sub", claims.Sub),
		slog.String("email", claims.Email),
	)

	return connect.NewResponse(&consolev1.DeleteOrganizationResponse{}), nil
}

// UpdateOrganizationSharing updates the sharing grants on an organization.
func (h *Handler) UpdateOrganizationSharing(
	ctx context.Context,
	req *connect.Request[consolev1.UpdateOrganizationSharingRequest],
) (*connect.Response[consolev1.UpdateOrganizationSharingResponse], error) {
	if req.Msg.Name == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("organization name is required"))
	}

	claims := rpc.ClaimsFromContext(ctx)
	if claims == nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("authentication required"))
	}
	mode := h.authz.Mode()
	if mode == authz.ModeKubernetes {
		return h.updateOrganizationSharingAsPerson(ctx, claims, req.Msg)
	}

	ns, err := h.k8s.GetOrganization(ctx, req.Msg.Name)
	if err != nil {
		return nil, mapK8sError(err)
	}

	shareUsers, _ := GetShareUsers(h.k8s.resolver, ns)
	shareRoles, _ := GetShareRoles(h.k8s.resolver, ns)
	now := time.Now()
	activeUsers := secrets.ActiveGrantsMap(shareUsers, now)
	activeRoles := secrets.ActiveGrantsMap(shareRoles, now)

	err = CheckOrgAdminAccess(claims.Email, claims.Roles, activeUsers, activeRoles)
	h.shadow(ctx, mode, "UpdateOrganizationSharing", req.Msg.Name, authz.RoleBindings("create", ns.Name), err == nil, claims, activeUsers, activeRoles, rbac.RoleOwner, rbac.RoleOwner)
	if err != nil {
		slog.WarnContext(ctx, "organization sharing update denied",
			slog.String("action", "organization_sharing_denied"),
			slog.String("resource_type", auditResourceType),
			slog.String("organization", req.Msg.Name),
			slog.String("sub", claims.Sub),
			slog.String("email", claims.Email),
		)
		return nil, err
	}

	newShareUsers := shareGrantsToAnnotations(req.Msg.UserGrants)
	newShareRoles := shareGrantsToAnnotations(req.Msg.RoleGrants)

	if err := h.authz.GrantWrites(ctx, mode); err != nil {
		slog.WarnContext(ctx, "organization sharing update refused while the authorization mode changes",
			slog.String("action", "organization_sharing_refused"),
			slog.String("resource_type", auditResourceType),
			slog.String("organization", req.Msg.Name),
			slog.String("sub", claims.Sub),
			slog.String("email", claims.Email),
			slog.String("code", connect.CodeOf(err).String()),
		)
		return nil, err
	}

	updated, err := h.k8s.UpdateOrganizationSharing(ctx, req.Msg.Name, newShareUsers, newShareRoles)
	if err != nil {
		return nil, mapK8sError(err)
	}

	slog.InfoContext(ctx, "organization sharing updated",
		slog.String("action", "organization_sharing_update"),
		slog.String("resource_type", auditResourceType),
		slog.String("organization", req.Msg.Name),
		slog.String("sub", claims.Sub),
		slog.String("email", claims.Email),
	)

	updatedUsers, _ := GetShareUsers(h.k8s.resolver, updated)
	updatedRoles, _ := GetShareRoles(h.k8s.resolver, updated)
	updatedActiveUsers := secrets.ActiveGrantsMap(updatedUsers, now)
	updatedActiveGroups := secrets.ActiveGrantsMap(updatedRoles, now)
	userRole := rbac.BestRoleFromGrants(claims.Email, claims.Roles, updatedActiveUsers, updatedActiveGroups)

	return connect.NewResponse(&consolev1.UpdateOrganizationSharingResponse{
		Organization: buildOrganization(h.k8s, updated, updatedUsers, updatedRoles, userRole),
	}), nil
}

// GetOrganizationRaw retrieves the full Kubernetes Namespace object as verbatim JSON.
func (h *Handler) GetOrganizationRaw(
	ctx context.Context,
	req *connect.Request[consolev1.GetOrganizationRawRequest],
) (*connect.Response[consolev1.GetOrganizationRawResponse], error) {
	if req.Msg.Name == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("organization name is required"))
	}

	claims := rpc.ClaimsFromContext(ctx)
	if claims == nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("authentication required"))
	}
	mode := h.authz.Mode()
	if mode == authz.ModeKubernetes {
		return h.getOrganizationRawAsPerson(ctx, claims, req.Msg.Name)
	}

	ns, err := h.k8s.GetOrganization(ctx, req.Msg.Name)
	if err != nil {
		return nil, mapK8sError(err)
	}

	shareUsers, _ := GetShareUsers(h.k8s.resolver, ns)
	shareRoles, _ := GetShareRoles(h.k8s.resolver, ns)
	now := time.Now()
	activeUsers := secrets.ActiveGrantsMap(shareUsers, now)
	activeRoles := secrets.ActiveGrantsMap(shareRoles, now)

	err = CheckOrgReadAccess(claims.Email, claims.Roles, activeUsers, activeRoles)
	h.shadow(ctx, mode, "GetOrganizationRaw", req.Msg.Name, authz.Namespace("get", ns.Name), err == nil, claims, activeUsers, activeRoles, rbac.RoleViewer, rbac.RoleViewer)
	if err != nil {
		slog.WarnContext(ctx, "organization raw access denied",
			slog.String("action", "organization_raw_denied"),
			slog.String("resource_type", auditResourceType),
			slog.String("organization", req.Msg.Name),
			slog.String("sub", claims.Sub),
			slog.String("email", claims.Email),
		)
		return nil, err
	}

	slog.InfoContext(ctx, "organization raw accessed",
		slog.String("action", "organization_raw"),
		slog.String("resource_type", auditResourceType),
		slog.String("organization", req.Msg.Name),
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

	return connect.NewResponse(&consolev1.GetOrganizationRawResponse{
		Raw: string(raw),
	}), nil
}

// checkNoProjects refuses to delete an organization that has projects.
func (h *Handler) checkNoProjects(ctx context.Context, org string) error {
	if h.projectLister == nil {
		return nil
	}
	projects, err := h.projectLister.ListProjects(ctx, org)
	if err != nil {
		return connect.NewError(connect.CodeInternal, fmt.Errorf("checking for linked projects: %w", err))
	}
	if len(projects) > 0 {
		return connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("cannot delete organization %q: %d linked project(s) must be deleted first", org, len(projects)))
	}
	return nil
}

// isOrgCreator checks whether the caller is authorized to create organizations
// based on the CLI-configured creator lists.
func (h *Handler) isOrgCreator(email string, roles []string) bool {
	emailLower := strings.ToLower(email)
	for _, u := range h.creatorUsers {
		if strings.ToLower(u) == emailLower {
			return true
		}
	}
	for _, r := range roles {
		rLower := strings.ToLower(r)
		for _, cr := range h.creatorRoles {
			if strings.ToLower(cr) == rLower {
				return true
			}
		}
	}
	return false
}

// buildOrganization creates an Organization proto message from a namespace.
func buildOrganization(k8s *K8sClient, ns interface{ GetName() string }, shareUsers, shareRoles []secrets.AnnotationGrant, userRole rbac.Role) *consolev1.Organization {
	org := &consolev1.Organization{
		UserGrants: annotationGrantsToProto(shareUsers),
		RoleGrants: annotationGrantsToProto(shareRoles),
		UserRole:   consolev1.Role(userRole),
	}

	type labeled interface {
		GetLabels() map[string]string
	}
	if l, ok := ns.(labeled); ok {
		labels := l.GetLabels()
		if labels != nil {
			org.Name = labels[k8s.resolver.OrganizationLabel()]
		}
	}
	// Fallback: derive org name from namespace if label is missing (pre-label namespaces)
	if org.Name == "" {
		name, err := k8s.resolver.OrgFromNamespace(ns.GetName())
		if err != nil {
			slog.Warn("organization namespace missing label and prefix mismatch",
				slog.String("namespace", ns.GetName()),
				slog.String("label", k8s.resolver.OrganizationLabel()),
				slog.Any("error", err),
			)
		} else {
			org.Name = name
			slog.Warn("organization namespace missing label, falling back to namespace parsing",
				slog.String("namespace", ns.GetName()),
				slog.String("label", k8s.resolver.OrganizationLabel()),
			)
		}
	}

	type annotated interface {
		GetAnnotations() map[string]string
	}
	if a, ok := ns.(annotated); ok {
		annotations := a.GetAnnotations()
		if annotations != nil {
			org.DisplayName = annotations[k8s.resolver.DisplayNameAnnotation()]
			org.Description = annotations[k8s.resolver.DescriptionAnnotation()]
		}
	}

	return org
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
	if strings.Contains(err.Error(), "not managed by") || strings.Contains(err.Error(), "not an organization") {
		return connect.NewError(connect.CodeNotFound, err)
	}
	return connect.NewError(connect.CodeInternal, err)
}
