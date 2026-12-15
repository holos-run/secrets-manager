package projects

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"connectrpc.com/connect"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	"github.com/holos-run/secrets-manager/console/authz"
	"github.com/holos-run/secrets-manager/console/rbac"
	"github.com/holos-run/secrets-manager/console/rpc"
	"github.com/holos-run/secrets-manager/console/sharing"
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
		p := h.buildProject(ns, nil, nil, roles[i])
		// A list shows no grants: only GetProject reads them, for an owner.
		p.GrantsHidden = true
		result = append(result, p)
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
	needViewer   = "project viewer"
	needOwner    = "project owner"
	needOrgOwner = "organization owner"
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

// writer returns the writer of the grants of a project as the person.
func (h *Handler) writer(cs kubernetes.Interface, dyn dynamic.Interface, claims *rpc.Claims, name string) *sharing.Writer {
	return &sharing.Writer{
		Config:  h.sharing(),
		CS:      cs,
		Dynamic: dyn,
		Target:  sharing.Target{Namespace: h.k8s.Resolver.ProjectNamespace(name)},
		Scope:   h.scope(name),
		Need:    needOwner,
		Now:     time.Now(),
		Action:  "project_grant",
		Audit: []slog.Attr{
			slog.String("resource_type", auditResourceType),
			slog.String("project", name),
			slog.String("sub", claims.Sub),
			slog.String("email", claims.Email),
		},
	}
}

func (h *Handler) sharing() sharing.Config {
	return sharing.Config{Resolver: h.k8s.Resolver, SubjectPrefix: h.authz.SubjectPrefix}
}

// withGrants sets the grants of a project as the person reads them: every
// grant for those who may list its RoleBindings, its owners, and none, with
// grants_hidden, for anyone else.
func (h *Handler) withGrants(ctx context.Context, p *consolev1.Project, cs kubernetes.Interface, name string) error {
	dyn, err := h.authz.Dynamic(ctx)
	if err != nil {
		return err
	}
	target := sharing.Target{Namespace: h.k8s.Resolver.ProjectNamespace(name)}
	cfg := h.sharing()
	p.UserGrants, p.RoleGrants, p.GrantsHidden, err = cfg.Read(ctx, cs, dyn, target)
	if err != nil {
		return authz.KubeError(err, h.scope(name), projectName(name), needOwner)
	}
	return nil
}

// updateProjectSharingAsPerson saves the grants of a project as the person,
// as RoleBindings and ScheduledGrants (sharing.Writer.Save): those who may
// list and write its RoleBindings, its owners, may. Each grant succeeds or
// fails alone.
func (h *Handler) updateProjectSharingAsPerson(ctx context.Context, claims *rpc.Claims, msg *consolev1.UpdateProjectSharingRequest) (*connect.Response[consolev1.UpdateProjectSharingResponse], error) {
	ns, _, err := h.getProjectAsPerson(ctx, claims, msg.Name, "project_read")
	if err != nil {
		return nil, err
	}
	cs, err := h.authz.Clientset(ctx)
	if err != nil {
		return nil, err
	}
	dyn, err := h.authz.Dynamic(ctx)
	if err != nil {
		return nil, err
	}
	w := h.writer(cs, dyn, claims, msg.Name)
	objs, err := sharing.List(ctx, cs, dyn, ns.Name)
	if err != nil {
		err = authz.KubeError(err, h.scope(msg.Name), projectName(msg.Name), needOwner)
		if connect.CodeOf(err) == connect.CodePermissionDenied {
			h.audit(ctx, slog.LevelWarn, "project sharing update denied", "project_sharing_denied", claims, msg.Name, GetOrganization(h.k8s.Resolver, ns))
		}
		return nil, err
	}
	users, roles := w.Save(ctx, msg.UserGrants, msg.RoleGrants, w.Grants(objs, w.Target))
	h.audit(ctx, slog.LevelInfo, "project sharing updated", "project_sharing_update", claims, msg.Name, GetOrganization(h.k8s.Resolver, ns))

	// The save may have changed the person's own role.
	h.authz.Reviews.Forget(ctx, ns.Name)
	role, err := h.authz.Reviews.ProjectRole(ctx, cs, ns.Name)
	if err != nil {
		return nil, authz.KubeError(err, h.scope(msg.Name), projectName(msg.Name), needViewer)
	}
	p := h.buildProject(ns, nil, nil, role)
	if err := h.withGrants(ctx, p, cs, msg.Name); err != nil {
		return nil, err
	}
	return connect.NewResponse(&consolev1.UpdateProjectSharingResponse{
		Project:          p,
		UserGrantResults: users,
		RoleGrantResults: roles,
	}), nil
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

// createProjectAsPerson creates the project Namespace as the person, with
// its labels, the organization's among them, and the creator annotation, the
// person's user name, as the Namespace admission policy requires. RBAC
// decides who may: holders of create namespaces (holos-namespace-creator)
// who own the organization, that is hold create projects.secrets.holos.run
// in its Namespace (holos-org-owner). The grants of the request other than
// the creator's own are RoleBindings the person writes once they are owner;
// while the create is pending, they are pending too.
//
// The controller then binds the creator holos-project-owner. The console
// waits for the person to hold the owner tier, up to the Authorizer's
// CreateTimeout, and answers with the project pending if they do not. A
// request sent again by the creator, for the same organization, display name
// and description, finds the Namespace they created and answers the same
// way, in place of AlreadyExists: the console's ServiceAccount lists the
// Namespace, which the person cannot read until they are bound, and compares
// its creator annotation to the person.
func (h *Handler) createProjectAsPerson(ctx context.Context, claims *rpc.Claims, msg *consolev1.CreateProjectRequest) (*connect.Response[consolev1.CreateProjectResponse], error) {
	if msg.Organization == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("organization is required"))
	}
	cs, err := h.authz.Clientset(ctx)
	if err != nil {
		return nil, err
	}
	dyn, err := h.authz.Dynamic(ctx)
	if err != nil {
		return nil, err
	}
	scope := h.scope(msg.Name)
	user, err := authz.Username(ctx, cs)
	if err != nil {
		return nil, authz.KubeError(err, scope, projectName(msg.Name), needOrgOwner)
	}
	ns := h.k8s.projectNamespace(msg.Name, msg.DisplayName, msg.Description, msg.Organization)
	ns.Annotations[h.k8s.Resolver.CreatorAnnotation()] = user
	created, err := cs.CoreV1().Namespaces().Create(ctx, ns, metav1.CreateOptions{})
	retried := apierrors.IsAlreadyExists(err)
	if retried {
		created, err = h.ownProject(ctx, msg.Name, ns, err)
	}
	if err != nil {
		err = authz.KubeError(err, scope, projectName(msg.Name), needOrgOwner)
		if connect.CodeOf(err) == connect.CodePermissionDenied {
			h.audit(ctx, slog.LevelWarn, "project create denied", "project_create_denied", claims, msg.Name, msg.Organization)
		}
		return nil, err
	}

	owner, err := h.authz.Reviews.AwaitProjectOwner(ctx, cs, created.Name, h.authz.CreateTimeout())
	if err != nil {
		// The project exists: the person sees it pending, and a request
		// sent again asks again.
		slog.WarnContext(ctx, "waiting for the owner role of a new project",
			slog.String("project", msg.Name), slog.Any("error", err))
	}
	logMsg, action := "project created", "project_create"
	if retried {
		logMsg, action = "project create retried", "project_create_retried"
	}
	role := rbac.RoleUnspecified
	if owner {
		role = rbac.RoleOwner
	} else {
		logMsg, action = logMsg+", owner role pending", action+"_pending"
		// Until the controller binds the person, a list keeps no denial of
		// the Namespace, so it lists it once they are bound.
		h.authz.Reviews.Pending(ctx, created.Name)
	}
	h.audit(ctx, slog.LevelInfo, logMsg, action, claims, msg.Name, msg.Organization)
	users, roles := h.writer(cs, dyn, claims, msg.Name).Create(ctx, claims.Email, msg.UserGrants, msg.RoleGrants, owner)
	return connect.NewResponse(&consolev1.CreateProjectResponse{
		Name:             msg.Name,
		Project:          h.buildProject(created, nil, nil, role),
		Pending:          !owner,
		UserGrantResults: users,
		RoleGrantResults: roles,
	}), nil
}

// ownProject returns the project Namespace of a name if it is the one want,
// the Namespace of the person's create, would have been: its creator,
// organization, display name and description are want's, and it is not
// being deleted. Otherwise it returns exists, the AlreadyExists error of the
// person's create.
func (h *Handler) ownProject(ctx context.Context, name string, want *corev1.Namespace, exists error) (*corev1.Namespace, error) {
	ns, err := h.k8s.findProject(ctx, name)
	if err != nil {
		return nil, err
	}
	r := h.k8s.Resolver
	if ns == nil || ns.DeletionTimestamp != nil ||
		ns.Labels[r.OrganizationLabel()] != want.Labels[r.OrganizationLabel()] {
		return nil, exists
	}
	for _, key := range []string{r.CreatorAnnotation(), r.DisplayNameAnnotation(), r.DescriptionAnnotation()} {
		if ns.Annotations[key] != want.Annotations[key] {
			return nil, exists
		}
	}
	return ns, nil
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
