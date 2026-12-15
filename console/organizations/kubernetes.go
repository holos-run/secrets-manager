package organizations

import (
	"context"
	"encoding/json"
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
	roles, err := h.authz.Reviews.OrganizationRoles(ctx, cs, namespaceNames(allOrgs))
	if err != nil {
		return nil, authz.KubeError(err, authz.Scope{}, "organizations", "organization viewer")
	}
	var result []*consolev1.Organization
	for i, ns := range allOrgs {
		if roles[i] == rbac.RoleUnspecified {
			continue
		}
		org := buildOrganization(h.k8s, ns, nil, nil, roles[i])
		// A list shows no grants: only GetOrganization reads them, for an
		// owner.
		org.GrantsHidden = true
		result = append(result, org)
	}

	slog.InfoContext(ctx, "organizations listed",
		slog.String("action", "organization_list"),
		slog.String("resource_type", auditResourceType),
		slog.String("authorization_mode", string(authz.ModeKubernetes)),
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

// The roles a Forbidden needs, as the person is told.
const (
	needCreator = "organization creator"
	needViewer  = "organization viewer"
	needEditor  = "organization editor"
	needOwner   = "organization owner"
)

func organizationName(name string) string { return fmt.Sprintf("organization %q", name) }

// scope is the Namespace of an organization, as KubeError shows it to the
// person.
func (h *Handler) scope(name string) authz.Scope {
	return authz.Scope{Namespace: h.k8s.resolver.OrgNamespace(name), Name: organizationName(name)}
}

// asPerson returns the person's client and a K8sClient that calls the API
// as them.
func (h *Handler) asPerson(ctx context.Context) (kubernetes.Interface, *K8sClient, error) {
	cs, err := h.authz.Clientset(ctx)
	if err != nil {
		return nil, nil, err
	}
	return cs, NewK8sClient(cs, h.k8s.resolver), nil
}

// writer returns the writer of the grants of an organization as the person.
func (h *Handler) writer(cs kubernetes.Interface, dyn dynamic.Interface, claims *rpc.Claims, name string) *sharing.Writer {
	return &sharing.Writer{
		Config:  h.sharing(),
		CS:      cs,
		Dynamic: dyn,
		Target:  sharing.Target{Namespace: h.k8s.resolver.OrgNamespace(name), Organization: true},
		Scope:   h.scope(name),
		Need:    needOwner,
		Now:     time.Now(),
		Action:  "organization_grant",
		Audit: []slog.Attr{
			slog.String("resource_type", auditResourceType),
			slog.String("organization", name),
			slog.String("sub", claims.Sub),
			slog.String("email", claims.Email),
		},
	}
}

func (h *Handler) sharing() sharing.Config {
	return sharing.Config{Resolver: h.k8s.resolver, SubjectPrefix: h.authz.SubjectPrefix}
}

// withGrants sets the grants of an organization as the person reads them:
// every grant for those who may list its RoleBindings, its owners, and
// none, with grants_hidden, for anyone else.
func (h *Handler) withGrants(ctx context.Context, org *consolev1.Organization, cs kubernetes.Interface, name string) error {
	dyn, err := h.authz.Dynamic(ctx)
	if err != nil {
		return err
	}
	target := sharing.Target{Namespace: h.k8s.resolver.OrgNamespace(name), Organization: true}
	cfg := h.sharing()
	org.UserGrants, org.RoleGrants, org.GrantsHidden, err = cfg.Read(ctx, cs, dyn, target)
	if err != nil {
		return authz.KubeError(err, h.scope(name), organizationName(name), needOwner)
	}
	return nil
}

// updateOrganizationSharingAsPerson saves the grants of an organization as
// the person, as RoleBindings and ScheduledGrants (sharing.Writer.Save):
// those who may list and write its RoleBindings, its owners, may. Each
// grant succeeds or fails alone.
func (h *Handler) updateOrganizationSharingAsPerson(ctx context.Context, claims *rpc.Claims, msg *consolev1.UpdateOrganizationSharingRequest) (*connect.Response[consolev1.UpdateOrganizationSharingResponse], error) {
	ns, _, err := h.getOrganizationAsPerson(ctx, claims, msg.Name, "organization_read")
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
		err = authz.KubeError(err, h.scope(msg.Name), organizationName(msg.Name), needOwner)
		if connect.CodeOf(err) == connect.CodePermissionDenied {
			audit(ctx, slog.LevelWarn, "organization sharing update denied", "organization_sharing_denied", claims, msg.Name)
		}
		return nil, err
	}
	users, roles := w.Save(ctx, msg.UserGrants, msg.RoleGrants, w.Grants(objs, w.Target))
	audit(ctx, slog.LevelInfo, "organization sharing updated", "organization_sharing_update", claims, msg.Name)

	// The save may have changed the person's own role.
	h.authz.Reviews.Forget(ctx, ns.Name)
	role, err := h.authz.Reviews.OrganizationRole(ctx, cs, ns.Name)
	if err != nil {
		return nil, authz.KubeError(err, h.scope(msg.Name), organizationName(msg.Name), needViewer)
	}
	org := buildOrganization(h.k8s, ns, nil, nil, role)
	if err := h.withGrants(ctx, org, cs, msg.Name); err != nil {
		return nil, err
	}
	return connect.NewResponse(&consolev1.UpdateOrganizationSharingResponse{
		Organization:     org,
		UserGrantResults: users,
		RoleGrantResults: roles,
	}), nil
}

// getOrganizationAsPerson gets an organization Namespace as the person, and
// their role in it.
func (h *Handler) getOrganizationAsPerson(ctx context.Context, claims *rpc.Claims, name, action string) (*corev1.Namespace, rbac.Role, error) {
	cs, k8s, err := h.asPerson(ctx)
	if err != nil {
		return nil, rbac.RoleUnspecified, err
	}
	ns, err := k8s.GetOrganization(ctx, name)
	if err != nil {
		err = authz.KubeError(err, h.scope(name), organizationName(name), needViewer)
		if connect.CodeOf(err) == connect.CodePermissionDenied {
			audit(ctx, slog.LevelWarn, "organization access denied", action+"_denied", claims, name)
		}
		return nil, rbac.RoleUnspecified, err
	}
	role, err := h.authz.Reviews.OrganizationRole(ctx, cs, ns.Name)
	if err != nil {
		return nil, rbac.RoleUnspecified, authz.KubeError(err, h.scope(name), organizationName(name), needViewer)
	}
	audit(ctx, slog.LevelInfo, "organization accessed", action, claims, name)
	return ns, role, nil
}

func (h *Handler) getOrganizationRawAsPerson(ctx context.Context, claims *rpc.Claims, name string) (*connect.Response[consolev1.GetOrganizationRawResponse], error) {
	ns, _, err := h.getOrganizationAsPerson(ctx, claims, name, "organization_raw")
	if err != nil {
		return nil, err
	}
	ns.APIVersion = "v1"
	ns.Kind = "Namespace"
	raw, err := json.Marshal(ns)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("marshaling namespace to JSON: %w", err))
	}
	return connect.NewResponse(&consolev1.GetOrganizationRawResponse{Raw: string(raw)}), nil
}

// updateOrganizationAsPerson updates the display name and description as
// the person: an organization editor may.
func (h *Handler) updateOrganizationAsPerson(ctx context.Context, claims *rpc.Claims, msg *consolev1.UpdateOrganizationRequest) (*connect.Response[consolev1.UpdateOrganizationResponse], error) {
	_, k8s, err := h.asPerson(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := k8s.UpdateOrganization(ctx, msg.Name, msg.DisplayName, msg.Description); err != nil {
		return nil, authz.KubeError(err, h.scope(msg.Name), organizationName(msg.Name), needEditor)
	}
	audit(ctx, slog.LevelInfo, "organization updated", "organization_update", claims, msg.Name)
	return connect.NewResponse(&consolev1.UpdateOrganizationResponse{}), nil
}

// deleteOrganizationAsPerson deletes an organization Namespace as the
// person: an organization owner may, as holos-org-owner deletes the
// Namespace it is bound in. It asks whether the person may delete the
// Namespace before the console's ServiceAccount counts the organization's
// projects, so only those who may delete it learn whether it has any; then
// it gets the Namespace as the person, so only a holos organization is
// deleted, and deletes that object, by its UID.
func (h *Handler) deleteOrganizationAsPerson(ctx context.Context, claims *rpc.Claims, name string) (*connect.Response[consolev1.DeleteOrganizationResponse], error) {
	cs, k8s, err := h.asPerson(ctx)
	if err != nil {
		return nil, err
	}
	allowed, err := authz.Allowed(ctx, cs, authz.Namespace("delete", h.k8s.resolver.OrgNamespace(name)))
	if err != nil {
		return nil, authz.KubeError(err, h.scope(name), organizationName(name), needOwner)
	}
	if !allowed {
		audit(ctx, slog.LevelWarn, "organization delete denied", "organization_delete_denied", claims, name)
		return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("permission denied: requires %s", needOwner))
	}
	ns, err := k8s.GetOrganization(ctx, name)
	if err != nil {
		return nil, authz.KubeError(err, h.scope(name), organizationName(name), needOwner)
	}
	if err := h.checkNoProjects(ctx, name); err != nil {
		return nil, err
	}
	opts := metav1.DeleteOptions{Preconditions: metav1.NewUIDPreconditions(string(ns.UID))}
	if err := cs.CoreV1().Namespaces().Delete(ctx, ns.Name, opts); err != nil {
		return nil, authz.KubeError(err, h.scope(name), organizationName(name), needOwner)
	}
	audit(ctx, slog.LevelInfo, "organization deleted", "organization_delete", claims, name)
	return connect.NewResponse(&consolev1.DeleteOrganizationResponse{}), nil
}

// createOrganizationAsPerson creates the organization Namespace as the
// person, with its labels and the creator annotation, the person's user name,
// as the Namespace admission policy requires. RBAC decides who may: holders
// of create namespaces (holos-namespace-creator) and of create
// organizations.secrets.holos.run (holos-org-creator); the
// --disable-org-creation and --org-creator-* flags do not apply. The grants
// of the request other than the creator's own are RoleBindings the person
// writes once they are owner; while the create is pending, they are pending
// too.
//
// The controller then binds the creator holos-org-owner. The console waits
// for the person to hold the owner tier, up to the Authorizer's
// CreateTimeout, and answers with the organization pending if they do not.
// A request sent again by the creator, of the same display name and
// description, finds the Namespace they created and answers the same way, in
// place of AlreadyExists: the console's ServiceAccount lists the Namespace,
// which the person cannot read until they are bound, and compares its
// creator annotation to the person.
func (h *Handler) createOrganizationAsPerson(ctx context.Context, claims *rpc.Claims, msg *consolev1.CreateOrganizationRequest) (*connect.Response[consolev1.CreateOrganizationResponse], error) {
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
		return nil, authz.KubeError(err, scope, organizationName(msg.Name), needCreator)
	}
	ns := h.k8s.organizationNamespace(msg.Name, msg.DisplayName, msg.Description)
	ns.Annotations[h.k8s.resolver.CreatorAnnotation()] = user
	created, err := cs.CoreV1().Namespaces().Create(ctx, ns, metav1.CreateOptions{})
	retried := apierrors.IsAlreadyExists(err)
	if retried {
		created, err = h.ownOrganization(ctx, msg.Name, ns, err)
	}
	if err != nil {
		err = authz.KubeError(err, scope, organizationName(msg.Name), needCreator)
		if connect.CodeOf(err) == connect.CodePermissionDenied {
			audit(ctx, slog.LevelWarn, "organization create denied", "organization_create_denied", claims, msg.Name)
		}
		return nil, err
	}

	owner, err := h.authz.Reviews.AwaitOrganizationOwner(ctx, cs, created.Name, h.authz.CreateTimeout())
	if err != nil {
		// The organization exists: the person sees it pending, and a
		// request sent again asks again.
		slog.WarnContext(ctx, "waiting for the owner role of a new organization",
			slog.String("organization", msg.Name), slog.Any("error", err))
	}
	logMsg, action := "organization created", "organization_create"
	if retried {
		logMsg, action = "organization create retried", "organization_create_retried"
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
	audit(ctx, slog.LevelInfo, logMsg, action, claims, msg.Name)
	users, roles := h.writer(cs, dyn, claims, msg.Name).Create(ctx, claims.Email, msg.UserGrants, msg.RoleGrants, owner)
	return connect.NewResponse(&consolev1.CreateOrganizationResponse{
		Name:             msg.Name,
		Organization:     buildOrganization(h.k8s, created, nil, nil, role),
		Pending:          !owner,
		UserGrantResults: users,
		RoleGrantResults: roles,
	}), nil
}

// ownOrganization returns the organization Namespace of a name if it is the
// one want, the Namespace of the person's create, would have been: its
// creator, display name and description are want's, and it is not being
// deleted. Otherwise it returns exists, the AlreadyExists error of the
// person's create.
func (h *Handler) ownOrganization(ctx context.Context, name string, want *corev1.Namespace, exists error) (*corev1.Namespace, error) {
	ns, err := h.k8s.findOrganization(ctx, name)
	if err != nil {
		return nil, err
	}
	if ns == nil || ns.DeletionTimestamp != nil {
		return nil, exists
	}
	r := h.k8s.resolver
	for _, key := range []string{r.CreatorAnnotation(), r.DisplayNameAnnotation(), r.DescriptionAnnotation()} {
		if ns.Annotations[key] != want.Annotations[key] {
			return nil, exists
		}
	}
	return ns, nil
}

// audit logs an action on an organization in the kubernetes mode.
func audit(ctx context.Context, level slog.Level, msg, action string, claims *rpc.Claims, org string) {
	slog.Log(ctx, level, msg,
		slog.String("action", action),
		slog.String("resource_type", auditResourceType),
		slog.String("authorization_mode", string(authz.ModeKubernetes)),
		slog.String("organization", org),
		slog.String("sub", claims.Sub),
		slog.String("email", claims.Email),
	)
}
