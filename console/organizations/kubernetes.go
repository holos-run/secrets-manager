package organizations

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	"connectrpc.com/connect"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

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
	roles, err := h.authz.Reviews.OrganizationRoles(ctx, cs, namespaceNames(allOrgs))
	if err != nil {
		return nil, authz.KubeError(err, authz.Scope{}, "organizations", "organization viewer")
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
	needViewer = "organization viewer"
	needEditor = "organization editor"
	needOwner  = "organization owner"
)

var (
	// errSharingUnavailable is the answer to a request to share an
	// organization in the kubernetes mode: a grant there is a RoleBinding,
	// which the console does not write yet.
	errSharingUnavailable = connect.NewError(connect.CodeFailedPrecondition,
		errors.New("sharing an organization from the console is not available in the kubernetes authorization mode yet: organization owners grant access with RoleBindings"))
	// errCreateUnavailable is the answer to a request to create an
	// organization in the kubernetes mode.
	errCreateUnavailable = connect.NewError(connect.CodeUnimplemented,
		errors.New("creating an organization from the console is not available in the kubernetes authorization mode yet"))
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
