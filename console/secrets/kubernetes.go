package secrets

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"connectrpc.com/connect"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/holos-run/secrets-manager/console/authz"
	"github.com/holos-run/secrets-manager/console/rpc"
	consolev1 "github.com/holos-run/secrets-manager/gen/holos/console/v1"
)

// The kubernetes authorization mode: the console calls the API as the
// person, and the API server decides. Kubernetes cannot grant write without
// read, so whoever may see a Secret may read it: every Secret listed is
// accessible. The share annotations decide nothing, so a Secret carries no
// grants from them.

// WithAuthorizer sets how the handler authorizes requests in the shadow and
// kubernetes modes. Without one it runs in the annotations mode.
func (h *Handler) WithAuthorizer(a *authz.Authorizer) *Handler {
	h.authz = a
	return h
}

// The roles a Forbidden needs, as the person is told.
const (
	needViewer = "project viewer"
	needEditor = "project editor"
	needOwner  = "project owner"
)

// errSharingUnavailable is the answer to a request to share a Secret in the
// kubernetes mode: a grant there is a RoleBinding, which the console does
// not write yet.
var errSharingUnavailable = connect.NewError(connect.CodeFailedPrecondition,
	errors.New("sharing a Secret from the console is not available in the kubernetes authorization mode yet: project owners grant access with RoleBindings"))

// asPerson returns the person's client and a K8sClient that calls the API
// as them.
func (h *Handler) asPerson(ctx context.Context) (kubernetes.Interface, *K8sClient, error) {
	cs, err := h.authz.Clientset(ctx)
	if err != nil {
		return nil, nil, err
	}
	return cs, NewK8sClient(cs, h.k8s.Resolver), nil
}

func secretName(name string) string { return fmt.Sprintf("secret %q", name) }

// scope is the Namespace of a project, as KubeError shows it to the person.
func (h *Handler) scope(project string) authz.Scope {
	return authz.Scope{Namespace: h.k8s.Resolver.ProjectNamespace(project), Name: fmt.Sprintf("project %q", project)}
}

// listSecretsAsPerson lists the project's holos Secrets as the person.
func (h *Handler) listSecretsAsPerson(ctx context.Context, claims *rpc.Claims, project string) (*connect.Response[consolev1.ListSecretsResponse], error) {
	_, k8s, err := h.asPerson(ctx)
	if err != nil {
		return nil, err
	}
	list, err := k8s.ListSecrets(ctx, project)
	if err != nil {
		return nil, authz.KubeError(err, h.scope(project), fmt.Sprintf("project %q", project), needViewer)
	}
	secrets := make([]*consolev1.SecretMetadata, 0, len(list.Items))
	for i := range list.Items {
		secret := &list.Items[i]
		md := &consolev1.SecretMetadata{Name: secret.Name, Accessible: true}
		if desc := GetDescription(h.k8s.Resolver, secret); desc != "" {
			md.Description = &desc
		}
		if u := GetURL(h.k8s.Resolver, secret); u != "" {
			md.Url = &u
		}
		secrets = append(secrets, md)
	}

	slog.InfoContext(ctx, "secrets listed",
		slog.String("action", "secrets_list"),
		slog.String("resource_type", auditResourceType),
		slog.String("authorization_mode", string(authz.ModeKubernetes)),
		slog.String("project", project),
		slog.String("sub", claims.Sub),
		slog.String("email", claims.Email),
		slog.Int("total", len(secrets)),
	)
	return connect.NewResponse(&consolev1.ListSecretsResponse{Secrets: secrets}), nil
}

// getSecretAsPerson gets a Secret as the person: a project viewer, or a
// viewer of the Secret, may. A Secret without the console's managed-by label
// is not found, as ListSecrets does not list it, whatever RBAC allows.
func (h *Handler) getSecretAsPerson(ctx context.Context, claims *rpc.Claims, project, name string) (*corev1.Secret, error) {
	_, k8s, err := h.asPerson(ctx)
	if err != nil {
		return nil, err
	}
	secret, err := k8s.GetManagedSecret(ctx, project, name)
	if err != nil {
		err = authz.KubeError(err, h.scope(project), secretName(name), needViewer)
		if connect.CodeOf(err) == connect.CodePermissionDenied {
			logAuditDenied(ctx, claims, name, project)
		}
		return nil, err
	}
	logAuditAllowed(ctx, claims, name, project)
	return secret, nil
}

// createSecretAsPerson creates a Secret as the person: a project editor may.
// The person cannot write the share annotations, and sharing is a
// RoleBinding in this mode, so the request may name only the grants that
// need no annotation: the creator's own, which their project role already
// holds, and the project's default sharing, which the controller applies to
// every new Secret.
func (h *Handler) createSecretAsPerson(ctx context.Context, claims *rpc.Claims, msg *consolev1.CreateSecretRequest) (*connect.Response[consolev1.CreateSecretResponse], error) {
	cs, k8s, err := h.asPerson(ctx)
	if err != nil {
		return nil, err
	}
	ns := h.k8s.Resolver.ProjectNamespace(msg.Project)
	users := shareGrantsToAnnotations(msg.UserGrants)
	roles := shareGrantsToAnnotations(msg.RoleGrants)
	// Read the default sharing only for grants other than the creator's own.
	if len(extraGrants(claims.Email, users, roles, nil, nil)) > 0 {
		defaultUsers, defaultRoles, err := h.defaultGrantsAsPerson(ctx, cs, ns)
		if err != nil {
			return nil, authz.KubeError(err, h.scope(msg.Project), fmt.Sprintf("project %q", msg.Project), needEditor)
		}
		if extra := extraGrants(claims.Email, users, roles, defaultUsers, defaultRoles); len(extra) > 0 {
			return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf(
				"sharing a new Secret with %s is not available in the kubernetes authorization mode yet: create it without them, then have a project owner grant access with a RoleBinding",
				strings.Join(extra, ", ")))
		}
	}

	annotations := map[string]string{}
	if msg.Description != nil && *msg.Description != "" {
		annotations[h.k8s.Resolver.DescriptionAnnotation()] = *msg.Description
	}
	if msg.Url != nil && *msg.Url != "" {
		annotations[h.k8s.Resolver.URLAnnotation()] = *msg.Url
	}
	data := mergeStringData(msg.Data, msg.StringData)
	if _, err := k8s.create(ctx, ns, msg.Name, data, annotations); err != nil {
		return nil, authz.KubeError(err, h.scope(msg.Project), secretName(msg.Name), needEditor)
	}

	slog.InfoContext(ctx, "secret created",
		slog.String("action", "secret_create"),
		slog.String("resource_type", auditResourceType),
		slog.String("authorization_mode", string(authz.ModeKubernetes)),
		slog.String("secret", msg.Name),
		slog.String("project", msg.Project),
		slog.String("sub", claims.Sub),
		slog.String("email", claims.Email),
	)
	return connect.NewResponse(&consolev1.CreateSecretResponse{Name: msg.Name}), nil
}

// defaultGrantsAsPerson reads the default sharing of a project Namespace as
// the person.
func (h *Handler) defaultGrantsAsPerson(ctx context.Context, cs kubernetes.Interface, ns string) (users, roles []AnnotationGrant, err error) {
	namespace, err := cs.CoreV1().Namespaces().Get(ctx, ns, metav1.GetOptions{})
	if err != nil {
		return nil, nil, err
	}
	users, err = parseGrants(namespace.Annotations, h.k8s.Resolver.DefaultShareUsersAnnotation())
	if err != nil {
		return nil, nil, err
	}
	roles, err = parseGrants(namespace.Annotations, h.k8s.Resolver.DefaultShareRolesAnnotation())
	return users, roles, err
}

// extraGrants returns the principals of the grants of a new Secret that are
// neither the creator's own nor one of the project's default grants.
func extraGrants(creator string, users, roles, defaultUsers, defaultRoles []AnnotationGrant) []string {
	var extra []string
	for _, g := range users {
		if strings.EqualFold(g.Principal, creator) || containsGrant(defaultUsers, g) {
			continue
		}
		extra = append(extra, g.Principal)
	}
	for _, g := range roles {
		if !containsGrant(defaultRoles, g) {
			extra = append(extra, "role "+g.Principal)
		}
	}
	return extra
}

// containsGrant reports whether grants hold g: the same principal, without
// case, role and time window.
func containsGrant(grants []AnnotationGrant, g AnnotationGrant) bool {
	for _, d := range grants {
		if strings.EqualFold(d.Principal, g.Principal) && strings.EqualFold(d.Role, g.Role) &&
			sameTime(d.Nbf, g.Nbf) && sameTime(d.Exp, g.Exp) {
			return true
		}
	}
	return false
}

func sameTime(a, b *int64) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// updateSecretAsPerson updates a Secret as the person: a project editor, or
// an editor of the Secret, may.
func (h *Handler) updateSecretAsPerson(ctx context.Context, claims *rpc.Claims, msg *consolev1.UpdateSecretRequest) (*connect.Response[consolev1.UpdateSecretResponse], error) {
	_, k8s, err := h.asPerson(ctx)
	if err != nil {
		return nil, err
	}
	data := mergeStringData(msg.Data, msg.StringData)
	if _, err := k8s.UpdateSecret(ctx, msg.Project, msg.Name, data, msg.Description, msg.Url); err != nil {
		return nil, authz.KubeError(err, h.scope(msg.Project), secretName(msg.Name), needEditor)
	}
	slog.InfoContext(ctx, "secret updated",
		slog.String("action", "secret_update"),
		slog.String("resource_type", auditResourceType),
		slog.String("authorization_mode", string(authz.ModeKubernetes)),
		slog.String("secret", msg.Name),
		slog.String("project", msg.Project),
		slog.String("sub", claims.Sub),
		slog.String("email", claims.Email),
	)
	return connect.NewResponse(&consolev1.UpdateSecretResponse{}), nil
}

// deleteSecretAsPerson deletes a Secret as the person: a project owner may.
func (h *Handler) deleteSecretAsPerson(ctx context.Context, claims *rpc.Claims, project, name string) (*connect.Response[consolev1.DeleteSecretResponse], error) {
	_, k8s, err := h.asPerson(ctx)
	if err != nil {
		return nil, err
	}
	if err := k8s.DeleteSecret(ctx, project, name); err != nil {
		return nil, authz.KubeError(err, h.scope(project), secretName(name), needOwner)
	}
	slog.InfoContext(ctx, "secret deleted",
		slog.String("action", "secret_delete"),
		slog.String("resource_type", auditResourceType),
		slog.String("authorization_mode", string(authz.ModeKubernetes)),
		slog.String("secret", name),
		slog.String("project", project),
		slog.String("sub", claims.Sub),
		slog.String("email", claims.Email),
	)
	return connect.NewResponse(&consolev1.DeleteSecretResponse{}), nil
}
