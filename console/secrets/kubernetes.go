package secrets

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"time"

	"connectrpc.com/connect"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"

	"github.com/holos-run/secrets-manager/console/authz"
	"github.com/holos-run/secrets-manager/console/resolver"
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

// createSecretAsPerson creates a Secret as the person: a project editor
// may, and may read it at once. Its creator annotation is the person's user
// name, so a request they send again is known; the person writes no share
// annotation. The grants of the request become RoleBindings of the Secret's
// per-secret Roles, written as the person (writeGrantsAsPerson); the creator
// becomes nothing more on the Secret than their project role already makes
// them.
//
// A request sent again with the UID of the response, as the SPA sends it
// while grants are pending, creates nothing: it writes the grants on that
// Secret, if it is still there (createdSecret). One sent again by the
// creator without it, with the same data, description and URL, finds the
// Secret they created and writes the grants not written yet, in place of
// AlreadyExists.
func (h *Handler) createSecretAsPerson(ctx context.Context, claims *rpc.Claims, msg *consolev1.CreateSecretRequest) (*connect.Response[consolev1.CreateSecretResponse], error) {
	cs, k8s, err := h.asPerson(ctx)
	if err != nil {
		return nil, err
	}
	scope := h.scope(msg.Project)
	user, err := authz.Username(ctx, cs)
	if err != nil {
		return nil, authz.KubeError(err, scope, secretName(msg.Name), needEditor)
	}
	annotations := map[string]string{h.k8s.Resolver.CreatorAnnotation(): user}
	if msg.Description != nil && *msg.Description != "" {
		annotations[h.k8s.Resolver.DescriptionAnnotation()] = *msg.Description
	}
	if msg.Url != nil && *msg.Url != "" {
		annotations[h.k8s.Resolver.URLAnnotation()] = *msg.Url
	}
	var secret *corev1.Secret
	retried := msg.RetryUid != ""
	if retried {
		secret, err = h.createdSecret(ctx, k8s, msg.Project, msg.Name, user, types.UID(msg.RetryUid))
	} else {
		data := mergeStringData(msg.Data, msg.StringData)
		secret, err = k8s.create(ctx, h.k8s.Resolver.ProjectNamespace(msg.Project), msg.Name, data, annotations)
		if apierrors.IsAlreadyExists(err) {
			retried = true
			secret, err = h.ownSecret(ctx, k8s, msg.Project, msg.Name, annotations, data, err)
		}
	}
	if err != nil {
		err = authz.KubeError(err, scope, secretName(msg.Name), needEditor)
		if connect.CodeOf(err) == connect.CodePermissionDenied {
			logAuditDenied(ctx, claims, msg.Name, msg.Project)
		}
		return nil, err
	}

	g := &grantWriter{
		h: h, cs: cs, claims: claims, secret: secret, project: msg.Project,
		prefix: h.authz.SubjectPrefix, now: time.Now(), retry: retried,
	}
	users, roles := g.plan(ctx, msg.UserGrants, msg.RoleGrants)
	pending := g.write(ctx, h.authz.CreateTimeout())

	logMsg, action := "secret created", "secret_create"
	if retried {
		logMsg, action = "secret create retried", "secret_create_retried"
	}
	slog.InfoContext(ctx, logMsg,
		slog.String("action", action),
		slog.String("resource_type", auditResourceType),
		slog.String("authorization_mode", string(authz.ModeKubernetes)),
		slog.String("secret", msg.Name),
		slog.String("project", msg.Project),
		slog.String("sub", claims.Sub),
		slog.String("email", claims.Email),
		slog.Bool("grants_pending", pending),
	)
	return connect.NewResponse(&consolev1.CreateSecretResponse{
		Name:             msg.Name,
		Pending:          pending,
		UserGrantResults: users,
		RoleGrantResults: roles,
		Uid:              string(secret.UID),
	}), nil
}

// createdSecret returns the Secret a create that answered pending made, for
// a request sent again with its UID: the managed Secret of the name, read as
// the person, if it has that UID and the person created it. Otherwise it
// answers NotFound: the Secret was deleted since, and perhaps created again.
func (h *Handler) createdSecret(ctx context.Context, k8s *K8sClient, project, name, user string, uid types.UID) (*corev1.Secret, error) {
	secret, err := k8s.GetManagedSecret(ctx, project, name)
	var notManaged *resolver.NotManagedError
	switch {
	case apierrors.IsNotFound(err), errors.As(err, &notManaged):
	case err != nil:
		return nil, err
	case secret.UID == uid && secret.DeletionTimestamp == nil && secret.Annotations[h.k8s.Resolver.CreatorAnnotation()] == user:
		return secret, nil
	}
	return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("%s of the create sent again was deleted", secretName(name)))
}

// ownSecret returns the managed Secret of a name, read as the person, if it
// is the one the request would have created: the person created it (its
// creator annotation is theirs, in annotations), and it holds the request's
// data, description and URL. Otherwise, and if the person may not read it or
// the console does not manage it, it returns exists, the AlreadyExists error
// of the person's create.
func (h *Handler) ownSecret(ctx context.Context, k8s *K8sClient, project, name string, annotations map[string]string, data map[string][]byte, exists error) (*corev1.Secret, error) {
	secret, err := k8s.GetManagedSecret(ctx, project, name)
	var notManaged *resolver.NotManagedError
	switch {
	case apierrors.IsNotFound(err), apierrors.IsForbidden(err), errors.As(err, &notManaged):
		return nil, exists
	case err != nil:
		return nil, err
	}
	r := h.k8s.Resolver
	for _, key := range []string{r.CreatorAnnotation(), r.DescriptionAnnotation(), r.URLAnnotation()} {
		if secret.Annotations[key] != annotations[key] {
			return nil, exists
		}
	}
	if secret.DeletionTimestamp != nil || !maps.EqualFunc(secret.Data, data, bytes.Equal) {
		return nil, exists
	}
	return secret, nil
}

// defaultGrantsAsPerson reads, as the person, the default sharing of the
// project of a new Secret that the controller applies to it: none unless the
// project's default-sharing-since time is before the Secret's creation, as
// the controller's DefaultSharingReconciler decides.
func (h *Handler) defaultGrantsAsPerson(ctx context.Context, cs kubernetes.Interface, secret *corev1.Secret) (users, roles []AnnotationGrant, err error) {
	namespace, err := cs.CoreV1().Namespaces().Get(ctx, secret.Namespace, metav1.GetOptions{})
	if err != nil {
		return nil, nil, err
	}
	since, err := time.Parse(time.RFC3339, namespace.Annotations[h.k8s.Resolver.DefaultSharingSinceAnnotation()])
	if err != nil || !secret.CreationTimestamp.After(since) {
		return nil, nil, nil
	}
	users, err = parseGrants(namespace.Annotations, h.k8s.Resolver.DefaultShareUsersAnnotation())
	if err != nil {
		return nil, nil, err
	}
	roles, err = parseGrants(namespace.Annotations, h.k8s.Resolver.DefaultShareRolesAnnotation())
	return users, roles, err
}

// OtherGrants returns the principals of the grants of a create request
// other than the creator's own user grant, which the controller's owner
// binding of the creator holds: the grants an organization or project
// cannot carry at create in the kubernetes mode, where sharing it is a
// RoleBinding its owners write.
func OtherGrants(creator string, users, roles []*consolev1.ShareGrant) []string {
	var other []string
	for _, g := range users {
		if !strings.EqualFold(g.Principal, creator) {
			other = append(other, g.Principal)
		}
	}
	for _, g := range roles {
		other = append(other, "role "+g.Principal)
	}
	return other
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
