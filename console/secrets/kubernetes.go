package secrets

import (
	"context"
	"fmt"
	"log/slog"

	"connectrpc.com/connect"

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

// asPerson returns a K8sClient that calls the API as the person.
func (h *Handler) asPerson(ctx context.Context) (*K8sClient, error) {
	cs, err := h.authz.Clientset(ctx)
	if err != nil {
		return nil, err
	}
	return NewK8sClient(cs, h.k8s.Resolver), nil
}

// listSecretsAsPerson lists the project's holos Secrets as the person.
func (h *Handler) listSecretsAsPerson(ctx context.Context, claims *rpc.Claims, project string) (*connect.Response[consolev1.ListSecretsResponse], error) {
	k8s, err := h.asPerson(ctx)
	if err != nil {
		return nil, err
	}
	list, err := k8s.ListSecrets(ctx, project)
	if err != nil {
		return nil, authz.KubeError(err, fmt.Sprintf("project %q", project), "project viewer")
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
		slog.String("authorization_mode", string(authz.Kubernetes)),
		slog.String("project", project),
		slog.String("sub", claims.Sub),
		slog.String("email", claims.Email),
		slog.Int("total", len(secrets)),
	)
	return connect.NewResponse(&consolev1.ListSecretsResponse{Secrets: secrets}), nil
}
