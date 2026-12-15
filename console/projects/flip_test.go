package projects

import (
	"context"
	"log/slog"
	"testing"

	"connectrpc.com/connect"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/holos-run/secrets-manager/console/authz"
	consolev1 "github.com/holos-run/secrets-manager/gen/holos/console/v1"
)

// TestFlipWindowRefusalsAreAudited asserts that a console below a
// kubernetes marker refuses the requests that change a project's grants
// with FailedPrecondition, writes nothing, and logs each refusal as an
// audit line of its own action.
func TestFlipWindowRefusalsAreAudited(t *testing.T) {
	tests := []struct {
		name   string
		action string
		call   func(context.Context, *Handler) error
	}{
		{
			name:   "UpdateProjectSharing",
			action: "project_sharing_refused",
			call: func(ctx context.Context, h *Handler) error {
				_, err := h.UpdateProjectSharing(ctx, connect.NewRequest(&consolev1.UpdateProjectSharingRequest{
					Name:       "api",
					UserGrants: []*consolev1.ShareGrant{{Principal: "bob@example.com", Role: consolev1.Role_ROLE_VIEWER}},
				}))
				return err
			},
		},
		{
			name:   "CreateProject",
			action: "project_create_refused",
			call: func(ctx context.Context, h *Handler) error {
				_, err := h.CreateProject(ctx, connect.NewRequest(&consolev1.CreateProjectRequest{Name: "web"}))
				return err
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			const grants = `[{"principal":"alice@example.com","role":"owner"}]`
			h, logs := newHandler(managedNS("api", grants))
			h = h.WithAuthorizer(&authz.Authorizer{Modes: authz.StaticModesWithMarker(authz.ModeShadow, authz.ModeKubernetes)})
			defer slog.SetDefault(slog.New(slog.DiscardHandler))

			err := tt.call(contextWithClaims("alice@example.com"), h)
			if connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Fatalf("got %v, want FailedPrecondition", err)
			}
			record := logs.findRecord(tt.action)
			if record == nil {
				t.Fatalf("want an audit line with action %s", tt.action)
			}
			if record.Level != slog.LevelWarn || findAttr(record, "resource_type") != auditResourceType || findAttr(record, "email") != "alice@example.com" {
				t.Errorf("audit line %v, want Warn, resource_type %s and the person's email", record, auditResourceType)
			}

			ctx := context.Background()
			ns, err := h.k8s.client.CoreV1().Namespaces().Get(ctx, "holos-prj-api", metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if a := ns.Annotations[testMetadataResolver.ShareUsersAnnotation()]; a != grants {
				t.Errorf("a refused request changed the share annotations to %s", a)
			}
			if _, err := h.k8s.client.CoreV1().Namespaces().Get(ctx, "holos-prj-web", metav1.GetOptions{}); err == nil {
				t.Error("a refused CreateProject created the Namespace")
			}
		})
	}
}
