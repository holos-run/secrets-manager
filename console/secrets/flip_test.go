package secrets

import (
	"context"
	"log/slog"
	"testing"

	"connectrpc.com/connect"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/holos-run/secrets-manager/console/authz"
	"github.com/holos-run/secrets-manager/console/rpc"
	consolev1 "github.com/holos-run/secrets-manager/gen/holos/console/v1"
)

// TestFlipWindowRefusalsAreAudited asserts that a console below a
// kubernetes marker refuses the requests that change a secret's grants with
// FailedPrecondition, writes nothing, and logs each refusal as an audit
// line of its own action.
func TestFlipWindowRefusalsAreAudited(t *testing.T) {
	owner := &rpc.Claims{Sub: "user-123", Email: "alice@example.com"}
	bobViewer := []*consolev1.ShareGrant{{Principal: "bob@example.com", Role: consolev1.Role_ROLE_VIEWER}}
	tests := []struct {
		name   string
		action string
		call   func(context.Context, *Handler) error
	}{
		{
			name:   "UpdateSharing",
			action: "sharing_update_refused",
			call: func(ctx context.Context, h *Handler) error {
				_, err := h.UpdateSharing(ctx, connect.NewRequest(&consolev1.UpdateSharingRequest{
					Project: "test-namespace", Name: "my-secret", UserGrants: bobViewer,
				}))
				return err
			},
		},
		{
			name:   "CreateSecret shared with others",
			action: "secret_create_refused",
			call: func(ctx context.Context, h *Handler) error {
				_, err := h.CreateSecret(ctx, connect.NewRequest(&consolev1.CreateSecretRequest{
					Project: "test-namespace", Name: "new-secret", StringData: map[string]string{"k": "v"}, UserGrants: bobViewer,
				}))
				return err
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			secret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "my-secret",
					Namespace: "prj-test-namespace",
					Labels:    map[string]string{testMetadataResolver.ManagedByLabel(): testMetadataResolver.ManagedByValue()},
					Annotations: map[string]string{
						testMetadataResolver.ShareUsersAnnotation(): `[{"principal":"alice@example.com","role":"owner"}]`,
					},
				},
			}
			cs := fake.NewClientset(testProjectNS(), secret)
			h := NewProjectScopedHandler(NewK8sClient(cs, testResolver()), &mockProjectResolver{users: map[string]string{"alice@example.com": "owner"}}).
				WithAuthorizer(&authz.Authorizer{Modes: authz.StaticModesWithMarker(authz.ModeShadow, authz.ModeKubernetes)})

			logHandler := &testLogHandler{}
			old := slog.Default()
			slog.SetDefault(slog.New(logHandler))
			defer slog.SetDefault(old)

			err := tt.call(rpc.ContextWithClaims(context.Background(), owner), h)
			if connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Fatalf("got %v, want FailedPrecondition", err)
			}
			record := logHandler.findRecord(tt.action)
			if record == nil {
				t.Fatalf("want an audit line with action %s", tt.action)
			}
			if record.Level != slog.LevelWarn {
				t.Errorf("level %v, want Warn", record.Level)
			}
			assertResourceType(t, record)
			if got := findAttr(record, "email"); got != owner.Email {
				t.Errorf("email %q, want %q", got, owner.Email)
			}

			got, err := cs.CoreV1().Secrets("prj-test-namespace").Get(context.Background(), "my-secret", metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if got.Annotations[testMetadataResolver.ShareUsersAnnotation()] != secret.Annotations[testMetadataResolver.ShareUsersAnnotation()] {
				t.Errorf("a refused request changed the share annotations: %v", got.Annotations)
			}
			if _, err := cs.CoreV1().Secrets("prj-test-namespace").Get(context.Background(), "new-secret", metav1.GetOptions{}); err == nil {
				t.Error("a refused CreateSecret created the Secret")
			}
		})
	}
}
