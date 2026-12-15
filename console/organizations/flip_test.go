package organizations

import (
	"context"
	"log/slog"
	"sync"
	"testing"

	"connectrpc.com/connect"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/holos-run/secrets-manager/console/authz"
	consolev1 "github.com/holos-run/secrets-manager/gen/holos/console/v1"
)

// recordHandler keeps the log records of a test.
type recordHandler struct {
	mu      sync.Mutex
	records []slog.Record
}

func (h *recordHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *recordHandler) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h *recordHandler) WithGroup(string) slog.Handler            { return h }
func (h *recordHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, r)
	return nil
}

// attrs returns the attributes of the record whose action is action, or
// nil if there is none.
func (h *recordHandler) attrs(action string) map[string]string {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, r := range h.records {
		got := map[string]string{"level": r.Level.String()}
		r.Attrs(func(a slog.Attr) bool {
			got[a.Key] = a.Value.String()
			return true
		})
		if got["action"] == action {
			return got
		}
	}
	return nil
}

// TestFlipWindowRefusalsAreAudited asserts that a console below a
// kubernetes marker refuses the requests that change an organization's
// grants with FailedPrecondition, writes nothing, and logs each refusal as
// an audit line of its own action.
func TestFlipWindowRefusalsAreAudited(t *testing.T) {
	tests := []struct {
		name   string
		action string
		call   func(context.Context, *Handler) error
	}{
		{
			name:   "UpdateOrganizationSharing",
			action: "organization_sharing_refused",
			call: func(ctx context.Context, h *Handler) error {
				_, err := h.UpdateOrganizationSharing(ctx, connect.NewRequest(&consolev1.UpdateOrganizationSharingRequest{
					Name:       "acme",
					UserGrants: []*consolev1.ShareGrant{{Principal: "bob@example.com", Role: consolev1.Role_ROLE_VIEWER}},
				}))
				return err
			},
		},
		{
			name:   "CreateOrganization",
			action: "organization_create_refused",
			call: func(ctx context.Context, h *Handler) error {
				_, err := h.CreateOrganization(ctx, connect.NewRequest(&consolev1.CreateOrganizationRequest{Name: "beta"}))
				return err
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			const grants = `[{"principal":"alice@example.com","role":"owner"}]`
			h := newTestHandler(orgNS("acme", grants)).
				WithAuthorizer(&authz.Authorizer{Modes: authz.StaticModesWithMarker(authz.ModeShadow, authz.ModeKubernetes)})
			logs := &recordHandler{}
			old := slog.Default()
			slog.SetDefault(slog.New(logs))
			defer slog.SetDefault(old)

			err := tt.call(contextWithClaims("alice@example.com"), h)
			if connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Fatalf("got %v, want FailedPrecondition", err)
			}
			got := logs.attrs(tt.action)
			if got == nil {
				t.Fatalf("want an audit line with action %s", tt.action)
			}
			if got["level"] != slog.LevelWarn.String() || got["resource_type"] != auditResourceType || got["email"] != "alice@example.com" {
				t.Errorf("audit line %v, want Warn, resource_type %s and the person's email", got, auditResourceType)
			}

			ctx := context.Background()
			ns, err := h.k8s.client.CoreV1().Namespaces().Get(ctx, "holos-org-acme", metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if a := ns.Annotations[testMetadataResolver.ShareUsersAnnotation()]; a != grants {
				t.Errorf("a refused request changed the share annotations to %s", a)
			}
			if _, err := h.k8s.client.CoreV1().Namespaces().Get(ctx, "holos-org-beta", metav1.GetOptions{}); err == nil {
				t.Error("a refused CreateOrganization created the Namespace")
			}
		})
	}
}
