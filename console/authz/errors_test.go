package authz

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"connectrpc.com/connect"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"

	"github.com/holos-run/secrets-manager/console/kubeclient"
	"github.com/holos-run/secrets-manager/console/resolver"
)

func TestKubeError(t *testing.T) {
	secrets := schema.GroupResource{Resource: "secrets"}
	forbidden := apierrors.NewForbidden(secrets, "example",
		errors.New(`User "oidc:alice@example.com" cannot get resource "secrets" in API group "" in the namespace "holos-prj-example"`))
	tests := []struct {
		name     string
		err      error
		want     connect.Code
		contains string
	}{
		{name: "forbidden", err: forbidden, want: connect.CodePermissionDenied, contains: "requires project editor"},
		{name: "wrapped forbidden", err: fmt.Errorf("updating: %w", forbidden), want: connect.CodePermissionDenied, contains: "requires project editor"},
		{name: "not found", err: apierrors.NewNotFound(secrets, "example"), want: connect.CodeNotFound, contains: `secret "example" not found`},
		{name: "already exists", err: apierrors.NewAlreadyExists(secrets, "example"), want: connect.CodeAlreadyExists, contains: `secret "example" already exists`},
		{name: "conflict", err: apierrors.NewConflict(secrets, "example", errors.New("changed")), want: connect.CodeAborted, contains: "try again"},
		{name: "invalid", err: apierrors.NewInvalid(schema.GroupKind{Kind: "Secret"}, "example", field.ErrorList{field.Invalid(field.NewPath("data"), "bad key", "a valid key")}), want: connect.CodeInvalidArgument, contains: "data"},
		{name: "bad request", err: apierrors.NewBadRequest("bad"), want: connect.CodeInvalidArgument},
		{name: "unauthorized", err: apierrors.NewUnauthorized("token rejected"), want: connect.CodeUnauthenticated},
		{name: "too many requests", err: apierrors.NewTooManyRequests("slow down", 1), want: connect.CodeUnavailable},
		{name: "service unavailable", err: apierrors.NewServiceUnavailable("down"), want: connect.CodeUnavailable},
		{name: "token expiring", err: kubeclient.ErrTokenExpiring, want: connect.CodeUnauthenticated},
		{name: "no token", err: kubeclient.ErrNoToken, want: connect.CodeUnauthenticated},
		{name: "not managed", err: resolver.NotManaged(`namespace "holos-prj-example" is not managed by holos.run`), want: connect.CodeNotFound, contains: `secret "example" not found`},
		{name: "unreachable", err: errors.New("dial tcp: connection refused"), want: connect.CodeUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := KubeError(tt.err, `secret "example"`, "project editor")
			if got := connect.CodeOf(err); got != tt.want {
				t.Fatalf("code = %s, want %s (%v)", got, tt.want, err)
			}
			msg := err.Error()
			if tt.contains != "" && !strings.Contains(msg, tt.contains) {
				t.Errorf("message %q does not contain %q", msg, tt.contains)
			}
			for _, leak := range []string{"oidc:", "alice@example.com", "holos-prj-example"} {
				if strings.Contains(msg, leak) {
					t.Errorf("message %q names %q", msg, leak)
				}
			}
		})
	}

	if KubeError(nil, "x", "y") != nil {
		t.Error("KubeError(nil) is not nil")
	}
	already := connect.NewError(connect.CodeFailedPrecondition, errors.New("not managed"))
	if got := KubeError(already, "x", "y"); connect.CodeOf(got) != connect.CodeFailedPrecondition {
		t.Errorf("a Connect error was mapped to %s", connect.CodeOf(got))
	}
}
