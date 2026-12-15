package authz

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/holos-run/secrets-manager/console/kubeclient"
	"github.com/holos-run/secrets-manager/console/resolver"
)

var testScope = Scope{Namespace: "holos-prj-example", Name: `project "example"`}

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
		{
			name: "invalid Namespace",
			err: apierrors.NewInvalid(schema.GroupKind{Kind: "Namespace"}, "holos-prj-example", field.ErrorList{
				field.Invalid(field.NewPath("metadata", "annotations"), "holos-prj-example", "the description of holos-prj-example is too long"),
			}),
			want: connect.CodeInvalidArgument, contains: `Namespace project "example" is invalid`,
		},
		{
			name: "bad request naming the Namespace",
			err:  apierrors.NewBadRequest(`the description of "holos-prj-example" is too long`),
			want: connect.CodeInvalidArgument, contains: `the description of project "example" is too long`,
		},
		{
			name: "backend refused",
			err:  apierrors.NewGenericServerResponse(http.StatusForbidden, "GET", schema.GroupResource{Resource: "secrets"}, "example", "RBAC: access denied", 0, true),
			want: connect.CodeUnavailable,
		},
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
			err := KubeError(tt.err, testScope, `secret "example"`, "project editor")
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

	if KubeError(nil, Scope{}, "x", "y") != nil {
		t.Error("KubeError(nil) is not nil")
	}
	already := connect.NewError(connect.CodeFailedPrecondition, errors.New("not managed"))
	if got := KubeError(already, Scope{}, "x", "y"); connect.CodeOf(got) != connect.CodeFailedPrecondition {
		t.Errorf("a Connect error was mapped to %s", connect.CodeOf(got))
	}
}

// TestKubeErrorFromServer maps the errors client-go makes of an API server's
// Forbidden Status and of the Backend's own refusal, a 403 with a plain body.
func TestKubeErrorFromServer(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		body        string
		want        connect.Code
	}{
		{
			name:        "api server",
			contentType: "application/json",
			body: `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","code":403,` +
				`"message":"secrets \"example\" is forbidden: User \"oidc:alice@example.com\" cannot get resource \"secrets\" in the namespace \"holos-prj-example\""}`,
			want: connect.CodePermissionDenied,
		},
		{name: "backend", contentType: "text/plain", body: "RBAC: access denied", want: connect.CodeUnavailable},
		{name: "backend, empty", contentType: "text/plain", want: connect.CodeUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", tt.contentType)
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer server.Close()
			cs, err := kubernetes.NewForConfig(&rest.Config{Host: server.URL})
			if err != nil {
				t.Fatal(err)
			}
			_, err = cs.CoreV1().Secrets("holos-prj-example").Get(context.Background(), "example", metav1.GetOptions{})
			got := KubeError(err, testScope, `secret "example"`, "project viewer")
			if connect.CodeOf(got) != tt.want {
				t.Fatalf("code = %s, want %s (%v)", connect.CodeOf(got), tt.want, got)
			}
			if tt.want != connect.CodePermissionDenied && strings.Contains(got.Error(), "requires") {
				t.Errorf("message %q names a role", got.Error())
			}
		})
	}
}

// TestKubeErrorLogsForbidden asserts that a Forbidden is logged at debug
// level with the API server's reason and message.
func TestKubeErrorLogsForbidden(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(prev)

	err := apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "example", errors.New("no RoleBinding allows it"))
	_ = KubeError(err, testScope, `secret "example"`, "project viewer")
	out := buf.String()
	for _, want := range []string{"level=DEBUG", "reason=Forbidden", "no RoleBinding allows it", "namespace=holos-prj-example"} {
		if !strings.Contains(out, want) {
			t.Errorf("log %q does not contain %q", out, want)
		}
	}
}

func TestAdmissionDenial(t *testing.T) {
	rolebindings := schema.GroupResource{Group: "rbac.authorization.k8s.io", Resource: "rolebindings"}
	tests := []struct {
		name string
		err  error
		want string // "" for not a refusal by admission
	}{
		{
			name: "policy",
			err: apierrors.NewForbidden(rolebindings, "b", errors.New(
				"ValidatingAdmissionPolicy 'p' with binding 'p' denied request: subjects in holos-prj-example must be people")),
			want: `ValidatingAdmissionPolicy 'p' with binding 'p' denied request: subjects in project "example" must be people`,
		},
		{
			name: "policy of reason Invalid",
			err: apierrors.NewInvalid(schema.GroupKind{Kind: "RoleBinding"}, "b", field.ErrorList{
				field.Invalid(field.NewPath("subjects"), "x", "ValidatingAdmissionPolicy 'p' with binding 'p' denied request: no"),
			}),
			want: "ValidatingAdmissionPolicy 'p' with binding 'p' denied request: no",
		},
		{
			name: "webhook",
			err:  apierrors.NewForbidden(rolebindings, "b", errors.New(`admission webhook "w.example.com" denied the request: no`)),
			want: `admission webhook "w.example.com" denied the request: no`,
		},
		{
			name: "authorizer",
			err:  apierrors.NewForbidden(rolebindings, "", errors.New(`User "oidc:alice@example.com" cannot create resource "rolebindings"`)),
		},
		{name: "not found", err: apierrors.NewNotFound(rolebindings, "b")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := AdmissionDenial(tt.err, testScope)
			if ok != (tt.want != "") || !strings.Contains(got, tt.want) {
				t.Errorf("AdmissionDenial = %q, %v; want one containing %q", got, ok, tt.want)
			}
		})
	}
}
