package authz

import (
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"connectrpc.com/connect"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/holos-run/secrets-manager/console/kubeclient"
	"github.com/holos-run/secrets-manager/console/resolver"
)

// Scope is the Namespace a request was made in, and what that Namespace is
// to the person, such as `project "api"`. KubeError never shows the person
// the Namespace's name: it puts Name in its place. The zero Scope is a
// request of no one Namespace, such as a list.
type Scope struct {
	Namespace string
	Name      string
}

// KubeError maps the error of a call the console made as the person to a
// Connect error. in is the Namespace of the call; what names the object the
// person asked for, as they named it, such as `secret "db"`; need names the
// role a Forbidden needed, such as "project editor". The messages name
// neither the person's Kubernetes user and groups nor Namespaces, which the
// API server's do. A Connect error is returned as it is. An object the
// console does not manage is not found.
func KubeError(err error, in Scope, what, need string) error {
	if err == nil {
		return nil
	}
	var connectErr *connect.Error
	if errors.As(err, &connectErr) {
		return connectErr
	}
	var notManaged *resolver.NotManagedError
	if errors.As(err, &notManaged) {
		return connect.NewError(connect.CodeNotFound, fmt.Errorf("%s not found", what))
	}
	switch {
	case errors.Is(err, kubeclient.ErrNoToken), errors.Is(err, kubeclient.ErrTokenExpiring):
		return connect.NewError(connect.CodeUnauthenticated, err)
	case apierrors.IsUnauthorized(err):
		return connect.NewError(connect.CodeUnauthenticated, errors.New("the Kubernetes API did not accept the ID token; sign in again"))
	case apierrors.IsForbidden(err) && apierrors.HasStatusCause(err, metav1.CauseTypeUnexpectedServerResponse):
		// A 403 that is not a Kubernetes Status did not come from the API
		// server's authorizer or admission: the holos-authenticator Backend
		// refused the request, such as a token it does not accept.
		slog.Warn("authenticator backend refused the request",
			slog.String("object", what),
			slog.String("namespace", in.Namespace),
			slog.Any("error", err),
		)
		return connect.NewError(connect.CodeUnavailable, errors.New("the Kubernetes API refused the request; try again later or sign in again"))
	case apierrors.IsForbidden(err):
		slog.Debug("the Kubernetes API forbade a request",
			slog.String("object", what),
			slog.String("namespace", in.Namespace),
			slog.String("need", need),
			slog.String("reason", string(apierrors.ReasonForError(err))),
			slog.String("message", err.Error()),
		)
		return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("permission denied: requires %s", need))
	case apierrors.IsNotFound(err):
		return connect.NewError(connect.CodeNotFound, fmt.Errorf("%s not found", what))
	case apierrors.IsAlreadyExists(err):
		return connect.NewError(connect.CodeAlreadyExists, fmt.Errorf("%s already exists", what))
	case apierrors.IsConflict(err):
		return connect.NewError(connect.CodeAborted, fmt.Errorf("%s changed while it was being written; try again", what))
	case apierrors.IsInvalid(err), apierrors.IsBadRequest(err):
		// The API server's message, such as an admission policy's, tells the
		// person what to change; keep it, without the Namespace's name.
		return connect.NewError(connect.CodeInvalidArgument, errors.New(in.hide(err.Error())))
	case apierrors.IsTooManyRequests(err), apierrors.IsServiceUnavailable(err),
		apierrors.IsServerTimeout(err), apierrors.IsTimeout(err):
		return connect.NewError(connect.CodeUnavailable, errors.New("the Kubernetes API is busy; try again"))
	}
	var status apierrors.APIStatus
	if errors.As(err, &status) {
		slog.Error("unexpected Kubernetes API error", slog.String("object", what), slog.Any("error", err))
		return connect.NewError(connect.CodeInternal, errors.New("unexpected Kubernetes API error"))
	}
	// Not an API status: the Backend or the API server could not be reached.
	slog.Warn("calling the Kubernetes API failed", slog.String("object", what), slog.Any("error", err))
	return connect.NewError(connect.CodeUnavailable, errors.New("the Kubernetes API could not be reached"))
}

// AdmissionDenial returns the message of a refusal by an admission policy
// or webhook of a call the console made as the person, without the
// Namespace's name, and true; or false for any other error. The message
// says what to change, where KubeError would name the role a Forbidden
// needs, which a refusal by admission does not tell.
func AdmissionDenial(err error, in Scope) (string, bool) {
	if !apierrors.IsForbidden(err) && !apierrors.IsInvalid(err) {
		return "", false
	}
	msg := err.Error()
	if !strings.Contains(msg, "ValidatingAdmissionPolicy ") && !strings.Contains(msg, "admission webhook ") {
		return "", false
	}
	return in.hide(msg), true
}

// hide replaces the Namespace's name in msg with what it is to the person,
// or with "the Namespace" if the Scope does not say.
func (s Scope) hide(msg string) string {
	if s.Namespace == "" {
		return msg
	}
	name := s.Name
	if name == "" {
		name = "the Namespace"
	}
	msg = strings.ReplaceAll(msg, strconv.Quote(s.Namespace), name)
	return strings.ReplaceAll(msg, s.Namespace, name)
}
