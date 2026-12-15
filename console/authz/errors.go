package authz

import (
	"errors"
	"fmt"
	"log/slog"

	"connectrpc.com/connect"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/holos-run/secrets-manager/console/kubeclient"
	"github.com/holos-run/secrets-manager/console/resolver"
)

// KubeError maps the error of a call the console made as the person to a
// Connect error. what names the object the person asked for, as they named
// it, such as `secret "db"`; need names the role a Forbidden needed, such as
// "project editor". The messages name neither the person's Kubernetes user
// and groups nor Namespaces, which the API server's do. A Connect error is
// returned as it is. An object the console does not manage is not found.
func KubeError(err error, what, need string) error {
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
	case apierrors.IsForbidden(err):
		return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("permission denied: requires %s", need))
	case apierrors.IsNotFound(err):
		return connect.NewError(connect.CodeNotFound, fmt.Errorf("%s not found", what))
	case apierrors.IsAlreadyExists(err):
		return connect.NewError(connect.CodeAlreadyExists, fmt.Errorf("%s already exists", what))
	case apierrors.IsConflict(err):
		return connect.NewError(connect.CodeAborted, fmt.Errorf("%s changed while it was being written; try again", what))
	case apierrors.IsInvalid(err), apierrors.IsBadRequest(err):
		return connect.NewError(connect.CodeInvalidArgument, err)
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
