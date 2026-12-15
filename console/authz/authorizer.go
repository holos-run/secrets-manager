package authz

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"connectrpc.com/connect"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	"github.com/holos-run/secrets-manager/console/kubeclient"
)

// Authorizer is what a handler needs to authorize a request in the shadow
// and kubernetes modes. A nil *Authorizer is the annotations mode: the
// handlers then run exactly as they did before the modes.
type Authorizer struct {
	// Modes is the console's current authorization mode.
	Modes *Modes
	// Clients returns the client of the person who made a request.
	Clients kubeclient.Factory
	// Reviews asks SelfSubjectAccessReviews as the person and keeps the
	// answers for ReviewTTL. Nil keeps none.
	Reviews *Reviewer
	// Shadow asks RBAC beside each decision in the shadow mode.
	Shadow *Shadow
	// SubjectPrefix starts the Kubernetes user and group names of people, as
	// the authenticator names them: a grant to a person's email or role binds
	// the User or Group of the prefix and the lowercased principal.
	SubjectPrefix string
	// CreateWait bounds how long a create waits for the controller in the
	// kubernetes mode; zero is CreateWait.
	CreateWait time.Duration
}

// Mode returns the current authorization mode. A request reads it once, so
// a change of mode never applies halfway through one.
func (a *Authorizer) Mode() Mode {
	if a == nil {
		return ModeAnnotations
	}
	return a.Modes.Mode()
}

// errModeChanging refuses a request that changes grants in the flip window.
var errModeChanging = errors.New("the authorization mode is changing to kubernetes: " +
	"sharing, and creating an organization, a project or a secret shared with others, " +
	"wait until this console runs in the kubernetes mode; try again in a few minutes")

// errMarkerUnread refuses a request that changes grants when the marker
// cannot be read: the console cannot tell whether the grants would be lost.
var errMarkerUnread = errors.New("the console could not read the authorization mode, " +
	"so it does not change grants now; try again in a moment")

// GrantWrites returns an error if a request that read mode would write
// grants that are lost (GrantsLost): while the marker says kubernetes and
// the console runs below it, as between the marker's move and the console's
// rollout. The handlers ask it before they change a grant in the
// annotations and shadow modes: a save of sharing, and a create whose
// grants only the share annotations would carry. Reads, data edits,
// deletes and the default sharing of a project, which the controller
// applies from its annotation in the kubernetes mode too, never ask it.
// mode is the mode the request read, so a request that read a lower mode
// before the console moved up is refused rather than lost.
//
// Below the kubernetes mode it reads the marker first (Modes.Refresh), and
// so sets the console's state from it: the controller sees a move of the
// marker at once, and the read of up to an interval ago would let a save
// through that the controller never converts. It returns FailedPrecondition
// in the flip window, and Unavailable if it cannot read the marker.
func (a *Authorizer) GrantWrites(ctx context.Context, mode Mode) error {
	if a == nil || mode == ModeKubernetes {
		return nil
	}
	if err := a.Modes.Refresh(ctx); err != nil {
		slog.WarnContext(ctx, "reading the authorization mode marker before a change of grants failed; refusing the change",
			slog.Any("error", err))
		return connect.NewError(connect.CodeUnavailable, errMarkerUnread)
	}
	if !GrantsLost(mode, a.Modes.Marker()) {
		return nil
	}
	return connect.NewError(connect.CodeFailedPrecondition, errModeChanging)
}

// Clientset returns the client of the person who made the request, or a
// Connect error: Unauthenticated for a token with less than
// kubeclient.MinRemaining left.
func (a *Authorizer) Clientset(ctx context.Context) (kubernetes.Interface, error) {
	cs, err := a.Clients.Clientset(ctx)
	if err != nil {
		return nil, KubeError(err, Scope{}, "", "")
	}
	return cs, nil
}

// Dynamic returns the dynamic client of the person who made the request, or
// a Connect error, as Clientset does.
func (a *Authorizer) Dynamic(ctx context.Context) (dynamic.Interface, error) {
	dyn, err := a.Clients.Dynamic(ctx)
	if err != nil {
		return nil, KubeError(err, Scope{}, "", "")
	}
	return dyn, nil
}

// Compare sends checks to the Shadow in the shadow mode, and does nothing
// in any other. mode is the mode the request read.
func (a *Authorizer) Compare(ctx context.Context, mode Mode, checks ...Check) {
	if a == nil || a.Shadow == nil || mode != ModeShadow {
		return
	}
	a.Shadow.Compare(ctx, a.Clients, checks...)
}
