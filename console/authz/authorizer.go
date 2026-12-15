package authz

import (
	"context"
	"time"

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
