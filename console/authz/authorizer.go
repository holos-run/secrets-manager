package authz

import (
	"context"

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
}

// Mode returns the current authorization mode. A request reads it once, so
// a change of mode never applies halfway through one.
func (a *Authorizer) Mode() Mode {
	if a == nil {
		return Annotations
	}
	return a.Modes.Mode()
}

// Clientset returns the client of the person who made the request, or a
// Connect error: Unauthenticated for a token with less than a minute left.
func (a *Authorizer) Clientset(ctx context.Context) (kubernetes.Interface, error) {
	cs, err := a.Clients.Clientset(ctx)
	if err != nil {
		return nil, KubeError(err, "", "")
	}
	return cs, nil
}
