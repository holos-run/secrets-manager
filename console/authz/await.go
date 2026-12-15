package authz

import (
	"context"
	"errors"
	"fmt"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// CreateWait is how long a create in the kubernetes mode waits for the
// controller to finish what the person created: to bind the creator of an
// organization or project owner, or to write the per-secret Roles a grant of
// a new Secret binds. The controller usually takes well under a second; past
// CreateWait the create answers that it is pending.
const CreateWait = 5 * time.Second

// The backoff of Await: the first retry after awaitFirstDelay, each later
// one after twice the delay before it, up to awaitMaxDelay.
const (
	awaitFirstDelay = 100 * time.Millisecond
	awaitMaxDelay   = time.Second
)

// Await calls done at once, then again with a backoff, until it reports
// true, returns an error, or timeout passes, and reports whether done
// reported true. Running out of time is not an error, even if it cuts a call
// to done short: Await reports false. An error of ctx itself is returned.
func Await(ctx context.Context, timeout time.Duration, done func(context.Context) (bool, error)) (bool, error) {
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	delay := awaitFirstDelay
	for {
		ok, err := done(waitCtx)
		switch {
		case ok:
			return true, nil
		case ctx.Err() != nil:
			return false, ctx.Err()
		case err != nil && waitCtx.Err() != nil:
			return false, nil
		case err != nil:
			return false, err
		}
		timer := time.NewTimer(delay)
		select {
		case <-waitCtx.Done():
			timer.Stop()
			return false, ctx.Err()
		case <-timer.C:
		}
		delay = min(2*delay, awaitMaxDelay)
	}
}

// Username returns the Kubernetes user name of the person cs calls the API
// as, by a SelfSubjectReview, which every authenticated user may create: the
// name the API server authorizes and audits, and the admission policies
// compare the creator annotation to.
func Username(ctx context.Context, cs kubernetes.Interface) (string, error) {
	user, err := User(ctx, cs)
	if err != nil {
		return "", err
	}
	return user.Username, nil
}

// User returns the Kubernetes user name and groups of the person cs calls
// the API as, by a SelfSubjectReview, in the order the API server has the
// groups, which the ScheduledGrant admission policy compares the
// creator-groups annotation to.
func User(ctx context.Context, cs kubernetes.Interface) (authenticationv1.UserInfo, error) {
	review, err := cs.AuthenticationV1().SelfSubjectReviews().Create(ctx, &authenticationv1.SelfSubjectReview{}, metav1.CreateOptions{})
	if err != nil {
		return authenticationv1.UserInfo{}, fmt.Errorf("reviewing who the person is: %w", err)
	}
	if review.Status.UserInfo.Username == "" {
		return authenticationv1.UserInfo{}, errors.New("the Kubernetes API named no user for the person")
	}
	return review.Status.UserInfo, nil
}

// CreateTimeout returns how long a create waits for the controller:
// CreateWait, unless the Authorizer sets another.
func (a *Authorizer) CreateTimeout() time.Duration {
	if a == nil || a.CreateWait <= 0 {
		return CreateWait
	}
	return a.CreateWait
}
