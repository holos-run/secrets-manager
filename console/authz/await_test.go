package authz

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/holos-run/secrets-manager/console/rbac"
)

func TestAwait(t *testing.T) {
	t.Run("done at once", func(t *testing.T) {
		calls := 0
		ok, err := Await(context.Background(), time.Second, func(context.Context) (bool, error) {
			calls++
			return true, nil
		})
		if !ok || err != nil || calls != 1 {
			t.Errorf("Await = %v, %v after %d calls, want true after 1", ok, err, calls)
		}
	})

	t.Run("done later", func(t *testing.T) {
		calls := 0
		ok, err := Await(context.Background(), 5*time.Second, func(context.Context) (bool, error) {
			calls++
			return calls == 3, nil
		})
		if !ok || err != nil || calls != 3 {
			t.Errorf("Await = %v, %v after %d calls, want true after 3", ok, err, calls)
		}
	})

	t.Run("timeout is not an error", func(t *testing.T) {
		start := time.Now()
		ok, err := Await(context.Background(), 300*time.Millisecond, func(context.Context) (bool, error) {
			return false, nil
		})
		if ok || err != nil {
			t.Errorf("Await = %v, %v, want false, nil", ok, err)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("Await took %s past a 300ms timeout", d)
		}
	})

	t.Run("a call cut short by the timeout is not an error", func(t *testing.T) {
		ok, err := Await(context.Background(), 100*time.Millisecond, func(ctx context.Context) (bool, error) {
			<-ctx.Done()
			return false, ctx.Err()
		})
		if ok || err != nil {
			t.Errorf("Await = %v, %v, want false, nil", ok, err)
		}
	})

	t.Run("an error", func(t *testing.T) {
		want := errors.New("unreachable")
		ok, err := Await(context.Background(), time.Second, func(context.Context) (bool, error) {
			return false, want
		})
		if ok || !errors.Is(err, want) {
			t.Errorf("Await = %v, %v, want false, %v", ok, err, want)
		}
	})

	t.Run("the request is cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		ok, err := Await(ctx, time.Second, func(ctx context.Context) (bool, error) {
			return false, ctx.Err()
		})
		if ok || !errors.Is(err, context.Canceled) {
			t.Errorf("Await = %v, %v, want false, context.Canceled", ok, err)
		}
	})
}

// TestAwaitOwner asserts that the wait for the owner tier asks the API
// server whatever answers are kept, keeps no denial, and keeps the answers
// that allow in place of a denial kept before, so the person's next list or
// get sees the role at once.
func TestAwaitOwner(t *testing.T) {
	const ns = "holos-org-acme"
	var bound atomic.Bool
	cs, asked := reviewer(func(a authorizationv1.ResourceAttributes) bool {
		return bound.Load() && (a == Organization("get", ns) || a == Project("create", ns))
	})
	r := NewReviewer()
	ctx := withToken("example-token-alice")

	// A list before the controller binds the creator keeps a denial.
	if role, err := r.OrganizationRole(ctx, cs, ns); err != nil || role != rbac.RoleUnspecified {
		t.Fatalf("OrganizationRole = %s, %v, want unspecified", role, err)
	}

	ok, err := r.AwaitOrganizationOwner(ctx, cs, ns, 300*time.Millisecond)
	if ok || err != nil {
		t.Fatalf("AwaitOrganizationOwner = %v, %v before the binding, want false, nil", ok, err)
	}
	if n := len(*asked); n < 3 {
		t.Errorf("asked %d reviews, want the wait to ask past the kept denial, again and again", n)
	}

	bound.Store(true)
	ok, err = r.AwaitOrganizationOwner(ctx, cs, ns, time.Second)
	if !ok || err != nil {
		t.Fatalf("AwaitOrganizationOwner = %v, %v after the binding, want true, nil", ok, err)
	}
	before := len(*asked)
	if role, err := r.OrganizationRole(ctx, cs, ns); err != nil || role != rbac.RoleOwner {
		t.Errorf("OrganizationRole = %s, %v after the wait, want owner", role, err)
	}
	if n := len(*asked) - before; n != 0 {
		t.Errorf("the role after the wait asked %d reviews, want the wait's answers kept", n)
	}

	t.Run("project", func(t *testing.T) {
		const ns = "holos-prj-api"
		cs, _ := reviewer(grants(Project("get", ns), Project("update", ns)))
		ok, err := NewReviewer().AwaitProjectOwner(ctx, cs, ns, time.Second)
		if !ok || err != nil {
			t.Errorf("AwaitProjectOwner = %v, %v, want true, nil", ok, err)
		}
	})
}

func TestUsername(t *testing.T) {
	cs := fake.NewClientset()
	cs.PrependReactor("create", "selfsubjectreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
		review := action.(k8stesting.CreateAction).GetObject().(*authenticationv1.SelfSubjectReview).DeepCopy()
		review.Status.UserInfo.Username = "oidc:alice@example.com"
		return true, review, nil
	})
	got, err := Username(context.Background(), cs)
	if err != nil || got != "oidc:alice@example.com" {
		t.Errorf("Username = %q, %v", got, err)
	}

	if _, err := Username(context.Background(), fake.NewClientset()); err == nil {
		t.Error("Username of a review that names no user = nil error")
	}
}
