package authz

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/cache"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	clocktesting "k8s.io/utils/clock/testing"

	"github.com/holos-run/secrets-manager/console/rbac"
	"github.com/holos-run/secrets-manager/console/rpc"
)

// reviewer returns a clientset whose SelfSubjectAccessReviews allow exactly
// the attributes allow returns true for, and the reviews it was asked.
func reviewer(allow func(authorizationv1.ResourceAttributes) bool) (*fake.Clientset, *[]authorizationv1.ResourceAttributes) {
	if allow == nil {
		allow = grants()
	}
	cs := fake.NewClientset()
	var (
		mu    sync.Mutex
		asked []authorizationv1.ResourceAttributes
	)
	cs.PrependReactor("create", "selfsubjectaccessreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
		review := action.(k8stesting.CreateAction).GetObject().(*authorizationv1.SelfSubjectAccessReview)
		a := *review.Spec.ResourceAttributes
		mu.Lock()
		asked = append(asked, a)
		mu.Unlock()
		review = review.DeepCopy()
		review.Status.Allowed = allow(a)
		return true, review, nil
	})
	return cs, &asked
}

// grants allows the attributes of the listed questions.
func grants(questions ...authorizationv1.ResourceAttributes) func(authorizationv1.ResourceAttributes) bool {
	return func(a authorizationv1.ResourceAttributes) bool {
		for _, q := range questions {
			if q == a {
				return true
			}
		}
		return false
	}
}

func TestProjectRole(t *testing.T) {
	const ns = "holos-prj-example"
	tests := []struct {
		name  string
		grant []authorizationv1.ResourceAttributes
		want  rbac.Role
	}{
		{name: "none", want: rbac.RoleUnspecified},
		{name: "not a member with edit", grant: []authorizationv1.ResourceAttributes{Secret("create", ns, ""), Project("update", ns)}, want: rbac.RoleUnspecified},
		{name: "viewer", grant: []authorizationv1.ResourceAttributes{Project("get", ns)}, want: rbac.RoleViewer},
		{name: "editor", grant: []authorizationv1.ResourceAttributes{Project("get", ns), Secret("create", ns, "")}, want: rbac.RoleEditor},
		{name: "owner", grant: []authorizationv1.ResourceAttributes{Project("get", ns), Secret("create", ns, ""), Project("update", ns)}, want: rbac.RoleOwner},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cs, _ := reviewer(grants(tt.grant...))
			got, err := NewReviewer().ProjectRole(context.Background(), cs, ns)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("ProjectRole() = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestOrganizationRole(t *testing.T) {
	const ns = "holos-org-example"
	tests := []struct {
		name  string
		grant []authorizationv1.ResourceAttributes
		want  rbac.Role
	}{
		{name: "none", want: rbac.RoleUnspecified},
		{name: "viewer", grant: []authorizationv1.ResourceAttributes{Organization("get", ns)}, want: rbac.RoleViewer},
		{name: "editor", grant: []authorizationv1.ResourceAttributes{Organization("get", ns), Namespace("update", ns)}, want: rbac.RoleEditor},
		{name: "owner", grant: []authorizationv1.ResourceAttributes{Organization("get", ns), Namespace("update", ns), Project("create", ns)}, want: rbac.RoleOwner},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cs, _ := reviewer(grants(tt.grant...))
			got, err := NewReviewer().OrganizationRole(context.Background(), cs, ns)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("OrganizationRole() = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestAllowed(t *testing.T) {
	ns := "holos-prj-example"
	cs, asked := reviewer(grants(Secret("get", ns, "a")))
	ok, err := Allowed(context.Background(), cs, Secret("get", ns, "b"), Secret("get", ns, "a"))
	if err != nil || ok {
		t.Fatalf("Allowed() = %v, %v; want false", ok, err)
	}
	if len(*asked) != 1 {
		t.Errorf("asked %d reviews, want to stop at the first denied", len(*asked))
	}

	failing := fake.NewClientset()
	failing.PrependReactor("create", "selfsubjectaccessreviews", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("unreachable")
	})
	if _, err := Allowed(context.Background(), failing, Secret("get", ns, "a")); err == nil {
		t.Error("Allowed() succeeded on an error")
	}
	if _, err := NewReviewer().ProjectRole(context.Background(), failing, ns); err == nil {
		t.Error("ProjectRole() succeeded on an error")
	}
}

func TestProjectRoles(t *testing.T) {
	namespaces := []string{"holos-prj-a", "holos-prj-b", "holos-prj-c"}
	cs, _ := reviewer(grants(
		Project("get", "holos-prj-a"), Project("update", "holos-prj-a"),
		Project("get", "holos-prj-c"),
	))
	got, err := NewReviewer().ProjectRoles(context.Background(), cs, namespaces)
	if err != nil {
		t.Fatal(err)
	}
	want := []rbac.Role{rbac.RoleOwner, rbac.RoleUnspecified, rbac.RoleViewer}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%s: %s, want %s", namespaces[i], got[i], want[i])
		}
	}
}

func failReview(k8stesting.Action) (bool, runtime.Object, error) {
	return true, nil, errors.New("unreachable")
}

// withToken returns a context that carries an ID token, as the auth
// interceptor leaves it.
func withToken(raw string) context.Context {
	return rpc.ContextWithIDToken(context.Background(), rpc.IDToken{Raw: raw, Expiry: time.Now().Add(time.Hour)})
}

// TestReviewerCache asserts that a Reviewer asks each question of a token
// once within ReviewTTL, allowed or denied, asks again after it, and keeps
// the answers of one token from another.
func TestReviewerCache(t *testing.T) {
	namespaces := []string{"holos-prj-a", "holos-prj-b", "holos-prj-c"}
	cs, asked := reviewer(grants(
		Project("get", "holos-prj-a"), Project("update", "holos-prj-a"),
		Project("get", "holos-prj-c"),
	))
	clock := clocktesting.NewFakeClock(time.Now())
	r := newReviewer(cache.NewLRUExpireCacheWithClock(reviewCacheSize, clock))
	alice := withToken("example-token-alice")

	list := func(ctx context.Context) {
		t.Helper()
		got, err := r.ProjectRoles(ctx, cs, namespaces)
		if err != nil {
			t.Fatal(err)
		}
		want := []rbac.Role{rbac.RoleOwner, rbac.RoleUnspecified, rbac.RoleViewer}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("%s: %s, want %s", namespaces[i], got[i], want[i])
			}
		}
	}
	// a: member and owner; b: not a member; c: member, not owner, not editor.
	const reviews = 2 + 1 + 3

	list(alice)
	if n := len(*asked); n != reviews {
		t.Fatalf("the first list asked %d reviews, want %d", n, reviews)
	}
	clock.Step(ReviewTTL - time.Second)
	list(alice)
	if n := len(*asked); n != reviews {
		t.Errorf("a list within ReviewTTL asked %d more reviews, want none", n-reviews)
	}
	list(withToken("example-token-bob"))
	if n := len(*asked); n != 2*reviews {
		t.Errorf("another token's list asked %d reviews, want %d", n-reviews, reviews)
	}
	clock.Step(2 * time.Second)
	list(alice)
	if n := len(*asked); n != 3*reviews {
		t.Errorf("a list after ReviewTTL asked %d reviews, want %d", n-2*reviews, reviews)
	}

	t.Run("no token", func(t *testing.T) {
		before := len(*asked)
		list(context.Background())
		list(context.Background())
		if n := len(*asked) - before; n != 2*reviews {
			t.Errorf("two lists without a token asked %d reviews, want %d", n, 2*reviews)
		}
	})

	t.Run("errors are not kept", func(t *testing.T) {
		failing := fake.NewClientset()
		calls := 0
		failing.PrependReactor("create", "selfsubjectaccessreviews", func(k8stesting.Action) (bool, runtime.Object, error) {
			calls++
			return true, nil, errors.New("unreachable")
		})
		ctx := withToken("example-token-carol")
		for range 2 {
			if _, err := r.Allowed(ctx, failing, Project("get", "holos-prj-a")); err == nil {
				t.Fatal("Allowed() succeeded on an error")
			}
		}
		if calls != 2 {
			t.Errorf("asked %d reviews, want a failed one asked again", calls)
		}
	})

	t.Run("bounded", func(t *testing.T) {
		cs, asked := reviewer(nil)
		r := newReviewer(cache.NewLRUExpireCacheWithClock(2, clock))
		ctx := withToken("example-token-dave")
		for _, ns := range []string{"holos-prj-a", "holos-prj-b", "holos-prj-c", "holos-prj-a"} {
			if _, err := r.Allowed(ctx, cs, Project("get", ns)); err != nil {
				t.Fatal(err)
			}
		}
		if n := len(*asked); n != 4 {
			t.Errorf("asked %d reviews, want the least recently used answer dropped and asked again", n)
		}
	})
}

// TestReviewerPending asserts that a Reviewer keeps no denial of a question
// in a Namespace the person created and is not yet bound in, drops the
// denials it kept, and keeps them again once PendingTTL passes.
func TestReviewerPending(t *testing.T) {
	const ns = "holos-org-new"
	bound := false
	cs, asked := reviewer(func(a authorizationv1.ResourceAttributes) bool { return bound })
	clock := clocktesting.NewFakeClock(time.Now())
	r := newReviewer(cache.NewLRUExpireCacheWithClock(reviewCacheSize, clock))
	alice := withToken("example-token-alice")
	member := Organization("get", ns)

	allowed := func(want bool) {
		t.Helper()
		got, err := r.Allowed(alice, cs, member)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("Allowed = %v, want %v", got, want)
		}
	}

	allowed(false) // a list before the create answers pending keeps it
	r.Pending(alice, ns)
	allowed(false)
	allowed(false)
	if n := len(*asked); n != 3 {
		t.Errorf("asked %d reviews, want the kept denial dropped and none kept while pending", n)
	}
	bound = true
	allowed(true)

	// Past PendingTTL a denial is kept again.
	bound = false
	r.Pending(alice, "holos-org-other")
	clock.Step(PendingTTL + time.Second)
	before := len(*asked)
	other := Organization("get", "holos-org-other")
	for range 2 {
		if _, err := r.Allowed(alice, cs, other); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(*asked) - before; n != 1 {
		t.Errorf("asked %d reviews past PendingTTL, want the denial kept", n)
	}
}

// TestReviewerForget checks that a role changed by the person is asked
// again at once, and the answers of other Namespaces and people are kept.
func TestReviewerForget(t *testing.T) {
	const ns, other = "holos-prj-a", "holos-prj-b"
	owner := true
	cs, asked := reviewer(func(authorizationv1.ResourceAttributes) bool { return owner })
	r := newReviewer(cache.NewLRUExpireCacheWithClock(reviewCacheSize, clocktesting.NewFakeClock(time.Now())))
	alice, bob := withToken("example-token-alice"), withToken("example-token-bob")
	role := func(ctx context.Context, namespace string) rbac.Role {
		t.Helper()
		got, err := r.ProjectRole(ctx, cs, namespace)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	for _, ctx := range []context.Context{alice, bob} {
		for _, namespace := range []string{ns, other} {
			role(ctx, namespace)
		}
	}
	before := len(*asked)
	owner = false
	r.Forget(alice, ns)
	if got := role(alice, ns); got != rbac.RoleUnspecified {
		t.Errorf("alice's role after Forget = %s, want none", got)
	}
	if n := len(*asked) - before; n != 1 {
		t.Errorf("asked %d reviews, want the membership asked again", n)
	}
	before = len(*asked)
	if role(alice, other) != rbac.RoleOwner || role(bob, ns) != rbac.RoleOwner || len(*asked) != before {
		t.Errorf("the answers of other Namespaces and people were not kept")
	}
}
