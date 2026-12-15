package authz

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	authorizationv1 "k8s.io/api/authorization/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/holos-run/secrets-manager/console/rbac"
)

// factory is a kubeclient.Factory of one client, or of an error.
type factory struct {
	cs  kubernetes.Interface
	err error
}

func (f factory) Clientset(context.Context) (kubernetes.Interface, error) { return f.cs, f.err }

func (f factory) Dynamic(context.Context) (dynamic.Interface, error) {
	return nil, errors.New("no dynamic client")
}

func disagreementCount(rpc, direction, expected string) float64 {
	return testutil.ToFloat64(disagreements.WithLabelValues(rpc, direction, expected))
}

func TestShadowCompare(t *testing.T) {
	const ns = "holos-prj-example"
	cs, _ := reviewer(grants(Secret("get", ns, "db")))
	s := NewShadow(NewReviewer())
	ctx := context.Background()

	get := func(rpc string, allowed, expectMore, expectLess bool, name string) Check {
		return Check{
			RPC: rpc, Namespace: ns, Name: name,
			Attributes: []authorizationv1.ResourceAttributes{Secret("get", ns, name)},
			Allowed:    allowed, ExpectMore: expectMore, ExpectLess: expectLess,
		}
	}

	tests := []struct {
		name      string
		check     Check
		direction string
		expected  string
	}{
		{name: "agree allowed", check: get("TestAgree", true, false, false, "db")},
		{name: "agree denied", check: get("TestAgree", false, false, false, "api")},
		{name: "more, expected", check: get("TestMoreExpected", false, true, false, "db"), direction: "rbac_allows_more", expected: "true"},
		{name: "more, not expected", check: get("TestMore", false, false, true, "db"), direction: "rbac_allows_more", expected: "false"},
		{name: "less, expected", check: get("TestLessExpected", true, false, true, "api"), direction: "rbac_allows_less", expected: "true"},
		{name: "less, not expected", check: get("TestLess", true, true, false, "api"), direction: "rbac_allows_less", expected: "false"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rpc := tt.check.RPC
			checks := testutil.ToFloat64(shadowChecks.WithLabelValues(rpc))
			before := map[string]float64{}
			for _, d := range []string{"rbac_allows_more", "rbac_allows_less"} {
				for _, e := range []string{"true", "false"} {
					before[d+e] = disagreementCount(rpc, d, e)
				}
			}
			s.Compare(ctx, factory{cs: cs}, tt.check)
			s.Wait()
			if got := testutil.ToFloat64(shadowChecks.WithLabelValues(rpc)) - checks; got != 1 {
				t.Errorf("%v checks counted, want 1", got)
			}
			for _, d := range []string{"rbac_allows_more", "rbac_allows_less"} {
				for _, e := range []string{"true", "false"} {
					want := 0.0
					if d == tt.direction && e == tt.expected {
						want = 1
					}
					if got := disagreementCount(rpc, d, e) - before[d+e]; got != want {
						t.Errorf("disagreements{%s,%s} += %v, want %v", d, e, got, want)
					}
				}
			}
		})
	}

	t.Run("no client", func(t *testing.T) {
		errs := testutil.ToFloat64(shadowErrors.WithLabelValues("TestNoClient"))
		s.Compare(ctx, factory{err: errors.New("token expiring")}, get("TestNoClient", true, false, false, "db"), get("TestNoClient", true, false, false, "api"))
		s.Wait()
		if got := testutil.ToFloat64(shadowErrors.WithLabelValues("TestNoClient")) - errs; got != 2 {
			t.Errorf("%v shadow errors counted, want 2", got)
		}
	})

	t.Run("review fails", func(t *testing.T) {
		failing, _ := reviewer(nil)
		failing.PrependReactor("create", "selfsubjectaccessreviews", failReview)
		errs := testutil.ToFloat64(shadowErrors.WithLabelValues("TestReviewFails"))
		s.Compare(ctx, factory{cs: failing}, get("TestReviewFails", true, false, false, "db"))
		s.Wait()
		if got := testutil.ToFloat64(shadowErrors.WithLabelValues("TestReviewFails")) - errs; got != 1 {
			t.Errorf("%v shadow errors counted, want 1", got)
		}
	})

	t.Run("outlives the request", func(t *testing.T) {
		rctx, cancel := context.WithCancel(ctx)
		checks := testutil.ToFloat64(disagreements.WithLabelValues("TestCanceled", "rbac_allows_more", "false"))
		s.Compare(rctx, factory{cs: cs}, get("TestCanceled", false, false, false, "db"))
		cancel()
		s.Wait()
		if got := testutil.ToFloat64(disagreements.WithLabelValues("TestCanceled", "rbac_allows_more", "false")) - checks; got != 1 {
			t.Errorf("a review was lost when its request ended")
		}
	})

	t.Run("nil authorizer", func(t *testing.T) {
		var a *Authorizer
		a.Compare(ctx, ModeShadow, get("TestNil", true, false, false, "db"))
	})
}

func TestCheckExpect(t *testing.T) {
	tests := []struct {
		name                    string
		role, annotations, kube rbac.Role
		wantMore, wantLess      bool
	}{
		{"same tier", rbac.RoleViewer, rbac.RoleViewer, rbac.RoleViewer, false, false},
		{"editor updating a project", rbac.RoleEditor, rbac.RoleEditor, rbac.RoleOwner, false, true},
		{"owner of a project updating it", rbac.RoleOwner, rbac.RoleEditor, rbac.RoleOwner, false, false},
		{"owner deleting a project", rbac.RoleOwner, rbac.RoleOwner, rbac.RoleOwner, false, false},
		{"viewer listing what an editor may", rbac.RoleViewer, rbac.RoleEditor, rbac.RoleViewer, true, false},
		{"no role", rbac.RoleUnspecified, rbac.RoleViewer, rbac.RoleOwner, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := Check{}.Expect(tt.role, tt.annotations, tt.kube)
			if c.ExpectMore != tt.wantMore || c.ExpectLess != tt.wantLess {
				t.Errorf("Expect = more %v less %v, want more %v less %v", c.ExpectMore, c.ExpectLess, tt.wantMore, tt.wantLess)
			}
		})
	}
}

// TestShadowCompareConcurrent asserts that the checks of a list, one for
// each Namespace, are asked at once, up to reviewConcurrency of them. The
// fake clientset runs its reactors one at a time, so the reviews go to an
// API server stand-in.
func TestShadowCompareConcurrent(t *testing.T) {
	var inFlight, most atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			m := most.Load()
			if n <= m || most.CompareAndSwap(m, n) {
				break
			}
		}
		var review authorizationv1.SelfSubjectAccessReview
		if err := json.NewDecoder(r.Body).Decode(&review); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		time.Sleep(20 * time.Millisecond)
		review.Status.Allowed = true
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(&review)
	}))
	defer server.Close()
	cs, err := kubernetes.NewForConfig(&rest.Config{
		Host:          server.URL,
		QPS:           -1,
		ContentConfig: rest.ContentConfig{ContentType: "application/json"},
	})
	if err != nil {
		t.Fatal(err)
	}

	var checks []Check
	for i := range 3 * reviewConcurrency {
		ns := fmt.Sprintf("holos-prj-%d", i)
		checks = append(checks, Check{
			RPC: "TestConcurrent", Namespace: ns,
			Attributes: []authorizationv1.ResourceAttributes{Project("get", ns)},
			Allowed:    true,
		})
	}
	errs := testutil.ToFloat64(shadowErrors.WithLabelValues("TestConcurrent"))
	s := NewShadow(nil)
	s.Compare(context.Background(), factory{cs: cs}, checks...)
	s.Wait()
	if got := testutil.ToFloat64(shadowErrors.WithLabelValues("TestConcurrent")) - errs; got != 0 {
		t.Fatalf("%v shadow errors counted, want none", got)
	}
	if got := most.Load(); got < 2 || got > reviewConcurrency {
		t.Errorf("at most %d reviews at once, want between 2 and %d", got, reviewConcurrency)
	}
}

// TestInitShadowMetrics asserts that every shadow series of an RPC is
// exported at zero before its first check, so the first disagreement or
// error is an increase Prometheus sees: increase() cannot see the first
// sample of a series that starts at one.
func TestInitShadowMetrics(t *testing.T) {
	const rpc = "InitShadowMetricsTest"
	InitShadowMetrics(rpc)
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, f := range families {
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "rpc" && l.GetValue() == rpc {
					if v := m.GetCounter().GetValue(); v != 0 {
						t.Errorf("%s %v = %v, want 0", f.GetName(), m.GetLabel(), v)
					}
					got[f.GetName()]++
				}
			}
		}
	}
	want := map[string]int{
		"secrets_manager_authz_shadow_checks_total": 1,
		ShadowErrorsMetric:                          1,
		DisagreementsMetric:                         4,
	}
	for name, n := range want {
		if got[name] != n {
			t.Errorf("%s: %d series of %s, want %d", name, got[name], rpc, n)
		}
	}
}
