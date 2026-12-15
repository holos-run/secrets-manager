package authz

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"golang.org/x/sync/errgroup"
	authorizationv1 "k8s.io/api/authorization/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/holos-run/secrets-manager/console/kubeclient"
	"github.com/holos-run/secrets-manager/console/rbac"
	"github.com/holos-run/secrets-manager/console/rpc"
)

// The directions of a disagreement.
const (
	// RBACAllowsMore is a request the share annotations denied and Kubernetes
	// RBAC would allow.
	RBACAllowsMore = "rbac_allows_more"
	// RBACAllowsLess is a request the share annotations allowed and
	// Kubernetes RBAC would deny.
	RBACAllowsLess = "rbac_allows_less"
)

// The names of the shadow mode's counters the alerts of config/monitoring
// select.
const (
	DisagreementsMetric = "secrets_manager_authz_disagreements_total"
	ShadowErrorsMetric  = "secrets_manager_authz_shadow_errors_total"
)

var (
	shadowChecks = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "secrets_manager_authz_shadow_checks_total",
		Help: "Decisions of the share annotations the console asked Kubernetes RBAC about in the shadow authorization mode, by RPC.",
	}, []string{"rpc"})

	disagreements = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: DisagreementsMetric,
		Help: "Decisions of the share annotations Kubernetes RBAC would have made otherwise, in the shadow authorization mode, by RPC, direction " +
			"(rbac_allows_more or rbac_allows_less) and whether the move to RBAC is expected to cause it.",
	}, []string{"rpc", "direction", "expected"})

	shadowErrors = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: ShadowErrorsMetric,
		Help: "Decisions of the share annotations the console could not ask Kubernetes RBAC about in the shadow authorization mode, by RPC.",
	}, []string{"rpc"})
)

// InitShadowMetrics exports every series of the shadow counters of each RPC
// at zero: its checks and errors, and its disagreements in each direction,
// expected or not. Prometheus' increase() cannot see the first sample of a
// series, so a series that first appeared at one would hide the first
// disagreement or error of an RPC from the alerts.
func InitShadowMetrics(rpcs ...string) {
	for _, rpc := range rpcs {
		shadowChecks.WithLabelValues(rpc)
		shadowErrors.WithLabelValues(rpc)
		for _, direction := range []string{RBACAllowsMore, RBACAllowsLess} {
			for _, expected := range []bool{false, true} {
				disagreements.WithLabelValues(rpc, direction, strconv.FormatBool(expected))
			}
		}
	}
}

// Check is one decision of the share annotations and the same question for
// Kubernetes RBAC.
type Check struct {
	// RPC is the method that decided, such as GetSecret.
	RPC string
	// Namespace and Name name the object, for the log.
	Namespace, Name string
	// Attributes are the questions RBAC is asked, as the person: it allows
	// the request if it allows every one.
	Attributes []authorizationv1.ResourceAttributes
	// Allowed is the decision of the share annotations.
	Allowed bool
	// ExpectMore and ExpectLess say whether a disagreement in each direction
	// is one the move to RBAC causes, so an operator can tell it from one
	// that needs a look: a project viewer reads every Secret of the project,
	// for one, and the owner of a Secret is its editor.
	ExpectMore, ExpectLess bool
}

// Expect returns c with its expectations set from the person's role and the
// tier of the request, the lowest role that allows it, under the share
// annotations and under config/rbac: a disagreement is expected when the
// role lies between the two tiers, which is what the move to RBAC changes.
// A project editor updating the project, for one, is allowed by the
// annotations and denied by config/rbac, which leaves it to an owner.
func (c Check) Expect(role, annotationsTier, rbacTier rbac.Role) Check {
	level := rbac.RoleLevel(role)
	c.ExpectMore = rbac.RoleLevel(rbacTier) <= level && level < rbac.RoleLevel(annotationsTier)
	c.ExpectLess = rbac.RoleLevel(annotationsTier) <= level && level < rbac.RoleLevel(rbacTier)
	return c
}

const (
	// shadowSlots bounds the requests whose reviews run at once; past it a
	// request's reviews are dropped, and counted as errors.
	shadowSlots = 64
	// shadowTimeout bounds the reviews of one request.
	shadowTimeout = 10 * time.Second
)

// Shadow asks Kubernetes RBAC, beside each decision of the share
// annotations, what it would decide, with SelfSubjectAccessReviews as the
// person through the holos-authenticator Backend, and counts the
// disagreements. It asks after the request has its answer, in the
// background, so it never changes or delays a decision.
type Shadow struct {
	reviews *Reviewer
	slots   chan struct{}
	wg      sync.WaitGroup
}

// NewShadow returns a Shadow that asks its reviews with reviews, which may
// be nil to keep no answers.
func NewShadow(reviews *Reviewer) *Shadow {
	return &Shadow{reviews: reviews, slots: make(chan struct{}, shadowSlots)}
}

// Compare asks RBAC the questions of checks as the person whose ID token
// ctx carries, in the background, and counts each answer. A failure to ask
// is counted in secrets_manager_authz_shadow_errors_total and changes
// nothing else.
func (s *Shadow) Compare(ctx context.Context, clients kubeclient.Factory, checks ...Check) {
	if len(checks) == 0 {
		return
	}
	for _, c := range checks {
		shadowChecks.WithLabelValues(c.RPC).Inc()
	}
	cs, err := clients.Clientset(ctx)
	if err != nil {
		s.failed(ctx, checks, err)
		return
	}
	select {
	case s.slots <- struct{}{}:
	default:
		s.failed(ctx, checks, errShadowBusy)
		return
	}
	s.wg.Add(1)
	// The reviews outlive the request, which has its answer, but keep its
	// values for the log.
	ctx = context.WithoutCancel(ctx)
	go func() {
		defer s.wg.Done()
		defer func() { <-s.slots }()
		ctx, cancel := context.WithTimeout(ctx, shadowTimeout)
		defer cancel()
		// A list sends a check for each Namespace: ask up to
		// reviewConcurrency of them at once, as the kubernetes mode does.
		var g errgroup.Group
		g.SetLimit(reviewConcurrency)
		for _, c := range checks {
			g.Go(func() error {
				s.compare(ctx, cs, c)
				return nil
			})
		}
		_ = g.Wait()
	}()
}

// Wait waits for the reviews already asked. The tests use it.
func (s *Shadow) Wait() {
	s.wg.Wait()
}

var errShadowBusy = errors.New("too many shadow reviews in flight")

func (s *Shadow) failed(ctx context.Context, checks []Check, err error) {
	for _, c := range checks {
		shadowErrors.WithLabelValues(c.RPC).Inc()
		slog.DebugContext(ctx, "shadow authorization review failed",
			slog.String("rpc", c.RPC),
			slog.String("namespace", c.Namespace),
			slog.String("name", c.Name),
			slog.Any("error", err),
		)
	}
}

func (s *Shadow) compare(ctx context.Context, cs kubernetes.Interface, c Check) {
	allowed, err := s.reviews.Allowed(ctx, cs, c.Attributes...)
	if err != nil {
		s.failed(ctx, []Check{c}, err)
		return
	}
	if allowed == c.Allowed {
		return
	}
	direction, expected := RBACAllowsLess, c.ExpectLess
	if allowed {
		direction, expected = RBACAllowsMore, c.ExpectMore
	}
	disagreements.WithLabelValues(c.RPC, direction, strconv.FormatBool(expected)).Inc()
	attrs := []any{
		slog.String("rpc", c.RPC),
		slog.String("namespace", c.Namespace),
		slog.String("name", c.Name),
		slog.String("direction", direction),
		slog.Bool("expected", expected),
	}
	if claims := rpc.ClaimsFromContext(ctx); claims != nil {
		attrs = append(attrs, slog.String("email", claims.Email))
	}
	for i, a := range c.Attributes {
		attrs = append(attrs, slog.String("question"+strconv.Itoa(i), question(a)))
	}
	slog.DebugContext(ctx, "authorization disagreement", attrs...)
}

// question describes a review for the log, as kubectl auth can-i would.
func question(a authorizationv1.ResourceAttributes) string {
	q := a.Verb + " " + a.Resource
	if a.Group != "" {
		q += "." + a.Group
	}
	if a.Name != "" {
		q += "/" + a.Name
	}
	return q
}
