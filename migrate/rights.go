package migrate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	authorizationv1 "k8s.io/api/authorization/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// ErrConsoleRights is the error of a reverse the console's ServiceAccount
// may not write: it has written nothing.
var ErrConsoleRights = errors.New("the console's ServiceAccount may not write every share annotation migrate --reverse changes")

// Denial is an object a reverse changes that the console's ServiceAccount
// may not patch.
type Denial struct {
	// Object is the kind and name of the object, as a Finding names it.
	Object string
	// Attributes is what the review asked.
	Attributes authorizationv1.ResourceAttributes
	// Reason is the authorizer's reason, if it gave one.
	Reason string
}

func (d Denial) String() string {
	a := d.Attributes
	s := fmt.Sprintf("%s: %s %s", d.Object, a.Verb, a.Resource)
	if a.Namespace != "" {
		s += " in namespace " + a.Namespace
	}
	s += " is denied"
	if d.Reason != "" {
		s += ": " + d.Reason
	}
	return s
}

// CheckConsoleRights asks the API server, as console, whether it may patch
// each object the reversals change, and returns those it may not. console
// is the client ConsoleClient builds, so each answer is the one its write
// would get, admission aside. It asks with SelfSubjectAccessReviews, which
// every authenticated user may create, so it needs no right beyond the
// impersonation the writes use.
func CheckConsoleRights(ctx context.Context, console client.Client, reversals []*Reversal) ([]Denial, error) {
	var denials []Denial
	for _, rv := range reversals {
		for _, c := range rv.Changes {
			a := authorizationv1.ResourceAttributes{Verb: "patch", Version: "v1", Name: c.Name}
			if c.Kind == "Namespace" {
				a.Resource = "namespaces"
			} else {
				a.Namespace, a.Resource = c.Namespace, "secrets"
			}
			review := &authorizationv1.SelfSubjectAccessReview{
				Spec: authorizationv1.SelfSubjectAccessReviewSpec{ResourceAttributes: &a},
			}
			if err := console.Create(ctx, review); err != nil {
				return nil, fmt.Errorf("asking whether the console's ServiceAccount may patch %s: %w", c.Object(), err)
			}
			if !review.Status.Allowed {
				denials = append(denials, Denial{Object: c.Object(), Attributes: a, Reason: review.Status.Reason})
			}
		}
	}
	return denials, nil
}

// consoleRightsError returns ErrConsoleRights with every denial, and what
// the console's ServiceAccount needs.
func consoleRightsError(in *Install, denials []Denial) error {
	var b strings.Builder
	for _, d := range denials {
		b.WriteString("\n  ")
		b.WriteString(d.String())
	}
	return fmt.Errorf("%w; nothing was written, and the mode is left as it is. %s needs patch on each of these:%s\n"+
		"bind it the rules of config/deploy/console/shadow on Namespaces, and on Secrets in each Namespace named, "+
		"then run it again", ErrConsoleRights, in.ConsoleUser, b.String())
}

// WriteConsoleRights writes, for a dry run of a reverse, the objects the
// reversals change that console may not patch, which ApplyReverse refuses to
// start with. If console may not ask, as when the operator may not
// impersonate it, it writes why in place of the list.
func WriteConsoleRights(ctx context.Context, w io.Writer, console client.Client, in *Install, reversals []*Reversal) error {
	p := &printer{w: w}
	p.document()
	denials, err := CheckConsoleRights(ctx, console, reversals)
	if err != nil {
		p.comment("Objects %s may not patch: not checked: %v", in.ConsoleUser, err)
		return p.err
	}
	p.comment("Objects %s may not patch, which migrate --reverse refuses to start with: %d", in.ConsoleUser, len(denials))
	for _, d := range denials {
		p.comment("  %s", d.String())
	}
	return p.err
}
