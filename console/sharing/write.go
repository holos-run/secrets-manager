package sharing

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	authenticationv1 "k8s.io/api/authentication/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	secretsv1alpha1 "github.com/holos-run/secrets-manager/api/secrets/v1alpha1"
	"github.com/holos-run/secrets-manager/console/authz"
	"github.com/holos-run/secrets-manager/console/bindings"
	consolev1 "github.com/holos-run/secrets-manager/gen/holos/console/v1"
)

// The messages of the results of grants.
const (
	MsgAsEditor = "written as editor of the Secret: deleting and sharing a Secret are for the project's owners"
	MsgExpired  = "expired"
	MsgRoleWait = "waiting for the controller to make the Secret's roles; send the request again to write it"
	msgEarlier  = "waiting for the garbage collector to delete the binding of an earlier Secret of the name; send the request again to write it"
	msgChanged  = "the grant changed since it was read; send the request again to write it"
)

// Writer writes and deletes the grants of a target as the person.
type Writer struct {
	Config
	// CS and Dynamic are the person's clients.
	CS      kubernetes.Interface
	Dynamic dynamic.Interface
	Target  Target
	// Scope is the target's Namespace, as errors show it to the person, and
	// Need the role a Forbidden names, such as "project owner".
	Scope authz.Scope
	Need  string
	// Now is the time grants are compared with: one that ended is skipped,
	// and one that starts after it is a ScheduledGrant.
	Now time.Time
	// Audit are the attributes of each audit log of a grant written or
	// removed, such as the resource type, the person and the object, and
	// Action the action of a grant written; a removal is Action + "_removed".
	Audit  []slog.Attr
	Action string

	// user is the person, read once, for the creator annotations of a
	// ScheduledGrant.
	user *authenticationv1.UserInfo
}

// Change is what a grant of a request becomes: its result, and the
// RoleBinding or ScheduledGrant to write, if any.
type Change struct {
	// Result is the grant's result. A change is to write while it is
	// pending.
	Result *consolev1.GrantResult

	key       key
	binding   *rbacv1.RoleBinding
	scheduled *secretsv1alpha1.ScheduledGrant
	note      string
	// replaces is a RoleBinding the console manages that binds the same
	// role to the same subject, without case, with another expiry: its
	// expiry is patched in place.
	replaces *Grant
}

// Pending reports whether the change is still to write.
func (c *Change) Pending() bool {
	return c.Result.State == consolev1.GrantState_GRANT_STATE_PENDING
}

// key identifies a grant: its role, subject and times. The subject's name
// is lowercased: Change lowercases a principal, as the authenticator names
// people, and a binding written another way may not be.
type key struct {
	role, kind, name string
	nbf, exp         int64
}

const noTime = int64(-1) << 62

func keyOf(ref rbacv1.RoleRef, subject rbacv1.Subject, nbf, exp *int64) key {
	k := key{role: ref.Name, kind: subject.Kind, name: strings.ToLower(subject.Name), nbf: noTime, exp: noTime}
	if nbf != nil {
		k.nbf = *nbf
	}
	if exp != nil {
		k.exp = *exp
	}
	return k
}

// The first and last second a Kubernetes time holds: its year has four
// digits.
var (
	minUnix = time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
	maxUnix = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC).Unix()
)

func representable(sec *int64) bool {
	return sec == nil || (*sec >= minUnix && *sec <= maxUnix)
}

// Change returns what a grant of the request becomes, of kind
// rbacv1.UserKind for a user grant or rbacv1.GroupKind for a role grant. A
// grant that ended is skipped; one that cannot be written, such as of an
// unknown role or of a principal that names no person, fails; any other is
// pending, a RoleBinding to write, or a ScheduledGrant if it starts after
// Now.
func (w *Writer) Change(kind string, sg *consolev1.ShareGrant) *Change {
	c := &Change{Result: &consolev1.GrantResult{Grant: sg}}
	end := func(state consolev1.GrantState, msg string) *Change {
		c.Result.State = state
		c.Result.Message = msg
		return c
	}
	fail := func(format string, args ...any) *Change {
		return end(consolev1.GrantState_GRANT_STATE_FAILED, fmt.Sprintf(format, args...))
	}
	role := RoleName(sg.Role)
	ref, ok := w.Target.RoleRef(role)
	if !ok {
		return fail("unknown role %q: a grant is viewer, editor or owner", role)
	}
	subject, err := bindings.Subject(w.SubjectPrefix, kind, sg.Principal)
	if err != nil {
		return fail("%v", err)
	}
	now := w.Now.Unix()
	switch {
	case !representable(sg.Nbf) || !representable(sg.Exp):
		return fail("a time outside the years 0000 to 9999, which no Kubernetes time holds")
	case sg.Exp != nil && *sg.Exp <= now:
		return end(consolev1.GrantState_GRANT_STATE_SKIPPED, MsgExpired)
	case sg.Nbf != nil && sg.Exp != nil && *sg.Exp <= *sg.Nbf:
		return fail("never in force: it expires before it starts")
	}
	if w.Target.Secret != nil && role == Owner {
		c.note = MsgAsEditor
	}

	nbf := sg.Nbf
	if nbf != nil && *nbf <= now {
		// It has started: a RoleBinding, in force at once.
		nbf = nil
	}
	c.key = keyOf(ref, subject, nbf, sg.Exp)
	meta := metav1.ObjectMeta{
		Namespace:       w.Target.Namespace,
		Labels:          map[string]string{w.Resolver.ManagedByLabel(): w.Resolver.ManagedByValue()},
		OwnerReferences: w.Target.ownerReferences(),
	}
	var exp *time.Time
	if sg.Exp != nil {
		e := time.Unix(*sg.Exp, 0).UTC()
		exp = &e
	}
	if nbf != nil {
		start := time.Unix(*nbf, 0).UTC()
		meta.Name = bindings.ScheduledGrantName(ref.Name, subject, start, exp)
		c.scheduled = &secretsv1alpha1.ScheduledGrant{
			ObjectMeta: meta,
			Spec: secretsv1alpha1.ScheduledGrantSpec{
				Subject:   subject,
				RoleRef:   ref,
				NotBefore: metav1.NewTime(start),
			},
		}
		if exp != nil {
			c.scheduled.Spec.Expires = &metav1.Time{Time: *exp}
		}
	} else {
		meta.Name = w.Target.bindingName(ref, subject)
		if exp != nil {
			meta.Annotations = map[string]string{w.Resolver.ExpiresAnnotation(): exp.Format(time.RFC3339)}
		}
		c.binding = &rbacv1.RoleBinding{ObjectMeta: meta, RoleRef: ref, Subjects: []rbacv1.Subject{subject}}
	}
	return end(consolev1.GrantState_GRANT_STATE_PENDING, "")
}

// Write writes the pending changes, again with a backoff while a change
// stays pending, such as one of a per-secret Role the controller has not
// made yet, up to timeout; a timeout of zero tries once. It reports whether
// any change is still pending.
func (w *Writer) Write(ctx context.Context, changes []*Change, timeout time.Duration) bool {
	attempt := func(ctx context.Context) (bool, error) {
		done := true
		for _, c := range changes {
			if !c.Pending() {
				continue
			}
			w.write(ctx, c)
			done = done && !c.Pending()
		}
		return done, nil
	}
	if timeout <= 0 {
		_, _ = attempt(ctx)
	} else {
		// The only error Await returns is that of ctx, the request's: the
		// changes not written stay pending.
		_, _ = authz.Await(ctx, timeout, attempt)
	}
	for _, c := range changes {
		if c.Pending() {
			return true
		}
	}
	return false
}

// write writes a change once, and sets its result.
func (w *Writer) write(ctx context.Context, c *Change) {
	var err error
	switch {
	case c.replaces != nil:
		err = w.expire(ctx, c)
	case c.binding != nil:
		err = bindings.Write(ctx, w.CS, c.binding, w.Resolver.ExpiresAnnotation())
	default:
		err = w.schedule(ctx, c.scheduled)
	}
	w.settle(ctx, c, err)
}

// expire changes the expiry of the RoleBinding a change replaces to the
// change's, or removes it, with a JSON merge patch at the UID and resource
// version it was read at: the grant is never missing, and a binding changed
// since is not changed. Owners may patch a RoleBinding, and the admission
// policies let a person change only its expiry.
func (w *Writer) expire(ctx context.Context, c *Change) error {
	g := c.replaces
	var exp *string
	if v, ok := c.binding.Annotations[w.Resolver.ExpiresAnnotation()]; ok {
		exp = &v
	}
	patch, err := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"uid":             g.uid,
			"resourceVersion": g.resourceVersion,
			"annotations":     map[string]*string{w.Resolver.ExpiresAnnotation(): exp},
		},
	})
	if err != nil {
		return err
	}
	_, err = w.CS.RbacV1().RoleBindings(w.Target.Namespace).Patch(ctx, g.name, types.MergePatchType, patch, metav1.PatchOptions{})
	if apierrors.IsNotFound(err) {
		return errChanged
	}
	return err
}

// errChanged is the error of a change of a grant whose binding was deleted
// since it was read.
var errChanged = errors.New("the grant changed since it was read")

// errOtherSchedule is the error of schedule for a ScheduledGrant of the name
// that is not the grant's.
var errOtherSchedule = errors.New("is there and is not this grant's")

// endedError is the error of schedule for the grant's ScheduledGrant, there
// already, that the controller ended with no RoleBinding in force: why, as
// ended returns it.
type endedError struct{ status string }

func (e *endedError) Error() string { return "the ScheduledGrant of the grant ended, " + e.status }

// schedule creates a ScheduledGrant with the person's creator annotations. A
// ScheduledGrant of the name already there counts as created if it has the
// same spec, is not being deleted, and has not ended with no RoleBinding in
// force.
func (w *Writer) schedule(ctx context.Context, sg *secretsv1alpha1.ScheduledGrant) error {
	user, err := w.person(ctx)
	if err != nil {
		return err
	}
	sg = sg.DeepCopy()
	groups, err := compactJSON(user.Groups)
	if err != nil {
		return err
	}
	sg.Annotations = map[string]string{
		w.Resolver.CreatorAnnotation():       user.Username,
		w.Resolver.CreatorGroupsAnnotation(): groups,
	}
	sg.SetGroupVersionKind(secretsv1alpha1.SchemeGroupVersion.WithKind("ScheduledGrant"))
	obj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(sg)
	if err != nil {
		return err
	}
	ri := w.Dynamic.Resource(ScheduledGrants).Namespace(sg.Namespace)
	_, err = ri.Create(ctx, &unstructured.Unstructured{Object: obj}, metav1.CreateOptions{})
	if !apierrors.IsAlreadyExists(err) {
		return err
	}
	got, getErr := ri.Get(ctx, sg.Name, metav1.GetOptions{})
	if getErr != nil {
		return getErr
	}
	var there secretsv1alpha1.ScheduledGrant
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(got.Object, &there); err != nil {
		return err
	}
	if there.DeletionTimestamp != nil || !equality.Semantic.DeepEqual(there.Spec, sg.Spec) {
		return fmt.Errorf("ScheduledGrant %s %w", sg.Name, errOtherSchedule)
	}
	if status := ended(&there); status != "" {
		return &endedError{status: status}
	}
	return nil
}

// person returns the person's user and groups, read once.
func (w *Writer) person(ctx context.Context) (*authenticationv1.UserInfo, error) {
	if w.user == nil {
		user, err := authz.User(ctx, w.CS)
		if err != nil {
			return nil, err
		}
		w.user = &user
	}
	return w.user, nil
}

// compactJSON returns v as compact JSON with no HTML escapes, as the
// ScheduledGrant admission policy writes the groups of a request.
func compactJSON(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

// settle sets the result of a change from the error of writing it. A
// missing per-secret Role, a binding of an earlier Secret of the name, which
// the garbage collector deletes, a grant changed since it was read, and a
// busy or unreachable API leave it pending. A refusal, such as a person who may not write RoleBindings or
// bind the role, or an admission policy, whose message it keeps, fails it,
// and so does an object of the name that is not the grant's.
func (w *Writer) settle(ctx context.Context, c *Change, err error) {
	principal := c.Result.Grant.Principal
	var ended *endedError
	fail := func(msg string) {
		c.Result.State = consolev1.GrantState_GRANT_STATE_FAILED
		c.Result.Message = msg
	}
	switch {
	case err == nil:
		c.Result.State = consolev1.GrantState_GRANT_STATE_WRITTEN
		c.Result.Message = c.note
		w.audit(ctx, "grant written", w.Action, c.ref(), principal, c.name())
		return
	case errors.Is(err, bindings.ErrOtherExpiry):
		fail(fmt.Sprintf("a binding of this role to %s already exists with another expiry", principal))
		return
	case errors.Is(err, bindings.ErrOtherBinding):
		fail(fmt.Sprintf("a RoleBinding of the name of the grant to %s already exists, and binds another role or other subjects", principal))
		return
	case errors.Is(err, errOtherSchedule):
		fail(fmt.Sprintf("a ScheduledGrant of the name of the grant to %s already exists, and is not this grant's", principal))
		return
	case errors.As(err, &ended):
		fail(fmt.Sprintf("the ScheduledGrant of the grant to %s ended, %s; delete it to share it again", principal, ended.status))
		return
	case apierrors.IsAlreadyExists(err):
		c.Result.Message = msgEarlier
		return
	case errors.Is(err, errChanged), apierrors.IsConflict(err):
		c.Result.Message = msgChanged
		return
	}
	if msg, ok := authz.AdmissionDenial(err, w.Scope); ok {
		fail(msg)
		return
	}
	cerr := connectError(authz.KubeError(err, w.Scope, fmt.Sprintf("the grant to %s", principal), w.Need))
	switch cerr.Code() {
	case connect.CodePermissionDenied, connect.CodeInvalidArgument, connect.CodeInternal, connect.CodeUnauthenticated:
		fail(cerr.Message())
	case connect.CodeNotFound:
		// The per-secret Role a Secret's grant binds is made by the
		// controller a moment after the Secret; the roles of an
		// organization or project are installed, and its Namespace is
		// there, or the grant cannot be written.
		if w.Target.Secret == nil {
			fail(cerr.Message())
			return
		}
		c.Result.Message = MsgRoleWait
	default:
		c.Result.Message = cerr.Message() + "; send the request again to write it"
	}
}

func connectError(err error) *connect.Error {
	var cerr *connect.Error
	if errors.As(err, &cerr) {
		return cerr
	}
	return connect.NewError(connect.CodeUnknown, err)
}

func (c *Change) ref() rbacv1.RoleRef {
	if c.binding != nil {
		return c.binding.RoleRef
	}
	return c.scheduled.Spec.RoleRef
}

func (c *Change) name() string {
	if c.binding != nil {
		return c.binding.Name
	}
	return c.scheduled.Name
}

// Save makes the grants of a target those of the request: users and roles
// are the user and role grants the person wants, and existing the grants of
// the target now, as Grants reads them. Principals match without case. A
// grant of the request that existing holds already, managed or not, is kept;
// one that differs from a managed RoleBinding only in its expiry patches
// that binding's expiry in place; any other is written; and a grant of
// existing the console manages that the request does not name is removed,
// after the writes, so a grant changed is never missing in between.
// Read-only grants are never removed.
//
// It returns a result for each grant of the request, in order, then one for
// each grant removed, of the user and of the role grants. Each grant
// succeeds or fails alone.
func (w *Writer) Save(ctx context.Context, users, roles []*consolev1.ShareGrant, existing []Grant) (userResults, roleResults []*consolev1.GrantResult) {
	var changes []*Change
	for _, sg := range users {
		c := w.Change(rbacv1.UserKind, sg)
		changes = append(changes, c)
		userResults = append(userResults, c.Result)
	}
	for _, sg := range roles {
		c := w.Change(rbacv1.GroupKind, sg)
		changes = append(changes, c)
		roleResults = append(roleResults, c.Result)
	}

	kept := make([]bool, len(existing))
	for _, c := range changes {
		if !c.Pending() {
			continue
		}
		for i, g := range existing {
			// A ScheduledGrant the controller refused is no grant in force.
			if g.Status == "" && keyOf(g.ref, g.subject, g.Nbf, g.Exp) == c.key {
				kept[i] = true
				c.Result.State = consolev1.GrantState_GRANT_STATE_WRITTEN
				c.Result.Message = c.note
			}
		}
	}
	var removals []*Grant
	for i := range existing {
		if g := &existing[i]; !kept[i] && !g.ReadOnly {
			removals = append(removals, g)
		}
	}
	var writes []*Change
	for _, c := range changes {
		if !c.Pending() {
			continue
		}
		if c.binding != nil {
			same := keyOf(c.binding.RoleRef, c.binding.Subjects[0], nil, nil)
			for i, g := range removals {
				if !g.scheduled && keyOf(g.ref, g.subject, nil, nil) == same {
					c.replaces = g
					removals = append(removals[:i], removals[i+1:]...)
					break
				}
			}
		}
		writes = append(writes, c)
	}

	w.Write(ctx, writes, 0)
	for _, g := range w.ownLast(ctx, removals) {
		r := &consolev1.GrantResult{Grant: g.proto(), State: consolev1.GrantState_GRANT_STATE_REMOVED}
		if err := w.remove(ctx, g); err != nil {
			r.State = consolev1.GrantState_GRANT_STATE_FAILED
			r.Message = "not removed: " + w.message(err, g.Principal)
		}
		if g.Kind != rbacv1.GroupKind {
			userResults = append(userResults, r)
		} else {
			roleResults = append(roleResults, r)
		}
	}
	return userResults, roleResults
}

// ownLast returns the removals with those of the person's own grants, of
// their user or of one of their groups, after the others: once a person
// removes their own owner grant they may remove no other. Kubernetes keeps
// no last owner, and neither does the console: a person who removes their
// own owner grant loses their access. If the person cannot be read, the
// order is kept.
func (w *Writer) ownLast(ctx context.Context, removals []*Grant) []*Grant {
	if len(removals) < 2 {
		return removals
	}
	user, err := w.person(ctx)
	if err != nil {
		return removals
	}
	var others, own []*Grant
	for _, g := range removals {
		if g.subject.Kind == rbacv1.UserKind && g.subject.Name == user.Username ||
			g.subject.Kind == rbacv1.GroupKind && slices.Contains(user.Groups, g.subject.Name) {
			own = append(own, g)
		} else {
			others = append(others, g)
		}
	}
	return append(others, own...)
}

// remove deletes the object of a grant, by its UID: a RoleBinding, which
// revokes the grant, or a ScheduledGrant, which cancels it, and the
// RoleBinding the controller wrote of it, if it did since the grant was
// read. One already gone is removed.
func (w *Writer) remove(ctx context.Context, g *Grant) error {
	opts := metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &g.uid}}
	var err error
	if g.scheduled {
		err = w.Dynamic.Resource(ScheduledGrants).Namespace(w.Target.Namespace).Delete(ctx, g.name, opts)
		if err == nil || apierrors.IsNotFound(err) {
			err = w.removeWritten(ctx, g)
		}
	} else {
		err = w.CS.RbacV1().RoleBindings(w.Target.Namespace).Delete(ctx, g.name, opts)
	}
	if apierrors.IsNotFound(err) {
		err = nil
	}
	if err == nil {
		w.audit(ctx, "grant removed", w.Action+"_removed", g.ref, g.Principal, g.name)
	}
	return err
}

// removeWritten deletes the RoleBinding the controller wrote of a
// ScheduledGrant, by its UID, if there is one: a binding of its name whose
// source annotation is the ScheduledGrant's UID. The ScheduledGrant was
// read before the controller wrote it, so its grant was still to cancel.
func (w *Writer) removeWritten(ctx context.Context, g *Grant) error {
	rbs := w.CS.RbacV1().RoleBindings(w.Target.Namespace)
	rb, err := rbs.Get(ctx, bindings.ScheduledGrantBindingName(g.name), metav1.GetOptions{})
	if err != nil {
		return err
	}
	if rb.Annotations[w.Resolver.SourceAnnotation()] != string(g.uid) {
		return nil
	}
	return rbs.Delete(ctx, rb.Name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &rb.UID}})
}

// message returns what the person is told of an error of a write or delete.
func (w *Writer) message(err error, principal string) string {
	if msg, ok := authz.AdmissionDenial(err, w.Scope); ok {
		return msg
	}
	return connectError(authz.KubeError(err, w.Scope, fmt.Sprintf("the grant to %s", principal), w.Need)).Message()
}

func (w *Writer) audit(ctx context.Context, msg, action string, ref rbacv1.RoleRef, principal, object string) {
	attrs := append([]slog.Attr{
		slog.String("action", action),
		slog.String("authorization_mode", string(authz.ModeKubernetes)),
		slog.String("object", object),
		slog.String("role", ref.Name),
		slog.String("principal", principal),
	}, w.Audit...)
	slog.LogAttrs(ctx, slog.LevelInfo, msg, attrs...)
}

// The messages of the grants of a new organization or project.
const (
	MsgCreator      = "the creator, whom the controller binds owner"
	MsgOwnerPending = "waiting for the controller to make the creator its owner; share it again once it is set up"
)

// Create writes the grants of the request that creates an organization or
// project, the target, as its creator: owner is whether the controller has
// bound them owner yet. The creator's own grant is skipped, as their owner
// binding holds it. Until they are owner they may write no RoleBinding
// there, so the other grants stay pending, and the person shares the
// target again once it is set up. Each grant succeeds or fails alone.
func (w *Writer) Create(ctx context.Context, creator string, users, roles []*consolev1.ShareGrant, owner bool) (userResults, roleResults []*consolev1.GrantResult) {
	var changes []*Change
	add := func(kind string, sg *consolev1.ShareGrant) *consolev1.GrantResult {
		if kind == rbacv1.UserKind && strings.EqualFold(sg.Principal, creator) {
			return &consolev1.GrantResult{Grant: sg, State: consolev1.GrantState_GRANT_STATE_SKIPPED, Message: MsgCreator}
		}
		c := w.Change(kind, sg)
		if c.Pending() {
			changes = append(changes, c)
			c.Result.Message = MsgOwnerPending
		}
		return c.Result
	}
	for _, sg := range users {
		userResults = append(userResults, add(rbacv1.UserKind, sg))
	}
	for _, sg := range roles {
		roleResults = append(roleResults, add(rbacv1.GroupKind, sg))
	}
	if owner {
		w.Write(ctx, changes, 0)
	}
	return userResults, roleResults
}
