package migrate

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	secretsv1alpha1 "github.com/holos-run/secrets-manager/api/secrets/v1alpha1"
	"github.com/holos-run/secrets-manager/console/bindings"
	"github.com/holos-run/secrets-manager/console/resolver"
	"github.com/holos-run/secrets-manager/console/secrets"
	"github.com/holos-run/secrets-manager/controller"
)

const (
	// Removed is the action of an annotation grant Reverse removes: no
	// RoleBinding or ScheduledGrant carries it, so it was revoked after the
	// move to RBAC, or never converted.
	Removed Action = "removed"
	// Kept is the action of a person's ScheduledGrant still to start, which
	// Reverse leaves as it is and does not put in the annotations.
	Kept Action = "kept"
)

// AnnotationChange is a change of the share annotations of a Namespace or a
// Secret.
type AnnotationChange struct {
	// Kind is Namespace or Secret.
	Kind            string
	Namespace       string
	Name            string
	ResourceVersion string
	// Keys are the annotations that change, by key.
	Keys []KeyChange
}

// Object returns the kind and name of the object, as a Finding names it.
func (c *AnnotationChange) Object() string {
	if c.Kind == "Namespace" {
		return "Namespace " + c.Name
	}
	return "Secret " + c.Namespace + "/" + c.Name
}

// KeyChange is the change of one annotation.
type KeyChange struct {
	Key string
	// Old is the value before, if Had.
	Old string
	Had bool
	New string
}

// Reversal is what Reverse rebuilds of the annotations of a Namespace and
// its Secrets.
type Reversal struct {
	Namespace string
	Changes   []AnnotationChange
	Findings  []Finding
}

// grantKey names a principal in one share annotation of one object.
type grantKey struct {
	secret, annotation, principal string
}

// Reverse rebuilds the share annotations of an organization or project
// Namespace, and of the holos Secrets of a project, from the grants in force
// in RBAC at now: every RoleBinding of a holos role of the Namespace's type
// to a User or Group of a person, whatever its source, and every
// ScheduledGrant of the migration source not yet written, final or past its
// expiry, with its nbf. Grants a person made in the kubernetes mode survive a
// rollback. A grant in the annotations that RBAC no longer holds is removed,
// so a rollback never grants again what was revoked after the move.
//
// A ScheduledGrant a person created is left a ScheduledGrant, and reported
// Kept: in the annotations it would be written at nbf by the conversion with
// no requester to check, where as a ScheduledGrant the controller checks
// again at notBefore that its requester still holds the role.
//
// The creator of a Secret created in the kubernetes mode, whose creator
// annotation is their user name, reads it by their project role, which the
// annotations do not cascade to a Secret's data, and holds no grant of it. So
// the creator is given, on the Secret, the role of their own project grant,
// with its start and expiry, unless a grant of their own on the Secret is
// higher: the access RBAC gave them at the rollback, and no more. A creator
// RBAC holds no project grant of, or holds one only through a group, which
// the annotations do not show members of, is given nothing, and reported
// Skipped, since they lose the read.
//
// A grant of the annotations that RBAC holds as it is converted is kept as
// it was written, with its case and its nbf: a Secret owner, narrowed to the
// editor Role, stays an owner. An expired grant, which grants nothing, is
// kept for the console to show. A principal holds one grant of an
// annotation: of two, the higher role is kept, then the one that starts
// first and ends last.
func (c *Converter) Reverse(ns *corev1.Namespace, secretList []metav1.PartialObjectMetadata, roleBindings []rbacv1.RoleBinding, grants []secretsv1alpha1.ScheduledGrant, now time.Time) *Reversal {
	rv := &Reversal{Namespace: ns.Name}
	t := c.ResourceType(ns)
	if t == "" {
		return rv
	}

	secretOfRole := map[string]*metav1.PartialObjectMetadata{}
	var holosSecrets []*metav1.PartialObjectMetadata
	if t == resolver.ResourceTypeProject {
		for i := range secretList {
			s := &secretList[i]
			if s.Namespace != ns.Name || !s.DeletionTimestamp.IsZero() ||
				s.Labels[c.Resolver.ManagedByLabel()] != c.Resolver.ManagedByValue() {
				continue
			}
			holosSecrets = append(holosSecrets, s)
			secretOfRole[bindings.SecretRoleName(s.Name, bindings.SecretViewer)] = s
			secretOfRole[bindings.SecretRoleName(s.Name, bindings.SecretEditor)] = s
		}
	}

	rebuilt := map[grantKey]secrets.AnnotationGrant{}
	// add adds the grants of a RoleBinding or ScheduledGrant; after is what
	// becomes of one the annotations cannot hold.
	add := func(object, after string, ref rbacv1.RoleRef, subjects []rbacv1.Subject, nbf *int64, exp *int64) {
		secret, role, reason := c.roleOf(t, ref, secretOfRole)
		if reason != "" {
			rv.find(Finding{Object: object, Role: ref.Name, Action: Skipped, Reason: reason + "; " + after})
			return
		}
		for _, s := range subjects {
			annotation, principal, reason := c.principalOf(s)
			if reason != "" {
				rv.find(Finding{Object: object, Principal: s.Name, Role: ref.Name, Action: Skipped, Reason: reason + "; " + after})
				continue
			}
			k := grantKey{secret: secret, annotation: annotation, principal: strings.ToLower(principal)}
			g := secrets.AnnotationGrant{Principal: principal, Role: role, Nbf: nbf, Exp: exp}
			prev, ok := rebuilt[k]
			if !ok {
				rebuilt[k] = g
				continue
			}
			keep, drop := better(prev, g)
			rebuilt[k] = keep
			if !covers(keep, drop) {
				rv.find(Finding{Object: object, Principal: principal, Role: drop.Role, Action: Narrowed,
					Reason: fmt.Sprintf("an annotation holds one grant of a principal, and %s is kept", keep.Role)})
			}
		}
	}

	for i := range roleBindings {
		rb := &roleBindings[i]
		if rb.Namespace != ns.Name || !rb.DeletionTimestamp.IsZero() {
			continue
		}
		if isConsoleBinding(rb) {
			// The console's own rights, which no annotation holds.
			continue
		}
		object := "RoleBinding " + rb.Namespace + "/" + rb.Name
		after := c.afterRollback(rb)
		if !holosRoleRef(rb.RoleRef) {
			rv.find(Finding{Object: object, Role: rb.RoleRef.Name, Action: Skipped,
				Reason: fmt.Sprintf("%s %s is not a holos role; %s", rb.RoleRef.Kind, rb.RoleRef.Name, after)})
			continue
		}
		var exp *int64
		if value, ok := rb.Annotations[c.ExpiresAnnotation()]; ok {
			e, err := time.Parse(time.RFC3339, value)
			if err != nil {
				// The ExpiryReconciler never deletes it either.
				rv.find(Finding{Object: object, Role: rb.RoleRef.Name, Action: Skipped,
					Reason: fmt.Sprintf("the %s annotation is not an RFC 3339 time: %v; %s", c.ExpiresAnnotation(), err, after)})
				continue
			}
			if !e.After(now) {
				rv.find(Finding{Object: object, Role: rb.RoleRef.Name, Action: Skipped, Reason: "expired at " + value})
				continue
			}
			exp = ptrTo(e.Unix())
		}
		add(object, after, rb.RoleRef, rb.Subjects, nil, exp)
	}
	for i := range grants {
		sg := &grants[i]
		if sg.Namespace != ns.Name || !sg.DeletionTimestamp.IsZero() || sg.Status.RoleBinding != nil || final(sg) {
			continue
		}
		object := "ScheduledGrant " + sg.Namespace + "/" + sg.Name
		if !c.IsMigrationGrant(sg) {
			rv.find(Finding{Object: object, Principal: sg.Spec.Subject.Name, Role: sg.Spec.RoleRef.Name, Action: Kept,
				Reason: "a person's ScheduledGrant stays one, so the controller checks its requester again at notBefore; " +
					"the annotations do not hold it, so the console does not show it, and its RoleBinding is in force " +
					"for the Kubernetes API from notBefore"})
			continue
		}
		var exp *int64
		if sg.Spec.Expires != nil {
			if !sg.Spec.Expires.After(now) {
				rv.find(Finding{Object: object, Role: sg.Spec.RoleRef.Name, Action: Skipped,
					Reason: "expired at " + sg.Spec.Expires.UTC().Format(time.RFC3339)})
				continue
			}
			exp = ptrTo(sg.Spec.Expires.Unix())
		}
		add(object, "the conversion deletes it in the shadow mode", sg.Spec.RoleRef, []rbacv1.Subject{sg.Spec.Subject},
			ptrTo(sg.Spec.NotBefore.Unix()), exp)
	}

	for _, s := range holosSecrets {
		c.keepCreator(rv, rebuilt, s)
	}

	objects := []AnnotationChange{{Kind: "Namespace", Name: ns.Name, ResourceVersion: ns.ResourceVersion}}
	annotations := []map[string]string{ns.Annotations}
	for _, s := range holosSecrets {
		objects = append(objects, AnnotationChange{Kind: "Secret", Namespace: s.Namespace, Name: s.Name, ResourceVersion: s.ResourceVersion})
		annotations = append(annotations, s.Annotations)
	}
	for i := range objects {
		obj := &objects[i]
		secret := ""
		if obj.Kind == "Secret" {
			secret = obj.Name
		}
		for _, key := range []string{c.Resolver.ShareUsersAnnotation(), c.Resolver.ShareRolesAnnotation()} {
			var want []secrets.AnnotationGrant
			for k, g := range rebuilt {
				if k.secret == secret && k.annotation == key {
					want = append(want, g)
				}
			}
			if kc, ok := rv.rebuild(obj.Object(), key, annotations[i], want, secret != "", now); ok {
				obj.Keys = append(obj.Keys, kc)
			}
		}
		if len(obj.Keys) > 0 {
			rv.Changes = append(rv.Changes, *obj)
		}
	}
	return rv
}

// keepCreator gives the creator of a Secret, as its creator annotation names
// them, the role of their own project grant in rebuilt on the Secret, as
// Reverse says.
func (c *Converter) keepCreator(rv *Reversal, rebuilt map[grantKey]secrets.AnnotationGrant, s *metav1.PartialObjectMetadata) {
	creator := s.Annotations[c.Resolver.CreatorAnnotation()]
	principal, ok := strings.CutPrefix(creator, c.SubjectPrefix)
	if !ok || principal == "" || !c.IsPerson(creator) {
		// Created in the annotations mode, which gave its creator a grant
		// of it, or by no person.
		return
	}
	users := c.Resolver.ShareUsersAnnotation()
	project, ok := rebuilt[grantKey{annotation: users, principal: strings.ToLower(principal)}]
	if !ok {
		rv.find(Finding{Object: "Secret " + s.Namespace + "/" + s.Name, Annotation: users, Principal: principal, Action: Skipped,
			Reason: "its creator holds no project grant of their own in RBAC, so is given no grant of it: " +
				"they lose the read of its data their project role or a group's gave them, if any"})
		return
	}
	k := grantKey{secret: s.Name, annotation: users, principal: strings.ToLower(principal)}
	g := secrets.AnnotationGrant{Principal: principal, Role: project.Role, Nbf: project.Nbf, Exp: project.Exp}
	if prev, ok := rebuilt[k]; ok {
		g, _ = better(prev, g)
	}
	rebuilt[k] = g
}

// rebuild returns the change of one share annotation to the grants want, and
// whether it changes.
func (rv *Reversal) rebuild(object, key string, annotations map[string]string, want []secrets.AnnotationGrant, secret bool, now time.Time) (KeyChange, bool) {
	old, had := annotations[key]
	current, err := parseGrants(annotations, key)
	if err != nil {
		rv.find(Finding{Object: object, Annotation: key, Action: Removed,
			Reason: fmt.Sprintf("the annotation is not a JSON list of grants, and is written again: %v", err)})
		current = nil
	}

	matched := map[string]bool{}
	var out []secrets.AnnotationGrant
	for _, e := range current {
		folded := strings.ToLower(e.Principal)
		i := slices.IndexFunc(want, func(g secrets.AnnotationGrant) bool { return strings.ToLower(g.Principal) == folded })
		switch {
		case matched[folded]:
			// A second grant of the principal, which the console would not
			// write.
		case i >= 0 && equivalent(e, want[i], secret, now):
			out = append(out, e)
			matched[folded] = true
		case i >= 0:
			rv.find(Finding{Object: object, Annotation: key, Principal: e.Principal, Role: e.Role, Action: Changed,
				Reason: fmt.Sprintf("RBAC holds %s", describe(want[i]))})
		case e.Exp != nil && *e.Exp <= now.Unix():
			// An expired grant grants nothing: keep it for the console.
			out = append(out, e)
		default:
			rv.find(Finding{Object: object, Annotation: key, Principal: e.Principal, Role: e.Role, Action: Removed,
				Reason: "no RoleBinding or ScheduledGrant holds it: it was revoked, or never converted"})
		}
	}
	var added []secrets.AnnotationGrant
	for _, g := range want {
		if !matched[strings.ToLower(g.Principal)] {
			added = append(added, g)
		}
	}
	slices.SortFunc(added, func(a, b secrets.AnnotationGrant) int {
		return cmp.Compare(strings.ToLower(a.Principal), strings.ToLower(b.Principal))
	})
	out = append(out, added...)

	if len(out) == 0 && !had {
		return KeyChange{}, false
	}
	if out == nil {
		out = []secrets.AnnotationGrant{}
	}
	b, _ := json.Marshal(out)
	if err == nil && had {
		if c, _ := json.Marshal(nonNil(current)); string(c) == string(b) {
			return KeyChange{}, false
		}
	}
	return KeyChange{Key: key, Old: old, Had: had, New: string(b)}, true
}

// equivalent reports whether the annotation grant e is what conversion makes
// of the rebuilt grant g: the same role, or on a Secret an owner of the
// editor Role; the same expiry; and the same start, or one that has passed.
func equivalent(e, g secrets.AnnotationGrant, secret bool, now time.Time) bool {
	role := strings.ToLower(e.Role)
	narrowedOwner := secret && g.Role == "editor" && role == "owner"
	if role != g.Role && !narrowedOwner {
		return false
	}
	if !sameUnix(e.Exp, g.Exp) {
		return false
	}
	return sameUnix(e.Nbf, g.Nbf) || (g.Nbf == nil && e.Nbf != nil && *e.Nbf <= now.Unix())
}

// roleOf returns the Secret, "" for the Namespace itself, and the console
// role of a holos role in a Namespace of type t, or why it has none.
func (c *Converter) roleOf(t string, ref rbacv1.RoleRef, secretOfRole map[string]*metav1.PartialObjectMetadata) (string, string, string) {
	if ref.Kind == "Role" {
		s, ok := secretOfRole[ref.Name]
		if !ok {
			return "", "", "a per-secret Role of no holos Secret of a project"
		}
		if strings.HasSuffix(ref.Name, "-"+bindings.SecretViewer) {
			return s.Name, "viewer", ""
		}
		return s.Name, "editor", ""
	}
	prefix := "holos-project-"
	if t == resolver.ResourceTypeOrganization {
		prefix = "holos-org-"
	}
	role, ok := strings.CutPrefix(ref.Name, prefix)
	if !ok {
		return "", "", fmt.Sprintf("%s is not a role of a Namespace of type %s", ref.Name, t)
	}
	return "", role, ""
}

// afterRollback returns what becomes, after the rollback, of a RoleBinding
// the annotations cannot hold: the conversion deletes one of the migration
// source in the shadow mode, and any other stays.
func (c *Converter) afterRollback(rb *rbacv1.RoleBinding) string {
	if c.isMigrationBinding(rb) {
		return "the conversion deletes it in the shadow mode"
	}
	return "it stays in force after the rollback, and the annotations do not show it"
}

// principalOf returns the share annotation and the principal of a subject,
// or why it has none.
func (c *Converter) principalOf(s rbacv1.Subject) (string, string, string) {
	principal, ok := strings.CutPrefix(s.Name, c.SubjectPrefix)
	switch {
	case s.APIGroup != rbacv1.GroupName || (s.Kind != rbacv1.UserKind && s.Kind != rbacv1.GroupKind):
		return "", "", fmt.Sprintf("%s is not a User or Group, which the annotations cannot name", s.Kind)
	case !ok || !c.IsPerson(s.Name) || principal == "":
		return "", "", fmt.Sprintf("not a person, whose name starts with %q and not with system:", c.SubjectPrefix)
	case s.Kind == rbacv1.UserKind:
		return c.Resolver.ShareUsersAnnotation(), principal, ""
	default:
		return c.Resolver.ShareRolesAnnotation(), principal, ""
	}
}

func (rv *Reversal) find(f Finding) {
	rv.Findings = append(rv.Findings, f)
}

// better returns, of two grants of a principal, the one to keep and the one
// to drop: the higher role, then the one that starts first, then the one
// that ends last.
func better(a, b secrets.AnnotationGrant) (secrets.AnnotationGrant, secrets.AnnotationGrant) {
	rank := map[string]int{"viewer": 1, "editor": 2, "owner": 3}
	if rank[a.Role] != rank[b.Role] {
		if rank[a.Role] > rank[b.Role] {
			return a, b
		}
		return b, a
	}
	if !sameUnix(a.Nbf, b.Nbf) {
		if a.Nbf == nil || (b.Nbf != nil && *a.Nbf < *b.Nbf) {
			return a, b
		}
		return b, a
	}
	if a.Exp == nil || (b.Exp != nil && *a.Exp >= *b.Exp) {
		return a, b
	}
	return b, a
}

// final reports whether a ScheduledGrant has ended for good without a
// RoleBinding.
func final(sg *secretsv1alpha1.ScheduledGrant) bool {
	c := meta.FindStatusCondition(sg.Status.Conditions, controller.ConditionGranted)
	if c == nil {
		return false
	}
	switch c.Reason {
	case controller.ReasonPending, controller.ReasonRoleNotFound, controller.ReasonGranted:
		return false
	}
	return true
}

// holosRoleRef reports whether a roleRef names a holos ClusterRole or a
// per-secret Role.
func holosRoleRef(ref rbacv1.RoleRef) bool {
	if ref.APIGroup != rbacv1.GroupName {
		return false
	}
	switch ref.Kind {
	case "ClusterRole":
		return slices.Contains(controller.HolosClusterRoles(), ref.Name)
	case "Role":
		return strings.HasPrefix(ref.Name, "holos-secret-") &&
			(strings.HasSuffix(ref.Name, "-"+bindings.SecretViewer) || strings.HasSuffix(ref.Name, "-"+bindings.SecretEditor))
	}
	return false
}

// isConsoleBinding reports whether rb binds the console's Secrets
// ClusterRole, as controller.ConsoleSecretsReconciler does in each project.
func isConsoleBinding(rb *rbacv1.RoleBinding) bool {
	return rb.RoleRef.APIGroup == rbacv1.GroupName && rb.RoleRef.Kind == "ClusterRole" &&
		rb.RoleRef.Name == controller.ConsoleSecretsRole
}

// covers reports whether grant a grants for all the time grant b does.
func covers(a, b secrets.AnnotationGrant) bool {
	starts := a.Nbf == nil || (b.Nbf != nil && *a.Nbf <= *b.Nbf)
	ends := a.Exp == nil || (b.Exp != nil && *a.Exp >= *b.Exp)
	return starts && ends
}

// describe returns the role and times of a grant.
func describe(g secrets.AnnotationGrant) string {
	s := g.Role
	if g.Nbf != nil {
		s += " from " + unixTime(*g.Nbf).Format(time.RFC3339)
	}
	if g.Exp != nil {
		s += " until " + unixTime(*g.Exp).Format(time.RFC3339)
	}
	return s
}

func sameUnix(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func ptrTo[T any](v T) *T { return &v }

func nonNil(g []secrets.AnnotationGrant) []secrets.AnnotationGrant {
	if g == nil {
		return []secrets.AnnotationGrant{}
	}
	return g
}

// PlanReverse reads every organization and project Namespace of the install
// and returns what Reverse rebuilds of each, at now. It reads Secrets as
// metadata only.
func PlanReverse(ctx context.Context, r client.Reader, in *Install, now time.Time) ([]*Reversal, error) {
	states, err := readNamespaces(ctx, r, in)
	if err != nil {
		return nil, err
	}
	c := &Converter{Config: in.Config}
	out := make([]*Reversal, 0, len(states))
	for _, s := range states {
		out = append(out, c.Reverse(s.namespace, s.secrets, s.bindings, s.grants, now))
	}
	return out, nil
}

// WriteReverse writes the annotation changes and findings of reversals to w,
// as comments and JSON values.
func WriteReverse(w io.Writer, in *Install, reversals []*Reversal, now time.Time, apply bool) error {
	p := &printer{w: w}
	if apply {
		p.comment("secrets-manager migrate --reverse at %s", now.UTC().Format(time.RFC3339))
	} else {
		p.comment("secrets-manager migrate --reverse --dry-run at %s", now.UTC().Format(time.RFC3339))
	}
	p.comment("The authorization mode is %s. The share annotations are rebuilt from the RoleBindings", in.Mode)
	p.comment("and ScheduledGrants in force, then the mode is set to shadow.")
	p.changes(reversals)
	return p.err
}

// changes writes the annotation changes of reversals, then their findings.
func (p *printer) changes(reversals []*Reversal) {
	var findings []Finding
	n := 0
	for _, rv := range reversals {
		findings = append(findings, rv.Findings...)
		for _, c := range rv.Changes {
			for _, k := range c.Keys {
				n++
				p.document()
				p.comment("update %s %s", c.Object(), k.Key)
				if k.Had {
					p.printf("old: %s\n", quoteJSON(k.Old))
				} else {
					p.printf("old: null\n")
				}
				p.printf("new: %s\n", quoteJSON(k.New))
			}
		}
	}
	p.document()
	p.comment("Annotations to update: %d", n)
	p.findings("Grants removed, narrowed, skipped or kept as ScheduledGrants", findings)
}

// quoteJSON returns s as a YAML double-quoted string.
func quoteJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// ErrNotKubernetes is the error of a reverse of an install that is not in
// the kubernetes mode.
var ErrNotKubernetes = errors.New("the authorization mode is not kubernetes")

// maxReversePasses bounds the passes ApplyReverse makes to write annotations
// that match RBAC.
const maxReversePasses = 5

// ApplyReverse writes the annotation changes of reversals as the console,
// then reads RBAC again with r and writes what changed since, until a pass
// finds nothing to change, and only then sets the authorization mode of the
// param to shadow as the operator. Before each pass writes, it checks that
// the console may patch every object the pass changes (CheckConsoleRights),
// and fails with ErrConsoleRights, writing nothing of the pass, if it may
// not. So a RoleBinding deleted while it writes,
// which the reversals still hold, is not given back by the conversion. It
// writes the changes of each pass after the first to w.
//
// It sets the mode only if it is still kubernetes, with an update at the
// resource version of the param read before the last pass, so a change of
// the param since fails it. It fails without changing the mode if RBAC still
// changes after maxReversePasses passes. Writes to RBAC between the last pass
// and the change of the mode are not seen: stop them first.
//
// Each object's annotations are written with a JSON merge patch at the
// resource version they were read at, and Secrets through the metadata API,
// so a concurrent change fails it and the responses carry no Secret data.
// The console's ServiceAccount is the only user the admission policies let
// write the share annotations, so console impersonates it (ConsoleClient);
// the operator writes the param, which only cluster administrators and
// holders of holos-policy-param-writer may.
func ApplyReverse(ctx context.Context, r client.Reader, console, operator client.Client, in *Install, reversals []*Reversal, now time.Time, w io.Writer) error {
	for pass := 1; ; pass++ {
		denials, err := CheckConsoleRights(ctx, console, reversals)
		if err != nil {
			return err
		}
		if len(denials) > 0 {
			return consoleRightsError(in, denials)
		}
		if err := writeAnnotations(ctx, console, in, reversals); err != nil {
			return err
		}

		var cm corev1.ConfigMap
		if err := operator.Get(ctx, in.Param, &cm); err != nil {
			return fmt.Errorf("reading the policy param %s: %w", in.Param, err)
		}
		if mode := cm.Annotations[in.ModeAnnotation()]; mode != string(controller.ModeKubernetes) {
			return fmt.Errorf("%w: it is %q now; the annotations are written, the mode is left as it is", ErrNotKubernetes, mode)
		}
		if reversals, err = PlanReverse(ctx, r, in, now); err != nil {
			return err
		}
		if !changed(reversals) {
			cm.Annotations[in.ModeAnnotation()] = string(controller.ModeShadow)
			if err := operator.Update(ctx, &cm); err != nil {
				return fmt.Errorf("setting the authorization mode of %s to shadow: %w", in.Param, err)
			}
			return nil
		}
		if pass == maxReversePasses {
			return fmt.Errorf("RBAC changed during each of %d passes over the annotations, the mode is left as it is: "+
				"stop writes to RoleBindings and ScheduledGrants, and run it again", maxReversePasses)
		}
		p := &printer{w: w}
		p.document()
		p.comment("RBAC changed while the annotations were written: pass %d", pass+1)
		p.changes(reversals)
		if p.err != nil {
			return p.err
		}
	}
}

// changed reports whether any reversal changes an annotation.
func changed(reversals []*Reversal) bool {
	for _, rv := range reversals {
		if len(rv.Changes) > 0 {
			return true
		}
	}
	return false
}

// writeAnnotations writes the annotation changes of reversals as console.
func writeAnnotations(ctx context.Context, console client.Client, in *Install, reversals []*Reversal) error {
	for _, rv := range reversals {
		for _, c := range rv.Changes {
			annotations := map[string]string{}
			for _, k := range c.Keys {
				annotations[k.Key] = k.New
			}
			patch, err := json.Marshal(map[string]any{
				"metadata": map[string]any{"resourceVersion": c.ResourceVersion, "annotations": annotations},
			})
			if err != nil {
				return err
			}
			var obj client.Object
			if c.Kind == "Namespace" {
				obj = &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: c.Name}}
			} else {
				m := controller.SecretMetadata()
				m.Namespace, m.Name = c.Namespace, c.Name
				obj = m
			}
			if err := console.Patch(ctx, obj, client.RawPatch(types.MergePatchType, patch)); err != nil {
				if apierrors.IsForbidden(err) {
					return fmt.Errorf("writing the share annotations of %s as %s, which needs patch on namespaces and secrets, "+
						"the rules of config/deploy/console/shadow: %w", c.Object(), in.ConsoleUser, err)
				}
				return fmt.Errorf("writing the share annotations of %s: %w", c.Object(), err)
			}
		}
	}
	return nil
}
