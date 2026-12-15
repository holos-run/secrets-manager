package migrate

import (
	"maps"
	"slices"

	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	secretsv1alpha1 "github.com/holos-run/secrets-manager/api/secrets/v1alpha1"
	"github.com/holos-run/secrets-manager/console/bindings"
	"github.com/holos-run/secrets-manager/controller"
)

// Change is what applying a Plan does to an object.
type Change string

const (
	Create    Change = "create"
	Update    Change = "update"
	Unchanged Change = "unchanged"
	Delete    Change = "delete"
)

// BindingChange is a change of a RoleBinding. The RoleBinding is the one to
// create, the live one updated, the one unchanged, or the live one to delete.
type BindingChange struct {
	Change      Change
	RoleBinding *rbacv1.RoleBinding
}

// GrantChange is a change of a ScheduledGrant, as a BindingChange is.
type GrantChange struct {
	Change         Change
	ScheduledGrant *secretsv1alpha1.ScheduledGrant
}

// Plan is what brings the RBAC objects of a Namespace in line with its
// annotation grants.
type Plan struct {
	Namespace       string
	RoleBindings    []BindingChange
	ScheduledGrants []GrantChange
	// Findings are those of the conversion, and the conflicts of the plan.
	Findings []Finding
}

// Changed reports whether applying the plan writes anything.
func (p *Plan) Changed() bool {
	for _, c := range p.RoleBindings {
		if c.Change != Unchanged {
			return true
		}
	}
	for _, c := range p.ScheduledGrants {
		if c.Change != Unchanged {
			return true
		}
	}
	return false
}

// Plan compares the objects conversion wants with the live RoleBindings and
// ScheduledGrants of the Namespace, and returns the changes that make them
// equal. It changes only objects of the migration source: RoleBindings whose
// source annotation is migration, which only the controller may write, and
// ScheduledGrants of the controller with the migration source. It deletes
// those the annotations no longer ask for, but not the RoleBinding a
// ScheduledGrant it keeps wrote.
//
// It adopts the RoleBinding the console wrote as a person in the kubernetes
// mode of a grant the annotations ask for, by writing the migration source
// on it: one with the managed-by label and no source annotation that binds
// the same role to the same subject alone, under the name conversion writes
// or, for the grant of a Secret, the name of a per-secret binding. Any other
// object of a name to write that is not of the migration source is a
// conflict, and left as it is.
func (c *Converter) Plan(want *Objects, rbs []rbacv1.RoleBinding, grants []secretsv1alpha1.ScheduledGrant) *Plan {
	p := &Plan{Namespace: want.Namespace, Findings: slices.Clone(want.Findings)}
	conflict := func(kind, name string) {
		p.Findings = append(p.Findings, Finding{
			Object: kind + " " + want.Namespace + "/" + name,
			Action: Conflict,
			Reason: "is there and is not of the migration source, so it is left as it is and the grant is not written",
		})
	}

	liveBindings := map[string]*rbacv1.RoleBinding{}
	for i := range rbs {
		if rbs[i].Namespace == want.Namespace {
			liveBindings[rbs[i].Name] = &rbs[i]
		}
	}
	keep := map[string]bool{}
	for _, rb := range want.RoleBindings {
		keep[rb.Name] = true
	}
	for _, sg := range want.ScheduledGrants {
		keep[controller.ScheduledGrantBindingName(sg.Name)] = true
	}

	for _, rb := range want.RoleBindings {
		live, ok := liveBindings[rb.Name]
		if ok && !live.DeletionTimestamp.IsZero() {
			ok = false
		}
		if alias := c.secretBinding(rb, liveBindings); alias != nil {
			// The console wrote the grant of a Secret under the name of a
			// per-secret binding: it is the binding of the grant.
			keep[alias.Name] = true
			c.keepBinding(p, alias, rb)
			if !ok {
				continue
			}
		}
		switch {
		case !ok:
			p.binding(Create, rb)
		case !c.isMigrationBinding(live) && !c.adoptable(live, rb):
			conflict("RoleBinding", rb.Name)
		case !sameBinding(live, rb):
			p.binding(Delete, live)
			p.binding(Create, rb)
		default:
			c.keepBinding(p, live, rb)
		}
	}
	for _, name := range sortedKeys(liveBindings) {
		live := liveBindings[name]
		if c.isMigrationBinding(live) && !keep[name] && live.DeletionTimestamp.IsZero() {
			p.binding(Delete, live)
		}
	}

	liveGrants := map[string]*secretsv1alpha1.ScheduledGrant{}
	for i := range grants {
		if grants[i].Namespace == want.Namespace {
			liveGrants[grants[i].Name] = &grants[i]
		}
	}
	wanted := map[string]bool{}
	for _, sg := range want.ScheduledGrants {
		wanted[sg.Name] = true
		live, ok := liveGrants[sg.Name]
		switch {
		case !ok || !live.DeletionTimestamp.IsZero():
			p.grant(Create, sg)
		case !c.IsMigrationGrant(live):
			conflict("ScheduledGrant", sg.Name)
		case !sameSpec(&live.Spec, &sg.Spec):
			// The spec cannot change.
			p.grant(Delete, live)
			p.grant(Create, sg)
		case c.again(p, live, liveBindings):
			p.grant(Delete, live)
			p.grant(Create, sg)
		default:
			if updated := c.updateMeta(&live.ObjectMeta, &sg.ObjectMeta); updated != nil {
				changed := live.DeepCopy()
				changed.ObjectMeta = *updated
				p.grant(Update, changed)
			} else {
				p.grant(Unchanged, sg)
			}
		}
	}
	for _, name := range sortedKeys(liveGrants) {
		live := liveGrants[name]
		if c.IsMigrationGrant(live) && !wanted[name] && live.DeletionTimestamp.IsZero() {
			p.grant(Delete, live)
		}
	}
	return p
}

// Deletes returns the plan with its deletes only, and no conflicts: the
// objects of the migration source the annotations no longer ask for, or that
// do not match the grant of their name. The reconciler applies it in the
// annotations mode, where it writes nothing.
func (p *Plan) Deletes() *Plan {
	out := &Plan{Namespace: p.Namespace}
	for _, f := range p.Findings {
		if f.Action != Conflict {
			out.Findings = append(out.Findings, f)
		}
	}
	for _, c := range p.RoleBindings {
		if c.Change == Delete {
			out.RoleBindings = append(out.RoleBindings, c)
		}
	}
	for _, c := range p.ScheduledGrants {
		if c.Change == Delete {
			out.ScheduledGrants = append(out.ScheduledGrants, c)
		}
	}
	return out
}

func (p *Plan) binding(change Change, rb *rbacv1.RoleBinding) {
	p.RoleBindings = append(p.RoleBindings, BindingChange{Change: change, RoleBinding: rb})
}

func (p *Plan) grant(change Change, sg *secretsv1alpha1.ScheduledGrant) {
	p.ScheduledGrants = append(p.ScheduledGrants, GrantChange{Change: change, ScheduledGrant: sg})
}

// isMigrationBinding reports whether a RoleBinding is of the migration source.
// The admission policies let only the controller write the source annotation.
func (c *Converter) isMigrationBinding(rb *rbacv1.RoleBinding) bool {
	return rb.Annotations[c.SourceAnnotation()] == controller.SourceMigration
}

// adoptable reports whether a RoleBinding not of the migration source is the
// binding the console writes as a person of the grant want is: it has the
// managed-by label and no source annotation, and binds the role of want to
// its subject alone. Conversion adopts it, so that the binding of a grant
// the console wrote in the kubernetes mode is pruned, after a rollback to
// the shadow mode, when the annotations no longer ask for it.
func (c *Converter) adoptable(live, want *rbacv1.RoleBinding) bool {
	_, sourced := live.Annotations[c.SourceAnnotation()]
	return !sourced &&
		live.Labels[c.Resolver.ManagedByLabel()] == c.Resolver.ManagedByValue() &&
		len(want.Subjects) == 1 && sameBinding(live, want)
}

// secretBinding returns the live RoleBinding, of the migration source or
// adoptable, that binds the per-secret Role of want to its subject under
// the name the console and the controller give it, bindings.SecretBindingName,
// or nil if there is none.
func (c *Converter) secretBinding(want *rbacv1.RoleBinding, live map[string]*rbacv1.RoleBinding) *rbacv1.RoleBinding {
	if want.RoleRef.Kind != "Role" || len(want.Subjects) != 1 {
		return nil
	}
	name := bindings.SecretBindingName(want.RoleRef.Name, want.Subjects[0])
	rb, ok := live[name]
	if !ok || name == want.Name || !rb.DeletionTimestamp.IsZero() {
		return nil
	}
	if c.isMigrationBinding(rb) && sameBinding(rb, want) || c.adoptable(rb, want) {
		return rb
	}
	return nil
}

// keepBinding adds to the plan the update of the metadata of live to that of
// want, or that it is unchanged.
func (c *Converter) keepBinding(p *Plan, live, want *rbacv1.RoleBinding) {
	if updated := c.updateMeta(&live.ObjectMeta, &want.ObjectMeta); updated != nil {
		p.binding(Update, &rbacv1.RoleBinding{ObjectMeta: *updated, RoleRef: live.RoleRef, Subjects: live.Subjects})
	} else {
		p.binding(Unchanged, live)
	}
}

// sameBinding reports whether two RoleBindings bind the same role to the same
// subjects.
func sameBinding(a, b *rbacv1.RoleBinding) bool {
	return a.RoleRef == b.RoleRef && slices.Equal(a.Subjects, b.Subjects)
}

// updateMeta returns the metadata of live with the labels, the provenance and
// expires annotations and the ownerReferences of want, or nil if live has
// them already. A granted-by annotation live has is kept: it names who asked
// for the grant, and adopting a binding does not change who that was.
func (c *Converter) updateMeta(live, want *metav1.ObjectMeta) *metav1.ObjectMeta {
	updated := live.DeepCopy()
	if updated.Labels == nil {
		updated.Labels = map[string]string{}
	}
	maps.Copy(updated.Labels, want.Labels)
	if updated.Annotations == nil {
		updated.Annotations = map[string]string{}
	}
	for _, k := range []string{c.GrantedByAnnotation(), c.SourceAnnotation(), c.ExpiresAnnotation(), c.CreatorAnnotation()} {
		if k == c.GrantedByAnnotation() && live.Annotations[k] != "" {
			continue
		}
		if v, ok := want.Annotations[k]; ok {
			updated.Annotations[k] = v
		} else {
			delete(updated.Annotations, k)
		}
	}
	updated.OwnerReferences = want.OwnerReferences
	if equality.Semantic.DeepEqual(live, updated) {
		return nil
	}
	return updated
}

// sameSpec reports whether two ScheduledGrants grant the same role to the
// same subject over the same time.
func sameSpec(a, b *secretsv1alpha1.ScheduledGrantSpec) bool {
	if a.Subject != b.Subject || a.RoleRef != b.RoleRef || !a.NotBefore.Equal(&b.NotBefore) {
		return false
	}
	if a.Expires == nil || b.Expires == nil {
		return a.Expires == nil && b.Expires == nil
	}
	return a.Expires.Equal(b.Expires)
}

// again reports whether a ScheduledGrant the annotations ask for has ended
// in a final state that writing it again can change, and adds a finding for
// one that is stuck. The annotations decide in the shadow mode, so a grant
// is written again while they ask for it:
//
//   - Revoked, its RoleBinding deleted, and Denied, because the annotations
//     did not ask for it at notBefore: they ask for it now.
//   - InvalidRequester, as when the controller ran without the migration.
//   - Conflict, once the RoleBinding of its name is gone; while it is there
//     a new ScheduledGrant would end the same, so it is a conflict.
//
// It is not written again when Invalid, as the controller would refuse the
// same spec again, or Expired, which conversion prunes once exp passes.
func (c *Converter) again(p *Plan, sg *secretsv1alpha1.ScheduledGrant, bindings map[string]*rbacv1.RoleBinding) bool {
	cond := meta.FindStatusCondition(sg.Status.Conditions, controller.ConditionGranted)
	if cond == nil {
		return false
	}
	switch cond.Reason {
	case controller.ReasonRevoked, controller.ReasonDenied, controller.ReasonInvalidRequester:
		return true
	case controller.ReasonConflict:
		name := controller.ScheduledGrantBindingName(sg.Name)
		if _, ok := bindings[name]; !ok {
			return true
		}
		p.Findings = append(p.Findings, Finding{
			Object: "RoleBinding " + sg.Namespace + "/" + name,
			Action: Conflict,
			Reason: "is there and is not ScheduledGrant " + sg.Name + "'s, so the grant is not written",
		})
	case controller.ReasonInvalid:
		p.Findings = append(p.Findings, Finding{
			Object: "ScheduledGrant " + sg.Namespace + "/" + sg.Name,
			Action: Skipped,
			Reason: "the controller refused its role or subject, and would refuse them again: " + cond.Message,
		})
	}
	return false
}
