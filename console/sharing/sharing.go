// Package sharing reads and writes the grants of organizations, projects and
// Secrets in the kubernetes authorization mode, as the person. A grant in
// force is a RoleBinding of a holos role, and a grant that starts later a
// ScheduledGrant, which the controller turns into a RoleBinding at its time.
// The API server decides who may read and write them: holos-org-owner and
// holos-project-owner hold get, list, create and delete of RoleBindings and
// ScheduledGrants in their Namespace, and patch of RoleBindings, which the
// admission policies let a person use only to change an expiry; and its
// escalation check lets a person bind only a role they hold. The console
// adds no check of its own.
//
// The console writes only what it manages, and changes only what it
// manages: a RoleBinding or ScheduledGrant with the console's managed-by
// label, or one the controller wrote, with a source annotation, which only
// the controller may write. Any other, such as one made with kubectl, it
// shows read-only, and never deletes.
package sharing

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	secretsv1alpha1 "github.com/holos-run/secrets-manager/api/secrets/v1alpha1"
	"github.com/holos-run/secrets-manager/console/bindings"
	"github.com/holos-run/secrets-manager/console/resolver"
	consolev1 "github.com/holos-run/secrets-manager/gen/holos/console/v1"
)

// ScheduledGrants is the resource of ScheduledGrants.
var ScheduledGrants = schema.GroupVersionResource{
	Group:    secretsv1alpha1.SchemeGroupVersion.Group,
	Version:  secretsv1alpha1.SchemeGroupVersion.Version,
	Resource: "scheduledgrants",
}

// The roles of a grant, as the console names them.
const (
	Viewer = "viewer"
	Editor = "editor"
	Owner  = "owner"
)

// Target is what grants are of: an organization or a project, by its
// Namespace, or a Secret of a project.
type Target struct {
	// Namespace is the organization or project Namespace.
	Namespace string
	// Organization is true for an organization Namespace.
	Organization bool
	// Secret is the Secret of per-secret grants, nil for the grants of the
	// Namespace itself.
	Secret *corev1.Secret
}

// RoleRef returns the holos role of a console role, viewer, editor or owner,
// without case, on the target, and whether there is one. An owner of a
// Secret binds its editor Role: a per-secret Role grants at most get, update
// and patch, and deleting and sharing a Secret are for the project's owners.
func (t Target) RoleRef(role string) (rbacv1.RoleRef, bool) {
	role = strings.ToLower(role)
	switch {
	case t.Secret != nil:
		tier := bindings.SecretTier(role)
		if tier == "" {
			return rbacv1.RoleRef{}, false
		}
		return rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: bindings.SecretRoleName(t.Secret.Name, tier)}, true
	case role != Viewer && role != Editor && role != Owner:
		return rbacv1.RoleRef{}, false
	case t.Organization:
		return clusterRole("holos-org-" + role), true
	default:
		return clusterRole("holos-project-" + role), true
	}
}

// role returns the console role a RoleRef binds on the target, or "" if it
// is not a holos role of the target.
func (t Target) role(ref rbacv1.RoleRef) string {
	if ref.APIGroup != rbacv1.GroupName {
		return ""
	}
	if t.Secret != nil {
		for _, tier := range []string{bindings.SecretViewer, bindings.SecretEditor} {
			if ref.Kind == "Role" && ref.Name == bindings.SecretRoleName(t.Secret.Name, tier) {
				return tier
			}
		}
		return ""
	}
	prefix := "holos-project-"
	if t.Organization {
		prefix = "holos-org-"
	}
	role, ok := strings.CutPrefix(ref.Name, prefix)
	if ref.Kind != "ClusterRole" || !ok || (role != Viewer && role != Editor && role != Owner) {
		return ""
	}
	return role
}

// bindingName returns the name of the RoleBinding of a role to a subject on
// the target, the name the controller and the migration give it too.
func (t Target) bindingName(ref rbacv1.RoleRef, subject rbacv1.Subject) string {
	if t.Secret != nil {
		return bindings.SecretBindingName(ref.Name, subject)
	}
	return bindings.GrantBindingName(ref.Name, subject)
}

// ownerReferences returns the owners of the objects of a grant: the Secret
// of a per-secret grant, so the garbage collector deletes them with it, and
// none for an organization or project.
func (t Target) ownerReferences() []metav1.OwnerReference {
	if t.Secret == nil {
		return nil
	}
	return []metav1.OwnerReference{bindings.SecretOwnerReference(t.Secret.Name, t.Secret.UID, false)}
}

// ownedBy reports whether an object of a per-secret grant is of the target's
// Secret: it has no Secret owner, or the target's. One owned by an earlier
// Secret of the name is the garbage collector's to delete.
func (t Target) ownedBy(refs []metav1.OwnerReference) bool {
	if t.Secret == nil {
		return true
	}
	for _, ref := range refs {
		if ref.Kind == "Secret" && ref.APIVersion == "v1" && ref.UID != t.Secret.UID {
			return false
		}
	}
	return true
}

func clusterRole(name string) rbacv1.RoleRef {
	return rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: name}
}

// Config names the objects of grants, as the console's flags do.
type Config struct {
	Resolver *resolver.Resolver
	// SubjectPrefix starts the user and group names of people.
	SubjectPrefix string
}

// managed reports whether the console may change an object: it carries the
// console's managed-by label, or the controller's source annotation.
func (c *Config) managed(m metav1.ObjectMeta) bool {
	return m.Labels[c.Resolver.ManagedByLabel()] == c.Resolver.ManagedByValue() ||
		m.Annotations[c.Resolver.SourceAnnotation()] != ""
}

// Objects are the RoleBindings and ScheduledGrants of a Namespace.
type Objects struct {
	RoleBindings    []rbacv1.RoleBinding
	ScheduledGrants []secretsv1alpha1.ScheduledGrant
}

// List lists the RoleBindings and ScheduledGrants of a Namespace with the
// person's clients. The API server lets only those who may share the
// organization or project list them, its owners: anyone else gets a
// Forbidden error.
func List(ctx context.Context, cs kubernetes.Interface, dyn dynamic.Interface, namespace string) (*Objects, error) {
	rbs, err := cs.RbacV1().RoleBindings(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	list, err := dyn.Resource(ScheduledGrants).Namespace(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	objs := &Objects{RoleBindings: rbs.Items}
	for _, item := range list.Items {
		var sg secretsv1alpha1.ScheduledGrant
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(item.Object, &sg); err != nil {
			return nil, fmt.Errorf("reading ScheduledGrant %s: %w", item.GetName(), err)
		}
		objs.ScheduledGrants = append(objs.ScheduledGrants, sg)
	}
	return objs, nil
}

// Grant is a grant of a target: a subject of a RoleBinding of one of its
// holos roles, or a ScheduledGrant of one that has not started yet.
type Grant struct {
	// Kind is rbacv1.UserKind or rbacv1.GroupKind.
	Kind string
	// Principal is the email or role, the subject's name without the
	// subject prefix.
	Principal string
	// Role is viewer, editor or owner.
	Role string
	// Nbf is the start of a ScheduledGrant, and Exp the end of the grant, if
	// any, in Unix seconds.
	Nbf, Exp *int64
	// ReadOnly is true for a grant the console does not manage.
	ReadOnly bool
	// SubjectKind is the kind of a subject who is no person, whose grant is
	// read-only, and "" for a person. Principal is then the subject's name,
	// namespace/name for a ServiceAccount.
	SubjectKind string
	// Status is why the controller ended a ScheduledGrant without writing
	// its RoleBinding, as failed returns it. The grant is read-only, and not
	// in force.
	Status string

	ref             rbacv1.RoleRef
	subject         rbacv1.Subject
	name            string
	uid             types.UID
	resourceVersion string
	scheduled       bool
}

// Grants returns the grants of a target in objs, sorted by kind, principal
// and role. A RoleBinding of several subjects is one grant of each, all of
// them read-only, as the console writes one subject a binding and never
// deletes a binding of others. A subject who is no person, such as a
// ServiceAccount or system:authenticated, is a read-only grant with its
// SubjectKind: owners see every grant of the target. A ScheduledGrant is a
// grant until the controller writes its RoleBinding, which is the grant
// then; one the controller refused to write is a read-only grant with its
// Status, so it does not vanish.
func (c *Config) Grants(objs *Objects, t Target) []Grant {
	var grants []Grant
	for i := range objs.RoleBindings {
		rb := &objs.RoleBindings[i]
		role := t.role(rb.RoleRef)
		if role == "" || rb.DeletionTimestamp != nil || !t.ownedBy(rb.OwnerReferences) {
			continue
		}
		var exp *int64
		if v, ok := rb.Annotations[c.Resolver.ExpiresAnnotation()]; ok {
			if at, err := time.Parse(time.RFC3339, v); err == nil {
				exp = unix(at)
			}
		}
		readOnly := !c.managed(rb.ObjectMeta) || len(rb.Subjects) != 1
		for _, s := range rb.Subjects {
			principal, other := c.principal(s)
			grants = append(grants, Grant{
				Kind: s.Kind, Principal: principal, Role: role, Exp: exp, ReadOnly: readOnly || other != "", SubjectKind: other,
				ref: rb.RoleRef, subject: s, name: rb.Name, uid: rb.UID, resourceVersion: rb.ResourceVersion,
			})
		}
	}
	for i := range objs.ScheduledGrants {
		sg := &objs.ScheduledGrants[i]
		role := t.role(sg.Spec.RoleRef)
		status := failed(sg)
		if role == "" || sg.DeletionTimestamp != nil || !t.ownedBy(sg.OwnerReferences) || !waiting(sg) && status == "" {
			continue
		}
		principal, other := c.principal(sg.Spec.Subject)
		g := Grant{
			Kind: sg.Spec.Subject.Kind, Principal: principal, Role: role, SubjectKind: other, Status: status,
			ReadOnly: !c.managed(sg.ObjectMeta) || other != "" || status != "",
			Nbf:      unix(sg.Spec.NotBefore.Time),
			ref:      sg.Spec.RoleRef, subject: sg.Spec.Subject, name: sg.Name, uid: sg.UID, scheduled: true,
		}
		if sg.Spec.Expires != nil {
			g.Exp = unix(sg.Spec.Expires.Time)
		}
		grants = append(grants, g)
	}
	slices.SortStableFunc(grants, func(a, b Grant) int {
		return strings.Compare(a.Kind+"\x00"+a.Principal+"\x00"+a.Role, b.Kind+"\x00"+b.Principal+"\x00"+b.Role)
	})
	return grants
}

// principal returns the principal of a subject: for a person, the User or
// Group of a name with the subject prefix, the name without it; for any
// other subject, its name, namespace/name for a ServiceAccount, and its
// kind as other.
func (c *Config) principal(s rbacv1.Subject) (principal, other string) {
	switch {
	case s.Kind == rbacv1.ServiceAccountKind:
		return s.Namespace + "/" + s.Name, s.Kind
	case s.APIGroup != rbacv1.GroupName || (s.Kind != rbacv1.UserKind && s.Kind != rbacv1.GroupKind) ||
		!bindings.IsPerson(c.SubjectPrefix, s.Name):
		return s.Name, s.Kind
	}
	return strings.TrimPrefix(s.Name, c.SubjectPrefix), ""
}

// The reasons of the Granted condition of a ScheduledGrant, the
// controller's Reason constants: those of one that waits for its time, and
// those of one the controller refused to write. It ends Revoked when its
// RoleBinding was deleted, and Expired at its expiry.
var (
	waitingReasons = []string{"Pending", "RoleNotFound"}
	failedReasons  = []string{"Denied", "InvalidRequester", "Conflict", "Invalid"}
)

// waiting reports whether a ScheduledGrant waits for its time: the
// controller has not written its RoleBinding, and has not ended it.
func waiting(sg *secretsv1alpha1.ScheduledGrant) bool {
	if sg.Status.RoleBinding != nil {
		return false
	}
	c := meta.FindStatusCondition(sg.Status.Conditions, "Granted")
	return c == nil || c.Status != metav1.ConditionTrue && slices.Contains(waitingReasons, c.Reason)
}

// ended returns why a ScheduledGrant ended with no RoleBinding in force,
// the reason of its Granted condition and its message, or "" for one that
// waits for its time or whose RoleBinding is written.
func ended(sg *secretsv1alpha1.ScheduledGrant) string {
	c := meta.FindStatusCondition(sg.Status.Conditions, "Granted")
	if c == nil || c.Status == metav1.ConditionTrue || slices.Contains(waitingReasons, c.Reason) {
		return ""
	}
	if c.Message == "" {
		return c.Reason
	}
	return c.Reason + ": " + c.Message
}

// failed returns why the controller refused to write the RoleBinding of a
// ScheduledGrant, as ended does, or "".
func failed(sg *secretsv1alpha1.ScheduledGrant) string {
	c := meta.FindStatusCondition(sg.Status.Conditions, "Granted")
	if sg.Status.RoleBinding != nil || c == nil || !slices.Contains(failedReasons, c.Reason) {
		return ""
	}
	return ended(sg)
}

// Proto returns the user and role grants of grants as the API shows them.
func Proto(grants []Grant) (users, roles []*consolev1.ShareGrant) {
	users, roles = []*consolev1.ShareGrant{}, []*consolev1.ShareGrant{}
	for _, g := range grants {
		sg := g.proto()
		if g.Kind == rbacv1.GroupKind {
			roles = append(roles, sg)
		} else {
			users = append(users, sg)
		}
	}
	return users, roles
}

func (g Grant) proto() *consolev1.ShareGrant {
	sg := &consolev1.ShareGrant{Principal: g.Principal, Role: protoRole(g.Role), ReadOnly: g.ReadOnly, SubjectKind: g.SubjectKind, Status: g.Status}
	if g.Nbf != nil {
		sg.Nbf = ptrTo(*g.Nbf)
	}
	if g.Exp != nil {
		sg.Exp = ptrTo(*g.Exp)
	}
	return sg
}

func protoRole(role string) consolev1.Role {
	switch role {
	case Viewer:
		return consolev1.Role_ROLE_VIEWER
	case Editor:
		return consolev1.Role_ROLE_EDITOR
	case Owner:
		return consolev1.Role_ROLE_OWNER
	}
	return consolev1.Role_ROLE_UNSPECIFIED
}

// RoleName returns the console role name of a proto Role: viewer, editor or
// owner, or "unspecified".
func RoleName(r consolev1.Role) string {
	return strings.ToLower(strings.TrimPrefix(r.String(), "ROLE_"))
}

func unix(t time.Time) *int64 {
	return ptrTo(t.Unix())
}

func ptrTo[T any](v T) *T { return &v }

// Read returns the user and role grants of a target as the person, as the
// API shows them, or hidden true, and none, if the API server does not let
// the person list them: only those who may share the target see who else
// has access.
func (c *Config) Read(ctx context.Context, cs kubernetes.Interface, dyn dynamic.Interface, t Target) (users, roles []*consolev1.ShareGrant, hidden bool, err error) {
	objs, err := List(ctx, cs, dyn, t.Namespace)
	if Hidden(err) {
		return nil, nil, true, nil
	}
	if err != nil {
		return nil, nil, false, err
	}
	users, roles = Proto(c.Grants(objs, t))
	return users, roles, false, nil
}

// Hidden reports whether an error of List is the API server's refusal to
// let the person list the grants of a Namespace: a Forbidden of its
// authorizer, not of the holos-authenticator Backend, which is no Status.
func Hidden(err error) bool {
	return apierrors.IsForbidden(err) && !apierrors.HasStatusCause(err, metav1.CauseTypeUnexpectedServerResponse)
}
