package migrate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	secretsv1alpha1 "github.com/holos-run/secrets-manager/api/secrets/v1alpha1"
	"github.com/holos-run/secrets-manager/console/resolver"
	"github.com/holos-run/secrets-manager/console/secrets"
	"github.com/holos-run/secrets-manager/controller"
)

// Converter turns the annotation grants of an organization or project
// Namespace, and of the Secrets of a project, into the RBAC objects of the
// kubernetes authorization mode. It is pure: the same annotations at the same
// time give the same objects, under the same names.
type Converter struct {
	controller.Config
}

// Objects are the RBAC objects the conversion of a Namespace writes, and what
// it found about the grants it could not carry over as they were.
type Objects struct {
	// Namespace is the organization or project Namespace.
	Namespace string
	// RoleBindings are the grants in force, sorted by name.
	RoleBindings []*rbacv1.RoleBinding
	// ScheduledGrants are the grants with a start time, sorted by name.
	ScheduledGrants []*secretsv1alpha1.ScheduledGrant
	// Findings are the grants skipped, narrowed or changed in meaning.
	Findings []Finding
	// Next is the earliest expiry of a grant converted, when the objects
	// change next, or zero.
	Next time.Time
}

// Action is what conversion did with a grant it could not carry over as it
// was.
type Action string

const (
	// Skipped: the grant has no object.
	Skipped Action = "skipped"
	// Narrowed: the object grants less than the annotation grant did.
	Narrowed Action = "narrowed"
	// Changed: the object grants the same tier with another meaning, or
	// names the principal differently.
	Changed Action = "changed"
	// Conflict: an object of the name to write is there and is not the
	// migration's, so it is left as it is.
	Conflict Action = "conflict"
)

// Finding is a grant conversion could not carry over as it was, and why.
type Finding struct {
	// Object is the Namespace or Secret of the grant, such as
	// "Namespace holos-prj-api" or "Secret holos-prj-api/db".
	Object string
	// Annotation is the key of the annotation of the grant.
	Annotation string
	Principal  string
	Role       string
	Action     Action
	Reason     string
}

// Short returns the action, the principal, the role and the reason.
func (f Finding) Short() string {
	return fmt.Sprintf("%s %s %s: %s", f.Action, f.Principal, f.Role, f.Reason)
}

// String returns the finding with its object and annotation.
func (f Finding) String() string {
	if f.Annotation == "" {
		return fmt.Sprintf("%s: %s", f.Object, f.Short())
	}
	return fmt.Sprintf("%s %s: %s", f.Object, f.Annotation, f.Short())
}

// Convert returns the objects of the annotation grants of ns and, if it is a
// project, of the holos Secrets in secrets that are in it, at now. A
// Namespace that is not an organization or project has none.
//
// Each grant becomes one object:
//
//   - a user is the User of the subject prefix and the lowercased principal,
//     and a role the Group of the subject prefix and the lowercased role;
//   - in an organization the role is holos-org-viewer, -editor or -owner, in
//     a project holos-project-viewer, -editor or -owner, and on a Secret its
//     per-secret viewer Role, or its editor Role for an editor or an owner;
//   - a grant with nbf is a ScheduledGrant of the controller, whatever the
//     time, so a grant's object does not change kind when nbf passes; any
//     other is a RoleBinding;
//   - exp is the expires annotation of a RoleBinding and the expires of a
//     ScheduledGrant, and a grant past it is skipped.
//
// Grants that fold to the same object are one object, with the later expiry.
func (c *Converter) Convert(ns *corev1.Namespace, secretList []metav1.PartialObjectMetadata, now time.Time) *Objects {
	cv := conversion{Converter: c, now: now, objs: &Objects{Namespace: ns.Name}, bindings: map[string]*rbacv1.RoleBinding{},
		grants: map[string]*secretsv1alpha1.ScheduledGrant{}}
	t := c.ResourceType(ns)
	if t == "" || !ns.DeletionTimestamp.IsZero() {
		return cv.objs
	}

	cv.convert(target{namespaceType: t, namespace: ns.Name, object: "Namespace " + ns.Name}, ns.Annotations)
	if t == resolver.ResourceTypeProject {
		for i := range secretList {
			s := &secretList[i]
			if s.Namespace != ns.Name || !s.DeletionTimestamp.IsZero() ||
				s.Labels[c.Resolver.ManagedByLabel()] != c.Resolver.ManagedByValue() {
				continue
			}
			cv.convert(target{namespace: ns.Name, secret: s, object: "Secret " + ns.Name + "/" + s.Name}, s.Annotations)
		}
	}
	return cv.finish()
}

// target is the Namespace or Secret whose grants are converted.
type target struct {
	// namespaceType is organization or project for the grants of a
	// Namespace, and "" for those of a Secret.
	namespaceType string
	namespace     string
	secret        *metav1.PartialObjectMetadata
	object        string
}

// conversion is the state of one Convert.
type conversion struct {
	*Converter
	now      time.Time
	objs     *Objects
	bindings map[string]*rbacv1.RoleBinding
	grants   map[string]*secretsv1alpha1.ScheduledGrant
}

func (cv *conversion) convert(t target, annotations map[string]string) {
	for _, set := range []struct {
		key, kind string
	}{
		{cv.Resolver.ShareUsersAnnotation(), rbacv1.UserKind},
		{cv.Resolver.ShareRolesAnnotation(), rbacv1.GroupKind},
	} {
		grants, err := parseGrants(annotations, set.key)
		if err != nil {
			cv.find(Finding{Object: t.object, Annotation: set.key, Action: Skipped,
				Reason: fmt.Sprintf("the annotation is not a JSON list of grants, so none of it is converted: %v", err)})
			continue
		}
		for _, g := range grants {
			cv.grant(t, set.key, set.kind, g)
		}
	}
}

func (cv *conversion) grant(t target, key, kind string, g secrets.AnnotationGrant) {
	finding := func(action Action, format string, args ...any) {
		cv.find(Finding{Object: t.object, Annotation: key, Principal: g.Principal, Role: g.Role,
			Action: action, Reason: fmt.Sprintf(format, args...)})
	}

	subject, reason := cv.subject(kind, g.Principal)
	if reason != "" {
		finding(Skipped, "%s", reason)
		return
	}
	role, ok := roleOf(g.Role)
	if !ok {
		finding(Skipped, "unknown role %q: a grant is viewer, editor or owner", g.Role)
		return
	}
	switch {
	case !representable(g.Nbf):
		finding(Skipped, "nbf %d is outside the years 0000 to 9999, which a Kubernetes time holds", *g.Nbf)
		return
	case !representable(g.Exp):
		finding(Skipped, "exp %d is outside the years 0000 to 9999, which a Kubernetes time holds", *g.Exp)
		return
	case g.Exp != nil && *g.Exp <= cv.now.Unix():
		finding(Skipped, "expired at %s", unixTime(*g.Exp).Format(time.RFC3339))
		return
	case g.Nbf != nil && g.Exp != nil && *g.Exp <= *g.Nbf:
		finding(Skipped, "never in force: exp %s is not after nbf %s",
			unixTime(*g.Exp).Format(time.RFC3339), unixTime(*g.Nbf).Format(time.RFC3339))
		return
	}

	var ref rbacv1.RoleRef
	switch t.namespaceType {
	case resolver.ResourceTypeOrganization:
		ref = clusterRole("holos-org-" + role)
	case resolver.ResourceTypeProject:
		ref = clusterRole("holos-project-" + role)
		finding(Changed, "holos-project-%s grants get, list and watch of every Secret in the project, which "+
			"return their data; the annotation grant gave a Secret's data only with a grant on the Secret", role)
	default:
		tier := controller.SecretViewer
		if role != controller.SecretViewer {
			tier = controller.SecretEditor
		}
		if role == "owner" {
			finding(Narrowed, "editor of the Secret: get, update and patch; deleting and sharing a Secret "+
				"are for the project's owners")
		}
		ref = rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: controller.SecretRoleName(t.secret.Name, tier)}
	}
	if subject.Name != cv.SubjectPrefix+g.Principal {
		finding(Changed, "lowercased to %s: Kubernetes compares user and group names exactly", subject.Name)
	}

	var exp *time.Time
	if g.Exp != nil {
		e := unixTime(*g.Exp)
		exp = &e
		if cv.objs.Next.IsZero() || e.Before(cv.objs.Next) {
			cv.objs.Next = e
		}
	}
	if g.Nbf != nil {
		cv.scheduledGrant(t, ref, subject, unixTime(*g.Nbf), exp)
		return
	}
	cv.binding(t, ref, subject, exp)
}

// subject returns the subject of a principal, or why it has none.
func (cv *conversion) subject(kind, principal string) (rbacv1.Subject, string) {
	switch {
	case principal == "":
		return rbacv1.Subject{}, "empty principal"
	case strings.ContainsFunc(principal, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }):
		return rbacv1.Subject{}, "white space or a control character in the principal, which no person's name has"
	}
	name := cv.SubjectPrefix + strings.ToLower(principal)
	if !cv.IsPerson(name) {
		return rbacv1.Subject{}, fmt.Sprintf("%s is not a person's name, which starts with %q and not with system:",
			name, cv.SubjectPrefix)
	}
	return rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: kind, Name: name}, ""
}

func (cv *conversion) binding(t target, ref rbacv1.RoleRef, subject rbacv1.Subject, exp *time.Time) {
	cv.bindingNamed(t, BindingName(ref.Name, subject), ref, subject, exp)
}

// bindingNamed adds the RoleBinding of a grant under a name. A RoleBinding
// of the name already added for another role or subject, which only a
// collision of the hash gives, is a conflict, and the grant is not added.
func (cv *conversion) bindingNamed(t target, name string, ref rbacv1.RoleRef, subject rbacv1.Subject, exp *time.Time) {
	if rb, ok := cv.bindings[name]; ok {
		if rb.RoleRef != ref || len(rb.Subjects) != 1 || rb.Subjects[0] != subject {
			cv.collision(t, "RoleBinding", name, ref, subject)
			return
		}
		// The same role and subject again, such as a principal in two
		// cases, or a Secret owner and editor: keep the later expiry.
		value, ok := rb.Annotations[cv.ExpiresAnnotation()]
		if !ok {
			return
		}
		if prev, err := time.Parse(time.RFC3339, value); err == nil && exp != nil && !exp.After(prev) {
			return
		}
		if exp == nil {
			delete(rb.Annotations, cv.ExpiresAnnotation())
		} else {
			rb.Annotations[cv.ExpiresAnnotation()] = exp.UTC().Format(time.RFC3339)
		}
		return
	}

	rb := &rbacv1.RoleBinding{
		ObjectMeta: cv.objectMeta(t, name),
		RoleRef:    ref,
		Subjects:   []rbacv1.Subject{subject},
	}
	rb.Annotations[cv.GrantedByAnnotation()] = cv.ControllerUser
	if exp != nil {
		rb.Annotations[cv.ExpiresAnnotation()] = exp.UTC().Format(time.RFC3339)
	}
	cv.bindings[name] = rb
}

func (cv *conversion) scheduledGrant(t target, ref rbacv1.RoleRef, subject rbacv1.Subject, nbf time.Time, exp *time.Time) {
	key := subject.Kind + ":" + subject.Name + ":" + strconv.FormatInt(nbf.Unix(), 10)
	if exp != nil {
		key += ":" + strconv.FormatInt(exp.Unix(), 10)
	}
	cv.scheduledGrantNamed(t, NamePrefix+ref.Name+"-"+hash(key), ref, subject, nbf, exp)
}

// scheduledGrantNamed adds the ScheduledGrant of a grant under a name. One
// of the name already added for the same spec is the same grant; one for
// another spec, which only a collision of the hash gives, is a conflict, and
// the grant is not added.
func (cv *conversion) scheduledGrantNamed(t target, name string, ref rbacv1.RoleRef, subject rbacv1.Subject, nbf time.Time, exp *time.Time) {
	spec := secretsv1alpha1.ScheduledGrantSpec{
		Subject:   subject,
		RoleRef:   ref,
		NotBefore: metav1.NewTime(nbf),
	}
	if exp != nil {
		spec.Expires = &metav1.Time{Time: *exp}
	}
	if prev, ok := cv.grants[name]; ok {
		if !sameSpec(&prev.Spec, &spec) {
			cv.collision(t, "ScheduledGrant", name, ref, subject)
		}
		return
	}
	sg := &secretsv1alpha1.ScheduledGrant{ObjectMeta: cv.objectMeta(t, name), Spec: spec}
	sg.Annotations[cv.CreatorAnnotation()] = cv.ControllerUser
	cv.grants[name] = sg
}

// collision reports a grant whose object has the name of another grant's.
func (cv *conversion) collision(t target, kind, name string, ref rbacv1.RoleRef, subject rbacv1.Subject) {
	cv.find(Finding{Object: t.object, Principal: subject.Name, Role: ref.Name, Action: Conflict,
		Reason: fmt.Sprintf("%s %s/%s holds another grant: the hashes of the two names collide, and this grant is not written",
			kind, t.namespace, name)})
}

// objectMeta returns the metadata of an object the conversion writes: the
// managed-by label, the migration source and, for the grant of a Secret, the
// Secret as its owner.
func (cv *conversion) objectMeta(t target, name string) metav1.ObjectMeta {
	m := metav1.ObjectMeta{
		Namespace:   t.namespace,
		Name:        name,
		Labels:      map[string]string{cv.Resolver.ManagedByLabel(): cv.Resolver.ManagedByValue()},
		Annotations: map[string]string{cv.SourceAnnotation(): controller.SourceMigration},
	}
	if t.secret != nil {
		m.OwnerReferences = []metav1.OwnerReference{controller.SecretOwnerReference(t.secret, false)}
	}
	return m
}

func (cv *conversion) find(f Finding) {
	cv.objs.Findings = append(cv.objs.Findings, f)
}

func (cv *conversion) finish() *Objects {
	for _, name := range sortedKeys(cv.bindings) {
		cv.objs.RoleBindings = append(cv.objs.RoleBindings, cv.bindings[name])
	}
	for _, name := range sortedKeys(cv.grants) {
		cv.objs.ScheduledGrants = append(cv.objs.ScheduledGrants, cv.grants[name])
	}
	return cv.objs
}

// NamePrefix starts the name of every RoleBinding and ScheduledGrant
// conversion writes.
const NamePrefix = "migration-"

// BindingName returns the name of the RoleBinding conversion writes of a role
// to a subject: migration-<role>-<hash of the subject>, so the binding of a
// role to a subject has one name, and conversion finds it again.
func BindingName(role string, subject rbacv1.Subject) string {
	return NamePrefix + role + "-" + hash(subject.Kind+":"+subject.Name)
}

// hash returns the first 128 bits of the SHA-256 of s in hex, as the names
// of the per-secret Roles hold.
func hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:16])
}

// roleOf returns the console role of a grant, lowercased, and whether it is
// one: viewer, editor or owner.
func roleOf(role string) (string, bool) {
	r := strings.ToLower(role)
	return r, r == "viewer" || r == "editor" || r == "owner"
}

func clusterRole(name string) rbacv1.RoleRef {
	return rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: name}
}

// The first and last second an RFC 3339 time, as Kubernetes writes one,
// holds: its year has four digits.
var (
	minUnix = time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
	maxUnix = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC).Unix()
)

// representable reports whether a Unix time, if any, is one a Kubernetes
// object can hold.
func representable(sec *int64) bool {
	return sec == nil || (*sec >= minUnix && *sec <= maxUnix)
}

func unixTime(sec int64) time.Time {
	return time.Unix(sec, 0).UTC()
}

// parseGrants returns the grants of an annotation, or nil if it is missing.
func parseGrants(annotations map[string]string, key string) ([]secrets.AnnotationGrant, error) {
	value, ok := annotations[key]
	if !ok {
		return nil, nil
	}
	var grants []secrets.AnnotationGrant
	if err := json.Unmarshal([]byte(value), &grants); err != nil {
		return nil, err
	}
	return grants, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
