package migrate

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	secretsv1alpha1 "github.com/holos-run/secrets-manager/api/secrets/v1alpha1"
	"github.com/holos-run/secrets-manager/console/bindings"
	"github.com/holos-run/secrets-manager/console/resolver"
	"github.com/holos-run/secrets-manager/controller"
)

// namespaceState is what the migrate command reads of an organization or
// project Namespace: its holos Secrets as metadata only, its RoleBindings and
// its ScheduledGrants.
type namespaceState struct {
	namespace *corev1.Namespace
	secrets   []metav1.PartialObjectMetadata
	bindings  []rbacv1.RoleBinding
	grants    []secretsv1alpha1.ScheduledGrant
}

// readNamespaces reads every organization and project Namespace of the
// install, sorted by name, and what is in it. It reads Secrets as
// PartialObjectMetadata, through the metadata API, and never their data.
func readNamespaces(ctx context.Context, r client.Reader, in *Install) ([]namespaceState, error) {
	var namespaces corev1.NamespaceList
	if err := r.List(ctx, &namespaces, client.MatchingLabels{in.Resolver.ManagedByLabel(): in.Resolver.ManagedByValue()}); err != nil {
		return nil, fmt.Errorf("listing Namespaces: %w", err)
	}
	slices.SortFunc(namespaces.Items, func(a, b corev1.Namespace) int { return strings.Compare(a.Name, b.Name) })

	var out []namespaceState
	for i := range namespaces.Items {
		ns := &namespaces.Items[i]
		if in.ResourceType(ns) == "" || !ns.DeletionTimestamp.IsZero() {
			continue
		}
		s := namespaceState{namespace: ns}
		secrets := controller.SecretMetadataList()
		if err := r.List(ctx, secrets, client.InNamespace(ns.Name),
			client.MatchingLabels{in.Resolver.ManagedByLabel(): in.Resolver.ManagedByValue()}); err != nil {
			return nil, fmt.Errorf("listing the Secrets of %s, as metadata: %w", ns.Name, err)
		}
		s.secrets = secrets.Items
		var bindings rbacv1.RoleBindingList
		if err := r.List(ctx, &bindings, client.InNamespace(ns.Name)); err != nil {
			return nil, fmt.Errorf("listing the RoleBindings of %s: %w", ns.Name, err)
		}
		s.bindings = bindings.Items
		var grants secretsv1alpha1.ScheduledGrantList
		if err := r.List(ctx, &grants, client.InNamespace(ns.Name)); err != nil {
			return nil, fmt.Errorf("listing the ScheduledGrants of %s: %w", ns.Name, err)
		}
		s.grants = grants.Items
		out = append(out, s)
	}
	return out, nil
}

// RoleChange is a change of a per-secret Role.
type RoleChange struct {
	Change Change
	Role   *rbacv1.Role
}

// DryRun writes to w, as a stream of YAML documents, what entering the shadow
// mode writes in every organization and project Namespace of the install:
// for each Namespace, the per-secret Roles the controller keeps and the
// RoleBindings and ScheduledGrants conversion writes, each marked create,
// update, unchanged or delete against the live cluster. It ends with every
// grant conversion skipped, narrowed or changed in meaning, and every
// conflict, with the reason, as comments. It writes nothing to the cluster,
// and reads Secrets as metadata only.
func DryRun(ctx context.Context, r client.Reader, in *Install, now time.Time, w io.Writer) error {
	states, err := readNamespaces(ctx, r, in)
	if err != nil {
		return err
	}
	c := &Converter{Config: in.Config}
	p := &printer{w: w}
	p.comment("secrets-manager migrate --dry-run at %s", now.UTC().Format(time.RFC3339))
	p.comment("The authorization mode is %s.", in.Mode)
	p.comment("In the shadow mode the controller writes these objects, and they are in force at once")
	p.comment("for anyone who calls the Kubernetes API: the shadow mode is not a dry run.")
	p.comment("The controller sets the creator-groups annotation of a ScheduledGrant it creates to its own groups.")

	counts := map[string]int{}
	var findings []Finding
	for _, s := range states {
		plan := c.Plan(c.Convert(s.namespace, s.secrets, now), s.bindings, s.grants)
		roles, err := planRoles(ctx, r, c, s)
		if err != nil {
			return err
		}
		findings = append(findings, plan.Findings...)
		if len(roles) == 0 && len(plan.RoleBindings) == 0 && len(plan.ScheduledGrants) == 0 {
			continue
		}
		p.document()
		p.comment("Namespace %s", s.namespace.Name)
		for _, rc := range roles {
			counts[string(rc.Change)+" Role"]++
			p.object(rc.Change, "Role", rc.Role, rbacv1.SchemeGroupVersion.WithKind("Role"))
		}
		for _, bc := range plan.RoleBindings {
			counts[string(bc.Change)+" RoleBinding"]++
			p.object(bc.Change, "RoleBinding", bc.RoleBinding, rbacv1.SchemeGroupVersion.WithKind("RoleBinding"))
		}
		for _, gc := range plan.ScheduledGrants {
			counts[string(gc.Change)+" ScheduledGrant"]++
			p.object(gc.Change, "ScheduledGrant", gc.ScheduledGrant, secretsv1alpha1.SchemeGroupVersion.WithKind("ScheduledGrant"))
		}
	}

	p.document()
	p.comment("Summary")
	for _, k := range sortedKeys(counts) {
		p.comment("  %s: %d", k, counts[k])
	}
	p.findings("Grants skipped, narrowed or changed in meaning, and conflicts", findings)
	return p.err
}

// planRoles returns the changes of the per-secret Roles the
// SecretRoleReconciler keeps for the holos Secrets of a project.
func planRoles(ctx context.Context, r client.Reader, c *Converter, s namespaceState) ([]RoleChange, error) {
	if c.ResourceType(s.namespace) != resolver.ResourceTypeProject || len(s.secrets) == 0 {
		return nil, nil
	}
	var roles rbacv1.RoleList
	if err := r.List(ctx, &roles, client.InNamespace(s.namespace.Name)); err != nil {
		return nil, fmt.Errorf("listing the Roles of %s: %w", s.namespace.Name, err)
	}
	live := map[string]*rbacv1.Role{}
	for i := range roles.Items {
		live[roles.Items[i].Name] = &roles.Items[i]
	}
	var out []RoleChange
	for i := range s.secrets {
		secret := &s.secrets[i]
		for _, tier := range []string{bindings.SecretViewer, bindings.SecretEditor} {
			want := c.SecretRole(secret, tier)
			role, ok := live[want.Name]
			switch {
			case !ok:
				out = append(out, RoleChange{Create, want})
			case equality.Semantic.DeepEqual(role.Rules, want.Rules) && equality.Semantic.DeepEqual(role.OwnerReferences, want.OwnerReferences) &&
				role.Labels[c.Resolver.ManagedByLabel()] == c.Resolver.ManagedByValue() &&
				role.Annotations[c.SecretAnnotation()] == secret.Name:
				out = append(out, RoleChange{Unchanged, want})
			default:
				out = append(out, RoleChange{Update, want})
			}
		}
	}
	return out, nil
}

// printer writes YAML documents and comments, and keeps the first error.
type printer struct {
	w   io.Writer
	err error
}

func (p *printer) printf(format string, args ...any) {
	if p.err == nil {
		_, p.err = fmt.Fprintf(p.w, format, args...)
	}
}

// comment writes a line of comment. Line breaks in it, such as in a
// principal, are written escaped, so it stays one comment.
func (p *printer) comment(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	line = strings.NewReplacer("\n", `\n`, "\r", `\r`).Replace(line)
	p.printf("# %s\n", line)
}

func (p *printer) document() {
	p.printf("---\n")
}

// object writes an object as a YAML document, after a comment with its
// change, kind and name.
func (p *printer) object(change Change, kind string, obj client.Object, gvk schema.GroupVersionKind) {
	obj = obj.DeepCopyObject().(client.Object)
	obj.GetObjectKind().SetGroupVersionKind(gvk)
	obj.SetManagedFields(nil)
	if sg, ok := obj.(*secretsv1alpha1.ScheduledGrant); ok && change != Delete {
		sg.Status = secretsv1alpha1.ScheduledGrantStatus{}
	}
	b, err := yaml.Marshal(obj.(runtime.Object))
	if err != nil {
		p.err = err
		return
	}
	p.document()
	p.comment("%s %s %s/%s", change, kind, obj.GetNamespace(), obj.GetName())
	p.printf("%s", b)
}

// findings writes findings as comments, under a title.
func (p *printer) findings(title string, findings []Finding) {
	p.comment("%s: %d", title, len(findings))
	for _, f := range findings {
		p.comment("  %s", f.String())
	}
}
