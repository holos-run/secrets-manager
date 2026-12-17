package controller

import (
	"context"
	"slices"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/holos-run/secrets-manager/console/bindings"
	"github.com/holos-run/secrets-manager/console/resolver"
)

const (
	// DefaultControllerUser is the user name of the controller's
	// ServiceAccount, config/deploy/controller.
	DefaultControllerUser = "system:serviceaccount:secrets-manager:secrets-manager-controller"

	// DefaultConsoleUser is the user name of the console's ServiceAccount,
	// config/deploy/console/base.
	DefaultConsoleUser = "system:serviceaccount:secrets-manager:secrets-manager-console"

	// DefaultSubjectPrefix starts the name of every person the authenticator
	// maps, as the subjectPrefix of the policy param does.
	DefaultSubjectPrefix = bindings.DefaultSubjectPrefix

	// Name is the name the controller writes Events and holds its Lease as.
	Name = "secrets-manager-controller"
)

// DefaultParam is the secrets-manager-policy ConfigMap, the param of the
// admission policies, config/policy/params.yaml.
var DefaultParam = types.NamespacedName{Namespace: "secrets-manager", Name: "secrets-manager-policy"}

// Mode is the authorization mode of an install, the authorization-mode
// annotation of the policy param.
type Mode string

const (
	// ModeAnnotations is the console's own annotation RBAC. The controller
	// grants no person in it, deletes only RoleBindings past their expiry,
	// and binds the console in each project (ConsoleSecretsReconciler).
	ModeAnnotations Mode = "annotations"
	// ModeShadow keeps the annotations in force while the controller builds
	// the Kubernetes RBAC beside them.
	ModeShadow Mode = "shadow"
	// ModeKubernetes is Kubernetes RBAC in force.
	ModeKubernetes Mode = "kubernetes"
)

// Config is what every reconciler of the controller shares: the names of the
// install, which must match the console's flags and the policy param.
type Config struct {
	// Resolver names organization and project Namespaces and the metadata
	// domain of every label and annotation key.
	Resolver *resolver.Resolver
	// SubjectPrefix starts the names of the Users and Groups of people.
	SubjectPrefix string
	// ControllerUser is the controller's own user name. It is the granted-by
	// of a binding no person asked for.
	ControllerUser string
	// ConsoleUser is the user name of the console's ServiceAccount, the
	// consoleServiceAccount of the policy param. ConsoleSecretsReconciler
	// binds it the console's rights on Secrets in each project.
	ConsoleUser string
	// Param is the policy param, which carries the authorization mode.
	Param types.NamespacedName
}

func (c *Config) key(name string) string {
	return c.Resolver.MetadataDomainValue() + "/" + name
}

// CreatorAnnotation names the user who created a Namespace, a Secret or a
// ScheduledGrant. The admission policies check it equals the request's user.
func (c *Config) CreatorAnnotation() string { return c.Resolver.CreatorAnnotation() }

// CreatorGroupsAnnotation holds the groups of the creator of a Namespace or
// ScheduledGrant, as a compact JSON list.
func (c *Config) CreatorGroupsAnnotation() string { return c.Resolver.CreatorGroupsAnnotation() }

// GrantedByAnnotation names, on a RoleBinding the controller writes, the
// person who asked for the grant, or the controller itself.
func (c *Config) GrantedByAnnotation() string { return c.Resolver.GrantedByAnnotation() }

// SourceAnnotation says, on a RoleBinding the controller writes, why it
// wrote it: the UID of a ScheduledGrant, or one of the Source values.
func (c *Config) SourceAnnotation() string { return c.Resolver.SourceAnnotation() }

// ExpiresAnnotation holds, on a RoleBinding, the RFC 3339 time the
// controller deletes it at.
func (c *Config) ExpiresAnnotation() string { return c.Resolver.ExpiresAnnotation() }

// SecretAnnotation names, on a per-secret Role, the Secret the Role grants
// access to. A label value holds only 63 characters, a Secret name 253.
func (c *Config) SecretAnnotation() string { return c.key("secret") }

// OwnerBoundAnnotation marks an organization or project Namespace whose
// creator the controller has bound owner, so it binds them only once.
func (c *Config) OwnerBoundAnnotation() string { return c.key("owner-bound") }

// DefaultSharingAnnotation marks, on the viewer Role of a Secret, the UID of
// the Secret the project's default sharing was applied to.
func (c *Config) DefaultSharingAnnotation() string { return c.key("default-sharing") }

// DefaultSharingSinceAnnotation marks, on a project Namespace, the RFC 3339
// time the controller first reconciled the project in the shadow or
// kubernetes mode. The project's default sharing applies only to Secrets
// created after it.
func (c *Config) DefaultSharingSinceAnnotation() string {
	return c.Resolver.DefaultSharingSinceAnnotation()
}

// ModeAnnotation is the authorization mode marker on the policy param.
func (c *Config) ModeAnnotation() string { return c.key("authorization-mode") }

// The source annotation values of bindings no person's ScheduledGrant asked
// for. SourceMigration is also the source of a ScheduledGrant the controller
// creates when it converts an annotation grant, and of its RoleBinding.
const (
	SourceCreator        = "creator"
	SourceDefaultSharing = "default-sharing"
	SourceMigration      = "migration"
)

// Mode returns the authorization mode of the policy param. A missing param,
// or a mode it does not know, is the annotations mode: the controller acts
// only when an install says it should.
func (c *Config) Mode(ctx context.Context, r client.Reader) (Mode, error) {
	var cm corev1.ConfigMap
	if err := r.Get(ctx, c.Param, &cm); err != nil {
		if apierrors.IsNotFound(err) {
			return ModeAnnotations, nil
		}
		return "", err
	}
	switch m := Mode(cm.Annotations[c.ModeAnnotation()]); m {
	case ModeShadow, ModeKubernetes:
		return m, nil
	default:
		return ModeAnnotations, nil
	}
}

// IsMigrationGrant reports whether a ScheduledGrant is one the controller
// created when it converted an annotation grant: its creator is the
// controller, which the admission policy lets no one else be, and its source
// annotation is migration.
func (c *Config) IsMigrationGrant(sg client.Object) bool {
	a := sg.GetAnnotations()
	return a[c.CreatorAnnotation()] == c.ControllerUser && a[c.SourceAnnotation()] == SourceMigration
}

// ResourceType returns organization or project for an organization or
// project Namespace, and "" for any other.
func (c *Config) ResourceType(ns *corev1.Namespace) string {
	if ns.Labels[c.Resolver.ManagedByLabel()] != c.Resolver.ManagedByValue() {
		return ""
	}
	switch t := ns.Labels[c.Resolver.ResourceTypeLabel()]; t {
	case resolver.ResourceTypeOrganization, resolver.ResourceTypeProject:
		return t
	default:
		return ""
	}
}

// namespaceType returns the resource type of a Namespace by name, from the
// cache, or "" if it is not an organization or project.
func (c *Config) namespaceType(ctx context.Context, r client.Reader, name string) (string, error) {
	var ns corev1.Namespace
	if err := r.Get(ctx, client.ObjectKey{Name: name}, &ns); err != nil {
		return "", client.IgnoreNotFound(err)
	}
	return c.ResourceType(&ns), nil
}

// IsPerson reports whether a user or group name is one of the people, or
// groups of people, of the authenticator, which the admission policies let
// people name.
func (c *Config) IsPerson(user string) bool {
	return bindings.IsPerson(c.SubjectPrefix, user)
}

// holosClusterRoles are the ClusterRoles the controller binds, as the
// controller fence and its RBAC name them.
var holosClusterRoles = []string{
	"holos-project-viewer", "holos-project-editor", "holos-project-owner",
	"holos-org-viewer", "holos-org-editor", "holos-org-owner",
}

// HolosClusterRoles returns the names of the ClusterRoles the controller
// binds and expires bindings of.
func HolosClusterRoles() []string { return slices.Clone(holosClusterRoles) }

// isHolosRole reports whether a roleRef names a holos ClusterRole or a
// per-secret Role, the roles the controller fence lets it bind.
func isHolosRole(ref rbacv1.RoleRef) bool {
	if ref.APIGroup != rbacv1.GroupName {
		return false
	}
	switch ref.Kind {
	case "ClusterRole":
		return slices.Contains(holosClusterRoles, ref.Name)
	case "Role":
		return bindings.SecretRoleNamePattern.MatchString(ref.Name)
	}
	return false
}
