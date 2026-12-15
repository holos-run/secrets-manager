// Package v1alpha1 contains the API types of the secrets.holos.run API group,
// version v1alpha1.
//
// The group holds what the secrets manager needs beyond Kubernetes RBAC. A
// ScheduledGrant is a grant that starts in the future: the secrets manager
// controller writes its RoleBinding at notBefore and deletes it at expires.
// Grants in force are always RoleBindings; a ScheduledGrant only waits for its
// time.
//
// The group also names virtual resources that exist only for authorization
// checks and are never served: projects.secrets.holos.run,
// organizations.secrets.holos.run, unmanagednamespaces.secrets.holos.run and
// policyparams.secrets.holos.run.
// The holos ClusterRoles grant verbs on them, and the admission policies and
// the console ask the authorizer about them.
//
// +kubebuilder:object:generate=true
// +groupName=secrets.holos.run
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// GroupName is the API group of this package.
const GroupName = "secrets.holos.run"

var (
	// SchemeGroupVersion is the group and version of this package.
	SchemeGroupVersion = schema.GroupVersion{Group: GroupName, Version: "v1alpha1"}

	// SchemeBuilder registers the types of this package with a scheme.
	SchemeBuilder = runtime.NewSchemeBuilder(addKnownTypes)

	// AddToScheme adds the types of this package to a scheme.
	AddToScheme = SchemeBuilder.AddToScheme
)

// Resource takes an unqualified resource and returns it qualified with the
// group of this package.
func Resource(resource string) schema.GroupResource {
	return SchemeGroupVersion.WithResource(resource).GroupResource()
}

func addKnownTypes(scheme *runtime.Scheme) error {
	scheme.AddKnownTypes(SchemeGroupVersion,
		&ScheduledGrant{},
		&ScheduledGrantList{},
	)
	metav1.AddToGroupVersion(scheme, SchemeGroupVersion)
	return nil
}
