package v1alpha1

import (
	authenticationv1 "k8s.io/api/authentication/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// ScheduledGrantSpec describes a RoleBinding to write in the ScheduledGrant's
// namespace at a time in the future, and when to delete it again.
//
// +kubebuilder:validation:XValidation:rule="self.roleRef.apiGroup == 'rbac.authorization.k8s.io'",message="roleRef.apiGroup must be rbac.authorization.k8s.io"
// +kubebuilder:validation:XValidation:rule="self.roleRef.kind in ['Role', 'ClusterRole']",message="roleRef.kind must be Role or ClusterRole"
// +kubebuilder:validation:XValidation:rule="self.subject.kind in ['User', 'Group', 'ServiceAccount']",message="subject.kind must be User, Group or ServiceAccount"
// +kubebuilder:validation:XValidation:rule="self.subject.kind != 'ServiceAccount' || (has(self.subject.__namespace__) && size(self.subject.__namespace__) > 0)",message="subject.namespace is required for a ServiceAccount"
// +kubebuilder:validation:XValidation:rule="!has(self.expires) || self.expires > self.notBefore",message="expires must be after notBefore"
type ScheduledGrantSpec struct {
	// Subject is the user, group or ServiceAccount the RoleBinding grants the
	// role to. People are named as the authenticator maps them, for example
	// User oidc:alice@example.com or Group oidc:platform-team.
	Subject rbacv1.Subject `json:"subject"`

	// RoleRef is the role the RoleBinding grants: one of the holos
	// ClusterRoles, such as holos-project-viewer, or a per-secret Role,
	// holos-secret-<hash>-viewer or holos-secret-<hash>-editor, in this
	// namespace. An admission policy refuses any other role, and refuses the
	// ScheduledGrant unless its creator holds every permission of the role
	// now. The controller checks again at notBefore, with a
	// SubjectAccessReview for each permission, that the creator still holds
	// them.
	RoleRef rbacv1.RoleRef `json:"roleRef"`

	// NotBefore is when the controller writes the RoleBinding. A time in the
	// past means as soon as the controller sees the ScheduledGrant.
	NotBefore metav1.Time `json:"notBefore"`

	// Expires is when the controller deletes the RoleBinding. The RoleBinding
	// carries it in its expires annotation, so the grant ends at this time
	// even if the ScheduledGrant is deleted first. It must be after
	// notBefore. Omit it for a grant with no end.
	//
	// +optional
	Expires *metav1.Time `json:"expires,omitempty"`
}

// RoleBindingReference names the RoleBinding a ScheduledGrant materialized.
type RoleBindingReference struct {
	// Name of the RoleBinding in the ScheduledGrant's namespace.
	Name string `json:"name"`

	// UID of the RoleBinding, so a RoleBinding deleted and written again
	// under the same name is not taken for the one the controller wrote.
	//
	// +optional
	UID types.UID `json:"uid,omitempty"`
}

// ScheduledGrantStatus is the state of a ScheduledGrant as the controller
// last observed it.
type ScheduledGrantStatus struct {
	// Requester is the user who created the ScheduledGrant, and their groups,
	// from the creator and creator-groups annotations the admission policy
	// checked against the request. Before it writes the RoleBinding the
	// controller checks, with a SubjectAccessReview of this user and groups
	// for each permission spec.roleRef grants, that the requester still holds
	// every one, and it records the user in the RoleBinding's granted-by
	// annotation.
	//
	// +optional
	Requester *authenticationv1.UserInfo `json:"requester,omitempty"`

	// RoleBinding is the RoleBinding the controller wrote at notBefore. It is
	// empty before notBefore, after the controller deleted the RoleBinding at
	// expires, and once the RoleBinding was found deleted before expires.
	//
	// +optional
	RoleBinding *RoleBindingReference `json:"roleBinding,omitempty"`

	// Conditions are the latest observations of the ScheduledGrant's state.
	// The Granted condition is True while the RoleBinding is in force. It is
	// False with reason Pending before notBefore, and with a final reason
	// once the grant is over: Expired at expires, Revoked once the
	// RoleBinding was deleted before expires, Denied if at notBefore the
	// requester no longer held the role, and InvalidRequester, Invalid or
	// Conflict if the controller could not write it.
	//
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// ObservedGeneration is the generation of the ScheduledGrant the
	// controller last acted on.
	//
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
}

// ScheduledGrant is a grant of a role that starts in the future. At notBefore
// the secrets manager controller writes a RoleBinding of roleRef to subject in
// the ScheduledGrant's namespace, and at expires it deletes the RoleBinding.
// Grants in force are always RoleBindings; a ScheduledGrant is only a grant
// waiting for its time. Its spec cannot be changed once it is created: delete
// it and create another.
//
// The status is the record that the controller writes the RoleBinding at most
// once. Deleting the RoleBinding revokes the grant: the controller reports it
// Revoked and never writes it again. Deleting the ScheduledGrant before
// notBefore cancels it.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Role",type=string,JSONPath=`.spec.roleRef.name`
// +kubebuilder:printcolumn:name="Subject",type=string,JSONPath=`.spec.subject.name`
// +kubebuilder:printcolumn:name="Not Before",type=date,JSONPath=`.spec.notBefore`
// +kubebuilder:printcolumn:name="Expires",type=date,JSONPath=`.spec.expires`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type ScheduledGrant struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// Spec is the grant to make, and when.
	//
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="spec is immutable"
	Spec ScheduledGrantSpec `json:"spec"`

	// Status is the state of the grant as the controller last observed it.
	//
	// +optional
	Status ScheduledGrantStatus `json:"status,omitempty"`
}

// ScheduledGrantList is a list of ScheduledGrants.
//
// +kubebuilder:object:root=true
type ScheduledGrantList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`

	// Items are the ScheduledGrants.
	Items []ScheduledGrant `json:"items"`
}
