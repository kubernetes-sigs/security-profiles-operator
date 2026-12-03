/*
Copyright The Kubernetes Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package v1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	"sigs.k8s.io/security-profiles-operator/api/common"
)

// ProfileBindingKind is the kind of the profile a binding applies.
type ProfileBindingKind string

const (
	// ProfileBindingKindSeccompProfile binds a SeccompProfile.
	ProfileBindingKindSeccompProfile ProfileBindingKind = "SeccompProfile"
	// ProfileBindingKindSelinuxProfile binds a SelinuxProfile.
	ProfileBindingKindSelinuxProfile ProfileBindingKind = "SelinuxProfile"
	// ProfileBindingKindAppArmorProfile binds an AppArmorProfile.
	ProfileBindingKindAppArmorProfile ProfileBindingKind = "AppArmorProfile"
	// SelectAllContainersImage is the image of a binding which applies to the
	// containers of every image.
	SelectAllContainersImage string = "*"
)

// AppliedBindingsAnnotation is set by the binding webhook on the pods it
// applied bindings to. Its value is the comma separated list of the names of
// the applied bindings in the namespace of the pod.
const AppliedBindingsAnnotation = "spo.x-k8s.io/profile-bindings"

// Reasons of a Ready condition which is not true, besides the reason
// Unavailable of a missing profile.
const (
	// ReasonProfileNotInstalled tells that the profile exists, but is not
	// installed on the nodes, so its state is reported in the message.
	ReasonProfileNotInstalled common.ConditionReason = "ProfileNotInstalled"
	// ReasonProfileKindDisabled tells that the profile kind is disabled in
	// the SPOD configuration, so that no node installs the profile and the
	// binding is not applied.
	ReasonProfileKindDisabled common.ConditionReason = "ProfileKindDisabled"
	// ReasonInvalidPodSelector tells that the podSelector of the binding
	// cannot be parsed, so that the binding webhook skips the binding for
	// every pod.
	ReasonInvalidPodSelector common.ConditionReason = "InvalidPodSelector"
	// ReasonProfileDeleting tells that the profile is being deleted and no
	// pod uses it anymore, so that the binding webhook rejects the pods the
	// binding gets applied to.
	ReasonProfileDeleting common.ConditionReason = "ProfileDeleting"
	// ReasonBindingNotEnabled tells that the binding webhook does not select
	// the namespace of the binding, so that the binding is not applied.
	ReasonBindingNotEnabled common.ConditionReason = "BindingNotEnabled"
	// ReasonBindingDeleting tells that the binding is being deleted, so that
	// the binding webhook does not apply it to new pods anymore. The pods it
	// got applied to keep their profiles.
	ReasonBindingDeleting common.ConditionReason = "BindingDeleting"
)

// ProfileBindingSpec defines the desired state of ProfileBinding.
type ProfileBindingSpec struct {
	// profileRef references the cluster-scoped SeccompProfile, SelinuxProfile
	// or AppArmorProfile to bind.
	// +required
	ProfileRef ProfileRef `json:"profileRef,omitzero"`
	// image specifies the container image name within pod containers to match to the profile.
	// Use the "*" string to bind the profile to all pods.
	// +required
	// +kubebuilder:validation:MinLength=1
	Image string `json:"image,omitempty"`
	// podSelector selects which pods this binding applies to. This field follows
	// standard label selector semantics. An empty or omitted podSelector matches
	// all pods in the namespace.
	// +optional
	//nolint:lll // CEL rules cannot be wrapped
	// +kubebuilder:validation:XValidation:rule="!has(self.matchExpressions) || self.matchExpressions.all(e, has(e.values) && size(e.values) > 0 ? (e.operator == 'In' || e.operator == 'NotIn') : (e.operator == 'Exists' || e.operator == 'DoesNotExist'))",message="matchExpressions operator must be In, NotIn, Exists or DoesNotExist, In and NotIn require values, Exists and DoesNotExist must not have values"
	PodSelector *metav1.LabelSelector `json:"podSelector,omitempty"`
}

// ProfileRef contains information that points to the profile being used.
type ProfileRef struct {
	// kind specifies the type of object to be bound.
	// +required
	// +kubebuilder:validation:Enum=SeccompProfile;SelinuxProfile;AppArmorProfile
	Kind ProfileBindingKind `json:"kind,omitempty"`
	// name is the name of the cluster-scoped profile to bind the selected pods to.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name,omitempty"`
}

// ProfileBindingStatus contains status of the Profilebinding.
type ProfileBindingStatus struct {
	// The Ready condition reports whether the binding gets applied to new
	// pods. Its reason is BindingDeleting while the binding is being deleted,
	// InvalidPodSelector for a podSelector which cannot be parsed,
	// BindingNotEnabled if the binding webhook does not select the namespace,
	// Unavailable if the referenced profile does not exist,
	// ProfileKindDisabled if the SecurityProfilesOperatorDaemon disables its
	// kind, ProfileNotInstalled if it is not installed and ProfileDeleting if
	// it is being deleted and no pod uses it anymore.
	common.ConditionedStatus `json:",inline"`

	// activeWorkloads lists the workloads currently using this binding. It
	// holds at most 1000 workloads.
	// +optional
	// +listType=set
	ActiveWorkloads []string `json:"activeWorkloads,omitempty"`
}

// +kubebuilder:object:root=true

// ProfileBinding is the Schema for the profilebindings API.
// +kubebuilder:storageversion
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=pb,categories=spo
// +kubebuilder:printcolumn:name="Kind",type=string,JSONPath=`.spec.profileRef.kind`
// +kubebuilder:printcolumn:name="Profile",type=string,JSONPath=`.spec.profileRef.name`
// +kubebuilder:printcolumn:name="Image",type=string,JSONPath=`.spec.image`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type ProfileBinding struct {
	metav1.TypeMeta `json:",inline"`
	// metadata contains the object metadata.
	// +optional
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// spec defines the desired state of the ProfileBinding.
	// +required
	Spec ProfileBindingSpec `json:"spec,omitzero"`
	// status contains the observed state of the ProfileBinding.
	// +optional
	Status ProfileBindingStatus `json:"status,omitzero"` //nolint:kubeapilinter // status is a value by convention
}

// +kubebuilder:object:root=true

// ProfileBindingList contains a list of ProfileBinding.
type ProfileBindingList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	// Items is the list of ProfileBinding objects.
	Items []ProfileBinding `json:"items"`
}

func init() { //nolint:gochecknoinits // required to register the scheme
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(GroupVersion, &ProfileBinding{}, &ProfileBindingList{})

		return nil
	})
}
