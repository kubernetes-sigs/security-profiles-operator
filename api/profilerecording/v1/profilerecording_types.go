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
	"fmt"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilrand "k8s.io/apimachinery/pkg/util/rand"

	"sigs.k8s.io/security-profiles-operator/api/common"
)

// The annotations which the recording webhook sets on the containers of a
// pod selected by a ProfileRecording. The container name follows the prefix,
// the value names the profile to record.
const (
	// SeccompProfileRecordLogsAnnotationKey is the annotation on a Pod that
	// triggers the internal log enricher to trace the syscalls of a Pod and
	// creates a seccomp profile.
	SeccompProfileRecordLogsAnnotationKey = "io.containers.trace-logs/"

	// SeccompProfileRecordBpfAnnotationKey is the annotation on a Pod that
	// triggers the internal bpf module to trace the syscalls of a Pod and
	// creates a seccomp profile.
	SeccompProfileRecordBpfAnnotationKey = "io.containers.trace-bpf/"

	// ApparmorProfileRecordBpfAnnotationKey is the annotation on a Pod that
	// triggers the internal bpf module to trace the apparmor profile of a Pod
	// and creates a apparmor profile.
	ApparmorProfileRecordBpfAnnotationKey = "io.containers.trace-bpf-apparmor/"

	// SelinuxProfileRecordLogsAnnotationKey is the annotation on a Pod that
	// triggers the internal log enricher to trace the AVC denials of a Pod and
	// creates a selinux profile.
	SelinuxProfileRecordLogsAnnotationKey = "io.containers.trace-avcs/"
)

// ProfileRecordingKind is the kind of the profiles a recording records.
type ProfileRecordingKind string

const (
	// ProfileRecordingKindSeccompProfile records SeccompProfiles.
	ProfileRecordingKindSeccompProfile ProfileRecordingKind = "SeccompProfile"
	// ProfileRecordingKindSelinuxProfile records SelinuxProfiles.
	ProfileRecordingKindSelinuxProfile ProfileRecordingKind = "SelinuxProfile"
	// ProfileRecordingKindAppArmorProfile records AppArmorProfiles.
	ProfileRecordingKindAppArmorProfile ProfileRecordingKind = "AppArmorProfile"
)

// ProfileRecorder is the way a recording records the profiles.
type ProfileRecorder string

const (
	// ProfileRecorderLogs records from the audit logs of the nodes.
	ProfileRecorderLogs ProfileRecorder = "Logs"
	// ProfileRecorderBpf records with the BPF recorder of the nodes.
	ProfileRecorderBpf ProfileRecorder = "Bpf"
)

// ProfileMergeStrategy tells how the recorded profiles of the containers get
// merged.
type ProfileMergeStrategy string

const (
	// ProfileMergeNone keeps a profile per recorded container instance.
	ProfileMergeNone ProfileMergeStrategy = "None"
	// ProfileMergeContainers merges the profiles of the instances of a
	// container into one profile per container.
	ProfileMergeContainers ProfileMergeStrategy = "Containers"
)

const (
	// ProfileToRecordingLabel is the name of the ProfileRecording CR that produced this profile.
	ProfileToRecordingLabel = "spo.x-k8s.io/recording-id"
	// ProfileToRecordingNamespaceLabel is the namespace of the ProfileRecording CR that produced this profile.
	// Required to disambiguate cluster-scoped profiles from recordings with the same name in different namespaces.
	ProfileToRecordingNamespaceLabel = "spo.x-k8s.io/recording-namespace"
	// ProfileToContainerLabel is the name of the container that produced this profile.
	ProfileToContainerLabel = "spo.x-k8s.io/container-id"
	// RecordingHasUnmergedProfiles is a finalizer that indicates that the recording has partial policies. Its
	// main use is to hold off the deletion of the recording until all partial profiles are merged.
	RecordingHasUnmergedProfiles = "spo.x-k8s.io/has-unmerged-profiles"
)

const (
	// ConditionTypeProfileConflict is true if a profile which the recording
	// writes exists already, but belongs to another recording or was not
	// recorded at all. The recorded data for that profile gets dropped.
	ConditionTypeProfileConflict common.ConditionType = "ProfileConflict"

	// ReasonRecorderDisabled is the reason of the Ready condition if the
	// recorder of the recording is not enabled in the
	// SecurityProfilesOperatorDaemon.
	ReasonRecorderDisabled common.ConditionReason = "RecorderDisabled"
	// ReasonNamespaceNotEnabled is the reason of the Ready condition if the
	// recording webhook does not select the namespace of the recording.
	ReasonNamespaceNotEnabled common.ConditionReason = "NamespaceNotEnabled"
	// ReasonInvalidPodSelector is the reason of the Ready condition if the
	// podSelector of the recording cannot be parsed, so that the recording
	// webhook skips the recording for every pod.
	ReasonInvalidPodSelector common.ConditionReason = "InvalidPodSelector"
	// ReasonNoContainersSelected is the reason of the Ready condition if the
	// recording lists an empty set of containers, so that it records none.
	ReasonNoContainersSelected common.ConditionReason = "NoContainersSelected"
	// ReasonSelinuxDisabled is the reason of the Ready condition of a
	// SelinuxProfile recording if the SecurityProfilesOperatorDaemon does not
	// enable SELinux, so that the SELinux type which the recording webhook
	// sets on the containers is not installed on the nodes.
	ReasonSelinuxDisabled common.ConditionReason = "SelinuxDisabled"
	// ReasonEnricherProfileNotAllowed is the reason of the Ready condition of
	// a SeccompProfile recording with the Logs recorder if the allow lists of
	// the SecurityProfilesOperatorDaemon reject the log enricher profile,
	// which the recording webhook would set on the containers, so that the
	// webhook does not record the pods.
	ReasonEnricherProfileNotAllowed common.ConditionReason = "EnricherProfileNotAllowed"
	// ReasonEnricherProfileMissing is the reason of the Ready condition of a
	// SeccompProfile recording with the Logs recorder if the log enricher
	// profile, which the recording webhook would set on the containers, does
	// not exist, has no status yet or is being deleted, so that the webhook
	// does not record the pods.
	ReasonEnricherProfileMissing common.ConditionReason = "EnricherProfileMissing"
	// ReasonRecordingDeleting is the reason of the Ready condition if the
	// recording is being deleted, so that the recording webhook does not
	// record new pods anymore. The pods it records already stay recorded.
	ReasonRecordingDeleting common.ConditionReason = "RecordingDeleting"
	// ReasonPodsNotLabeledForRecording is the reason of the Ready condition
	// if the SecurityProfilesOperatorDaemon enables memory optimization and
	// pods which the recording tracks lack the spo.x-k8s.io/enable-recording
	// label with the value true, so that the daemons do not see them and they
	// do not get recorded.
	ReasonPodsNotLabeledForRecording common.ConditionReason = "PodsNotLabeledForRecording"
	// ReasonProfileOwnedByOther is the reason of the ProfileConflict
	// condition if it is true.
	ReasonProfileOwnedByOther common.ConditionReason = "ProfileOwnedByOther"
	// ReasonNoProfileConflict is the reason of the ProfileConflict condition
	// if it is false.
	ReasonNoProfileConflict common.ConditionReason = "NoProfileConflict"
)

// ProfileRecordingSpec defines the desired state of ProfileRecording.
//
// +kubebuilder:validation:XValidation:rule="self.kind != 'SelinuxProfile' || self.recorder == 'Logs'",message="SelinuxProfile recordings only support the Logs recorder"
// +kubebuilder:validation:XValidation:rule="self.kind != 'AppArmorProfile' || self.recorder == 'Bpf'",message="AppArmorProfile recordings only support the Bpf recorder"
//
//nolint:lll // CEL rules cannot be wrapped
type ProfileRecordingSpec struct {
	// kind specifies the type of object to be recorded. SelinuxProfile
	// recordings require the Logs recorder and AppArmorProfile recordings
	// require the Bpf recorder.
	// +required
	// +kubebuilder:validation:Enum=SeccompProfile;SelinuxProfile;AppArmorProfile
	Kind ProfileRecordingKind `json:"kind,omitempty"`

	// recorder specifies which recorder to use.
	// +required
	// +kubebuilder:validation:Enum=Bpf;Logs
	Recorder ProfileRecorder `json:"recorder,omitempty"`

	// mergeStrategy controls whether or how to merge recorded profiles.
	// Can be one of "None" or "Containers". Default is "None".
	// +optional
	// +default="None"
	// +kubebuilder:validation:Enum=None;Containers
	MergeStrategy ProfileMergeStrategy `json:"mergeStrategy,omitempty"`

	// podSelector selects the pods to record. This field follows standard
	// label selector semantics. An empty podSelector matches all pods in this
	// namespace.
	// +required
	//nolint:lll // CEL rules cannot be wrapped
	// +kubebuilder:validation:XValidation:rule="!has(self.matchExpressions) || self.matchExpressions.all(e, has(e.values) && size(e.values) > 0 ? (e.operator == 'In' || e.operator == 'NotIn') : (e.operator == 'Exists' || e.operator == 'DoesNotExist'))",message="matchExpressions operator must be In, NotIn, Exists or DoesNotExist, In and NotIn require values, Exists and DoesNotExist must not have values"
	PodSelector *metav1.LabelSelector `json:"podSelector,omitempty"`

	// containers is a set of containers to record. This allows to select
	// only specific containers to record instead of all containers present
	// in the pod.
	// +optional
	// +listType=set
	// +kubebuilder:validation:items:MaxLength=63
	Containers []string `json:"containers,omitempty"`

	// disableProfileAfterRecording indicates whether the profile should be
	// disabled after recording and thus skipped during reconcile. In case of
	// SELinux profiles, reconcile can take a significant amount of time and
	// for all profiles might not be needed. Defaults to false.
	// +optional
	// +default=false
	//nolint:kubeapilinter // false is the default, so unset and false are equivalent
	DisableProfileAfterRecording bool `json:"disableProfileAfterRecording,omitempty"`
}

// ProfileRecordingStatus contains status of the ProfileRecording.
type ProfileRecordingStatus struct {
	// The Ready condition reports whether the recording can record new pods.
	// Its reason is RecordingDeleting while the recording is being deleted,
	// Unavailable for an unsupported combination of kind and recorder,
	// InvalidPodSelector for a podSelector which cannot be parsed,
	// NoContainersSelected for an empty containers list, RecorderDisabled if
	// the SecurityProfilesOperatorDaemon does not enable the recorder,
	// SelinuxDisabled if it does not enable SELinux for a SelinuxProfile
	// recording, EnricherProfileNotAllowed or EnricherProfileMissing if the
	// log enricher profile of a SeccompProfile recording with the Logs
	// recorder is rejected by the allow lists or not installed,
	// NamespaceNotEnabled if the recording webhook does not select the
	// namespace, by default through the spo.x-k8s.io/enable-recording label,
	// and PodsNotLabeledForRecording if the SecurityProfilesOperatorDaemon
	// enables memory optimization and tracked pods lack that label with the
	// value true.
	// The ProfileConflict condition reports the profiles which the recording
	// would write, but which belong to another recording or were not recorded
	// at all.
	common.ConditionedStatus `json:",inline"`

	// activeWorkloads lists the workloads currently using this recording. It
	// holds at most 1000 workloads.
	// +optional
	// +listType=set
	ActiveWorkloads []string `json:"activeWorkloads,omitempty"`
}

// +kubebuilder:object:root=true

// ProfileRecording is the Schema for the profilerecordings API.
//
// The name is used as a label value on the recorded profiles, so it is
// limited to 63 characters. The recorded profiles of a SelinuxProfile
// recording are named after it, so its name has to be a valid SelinuxProfile
// name, which starts with a letter and contains no dots. Names which break
// these rules never recorded a profile. Existing objects are exempt, so that
// they can still be updated and deleted.
//
// +kubebuilder:validation:XValidation:rule="oldSelf.hasValue() || size(self.metadata.name) <= 63",optionalOldSelf=true,message="name must be no more than 63 characters"
// +kubebuilder:validation:XValidation:rule="(oldSelf.hasValue() && oldSelf.value().spec.kind == 'SelinuxProfile') || self.spec.kind != 'SelinuxProfile' || self.metadata.name.matches('^[a-z][-a-z0-9]*$')",optionalOldSelf=true,message="the name of a SelinuxProfile recording must start with a letter and may only contain lowercase alphanumeric characters and '-'"
// +kubebuilder:storageversion
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=prec,categories=spo
// +kubebuilder:printcolumn:name="Kind",type=string,JSONPath=`.spec.kind`
// +kubebuilder:printcolumn:name="Recorder",type=string,JSONPath=`.spec.recorder`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
//
//nolint:lll // CEL rules cannot be wrapped
type ProfileRecording struct {
	metav1.TypeMeta `json:",inline"`
	// metadata contains the object metadata.
	// +optional
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// spec defines the desired state of the ProfileRecording.
	// +required
	Spec ProfileRecordingSpec `json:"spec,omitzero"`
	// status contains the observed state of the ProfileRecording.
	// +optional
	Status ProfileRecordingStatus `json:"status,omitzero"` //nolint:kubeapilinter // status is a value by convention
}

func (pr *ProfileRecording) CtrAnnotation(ctrName string) (key, value string, err error) {
	key, err = pr.CtrAnnotationKey(ctrName)
	if err != nil {
		return "", "", err
	}

	return key, pr.ctrAnnotationValue(ctrName), nil
}

// CtrAnnotationKey returns the key of the recording annotation of the
// container for the kind and recorder of the recording.
func (pr *ProfileRecording) CtrAnnotationKey(ctrName string) (string, error) {
	switch pr.Spec.Kind {
	case ProfileRecordingKindSeccompProfile:
		return pr.ctrAnnotationKeySeccomp(ctrName)
	case ProfileRecordingKindSelinuxProfile:
		return pr.ctrAnnotationKeySelinux(ctrName)
	case ProfileRecordingKindAppArmorProfile:
		return pr.ctrAnnotationKeyApparmor(ctrName)
	default:
		return "", fmt.Errorf(
			"invalid kind: %s", pr.Spec.Kind,
		)
	}
}

func (pr *ProfileRecording) IsKindSupported() bool {
	switch pr.Spec.Kind {
	case ProfileRecordingKindSelinuxProfile,
		ProfileRecordingKindSeccompProfile,
		ProfileRecordingKindAppArmorProfile:
		return true
	default:
		return false
	}
}

func (pr *ProfileRecording) ValidateRecorderKindCombination() error {
	switch pr.Spec.Kind {
	case ProfileRecordingKindSelinuxProfile:
		if pr.Spec.Recorder != ProfileRecorderLogs {
			return fmt.Errorf(
				"recorder %q is not supported for %s, only %q is supported",
				pr.Spec.Recorder, pr.Spec.Kind, ProfileRecorderLogs,
			)
		}
	case ProfileRecordingKindAppArmorProfile:
		if pr.Spec.Recorder != ProfileRecorderBpf {
			return fmt.Errorf(
				"recorder %q is not supported for %s, only %q is supported",
				pr.Spec.Recorder, pr.Spec.Kind, ProfileRecorderBpf,
			)
		}
	case ProfileRecordingKindSeccompProfile:
		// All recorders are supported.
	default:
		return fmt.Errorf("unsupported kind: %s", pr.Spec.Kind)
	}

	return nil
}

func (pr *ProfileRecording) ctrAnnotationValue(ctrName string) string {
	const nonceSize = 5

	return fmt.Sprintf(
		"%s_%s_%s_%d",
		pr.GetName(),
		ctrName,
		utilrand.String(nonceSize),
		time.Now().Unix(),
	)
}

func (pr *ProfileRecording) ctrAnnotationKeySeccomp(ctrName string) (string, error) {
	switch pr.Spec.Recorder {
	case ProfileRecorderLogs:
		return SeccompProfileRecordLogsAnnotationKey + ctrName, nil
	case ProfileRecorderBpf:
		return SeccompProfileRecordBpfAnnotationKey + ctrName, nil
	default:
		return "", fmt.Errorf(
			"invalid recorder: %s", pr.Spec.Recorder,
		)
	}
}

func (pr *ProfileRecording) ctrAnnotationKeySelinux(ctrName string) (string, error) {
	if pr.Spec.Recorder != ProfileRecorderLogs {
		return "", fmt.Errorf(
			"invalid recorder: %s, only %s is supported", pr.Spec.Recorder, ProfileRecorderLogs,
		)
	}

	return SelinuxProfileRecordLogsAnnotationKey + ctrName, nil
}

func (pr *ProfileRecording) ctrAnnotationKeyApparmor(ctrName string) (string, error) {
	if pr.Spec.Recorder != ProfileRecorderBpf {
		return "", fmt.Errorf(
			"invalid recorder: %s, only %s is supported", pr.Spec.Recorder, ProfileRecorderBpf,
		)
	}

	return ApparmorProfileRecordBpfAnnotationKey + ctrName, nil
}

// +kubebuilder:object:root=true

// ProfileRecordingList contains a list of ProfileRecording.
type ProfileRecordingList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	// Items is the list of ProfileRecording objects.
	Items []ProfileRecording `json:"items"`
}

func init() { //nolint:gochecknoinits // required to init the scheme
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(GroupVersion, &ProfileRecording{}, &ProfileRecordingList{})

		return nil
	})
}
