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
	admissionregv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"

	"sigs.k8s.io/security-profiles-operator/api/common"
	seccompapi "sigs.k8s.io/security-profiles-operator/api/seccomp"
)

// SelinuxOptions defines options specific to the SELinux
// functionality of the SecurityProfilesOperator.
type SelinuxOptions struct {
	// allowedSystemProfiles lists the profiles coming from the system itself
	// that are allowed to be inherited by workloads. Use this with care,
	// as this might provide a lot of permissions depending on the policy.
	// Each entry may only contain alphanumeric characters, '.', '-' and '_',
	// like the names of the inherited system profiles it gets compared to.
	// +optional
	// +default=["container"]
	// +listType=set
	// +kubebuilder:validation:items:Pattern=`^[-a-zA-Z0-9._]+$`
	AllowedSystemProfiles []string `json:"allowedSystemProfiles,omitempty"`

	// deniedTypes if specified, a list of SELinux types which are
	// denied in SELinux profiles.
	// Each entry gets compared to the types of SELinux profiles, so it may
	// only contain alphanumeric characters, '.', '-' and '_', or be '@self'.
	// The comparison is by name only, so an allow rule on a type attribute
	// grants access to the denied types it contains, unless the attribute is
	// denied as well, for example device_node next to memory_device_t.
	// +optional
	// +listType=set
	// +kubebuilder:validation:items:Pattern=`^([-a-zA-Z0-9._]+|@self)$`
	DeniedTypes []string `json:"deniedTypes,omitempty"`

	// deniedClasses if specified, a list of SELinux object classes which are
	// denied in SELinux profiles.
	// Each entry gets compared to the object classes of SELinux profiles, so
	// it may only contain alphanumeric characters, '.', '-' and '_'.
	// +optional
	// +listType=set
	// +kubebuilder:validation:items:Pattern=`^[-a-zA-Z0-9._]+$`
	DeniedClasses []string `json:"deniedClasses,omitempty"`

	// deniedPermissions if specified, a list of SELinux permissions which are
	// denied in SELinux profiles.
	// Each entry gets compared to the permissions of SELinux profiles, so it
	// may only contain alphanumeric characters, '.', '-' and '_'.
	// +optional
	// +listType=set
	// +kubebuilder:validation:items:Pattern=`^[-a-zA-Z0-9._]+$`
	DeniedPermissions []string `json:"deniedPermissions,omitempty"`

	// allowedTypes if specified, a list of SELinux types which are removed
	// from the built-in denylist. Use this with care, as it relaxes a safe
	// default for every translated policy.
	// Each entry gets compared to the types of SELinux profiles, so it may
	// only contain alphanumeric characters, '.', '-' and '_', or be '@self'.
	// +optional
	// +listType=set
	// +kubebuilder:validation:items:Pattern=`^([-a-zA-Z0-9._]+|@self)$`
	AllowedTypes []string `json:"allowedTypes,omitempty"`

	// allowedClasses if specified, a list of SELinux object classes which are
	// removed from the built-in denylist. Use this with care, as it relaxes a
	// safe default for every translated policy.
	// Each entry gets compared to the object classes of SELinux profiles, so
	// it may only contain alphanumeric characters, '.', '-' and '_'.
	// +optional
	// +listType=set
	// +kubebuilder:validation:items:Pattern=`^[-a-zA-Z0-9._]+$`
	AllowedClasses []string `json:"allowedClasses,omitempty"`

	// allowedPermissions if specified, a list of SELinux permissions which are
	// removed from the built-in denylist. Use this with care, as it relaxes a
	// safe default for every translated policy.
	// Each entry gets compared to the permissions of SELinux profiles, so it
	// may only contain alphanumeric characters, '.', '-' and '_'.
	// +optional
	// +listType=set
	// +kubebuilder:validation:items:Pattern=`^[-a-zA-Z0-9._]+$`
	AllowedPermissions []string `json:"allowedPermissions,omitempty"`

	// allowPermissiveProfiles allows SelinuxProfiles in the Permissive mode,
	// and SelinuxProfiles which inherit such a profile. It defaults to true.
	// A permissive domain gets every access it asks for and only logs the
	// denials, so it bypasses the denied types, classes and permissions. Set
	// it to false to reject these profiles: they fail validation and report
	// an error, so they are neither installed nor updated. A policy which a
	// node loaded already stays loaded until the profile is deleted.
	// RawSelinuxProfiles are not affected.
	// +optional
	// +default=true
	AllowPermissiveProfiles *bool `json:"allowPermissiveProfiles,omitempty"`
}

// JsonEnricherOptions defines options specific to the JSON enricher.
type JsonEnricherOptions struct {
	// auditLogIntervalSeconds specifies the interval, in seconds, at which
	// the accumulated audit log data is output in JSON format. For each
	// process, syscalls occurring within this interval are grouped together.
	// The default is 60 seconds. Increasing this interval will reduce the
	// rate at which logs are written.
	// +optional
	// +default=60
	// +kubebuilder:validation:Minimum=1
	//nolint:kubeapilinter // changing the pointer to a value would break the Go API
	AuditLogIntervalSeconds *int32 `json:"auditLogIntervalSeconds,omitempty"`
	// auditLogPath specifies the path for the accumulated audit log data.
	// The audit log will be written to this file in JSON format if a file
	// path is provided. If left unspecified, the output will be directed
	// to standard output (stdout).
	// +optional
	AuditLogPath *string `json:"auditLogPath,omitempty"`
	// auditLogMaxSize specifies the maximum size in megabytes of the audit
	// log file before it gets rotated. If left unspecified it defaults to
	// 100 MB.
	// +optional
	// +default=100
	// +kubebuilder:validation:Minimum=1
	//nolint:kubeapilinter // changing the pointer to a value would break the Go API
	AuditLogMaxSize *int32 `json:"auditLogMaxSize,omitempty"`
	// auditLogMaxBackups specifies the maximum number of old audit log
	// files to retain. If it is unset or 0, 10 old log files are retained,
	// unless auditLogMaxAge is set, which then alone decides about removing
	// them. If both are unset or 0 and the file is in an emptyDir log volume
	// on disk with a size limit, as many old log files are retained as fit
	// into four fifths of the volume together with the current one, at least
	// one.
	// +optional
	// +kubebuilder:validation:Minimum=0
	AuditLogMaxBackups *int32 `json:"auditLogMaxBackups,omitempty"`
	// auditLogMaxAge specifies the maximum number of days to retain old
	// audit log files. The default is not to remove old log files based
	// on age.
	// +optional
	// +kubebuilder:validation:Minimum=0
	AuditLogMaxAge *int32 `json:"auditLogMaxAge,omitempty"`
}

// WebhookOptions defines per-webhook configuration options.
type WebhookOptions struct {
	// name specifies which webhook to configure. Valid values are
	// binding.spo.io, recording.spo.io, execmetadata.spo.io and
	// nodedebuggingpod.spo.io.
	// +required
	// +kubebuilder:validation:Enum=binding.spo.io;recording.spo.io;execmetadata.spo.io;nodedebuggingpod.spo.io
	Name string `json:"name,omitempty"`
	// failurePolicy sets the webhook failure policy.
	// +optional
	// +kubebuilder:validation:Enum=Ignore;Fail
	//nolint:kubeapilinter // changing the pointer to a value would break the Go API
	FailurePolicy *admissionregv1.FailurePolicyType `json:"failurePolicy,omitempty"`
	// namespaceSelector sets the webhook's namespace selector. It has to be a
	// valid label selector, which the webhook configuration requires.
	// +optional
	//nolint:lll // CEL rules cannot be wrapped
	// +kubebuilder:validation:XValidation:rule="!has(self.matchExpressions) || self.matchExpressions.all(e, has(e.values) && size(e.values) > 0 ? (e.operator == 'In' || e.operator == 'NotIn') : (e.operator == 'Exists' || e.operator == 'DoesNotExist'))",message="matchExpressions operator must be In, NotIn, Exists or DoesNotExist, In and NotIn require values, Exists and DoesNotExist must not have values"
	NamespaceSelector *metav1.LabelSelector `json:"namespaceSelector,omitempty"`
	// objectSelector sets the webhook's object selector. It has to be a
	// valid label selector, which the webhook configuration requires.
	// +optional
	//nolint:lll // CEL rules cannot be wrapped
	// +kubebuilder:validation:XValidation:rule="!has(self.matchExpressions) || self.matchExpressions.all(e, has(e.values) && size(e.values) > 0 ? (e.operator == 'In' || e.operator == 'NotIn') : (e.operator == 'Exists' || e.operator == 'DoesNotExist'))",message="matchExpressions operator must be In, NotIn, Exists or DoesNotExist, In and NotIn require values, Exists and DoesNotExist must not have values"
	ObjectSelector *metav1.LabelSelector `json:"objectSelector,omitempty"`
}

// LogEnricherSource determines the source for audit log enrichment.
// +kubebuilder:validation:Enum=Auditd;Bpf
type LogEnricherSource string

const (
	LogEnricherSourceAuditd LogEnricherSource = "Auditd"
	LogEnricherSourceBpf    LogEnricherSource = "Bpf"
)

// SPODSpec defines the desired state of SPOD.
type SPODSpec struct {
	// verbosity specifies the logging verbosity of the daemon.
	// +optional
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=10
	//nolint:kubeapilinter // zero is the default verbosity, so unset and zero are equivalent
	Verbosity int32 `json:"verbosity,omitempty"`
	// enableProfiling tells the operator whether or not to enable profiling
	// support for this SPOD instance.
	// +optional
	// +default=false
	EnableProfiling *bool `json:"enableProfiling,omitempty"`
	// enableMemoryOptimization enables memory optimization in the controller
	// running inside of SPOD instance and watching for pods in the cluster.
	// This will make the controller loading in the cache memory only the pods
	// labelled explicitly for profile recording with
	// 'spo.x-k8s.io/enable-recording=true'.
	// +optional
	// +default=false
	EnableMemoryOptimization *bool `json:"enableMemoryOptimization,omitempty"`
	// enableInsecureMetricsAccess enables unauthenticated access to the metrics
	// endpoint. This will disable TLS and authentication for the metrics endpoint.
	// +optional
	// +default=false
	EnableInsecureMetricsAccess *bool `json:"enableInsecureMetricsAccess,omitempty"`
	// enableAppArmor tells the operator whether or not to enable AppArmor
	// support for this SPOD instance.
	// +optional
	// +default=false
	EnableAppArmor *bool `json:"enableAppArmor,omitempty"`

	// The pattern rejects ".." elements, which only rejects values that never
	// worked: the DaemonSet of such a SPOD fails the validation of host path
	// volumes. It is a pattern instead of a CEL rule to not add to the CEL
	// cost of the SPOD CRD. Like the "." of the earlier pattern, the character
	// classes do not match newlines.

	// hostProcVolumePath is the path for specifying a custom host /proc
	// volume, which the log enricher, the bpf recorder and the JSON enricher
	// require to retrieve the container ID for a process ID. This can be helpful for
	// nested environments, for example when using "kind". It must not
	// contain ".." elements, which host path volumes do not allow.
	// +optional
	// +kubebuilder:validation:Pattern=`^/proc(/([^/.\n][^/\n]*|[.]([^/.\n][^/\n]*)?|[.][.][^/\n]+)?)*$`
	//nolint:kubeapilinter // released v1 API: empty means unset, a MinLength would reject existing manifests
	HostProcVolumePath string `json:"hostProcVolumePath,omitempty"`
	// imagePullSecrets if defined, list of references to secrets in the
	// security-profiles-operator's namespace to use for pulling the images
	// of the SPOD pods and of the pods of the webhook managed by the
	// operator from a private registry.
	// +optional
	// +listType=map
	// +listMapKey=name
	ImagePullSecrets []corev1.LocalObjectReference `json:"imagePullSecrets,omitempty"`
	// daemonResourceRequirements if defined, overwrites the default resource
	// requirements of SPOD daemon.
	// +optional
	DaemonResourceRequirements *corev1.ResourceRequirements `json:"daemonResourceRequirements,omitempty"`
	// daemonUpdateStrategy configures the rolling update of the SPOD
	// daemonset. If unset, all daemon pods get replaced at once.
	// +optional
	//nolint:kubeapilinter // a nil pointer marks the whole update strategy as unset
	DaemonUpdateStrategy *SPODDaemonUpdateStrategy `json:"daemonUpdateStrategy,omitempty"`
	// selinux contains SELinux-specific configuration.
	// +optional
	// +default={}
	//nolint:kubeapilinter // a pointer would break the Go API, the defaults fill the struct
	Selinux SPODSelinuxConfig `json:"selinux,omitzero"`
	// enricher contains log and JSON enricher configuration.
	// +optional
	// +default={}
	//nolint:kubeapilinter // a pointer would break the Go API, the defaults fill the struct
	Enricher SPODEnricherConfig `json:"enricher,omitzero"`
	// webhook contains webhook configuration.
	// +optional
	// +default={}
	//nolint:kubeapilinter // a pointer would break the Go API, the defaults fill the struct
	Webhook SPODWebhookConfig `json:"webhook,omitzero"`
	// scheduling contains scheduling-related configuration.
	// +optional
	// +default={}
	//nolint:kubeapilinter // a pointer would break the Go API, the defaults fill the struct
	Scheduling SPODSchedulingConfig `json:"scheduling,omitzero"`
	// security contains security policy configuration.
	// +optional
	// +default={}
	//nolint:kubeapilinter // a pointer would break the Go API, the defaults fill the struct
	Security SPODSecurityConfig `json:"security,omitzero"`
}

// SPODDaemonUpdateStrategy configures the rolling update of the SPOD
// daemonset.
// +kubebuilder:validation:MinProperties=1
type SPODDaemonUpdateStrategy struct {
	// maxUnavailable is the maximum number of daemon pods, or the percentage
	// of the scheduled daemon pods, which can be unavailable during an
	// update, like in the rolling update of a daemonset. It has to be at
	// least 1 or 1%, because a daemonset rejects 0. Defaults to 100%, which
	// replaces all daemon pods at once. A lower value keeps the daemons of the
	// other nodes running during an update, which also limits the impact of a
	// daemon pod which cannot start, at the cost of a slower rollout.
	// +optional
	// +kubebuilder:validation:XIntOrString
	//nolint:lll // CEL rules cannot be wrapped
	// +kubebuilder:validation:XValidation:rule="type(self) == int ? self >= 1 : self.matches('^([1-9][0-9]?|100)%$')",message="maxUnavailable must be an integer of at least 1 or a percentage between 1% and 100%"
	MaxUnavailable *intstr.IntOrString `json:"maxUnavailable,omitempty"`
}

// SPODSelinuxConfig contains SELinux-specific configuration.
type SPODSelinuxConfig struct {
	// enable tells the operator whether or not to enable SELinux support for
	// this SPOD instance. If unset, SELinux support is enabled on OpenShift
	// and disabled everywhere else.
	// +optional
	Enable *bool `json:"enable,omitempty"`
	// enableRawSelinuxProfiles tells the operator whether or not to enable
	// RawSelinuxProfile support. When disabled, the RawSelinuxProfile
	// controller will not be started. It only has an effect when SELinux
	// support is enabled. Defaults to true.
	// +optional
	// +default=true
	EnableRawSelinuxProfiles *bool `json:"enableRawSelinuxProfiles,omitempty"`
	// typeTag is the SELinux type tag applied to the security context of SPOD.
	// It is ignored while enableAppArmor is true, and the daemon pod keeps
	// its default SELinux types then. The operator reports a value other
	// than spc_t which gets ignored with a warning event on the SPOD.
	// +optional
	// +default="spc_t"
	//nolint:kubeapilinter // released v1 API: empty means unset, a MinLength would reject existing manifests
	TypeTag string `json:"typeTag,omitempty"`
	// options defines options specific to the SELinux functionality.
	// +optional
	// +default={}
	//nolint:kubeapilinter // a pointer would break the Go API, the defaults fill the struct
	Options SelinuxOptions `json:"options,omitzero"`
	// customTemplatesConfigMap if defined, names a ConfigMap containing .cil
	// files that replace the bundled selinuxd templates entirely. The ConfigMap
	// must exist in the same namespace as the SPOD daemonset. Use this on
	// distributions (e.g. Flatcar Linux) whose SELinux policy base is incompatible
	// with the templates shipped with selinuxd. Note: changes to the ConfigMap
	// contents require restarting the DaemonSet pods to take effect.
	// +optional
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	//nolint:kubeapilinter // released v1 API: empty means unset, a MinLength would reject existing manifests
	CustomTemplatesConfigMap string `json:"customTemplatesConfigMap,omitempty"`
}

// SPODEnricherConfig contains log enricher, JSON enricher, and BPF recorder configuration.
type SPODEnricherConfig struct {
	// enableLogEnricher tells the operator whether or not to enable log
	// enrichment support for this SPOD instance.
	// +optional
	// +default=false
	EnableLogEnricher *bool `json:"enableLogEnricher,omitempty"`
	// logEnricherFilters if defined, an optional JSON-format filter to
	// determine if log lines should be emitted for the log-enricher. It is
	// passed as a single command line argument, so it is limited to 65536
	// characters. The kernel limits a command line argument to 32 pages
	// including the flag name and the terminating NUL, so the limit in bytes
	// depends on the page size of the node: 131047 bytes for the filter with
	// 4 KiB pages, more with larger pages. A longer filter keeps the
	// enricher container from starting with "argument list too long".
	// +optional
	// +kubebuilder:validation:MaxLength=65536
	//nolint:kubeapilinter // released v1 API: empty means unset, a MinLength would reject existing manifests
	LogEnricherFilters string `json:"logEnricherFilters,omitempty"`
	// logEnricherSource determines which source should be used for audit
	// logs. This defaults to "Auditd", but can be switched to "Bpf" on
	// systems where auditd is unavailable.
	// +optional
	// +default="Auditd"
	LogEnricherSource LogEnricherSource `json:"logEnricherSource,omitempty"`
	// enableJsonEnricher tells the operator whether or not to enable audit
	// JSON enrichment support for this SPOD instance.
	// +optional
	// +default=false
	EnableJsonEnricher *bool `json:"enableJsonEnricher,omitempty"`
	// jsonEnricherFilters if defined, an optional JSON-format filter to
	// determine if log lines should be emitted for the json-enricher. It is
	// passed as a single command line argument, so it is limited to 65536
	// characters. The kernel limits a command line argument to 32 pages
	// including the flag name and the terminating NUL, so the limit in bytes
	// depends on the page size of the node: 131047 bytes for the filter with
	// 4 KiB pages, more with larger pages. A longer filter keeps the
	// enricher container from starting with "argument list too long".
	// +optional
	// +kubebuilder:validation:MaxLength=65536
	//nolint:kubeapilinter // released v1 API: empty means unset, a MinLength would reject existing manifests
	JsonEnricherFilters string `json:"jsonEnricherFilters,omitempty"`
	// jsonEnricherOptions defines options specific to the JSON enricher.
	// +optional
	JsonEnricherOptions *JsonEnricherOptions `json:"jsonEnricherOptions,omitempty"`
	// enableBpfRecorder tells the operator whether or not to enable bpf
	// recorder support for this SPOD instance.
	// +optional
	// +default=false
	EnableBpfRecorder *bool `json:"enableBpfRecorder,omitempty"`
	// enableExecMetadata tells the operator whether the exec metadata
	// webhooks get deployed together with the JSON enricher. The exec
	// metadata webhook rewrites every "kubectl exec" outside of the system
	// and operator namespaces to run through the env binary of the
	// container image, so that the enricher can attribute the syscalls to
	// the exec request. The node debugging pod webhook injects the request
	// UID into the pods of "kubectl debug node". Disable them for clusters
	// with images which do not ship an env binary.
	// It has no effect while the JSON enricher is disabled.
	// +optional
	// +default=true
	EnableExecMetadata *bool `json:"enableExecMetadata,omitempty"`
}

// SPODWebhookConfig contains webhook configuration.
type SPODWebhookConfig struct {
	// staticConfig indicates whether the webhook configuration and its
	// related resources are statically deployed. In this case, the operator
	// will not create or update the webhook configuration and its related
	// resources.
	// +optional
	// +default=false
	StaticConfig *bool `json:"staticConfig,omitempty"`
	// options set custom namespace selectors, object selectors and failure
	// mode for SPO's webhooks. There can be at most one entry for each of the
	// four webhooks. The options of binding.spo.io configure the validating
	// binding-image.spo.io webhook as well, which keeps the images of the
	// bound pods from changing.
	// +optional
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=4
	Options []WebhookOptions `json:"options,omitempty"`
	// tolerations if specified, the webhook's tolerations. When not set,
	// the webhook inherits the daemon's tolerations from the scheduling config.
	// Unlike for the daemon, an empty list counts as not set, and the webhook
	// keeps its default tolerations if neither list has an entry.
	// +optional
	// +listType=atomic
	Tolerations []corev1.Toleration `json:"tolerations,omitempty"`
}

// SPODSchedulingConfig contains scheduling-related configuration.
type SPODSchedulingConfig struct {
	// tolerations if specified, the SPOD's tolerations. When not set, the
	// SPOD tolerates the NoSchedule taints of control plane nodes and the
	// NoExecute taint of nodes which are not ready. An empty list tolerates
	// no taint.
	// +optional
	// +listType=atomic
	Tolerations []corev1.Toleration `json:"tolerations,omitempty"`
	// affinity if specified, the SPOD's affinity.
	// +optional
	Affinity *corev1.Affinity `json:"affinity,omitempty"`
	// priorityClassName if defined, indicates the SPOD pod priority class.
	// The pods of the managed webhook use system-cluster-critical, unless a
	// priority class other than the default is set here, which then applies
	// to them as well.
	// +optional
	// +default="system-node-critical"
	//nolint:kubeapilinter // released v1 API: empty means unset, a MinLength would reject existing manifests
	PriorityClassName string `json:"priorityClassName,omitempty"`
}

// SPODSecurityConfig contains security policy configuration.
type SPODSecurityConfig struct {
	// allowedSyscalls if specified, a list of system calls which are
	// allowed in seccomp profiles. The syscalls of the checked actions, see
	// allowedSeccompActions, have to be in the list, including the ones of
	// the base profiles. A profile whose defaultAction is one of the checked
	// actions is not allowed either, because it allows every syscall, which
	// by default applies to SCMP_ACT_ALLOW, SCMP_ACT_LOG, SCMP_ACT_TRACE and
	// SCMP_ACT_NOTIFY. The nodes do not install the SeccompProfiles which are
	// not allowed. When the list is set or changed, the operator also deletes
	// the existing ones which are not allowed from the cluster, except for the
	// profiles being deleted and the profiles whose base profiles cannot be
	// resolved in the cluster, like OCI base profiles, which only the nodes
	// pull and reject. Profiles created later are only rejected by the nodes.
	// The log enricher profile logs every syscall, so unless
	// allowedSeccompActions leaves out SCMP_ACT_LOG, the operator deletes it as
	// well and SeccompProfile recordings with the Logs recorder stop
	// recording.
	// +optional
	// +listType=set
	AllowedSyscalls []string `json:"allowedSyscalls,omitempty"`
	// allowedSeccompActions if specified, limits the seccomp actions whose
	// syscalls are checked against allowedSyscalls. Valid values are
	// SCMP_ACT_ALLOW, SCMP_ACT_LOG, SCMP_ACT_TRACE and SCMP_ACT_NOTIFY. If
	// unset, all of them are checked.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=4
	//nolint:lll // CEL rules cannot be wrapped
	// +kubebuilder:validation:XValidation:rule="self.all(a, a in ['SCMP_ACT_ALLOW', 'SCMP_ACT_LOG', 'SCMP_ACT_TRACE', 'SCMP_ACT_NOTIFY'])",message="allowedSeccompActions may only contain SCMP_ACT_ALLOW, SCMP_ACT_LOG, SCMP_ACT_TRACE and SCMP_ACT_NOTIFY"
	AllowedSeccompActions []seccompapi.Action `json:"allowedSeccompActions,omitempty"`
	// disableOciArtifactSignatureVerification can be used to disable OCI
	// artifact signature verification.
	// +optional
	// +default=false
	DisableOCIArtifactSignatureVerification *bool `json:"disableOciArtifactSignatureVerification,omitempty"`

	// allowedIdentityRegexp regexp for allowed identity when verifying the signature of OCI
	// image used to distribute the base profile in the cluster.
	// The default ".*" matches any identity, which means a signature from any
	// signer is accepted. That only proves the artifact was signed by somebody,
	// not by somebody trusted. Once this or allowedOidcIssuerRegexp differs
	// from ".*", both apply to the official base profiles too, which then
	// fail to verify unless they match the official signers. Pin the signer
	// of the other base profiles with signatureVerification instead. The
	// regexp is not anchored, it matches an identity which contains a match,
	// so "@my-org.com" also matches "x@my-org.com.example.org". Anchor it
	// with "^" and "$" to match the whole identity.
	// +optional
	// +default=".*"
	//nolint:kubeapilinter // released v1 API: empty means unset, a MinLength would reject existing manifests
	AllowedIdentityRegexp string `json:"allowedIdentityRegexp,omitempty"`

	// allowedOidcIssuerRegexp regexp for allowed Oidc issuer when verifying the signature of OCI
	// image used to distribute the base profile in the cluster.
	// As with allowedIdentityRegexp, the default ".*" matches any issuer,
	// and the regexp is not anchored.
	// +optional
	// +default=".*"
	//nolint:kubeapilinter // released v1 API: empty means unset, a MinLength would reject existing manifests
	AllowedOidcIssuerRegexp string `json:"allowedOidcIssuerRegexp,omitempty"`

	// signatureVerification configures how the signatures of OCI base
	// profiles get verified, beyond the identity and issuer regexps. Official
	// base profiles of this project (registry.k8s.io/security-profiles-operator/
	// and its staging repository) are verified against the official keyless
	// signers while allowedIdentityRegexp and allowedOidcIssuerRegexp keep
	// their default, so that a key or identity for private base profiles
	// does not break them: publicKeySecretRef, allowedIdentity and
	// allowedOidcIssuer apply to the other base profiles only.
	// trustedRootConfigMapRef and offline apply to the official base profiles
	// as well, so that air-gapped clusters can verify them. An official base
	// profile which does not verify against that trusted root, or whose
	// trusted root cannot be read, is verified online against the public
	// Sigstore trusted root instead.
	// It has no effect while disableOciArtifactSignatureVerification is true.
	// +optional
	//nolint:kubeapilinter // a nil pointer marks the whole verification config as unset
	SignatureVerification *SPODSignatureVerification `json:"signatureVerification,omitempty"`
}

// SPODSignatureVerification configures the verification of the signatures of
// OCI base profiles. Only trustedRootConfigMapRef and offline apply to the
// official base profiles, which stay pinned to the official signers.
// +kubebuilder:validation:MinProperties=1
// +kubebuilder:validation:XValidation:rule="!has(self.offline) || !self.offline || has(self.trustedRootConfigMapRef)",message="offline requires trustedRootConfigMapRef"
//
//nolint:lll // CEL rules cannot be wrapped
type SPODSignatureVerification struct {
	// publicKeySecretRef selects the key of a Secret in the operator
	// namespace which holds a PEM encoded public key. If set, the signatures
	// are verified with that key instead of a keyless certificate, and the
	// identity and issuer settings are ignored. The Secret and the key have
	// to exist, optional is not supported.
	// +optional
	PublicKeySecretRef *corev1.SecretKeySelector `json:"publicKeySecretRef,omitempty"`

	// allowedIdentity is the exact identity which the keyless signing
	// certificate has to be issued for, for example the workflow URL of a
	// CI job. It takes precedence over allowedIdentityRegexp.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=1024
	AllowedIdentity string `json:"allowedIdentity,omitempty"`

	// allowedOidcIssuer is the exact OIDC issuer of the keyless signing
	// certificate. It takes precedence over allowedOidcIssuerRegexp.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=1024
	AllowedOidcIssuer string `json:"allowedOidcIssuer,omitempty"`

	// trustedRootConfigMapRef selects the key of a ConfigMap in the operator
	// namespace which holds a Sigstore trusted root in JSON format. It
	// replaces the public Sigstore trusted root, for example for a private
	// Sigstore deployment or an air-gapped cluster. It is required if
	// offline is true. The ConfigMap and the key have to exist, optional is
	// not supported. Official base profiles fall back to the public Sigstore
	// trusted root if they do not verify against it.
	// +optional
	TrustedRootConfigMapRef *corev1.ConfigMapKeySelector `json:"trustedRootConfigMapRef,omitempty"`

	// offline skips every network access during the verification: the
	// transparency log entry bundled with the signature is verified against
	// the trusted root of trustedRootConfigMapRef, which is required then.
	// Without offline, the daemon fetches the public Sigstore trusted root
	// through TUF unless trustedRootConfigMapRef is set. An official base
	// profile which does not verify offline is verified online against the
	// public Sigstore trusted root. Defaults to false.
	// +optional
	Offline *bool `json:"offline,omitempty"`
}

// SPODState defines the state that the spod is in.
// +kubebuilder:validation:Enum=Pending;Creating;Updating;Running;Error
type SPODState string

const (
	// The SPOD instance is pending installation.
	SPODStatePending SPODState = "Pending"
	// The SPOD instance is being created.
	SPODStateCreating SPODState = "Creating"
	// The SPOD instance is being updated.
	SPODStateUpdating SPODState = "Updating"
	// The SPOD instance was installed successfully.
	SPODStateRunning SPODState = "Running"
	// The SPOD instance couldn't be installed.
	SPODStateError SPODState = "Error"
)

// SPODStatus defines the observed state of SPOD.
type SPODStatus struct {
	common.ConditionedStatus `json:",inline"`
	// state represents the state of the SPOD instance. Can be:
	// Pending, Creating, Updating, Running or Error
	// +optional
	State SPODState `json:"state,omitempty"`
	// observedGeneration is the generation of the SPOD which the state and
	// the conditions were computed for.
	// +optional
	// +kubebuilder:validation:Minimum=0
	//nolint:kubeapilinter // zero means that no generation got observed yet
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
}

// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object

// SecurityProfilesOperatorDaemon is the Schema to configure the spod deployment.
//
// There is a single SecurityProfilesOperatorDaemon, named spod, in the
// operator namespace. The daemons, the webhooks and the node statuses only
// read the one named spod, and further ones would render operands which
// clash with its operands, so no other name ever worked. Existing objects
// are exempt, so that they can still be updated and deleted.
//
// +kubebuilder:validation:XValidation:rule="oldSelf.hasValue() || self.metadata.name == 'spod'",optionalOldSelf=true,message="the SecurityProfilesOperatorDaemon must be named spod"
// +kubebuilder:storageversion
// +kubebuilder:subresource:status
// +kubebuilder:resource:path=securityprofilesoperatordaemons,shortName=spod,categories=spo
// +kubebuilder:printcolumn:name="State",type="string",JSONPath=`.status.state`
// +kubebuilder:printcolumn:name="Ready",type="string",JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
//
//nolint:lll // CEL rules cannot be wrapped
type SecurityProfilesOperatorDaemon struct {
	metav1.TypeMeta `json:",inline"`
	// metadata contains the object metadata.
	// +optional
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// spec defines the desired state of the SecurityProfilesOperatorDaemon.
	// +optional
	// +default={}
	Spec SPODSpec `json:"spec,omitzero"` //nolint:kubeapilinter // spec is a value by convention
	// status contains the observed state of the SecurityProfilesOperatorDaemon.
	// +optional
	Status SPODStatus `json:"status,omitzero"` //nolint:kubeapilinter // status is a value by convention
}

// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object

// SecurityProfilesOperatorDaemonList contains a list of SecurityProfilesOperatorDaemon.
type SecurityProfilesOperatorDaemonList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	// Items is the list of SecurityProfilesOperatorDaemon objects.
	Items []SecurityProfilesOperatorDaemon `json:"items"`
}

func (s *SPODStatus) StatePending() {
	s.State = SPODStatePending
	s.SetConditions(common.Pending())
}

func (s *SPODStatus) StateCreating() {
	s.State = SPODStateCreating
	s.SetConditions(common.Creating())
}

func (s *SPODStatus) StateUpdating() {
	s.State = SPODStateUpdating
	s.SetConditions(common.Updating())
}

func (s *SPODStatus) StateRunning() {
	s.State = SPODStateRunning
	s.SetConditions(common.Available())
}

// StateError marks the SPOD as not reconcilable with the provided reason.
func (s *SPODStatus) StateError(message string) {
	s.State = SPODStateError
	s.SetConditions(common.Unavailable(message))
}

// SetObservedGeneration records the generation of the SPOD which the state
// and the Ready condition were computed for.
func (s *SPODStatus) SetObservedGeneration(generation int64) {
	s.ObservedGeneration = generation

	for i := range s.Conditions {
		if s.Conditions[i].Type == string(common.TypeReady) {
			s.Conditions[i].ObservedGeneration = generation
		}
	}
}

// SelinuxEnabled returns true if the SPOD enables SELinux, which it does by
// default on OpenShift only.
func (s *SecurityProfilesOperatorDaemon) SelinuxEnabled(isOpenShift bool) bool {
	if s.Spec.Selinux.Enable == nil {
		return isOpenShift
	}

	return *s.Spec.Selinux.Enable
}

// AppArmorEnabled returns true if the SPOD enables AppArmor, which it does
// not by default.
func (s *SecurityProfilesOperatorDaemon) AppArmorEnabled() bool {
	return s.Spec.EnableAppArmor != nil && *s.Spec.EnableAppArmor
}

func init() { //nolint:gochecknoinits // required to init the scheme
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(
			GroupVersion,
			&SecurityProfilesOperatorDaemon{},
			&SecurityProfilesOperatorDaemonList{},
		)

		return nil
	})
}
