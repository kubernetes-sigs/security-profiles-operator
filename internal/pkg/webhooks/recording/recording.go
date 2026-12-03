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

package recording

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"path"
	"slices"
	"strings"

	"github.com/go-logr/logr"
	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/validate/content"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/sets"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	profilebindingapi "sigs.k8s.io/security-profiles-operator/api/profilebinding/v1"
	profilerecordingapi "sigs.k8s.io/security-profiles-operator/api/profilerecording/v1"
	seccompprofileapi "sigs.k8s.io/security-profiles-operator/api/seccompprofile/v1"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/config"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/manager/spod/bindata"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/util"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/webhooks/utils"
)

// reasonConflictingRecording is the reason of the event of a recording which
// does not record a container, because an older one records it already.
const reasonConflictingRecording = "ConflictingRecording"

// reasonEnricherProfileMissing is the reason of the event of a logs seccomp
// recording which does not record a pod, because the log enricher profile,
// which the recording would set on its containers, does not exist.
const reasonEnricherProfileMissing = "EnricherProfileMissing"

// reasonContainerBound is the reason of the event of a logs recording which
// does not record a container, because a binding enforces a profile of the
// recorded kind on it.
const reasonContainerBound = "ContainerBound"

type podSeccompRecorder struct {
	impl
	decoder admission.Decoder
	log     logr.Logger
	record  *utils.SafeRecorder
}

func RegisterWebhook(
	server webhook.Server,
	scheme *runtime.Scheme,
	rec util.EventRecorder,
	c client.Client,
) {
	server.Register(
		config.RecordingWebhookPath,
		&webhook.Admission{
			Handler: &podSeccompRecorder{
				impl:    &defaultImpl{client: c},
				decoder: admission.NewDecoder(scheme),
				log:     logf.Log.WithName("recording"),
				record:  utils.NewSafeRecorder(rec),
			},
		},
	)
}

// Security Profiles Operator Webhook RBAC permissions
// +kubebuilder:rbac:groups=security-profiles-operator.x-k8s.io,resources=profilerecordings,verbs=get;list;watch
// +kubebuilder:rbac:groups=security-profiles-operator.x-k8s.io,resources=profilebindings,verbs=get;list;watch
// +kubebuilder:rbac:groups=security-profiles-operator.x-k8s.io,resources=seccompprofiles,verbs=get;list;watch

//nolint:gocritic // hugeParam: admission.Handler defines the signature
func (p *podSeccompRecorder) Handle(
	ctx context.Context,
	req admission.Request,
) admission.Response {
	if rec := utils.RecorderForRequest(&req, p.record); rec != p.record {
		dryRun := *p
		dryRun.record = rec
		p = &dryRun
	}

	// Recording relies on Linux facilities, so Windows pods are skipped.
	pod, podName, resp := utils.DecodePod(p.decoder, &req, p.log)
	if resp != nil {
		return *resp
	}

	// A recording only starts with the pod. On any other operation the
	// annotations of the old pod are the ones to keep, independent of the
	// recordings which select the pod, so that a recording does not start on
	// a pod which is already running, and removing or changing the annotation
	// cannot rename the recorded profile. The match condition of the webhook
	// leaves out updates which do not add, remove or change a recording
	// annotation.
	if req.Operation != admissionv1.Create {
		return p.keepRecordingAnnotations(&req, pod)
	}

	// The recordings are only read, so the cache does not have to copy them.
	// The list has its own slice of items, which can be sorted.
	profileRecordings, err := p.ListProfileRecordings(
		ctx, client.InNamespace(req.Namespace), client.UnsafeDisableDeepCopy,
	)
	if err != nil {
		p.log.Error(err, "Could not list profile recordings")

		return admission.Errored(http.StatusInternalServerError, err)
	}

	podMatched := false
	podLabels := labels.Set(pod.GetLabels())

	// Recordings which select the same container conflict. The oldest one
	// records it, independent of the order of the cache.
	items := profileRecordings.Items
	slices.SortStableFunc(items, func(a, b profilerecordingapi.ProfileRecording) int {
		if c := a.CreationTimestamp.Compare(b.CreationTimestamp.Time); c != 0 {
			return c
		}

		return strings.Compare(a.Name, b.Name)
	})

	// claimed maps the annotation keys set by this admission to the recording
	// which set them.
	claimed := map[string]string{}

	// The API server invokes the webhook again if a later webhook changed
	// the pod. The recording annotations which the pod has before this
	// invocation tell the containers which an earlier one recorded already,
	// which recorded their events already. A pod author can set them as
	// well, which only hides the events about their own pod. The warnings
	// are always returned, the API server drops identical ones.
	original := maps.Clone(pod.GetAnnotations())

	// bound are the containers which bindings bind, which only get listed
	// once a logs recording selects the pod. The log enricher profile only
	// gets looked up once a logs seccomp recording selects the pod.
	var (
		bound           boundContainers
		enricherProfile enricherProfileLookup
		warnings        []string
	)

	for i := range items {
		item := items[i]

		// A recording which is being deleted does not record new pods, so
		// that it does not stay in use while pods keep getting created. The
		// pods it records already stay recorded.
		if !item.GetDeletionTimestamp().IsZero() {
			continue
		}

		if !item.IsKindSupported() {
			p.log.Info("recording kind not supported", "kind", item.Spec.Kind)

			continue
		}

		if err := item.ValidateRecorderKindCombination(); err != nil {
			p.log.Error(err, "Invalid recorder/kind combination",
				"recording", item.Name,
			)

			continue
		}

		// An invalid selector of one recording must not block all pods in
		// the namespace, so the recording gets skipped instead.
		selector, err := metav1.LabelSelectorAsSelector(item.Spec.PodSelector)
		if err != nil {
			p.log.Error(err, "Invalid podSelector, skipping profile recording",
				"recording", item.Name,
			)
			p.record.Eventf(
				&item,
				nil,
				corev1.EventTypeWarning,
				"InvalidPodSelector",
				util.EventActionMutate,
				"The recording was skipped for a pod, because its podSelector is invalid: %v",
				err,
			)

			continue
		}

		if selector.Matches(podLabels) {
			if bound == nil && item.Spec.Recorder == profilerecordingapi.ProfileRecorderLogs {
				bound, err = p.boundContainers(ctx, pod, req.Namespace)
				if err != nil {
					p.log.Error(err, "Could not list profile bindings")

					return admission.Errored(http.StatusInternalServerError, err)
				}
			}

			warning, err := p.skipWithoutEnricherProfile(
				ctx, &item, pod, podName, claimed, bound, &enricherProfile,
			)
			if err != nil {
				p.log.Error(err, "Could not get the log enricher profile")

				return admission.Errored(http.StatusInternalServerError, err)
			}

			if warning != "" {
				warnings = append(warnings, warning)

				// The recording annotations of the pod author would still
				// start recording the containers, which run without the log
				// enricher profile.
				if dropAuthorAnnotations(pod, &item, claimed) {
					podMatched = true
				}

				continue
			}

			skipped, err := p.updatePod(pod, podName, &item, claimed, bound, original)
			if err != nil {
				return admission.Errored(http.StatusInternalServerError, err)
			}

			warnings = append(warnings, skipped...)

			podMatched = true

			// The recording name is the value of the recording label of the
			// recorded profiles.
			p.warnNameTooLongOnce(&item, pod, original)
		}
	}

	if !podMatched {
		return admission.Allowed("pod unchanged").WithWarnings(warnings...)
	}

	// The patch only touches the mutated fields, so that the fields of the
	// pod which the vendored pod type does not know are kept. It also carries
	// the security context of a pod whose recording annotations are set
	// already, for example when the webhook gets invoked again after another
	// webhook changed the security context.
	return utils.PodPatchResponse(p.decoder, &req, pod).WithWarnings(warnings...)
}

// enricherProfileLookup is the result of the lookup of the log enricher
// profile during an admission.
type enricherProfileLookup struct {
	done  bool
	state bindata.LogEnricherProfileState
}

// skipWithoutEnricherProfile returns a warning if the recording would record
// a container of the pod and set the log enricher profile on it, which is not
// available, so that the recording must not record the pod. A container which
// a binding binds or an older recording records does not count, see
// updatePod. The lookup is done once per admission.
func (p *podSeccompRecorder) skipWithoutEnricherProfile(
	ctx context.Context,
	pr *profilerecordingapi.ProfileRecording,
	pod *corev1.Pod,
	podName string,
	claimed map[string]string,
	bound boundContainers,
	lookup *enricherProfileLookup,
) (string, error) {
	if !bindata.UsesLogEnricherProfile(pr) ||
		!slices.ContainsFunc(util.PodContainers(pod), func(ctr *corev1.Container) bool {
			return recordsContainer(pr, ctr, claimed, bound)
		}) {
		return "", nil
	}

	if !lookup.done {
		state, err := bindata.GetLogEnricherProfileState(ctx, p.GetSeccompProfile)
		if err != nil {
			return "", err
		}

		*lookup = enricherProfileLookup{done: true, state: state}
	}

	if lookup.state == bindata.LogEnricherProfileAvailable {
		return "", nil
	}

	return p.enricherProfileMissing(pr, podName, lookup.state), nil
}

// dropAuthorAnnotation removes the recording annotation with the key, unless a
// recording of this admission set it, and returns whether it removed it.
func dropAuthorAnnotation(pod *corev1.Pod, key string, claimed map[string]string) bool {
	if _, ok := claimed[key]; ok {
		return false
	}

	if _, ok := pod.Annotations[key]; !ok {
		return false
	}

	delete(pod.Annotations, key)

	return true
}

// dropAuthorAnnotations removes the recording annotations of the recording
// from the containers it selects, see dropAuthorAnnotation, and returns
// whether it removed one.
func dropAuthorAnnotations(
	pod *corev1.Pod, pr *profilerecordingapi.ProfileRecording, claimed map[string]string,
) bool {
	dropped := false

	for _, ctr := range util.PodContainers(pod) {
		if !util.RecordsContainer(pr, ctr.Name) {
			continue
		}

		key, err := pr.CtrAnnotationKey(ctr.Name)
		if err != nil {
			continue
		}

		if dropAuthorAnnotation(pod, key, claimed) {
			dropped = true
		}
	}

	return dropped
}

// recordsContainer returns true if updatePod records the container for the
// recording: the recording selects it, no binding binds a profile of the
// recorded kind to it, and no older recording records it.
func recordsContainer(
	pr *profilerecordingapi.ProfileRecording,
	ctr *corev1.Container,
	claimed map[string]string,
	bound boundContainers,
) bool {
	if !util.RecordsContainer(pr, ctr.Name) {
		return false
	}

	if _, ok := boundBy(pr, ctr, bound); ok {
		return false
	}

	key, err := pr.CtrAnnotationKey(ctr.Name)
	if err != nil {
		return false
	}

	owner, ok := claimed[key]

	return !ok || owner == pr.Name
}

// enricherProfileMissing records that the recording does not record the pod,
// because the log enricher profile is not available, and returns a warning for
// the admission response.
func (p *podSeccompRecorder) enricherProfileMissing(
	pr *profilerecordingapi.ProfileRecording,
	podName string,
	state bindata.LogEnricherProfileState,
) string {
	var reason string

	switch state {
	case bindata.LogEnricherProfileDeleting:
		reason = "is being deleted"
	case bindata.LogEnricherProfileWithoutStatus:
		reason = "has no status yet, so no node installed it"
	case bindata.LogEnricherProfileAvailable, bindata.LogEnricherProfileMissing:
		reason = "does not exist: the log enricher has not been enabled or the allow lists " +
			"of the SPOD reject the profile"
	}

	msg := fmt.Sprintf(
		"profile recording %s does not record pod %s, because the seccomp profile %s, "+
			"which the logs recorder sets on the containers, %s",
		pr.Name, podName, config.LogEnricherProfile, reason,
	)

	p.log.Info(msg)
	p.record.Eventf(
		pr, nil, corev1.EventTypeWarning, reasonEnricherProfileMissing, util.EventActionMutate,
		"%s", msg,
	)

	return msg
}

// boundBinding is the binding which binds a container.
type boundBinding struct {
	name string

	// uncached is true for a binding which the cache of the webhook does not
	// know yet, so it may bind a profile of any kind to the container.
	uncached bool
}

// boundContainers maps the profile kinds to the names of the containers which
// a binding binds.
type boundContainers map[profilebindingapi.ProfileBindingKind]map[string]boundBinding

// boundContainers returns the containers of the pod which the bindings listed
// in its applied bindings annotation bind, per profile kind. The binding
// webhook runs before the recording webhook, by default in the namespaces
// labeled spo.x-k8s.io/enable-binding except the one of the operator, and
// replaces an annotation set by the pod author, so the annotation lists the
// bindings applied to the pod. Where the binding webhook does not run, an
// annotation of the pod author can only keep the containers of the pod from
// being recorded. A binding which is missing from the cache, because the
// cache of this replica lags behind the one of the replica which applied it,
// counts as binding every container to a profile of each kind the logs
// recorder sets, so that the recording does not replace a bound profile.
func (p *podSeccompRecorder) boundContainers(
	ctx context.Context, pod *corev1.Pod, namespace string,
) (boundContainers, error) {
	bound := boundContainers{}

	applied := sets.New[string]()

	for name := range strings.SplitSeq(pod.Annotations[profilebindingapi.AppliedBindingsAnnotation], ",") {
		if name = strings.TrimSpace(name); name != "" {
			applied.Insert(name)
		}
	}

	if applied.Len() == 0 {
		return bound, nil
	}

	bindings, err := p.ListProfileBindings(
		ctx, client.InNamespace(namespace), client.UnsafeDisableDeepCopy,
	)
	if err != nil {
		return nil, err
	}

	bind := func(kind profilebindingapi.ProfileBindingKind, ctrName string, binding boundBinding) {
		if bound[kind] == nil {
			bound[kind] = map[string]boundBinding{}
		}

		bound[kind][ctrName] = binding
	}

	cached := sets.New[string]()

	for i := range bindings.Items {
		pb := &bindings.Items[i]
		if !applied.Has(pb.Name) {
			continue
		}

		cached.Insert(pb.Name)

		kind := pb.Spec.ProfileRef.Kind

		for _, ctr := range util.PodContainers(pod) {
			if pb.Spec.Image != profilebindingapi.SelectAllContainersImage &&
				!util.SameImage(pb.Spec.Image, ctr.Image) {
				continue
			}

			// An image specific binding takes precedence over a wildcard
			// one, the name is only used in messages.
			if _, ok := bound[kind][ctr.Name]; !ok ||
				pb.Spec.Image != profilebindingapi.SelectAllContainersImage {
				bind(kind, ctr.Name, boundBinding{name: pb.Name})
			}
		}
	}

	for _, name := range sets.List(applied.Difference(cached)) {
		p.log.Info(
			"applied profile binding not found in the cache, assuming it binds every container",
			"binding",
			name,
			"pod",
			pod.Name,
		)

		for _, kind := range []profilebindingapi.ProfileBindingKind{
			profilebindingapi.ProfileBindingKindSeccompProfile,
			profilebindingapi.ProfileBindingKindSelinuxProfile,
		} {
			for _, ctr := range util.PodContainers(pod) {
				if _, ok := bound[kind][ctr.Name]; !ok {
					bind(kind, ctr.Name, boundBinding{name: name, uncached: true})
				}
			}
		}
	}

	return bound, nil
}

// updatePod applies the recording to the containers of the pod which gets
// created: they get their security context and a fresh recording annotation.
// It returns the warnings about the containers which do not get recorded,
// because the logs recorder would replace the profile a binding enforces on
// them.
func (p *podSeccompRecorder) updatePod(
	pod *corev1.Pod,
	podName string,
	profileRecording *profilerecordingapi.ProfileRecording,
	claimed map[string]string,
	bound boundContainers,
	original map[string]string,
) ([]string, error) {
	var warnings []string

	// Collect containers as references to not copy them during modification
	ctrs := slices.DeleteFunc(util.PodContainers(pod), func(c *corev1.Container) bool {
		return !util.RecordsContainer(profileRecording, c.Name)
	})

	for i := range ctrs {
		ctr := ctrs[i]

		key, value, err := profileRecording.CtrAnnotation(ctr.Name)
		if err != nil {
			return warnings, err
		}

		if binding, ok := boundBy(profileRecording, ctr, bound); ok {
			warnings = append(
				warnings,
				p.containerBound(profileRecording, binding, podName, ctr.Name),
			)

			// A recording annotation of the pod author would still start a
			// recording of the container, like the overwritten ones below.
			dropAuthorAnnotation(pod, key, claimed)

			continue
		}

		if owner, ok := claimed[key]; ok && owner != profileRecording.Name {
			p.log.Info("container is recorded by another recording already",
				"pod", podName, "container", ctr.Name, "recording", owner)

			// An earlier invocation recorded the container already.
			if isRecordingAnnotationValue(original[key], owner, ctr.Name) {
				continue
			}

			p.record.Eventf(
				profileRecording,
				nil,
				corev1.EventTypeWarning,
				reasonConflictingRecording,
				util.EventActionMutate,
				"Container %s of pod %s is recorded by the older recording %s",
				ctr.Name, podName, owner,
			)

			continue
		}

		claimed[key] = profileRecording.Name

		// Container security contexts are immutable after creation, so they
		// are only set here, on CREATE. An earlier invocation which recorded
		// the container warned already.
		if !isRecordingAnnotationValue(original[key], profileRecording.Name, ctr.Name) {
			p.warnEventIfContainerPrivileged(profileRecording, ctr, podName)
		}

		p.updateSecurityContext(ctr, profileRecording)

		removeSeccompAnnotation(pod, ctr, profileRecording)

		existingValue, ok := pod.GetAnnotations()[key]
		if !ok {
			if pod.Annotations == nil {
				pod.Annotations = make(map[string]string)
			}

			pod.Annotations[key] = value
			p.log.Info("adding recording annotation to pod",
				"key", key, "value", value, "pod", pod.Name)

			continue
		}

		// Overwrite a value which is not one of this recording and
		// container, to avoid that an attacker spoofs a profile recording
		// into its own controlled profile instead of the one expected. The
		// value carries a fresh nonce and timestamp, so a value of the
		// recording is kept as it is, otherwise every admission would rename
		// the recorded profile.
		if existingValue == value ||
			isRecordingAnnotationValue(existingValue, profileRecording.Name, ctr.Name) {
			continue
		}

		pod.Annotations[key] = value

		p.log.Info("workload already has annotation, overwriting",
			"workload", podName, "existingValue", existingValue, "newValue", value)
	}

	return warnings, nil
}

// boundBy returns the binding which enforces a profile of the recorded kind
// on the container, if the recording replaces the security context. The
// binding always replaces the security context of the pod author, so the
// recording must not replace the bound profile either. Recorders which do not
// change the security context record the container with the bound profile.
func boundBy(
	pr *profilerecordingapi.ProfileRecording,
	ctr *corev1.Container,
	bound boundContainers,
) (boundBinding, bool) {
	if pr.Spec.Recorder != profilerecordingapi.ProfileRecorderLogs {
		return boundBinding{}, false
	}

	binding, ok := bound[profilebindingapi.ProfileBindingKind(pr.Spec.Kind)][ctr.Name]

	return binding, ok
}

// containerBound records that the container is not recorded, because a
// binding enforces a profile of the recorded kind on it, and returns a
// warning for the admission response.
func (p *podSeccompRecorder) containerBound(
	pr *profilerecordingapi.ProfileRecording, binding boundBinding, podName, ctrName string,
) string {
	msg := fmt.Sprintf(
		"profile recording %s does not record container %s of pod %s, because the profile "+
			"binding %s binds a %s to it, which the logs recorder would replace",
		pr.Name, ctrName, podName, binding.name, pr.Spec.Kind,
	)
	if binding.uncached {
		msg = fmt.Sprintf(
			"profile recording %s does not record container %s of pod %s, because the profile "+
				"binding %s got applied to the pod, but is not known to the webhook yet, so it "+
				"may bind a %s to the container, which the logs recorder would replace",
			pr.Name, ctrName, podName, binding.name, pr.Spec.Kind,
		)
	}

	p.log.Info(msg)
	p.record.Eventf(
		pr, nil, corev1.EventTypeWarning, reasonContainerBound, util.EventActionMutate, "%s", msg,
	)

	return msg
}

// keepRecordingAnnotations answers an update of the pod, whose recording
// annotations get set back to the ones of the old pod.
func (p *podSeccompRecorder) keepRecordingAnnotations(
	req *admission.Request, pod *corev1.Pod,
) admission.Response {
	oldPod := &corev1.Pod{}

	if len(req.OldObject.Raw) > 0 {
		if err := p.decoder.DecodeRaw(req.OldObject, oldPod); err != nil {
			p.log.Error(err, "Failed to decode old pod")

			return admission.Errored(http.StatusBadRequest, err)
		}
	}

	if !restoreRecordingAnnotations(pod, oldPod) {
		return admission.Allowed("pod unchanged")
	}

	p.log.Info("keeping the recording annotations of the running pod", "pod", pod.Name)

	resp := utils.PodPatchResponse(p.decoder, req, pod)
	resp.Warnings = append(resp.Warnings, "the recording annotations of pod "+pod.Name+
		" were kept, because a recording only starts or stops with the pod")

	return resp
}

// restoreRecordingAnnotations sets the recording annotations of the pod to the
// ones of the old pod, and returns whether the pod changed. A recording only
// starts with the pod, so an added annotation would start recording the
// running pod, and a changed or removed one would rename the recorded profile.
func restoreRecordingAnnotations(pod, oldPod *corev1.Pod) bool {
	changed := false

	for key := range pod.Annotations {
		_, existed := oldPod.Annotations[key]
		if !existed && bindata.IsRecordingAnnotationKey(key) {
			delete(pod.Annotations, key)

			changed = true
		}
	}

	for key, oldValue := range oldPod.Annotations {
		if value, ok := pod.Annotations[key]; !bindata.IsRecordingAnnotationKey(key) ||
			(ok && value == oldValue) {
			continue
		}

		if pod.Annotations == nil {
			pod.Annotations = make(map[string]string)
		}

		pod.Annotations[key] = oldValue
		changed = true
	}

	return changed
}

// recordedBefore returns true if the annotations record one of the containers
// for the recording, which an earlier invocation of the webhook set.
func recordedBefore(
	annotations map[string]string,
	pr *profilerecordingapi.ProfileRecording,
	ctrs []*corev1.Container,
) bool {
	return slices.ContainsFunc(ctrs, func(c *corev1.Container) bool {
		key, _, err := pr.CtrAnnotation(c.Name)

		return err == nil && isRecordingAnnotationValue(annotations[key], pr.Name, c.Name)
	})
}

// isRecordingAnnotationValue returns true if the annotation value has the
// format "<recording>_<container>_<nonce>_<timestamp>" for the provided
// recording and container. The profile name is derived only from the recording
// and container, so such a value cannot redirect the recorded profile.
func isRecordingAnnotationValue(value, recordingName, ctrName string) bool {
	suffix, ok := strings.CutPrefix(value, recordingName+"_"+ctrName+"_")
	if !ok {
		return false
	}

	nonce, timestamp, ok := strings.Cut(suffix, "_")

	return ok && nonce != "" && timestamp != "" && !strings.Contains(timestamp, "_")
}

func (p *podSeccompRecorder) updateSecurityContext(
	ctr *corev1.Container, pr *profilerecordingapi.ProfileRecording,
) {
	if pr.Spec.Recorder != profilerecordingapi.ProfileRecorderLogs {
		// we only need to ensure the special security context if we're tailing
		// the logs
		return
	}

	switch pr.Spec.Kind {
	case profilerecordingapi.ProfileRecordingKindSeccompProfile:
		p.updateSeccompSecurityContext(ctr, pr)
	case profilerecordingapi.ProfileRecordingKindSelinuxProfile:
		p.updateSelinuxSecurityContext(ctr, pr)
	case profilerecordingapi.ProfileRecordingKindAppArmorProfile:
		// Handle skips the logs recorder for AppArmor, see
		// ValidateRecorderKindCombination.
	}

	p.log.Info("set SecurityContext for container",
		"container", ctr.Name, "securityContext", ctr.SecurityContext)
}

// removeSeccompAnnotation removes the deprecated seccomp annotation of the
// container whose seccomp profile the logs recorder sets. The API server
// rejects a pod whose seccomp annotations do not match the seccomp profile
// fields.
func removeSeccompAnnotation(
	pod *corev1.Pod, ctr *corev1.Container, pr *profilerecordingapi.ProfileRecording,
) {
	if pr.Spec.Recorder != profilerecordingapi.ProfileRecorderLogs ||
		pr.Spec.Kind != profilerecordingapi.ProfileRecordingKindSeccompProfile {
		return
	}

	delete(pod.Annotations, corev1.SeccompContainerAnnotationKeyPrefix+ctr.Name)
}

func (p *podSeccompRecorder) updateSeccompSecurityContext(
	ctr *corev1.Container,
	pr *profilerecordingapi.ProfileRecording,
) {
	if ctr.SecurityContext == nil {
		ctr.SecurityContext = &corev1.SecurityContext{}
	}

	// Seccomp profiles are cluster scoped, so the file of the log enricher
	// profile has no namespace directory.
	profile := &corev1.SeccompProfile{
		Type: corev1.SeccompProfileTypeLocalhost,
		LocalhostProfile: new(path.Join(
			config.OperatorProfilesFolder,
			config.LogEnricherProfile+seccompprofileapi.ExtJSON,
		)),
	}

	// The webhook gets invoked again if another webhook changed the pod, and
	// then finds the profile it set itself.
	if existing := ctr.SecurityContext.SeccompProfile; existing != nil &&
		!equality.Semantic.DeepEqual(existing, profile) {
		p.securityContextOverwritten(ctr, pr)
	}

	ctr.SecurityContext.SeccompProfile = profile
}

// securityContextOverwritten records that the recording overwrote a security
// context value which the container had set.
func (p *podSeccompRecorder) securityContextOverwritten(
	ctr *corev1.Container,
	pr *profilerecordingapi.ProfileRecording,
) {
	p.record.Eventf(
		pr,
		nil,
		corev1.EventTypeWarning,
		"SecurityContextAlreadySet",
		util.EventActionMutate,
		"Container %s had SecurityContext already set, the profile recorder overwrote it",
		ctr.Name,
	)
}

func (p *podSeccompRecorder) updateSelinuxSecurityContext(
	ctr *corev1.Container,
	pr *profilerecordingapi.ProfileRecording,
) {
	if ctr.SecurityContext == nil {
		ctr.SecurityContext = &corev1.SecurityContext{}
	}

	if ctr.SecurityContext.SELinuxOptions == nil {
		ctr.SecurityContext.SELinuxOptions = &corev1.SELinuxOptions{}
	}

	// Only the type gets overwritten. It is the permissive type already when
	// the webhook gets invoked again after another webhook changed the pod.
	if selinuxType := ctr.SecurityContext.SELinuxOptions.Type; selinuxType != "" &&
		selinuxType != config.SelinuxPermissiveProfile {
		p.securityContextOverwritten(ctr, pr)
	}

	ctr.SecurityContext.SELinuxOptions.Type = config.SelinuxPermissiveProfile
}

func (p *podSeccompRecorder) warnEventIfContainerPrivileged(
	profileRecording *profilerecordingapi.ProfileRecording,
	ctr *corev1.Container,
	podName string,
) {
	if profileRecording.Spec.Recorder != profilerecordingapi.ProfileRecorderLogs {
		return
	}

	if ctr.SecurityContext == nil || ctr.SecurityContext.Privileged == nil ||
		!*ctr.SecurityContext.Privileged {
		return
	}

	p.record.Eventf(
		profileRecording,
		nil,
		corev1.EventTypeWarning,
		"PrivilegedContainer",
		util.EventActionMutate,
		"Container %s of pod %s is privileged, so it runs without the profile which the "+
			"log based recording relies on and does not get recorded. "+
			"Use the bpf recorder to record privileged containers",
		ctr.Name,
		podName,
	)
}

// warnNameTooLongOnce warns about the recording name like
// warnEventIfNameTooLong, unless an earlier invocation of the webhook for the
// pod did already, which recorded one of its containers.
func (p *podSeccompRecorder) warnNameTooLongOnce(
	profileRecording *profilerecordingapi.ProfileRecording,
	pod *corev1.Pod,
	original map[string]string,
) {
	if !recordedBefore(original, profileRecording, util.PodContainers(pod)) {
		p.warnEventIfNameTooLong(profileRecording)
	}
}

// warnEventIfNameTooLong warns the user if the name of the profile recording
// cannot be used as the value of the recording label on the recorded
// profiles, which is the case for names longer than 63 characters. The CRD
// rejects such names for new recordings, so this only concerns recordings
// which predate the rule.
func (p *podSeccompRecorder) warnEventIfNameTooLong(
	profileRecording *profilerecordingapi.ProfileRecording,
) {
	errs := content.IsLabelValue(profileRecording.Name)
	if len(errs) == 0 {
		return
	}

	p.record.Eventf(profileRecording,
		nil,
		corev1.EventTypeWarning,
		"NameNotLabelValue",
		util.EventActionMutate,
		"The recording name %s can't be used as a label value on the recorded profiles: %s",
		profileRecording.Name,
		strings.Join(errs, ","))
}
