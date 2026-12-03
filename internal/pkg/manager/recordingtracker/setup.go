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

package recordingtracker

import (
	"context"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	admissionregv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	profilerecordingapi "sigs.k8s.io/security-profiles-operator/api/profilerecording/v1"
	seccompprofileapi "sigs.k8s.io/security-profiles-operator/api/seccompprofile/v1"
	spodapi "sigs.k8s.io/security-profiles-operator/api/spod/v1"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/config"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/controller"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/daemon/metrics"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/manager/recordingkinds"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/manager/spod/bindata"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/manager/workloadtracker"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/util"
)

func (r *RecordingTrackerReconciler) Setup(
	ctx context.Context,
	mgr ctrl.Manager,
	_ *metrics.Metrics,
) error {
	const name = "recording-tracker"

	r.client = mgr.GetClient()
	r.reader = mgr.GetAPIReader()
	r.log = ctrl.Log.WithName(name)

	// Without it, a missing webhook configuration selects every pod.
	if namespace, err := config.TryToGetOperatorNamespace(); err == nil {
		r.operatorNamespace = namespace
	}

	if err := mgr.GetFieldIndexer().IndexField(
		ctx,
		&profilerecordingapi.ProfileRecording{},
		linkedPodsKey,
		func(rawObj client.Object) []string {
			pr, ok := rawObj.(*profilerecordingapi.ProfileRecording)
			if !ok {
				return []string{}
			}

			return pr.Status.ActiveWorkloads
		},
	); err != nil {
		return fmt.Errorf("creating profile recording index: %w", err)
	}

	if err := mgr.GetFieldIndexer().IndexField(
		ctx, &corev1.Pod{}, recordingAnnotationsKey, recordingAnnotationsIndex,
	); err != nil {
		return fmt.Errorf("creating recording annotations index: %w", err)
	}

	if err := recordingkinds.IndexRecordingNames(ctx, mgr.GetFieldIndexer()); err != nil {
		return err
	}

	if err := r.setupStatus(ctx, mgr, name+"-status"); err != nil {
		return err
	}

	return ctrl.NewControllerManagedBy(mgr).
		Named(name).
		WithOptions(controller.Options(ctx)).
		For(&corev1.Pod{}, builder.WithPredicates(predicate.Funcs{
			CreateFunc: func(_ event.CreateEvent) bool { return true },
			DeleteFunc: func(_ event.DeleteEvent) bool { return true },
			// The recording webhook annotates the pods it records, also
			// on updates. A completed pod is not recorded anymore.
			UpdateFunc: func(e event.UpdateEvent) bool {
				return !reflect.DeepEqual(e.ObjectOld.GetLabels(), e.ObjectNew.GetLabels()) ||
					!reflect.DeepEqual(
						e.ObjectOld.GetAnnotations(),
						e.ObjectNew.GetAnnotations(),
					) ||
					util.PodCompletedNow(e.ObjectOld, e.ObjectNew)
			},
			GenericFunc: func(_ event.GenericEvent) bool { return true },
		})).
		// Reconcile the tracked pods which are not recorded by a recording
		// once it enters the cache, the pods which the webhook annotated for
		// it before, and the tracked ones an update adds, see
		// WorkloadsHandler.
		Watches(
			&profilerecordingapi.ProfileRecording{},
			workloadtracker.WorkloadsHandler(
				r.client,
				activeWorkloadRequests,
				workloadtracker.IndexedPods(r.client, recordingAnnotationsKey, r.log),
				podRecordedByObject,
			),
		).
		Complete(r)
}

// recordingAnnotationsIndex indexes a pod by the names of the recordings which
// its recording annotations name. Their values start with the recording name
// followed by an underscore, which object names do not contain, see
// ProfileRecording.CtrAnnotation.
func recordingAnnotationsIndex(obj client.Object) []string {
	var names []string

	for key, value := range obj.GetAnnotations() {
		if !bindata.IsRecordingAnnotationKey(key) {
			continue
		}

		if name, _, ok := strings.Cut(value, "_"); ok && name != "" {
			names = append(names, name)
		}
	}

	slices.Sort(names)

	return slices.Compact(names)
}

// podRecordedByObject returns true if the tracked pod is still recorded by
// the recording, see handlePodCreateOrUpdate.
func podRecordedByObject(obj client.Object, pod *corev1.Pod) bool {
	recording, ok := obj.(*profilerecordingapi.ProfileRecording)

	return ok && podRecordedBy(pod, recording, true)
}

// activeWorkloadRequests maps a recording to reconcile requests for the pods
// it tracks.
func activeWorkloadRequests(_ context.Context, obj client.Object) []reconcile.Request {
	recording, ok := obj.(*profilerecordingapi.ProfileRecording)
	if !ok {
		return nil
	}

	requests := make([]reconcile.Request, 0, len(recording.Status.ActiveWorkloads))
	for _, podName := range recording.Status.ActiveWorkloads {
		requests = append(requests, reconcile.Request{
			NamespacedName: types.NamespacedName{Name: podName, Namespace: recording.Namespace},
		})
	}

	return requests
}

// setupStatus adds the controller of the recording conditions. They depend
// on the SPODs, the recording webhook, the namespace of the recording and the
// profiles which the recording would write, so changes of those reconcile
// the recordings again.
func (r *RecordingTrackerReconciler) setupStatus(
	ctx context.Context, mgr ctrl.Manager, name string,
) error {
	// The SPOD controller registers the SPOD kind as well, but the conditions
	// do not depend on it being enabled.
	if err := spodapi.AddToScheme(mgr.GetScheme()); err != nil {
		return fmt.Errorf("adding the SPOD API to the scheme: %w", err)
	}

	operatorNamespace, err := config.TryToGetOperatorNamespace()
	if err != nil {
		r.log.Info("Not checking the recorders of the recordings", "reason", err.Error())
	}

	// The SPOD controller enables SELinux by default on OpenShift, which it
	// detects like this once on startup.
	caInjectType, err := bindata.GetCAInjectType(ctx, r.log, r.reader)
	if err != nil {
		return fmt.Errorf("detecting the platform: %w", err)
	}

	status := &recordingStatusReconciler{
		client:            r.client,
		reader:            r.reader,
		log:               r.log.WithName("status"),
		operatorNamespace: operatorNamespace,
		isOpenShift:       caInjectType == bindata.CAInjectTypeOpenShift,
		env:               recorderEnvFromEnvironment(),
	}

	b := ctrl.NewControllerManagedBy(mgr).
		Named(name).
		For(&profilerecordingapi.ProfileRecording{}, builder.WithPredicates(
			recordingStatusPredicate(),
		)).
		// The daemons only follow the SPOD named spod.
		Watches(
			&spodapi.SecurityProfilesOperatorDaemon{},
			handler.EnqueueRequestsFromMapFunc(status.allRecordings),
			builder.WithPredicates(
				predicate.GenerationChangedPredicate{},
				predicate.NewPredicateFuncs(func(obj client.Object) bool {
					return obj.GetName() == config.SPOdName
				}),
			),
		).
		// The manager caches the webhook configuration by name.
		Watches(
			&admissionregv1.MutatingWebhookConfiguration{},
			handler.EnqueueRequestsFromMapFunc(status.allRecordings),
			builder.WithPredicates(predicate.NewPredicateFuncs(func(obj client.Object) bool {
				return obj.GetName() == bindata.MutatingWebhookConfigName
			})),
		).
		Watches(
			&corev1.Namespace{},
			handler.EnqueueRequestsFromMapFunc(status.recordingsInNamespace),
			builder.OnlyMetadata,
			builder.WithPredicates(bindata.NamespaceLabelsChanged()),
		).
		// With memory optimization, the daemons only see the pods with the
		// enable recording label. The tracker caches the pods already.
		Watches(
			&corev1.Pod{},
			handler.EnqueueRequestsFromMapFunc(recordingsOfPod),
			builder.WithPredicates(enableRecordingLabelChanged()),
		)

	// The recording webhook skips the logs seccomp recordings while the log
	// enricher profile is missing.
	b = b.Watches(
		&seccompprofileapi.SeccompProfile{},
		handler.EnqueueRequestsFromMapFunc(status.allRecordings),
		builder.WithPredicates(enricherProfileEvents()),
	)

	for _, k := range recordingkinds.All {
		b = b.Watches(
			k.NewObject(),
			handler.EnqueueRequestsFromMapFunc(status.recordingsWritingProfile(k.Kind)),
			builder.WithPredicates(profileOwnerEventsPredicate()),
		)
	}

	if err := b.Complete(status); err != nil {
		return fmt.Errorf("creating recording status controller: %w", err)
	}

	return nil
}

// enableRecordingLabelChanged passes the updates of a pod which change its
// enable recording label. The creation and the deletion of a recorded pod
// change the tracked pods of its recording, which reconciles it already.
func enableRecordingLabelChanged() predicate.Funcs {
	return predicate.Funcs{
		CreateFunc: func(event.CreateEvent) bool { return false },
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldValue, oldOK := e.ObjectOld.GetLabels()[bindata.EnableRecordingLabel]
			newValue, newOK := e.ObjectNew.GetLabels()[bindata.EnableRecordingLabel]

			return oldOK != newOK || oldValue != newValue
		},
		DeleteFunc:  func(event.DeleteEvent) bool { return false },
		GenericFunc: func(event.GenericEvent) bool { return false },
	}
}

// recordingsOfPod maps a pod to reconcile requests for the recordings which
// its recording annotations name, see recordingAnnotationsIndex.
func recordingsOfPod(_ context.Context, obj client.Object) []reconcile.Request {
	names := recordingAnnotationsIndex(obj)

	requests := make([]reconcile.Request, 0, len(names))
	for _, name := range names {
		requests = append(requests, reconcile.Request{
			NamespacedName: types.NamespacedName{Name: name, Namespace: obj.GetNamespace()},
		})
	}

	return requests
}

// recordingStatusPredicate passes the changes of a recording which its
// conditions depend on: its spec and the pods it tracks, whose containers
// tell the profiles it writes.
func recordingStatusPredicate() predicate.Funcs {
	return predicate.Funcs{
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldRecording, okOld := e.ObjectOld.(*profilerecordingapi.ProfileRecording)
			newRecording, okNew := e.ObjectNew.(*profilerecordingapi.ProfileRecording)

			if !okOld || !okNew {
				return true
			}

			return oldRecording.GetGeneration() != newRecording.GetGeneration() ||
				!slices.Equal(
					oldRecording.Status.ActiveWorkloads,
					newRecording.Status.ActiveWorkloads,
				)
		},
	}
}

// profileOwnerEventsPredicate passes the events which can change whether a
// profile belongs to a recording: its creation, its deletion and changes of
// its labels.
func profileOwnerEventsPredicate() predicate.Funcs {
	return predicate.Funcs{
		CreateFunc: func(event.CreateEvent) bool { return true },
		UpdateFunc: func(e event.UpdateEvent) bool {
			return !maps.Equal(e.ObjectOld.GetLabels(), e.ObjectNew.GetLabels())
		},
		DeleteFunc:  func(event.DeleteEvent) bool { return true },
		GenericFunc: func(event.GenericEvent) bool { return false },
	}
}

// listRecordings returns reconcile requests for the cached recordings which
// pass the filter. A failing list is logged, as a map function cannot return
// an error. The recordings are only read, so they are not copied.
func (r *recordingStatusReconciler) listRecordings(
	ctx context.Context,
	filter func(*profilerecordingapi.ProfileRecording) bool,
	opts ...client.ListOption,
) []reconcile.Request {
	recordings := &profilerecordingapi.ProfileRecordingList{}
	if err := r.client.List(
		ctx, recordings, append(opts, client.UnsafeDisableDeepCopy)...,
	); err != nil {
		r.log.Error(err, "Cannot list recordings")

		return nil
	}

	var requests []reconcile.Request

	for i := range recordings.Items {
		recording := &recordings.Items[i]
		if filter(recording) {
			requests = append(requests, reconcile.Request{
				NamespacedName: client.ObjectKeyFromObject(recording),
			})
		}
	}

	return requests
}

// allRecordings maps an object to reconcile requests for all recordings.
func (r *recordingStatusReconciler) allRecordings(
	ctx context.Context, _ client.Object,
) []reconcile.Request {
	return r.listRecordings(ctx, func(*profilerecordingapi.ProfileRecording) bool { return true })
}

// recordingsInNamespace maps a namespace to reconcile requests for its
// recordings.
func (r *recordingStatusReconciler) recordingsInNamespace(
	ctx context.Context, obj client.Object,
) []reconcile.Request {
	return r.listRecordings(
		ctx,
		func(*profilerecordingapi.ProfileRecording) bool { return true },
		client.InNamespace(obj.GetName()),
	)
}

// recordingsWritingProfile returns a function which maps a profile of the
// kind to reconcile requests for the recordings of the kind which may write
// it. Their names prefix the profile name, see recordingkinds.RecordingNames.
func (r *recordingStatusReconciler) recordingsWritingProfile(
	kind profilerecordingapi.ProfileRecordingKind,
) handler.MapFunc {
	return func(ctx context.Context, obj client.Object) []reconcile.Request {
		names := recordingkinds.RecordingNames(obj.GetName())
		requests := make([]reconcile.Request, 0, len(names))

		for _, name := range names {
			requests = append(requests, r.listRecordings(
				ctx,
				func(recording *profilerecordingapi.ProfileRecording) bool {
					return recording.Spec.Kind == kind
				},
				client.MatchingFields{recordingkinds.RecordingNameKey: name},
			)...)
		}

		return requests
	}
}

// enricherProfileEvents passes the creation and deletion of the log enricher
// profile, the start of its deletion and its first status, which are the
// changes of bindata.GetLogEnricherProfileState.
func enricherProfileEvents() predicate.Funcs {
	isEnricherProfile := func(obj client.Object) bool {
		return obj.GetName() == config.LogEnricherProfile
	}

	hasStatus := func(obj client.Object) bool {
		profile, ok := obj.(*seccompprofileapi.SeccompProfile)

		return ok && profile.Status.Status != ""
	}

	return predicate.Funcs{
		CreateFunc: func(e event.CreateEvent) bool { return isEnricherProfile(e.Object) },
		UpdateFunc: func(e event.UpdateEvent) bool {
			if !isEnricherProfile(e.ObjectNew) {
				return false
			}

			return e.ObjectOld.GetDeletionTimestamp().IsZero() !=
				e.ObjectNew.GetDeletionTimestamp().IsZero() ||
				hasStatus(e.ObjectOld) != hasStatus(e.ObjectNew)
		},
		DeleteFunc:  func(e event.DeleteEvent) bool { return isEnricherProfile(e.Object) },
		GenericFunc: func(event.GenericEvent) bool { return false },
	}
}
