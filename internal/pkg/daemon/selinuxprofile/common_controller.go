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

package selinuxprofile

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/go-logr/logr"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	secprofnodestatusapi "sigs.k8s.io/security-profiles-operator/api/secprofnodestatus/v1"
	selinuxprofileapi "sigs.k8s.io/security-profiles-operator/api/selinuxprofile/v1"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/config"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/daemon/common"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/daemon/metrics"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/manager/spod/bindata"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/nodestatus"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/util"
)

const (
	selinuxdSockAddr        = "http://unix"
	selinuxdPoliciesBaseURL = selinuxdSockAddr + "/policies/"
	selinuxdReadyURL        = selinuxdSockAddr + "/ready"

	selinuxdReadyKey     = "ready"
	selinuxdPollInterval = 5 * time.Second
	reconcileTimeout     = time.Minute

	// inheritRetryInterval is the time after which a profile whose inherited
	// profile does not exist is checked again.
	inheritRetryInterval = 30 * time.Second
)

type sePolStatusType string

const (
	installedStatus sePolStatusType = "Installed"
	failedStatus    sePolStatusType = "Failed"
)

type sePolStatus struct {
	Msg    string          `json:"msg"`
	Status sePolStatusType `json:"status"`
}

const (
	reasonCannotContactSelinuxd    string = "CannotContactSelinuxd"
	reasonCannotRemovePolicy       string = "CannotRemoveSelinuxPolicy"
	reasonCannotInstallPolicy      string = "CannotSaveSelinuxPolicy"
	reasonSystemModuleConflict     string = "SystemModuleConflict"
	reasonCannotWritePolicyFile    string = "CannotWritePolicyFile"
	reasonCannotGetPolicyStatus    string = "CannotGetPolicyStatus"
	reasonCannotUpdatePolicyStatus string = "CannotUpdatePolicyStatus"
	reasonInstalledPolicy          string = "SavedSelinuxPolicy"
	reasonCannotReloadPolicy       string = "CannotReloadSelinuxPolicy"
	reasonPolicyNameConflict       string = "SelinuxPolicyNameConflict"
)

const (
	reloadInstallGenerationAnnotation = "spo.x-k8s.io/selinux-policy-reload-generation"
	// reloadInstallPolicyHashAnnotation records the hash of the policy whose
	// installation got reloaded, see policyHash.
	reloadInstallPolicyHashAnnotation = "spo.x-k8s.io/selinux-policy-reload-hash"
	reloadRemoveGenerationAnnotation  = "spo.x-k8s.io/selinux-policy-reload-remove-generation"
	// reloadRemoveModuleGenerationAnnotation records the generation whose
	// module a reload job removed from the module store, see
	// removeModuleReload.
	reloadRemoveModuleGenerationAnnotation = "spo.x-k8s.io/selinux-policy-reload-remove-module-generation"

	// policyWrittenAnnotation is set on the node status of a profile before
	// its policy file gets written on the node. The policy file lives in an
	// emptyDir and the node status turns terminating on deletion, so neither
	// tells afterwards whether selinuxd may have installed the module.
	policyWrittenAnnotation = "spo.x-k8s.io/selinux-policy-written"

	// systemModuleConflictAnnotation is set on the node status of a profile
	// which conflicts with a system module of the same name, which is the
	// module in the store then.
	systemModuleConflictAnnotation = "spo.x-k8s.io/selinux-system-module-conflict"

	// policyInstalledAnnotation records the generation of the profile whose
	// policy selinuxd installed, before the kernel policy gets reloaded with
	// it. The module is in the store then, even while the reload fails.
	policyInstalledAnnotation = "spo.x-k8s.io/selinux-policy-installed-generation"
)

// blank assignment to verify that ReconcileSelinux implements `reconcile.Reconciler`.
var _ reconcile.Reconciler = &ReconcileSelinux{}

var (
	// errPolicyNotFound is returned if no policy has been found.
	errPolicyNotFound = errors.New("policy not found")

	// errPolicyRemovalFailed is returned if selinuxd failed to remove a policy.
	errPolicyRemovalFailed = errors.New("selinuxd failed to remove the policy")

	// errInheritedProfileUnusable is returned if an inherited profile cannot
	// get installed.
	errInheritedProfileUnusable = errors.New("inherited profile cannot be installed")
)

// ReconcileSelinux reconciles a Selinux profile objects.
type ReconcileSelinux struct {
	// This client, initialized using mgr.Client() above, is a split client
	// that reads objects from the cache and writes to the apiserver.
	client client.Client
	// clientReader reads objects directly from api-server, this is useful when
	// the cache is filtered or otherwise not expected to contain an object.
	clientReader      client.Reader
	record            util.EventRecorder
	metrics           *metrics.Metrics
	log               logr.Logger
	controllerName    string
	objectHandlerInit SelinuxObjectHandlerInit
	ctrlBuilder       controllerBuilder
	httpc             *http.Client
	// moduleStorePath overrides the host SELinux module store for testing.
	moduleStorePath string
	// policyDir overrides the directory selinuxd picks up policies from for
	// testing.
	policyDir string
	// nodeName is the name of the node the daemon runs on.
	nodeName string
	// namespace is the namespace of the operator, which runs the reload
	// jobs.
	namespace string
	// podName is the name of the SPOd pod the daemon runs in.
	podName string

	// reported is the last error which keeps a profile from being
	// installed, per profile, see reportInstallError.
	reported common.Reports[common.Rejection]

	// reloadNeedsMu guards reloadNeeds.
	reloadNeedsMu sync.Mutex
	// reloadNeeds holds since when the reloads which are not recorded yet
	// are necessary, per profile and action, see reloadNeededSince.
	reloadNeeds map[reloadNeedKey]reloadNeed

	// reloadFailuresMu guards reloadFailures.
	reloadFailuresMu sync.Mutex
	// reloadFailures counts the failed install reload jobs of the current
	// generation, per profile, see reloadRetryDelay.
	reloadFailures map[types.NamespacedName]reloadFailures

	// selinuxdDownMu guards selinuxdDownSince, selinuxdOutages and
	// selinuxdFailing.
	selinuxdDownMu sync.Mutex
	// selinuxdDownSince is when connecting to selinuxd started to fail, see
	// selinuxdUp. It is zero while selinuxd can be connected to.
	selinuxdDownSince time.Time
	// selinuxdOutages counts the times selinuxd failed after it could be
	// contacted, see selinuxdUp. selinuxdFailing tells whether the current
	// outage is counted already.
	selinuxdOutages uint64
	selinuxdFailing bool

	// selinuxdReported holds the outage of selinuxd which got reported last
	// for each profile, so that an outage gets reported once per profile
	// instead of on every reconcile.
	selinuxdReported common.Reports[uint64]

	// writtenStates keeps the node status states this node wrote.
	writtenStates nodestatus.WrittenStates

	// removalsCounted holds the UID of the profiles whose removal got
	// counted in the metrics, as a retried deletion or the deletion of a
	// disabled profile counts it again otherwise. The node status, which
	// records the reload, may be gone already. An installation forgets the
	// counted removal, so that the next removal counts again.
	removalsCounted common.Reports[types.UID]

	// removedPolicyFiles holds the profiles whose policy file this daemon
	// removed, which selinuxd saw being deleted, so that it removed their
	// module, see moduleLeftBehind.
	removedPolicyFiles common.Reports[types.UID]

	// leftoverReported holds the profiles whose module got left in the store
	// after maxRemoveModuleFailures failed removals, see removeLeftoverModule.
	leftoverReported common.Reports[types.UID]

	// reloadCreationReported holds the generation of the profiles whose
	// failure to create a reload job got reported, see reloadInstalledPolicy.
	reloadCreationReported common.Reports[profileGeneration]
}

// profileGeneration identifies a generation of a profile.
type profileGeneration struct {
	uid        types.UID
	generation int64
}

// policyDirectory returns the directory selinuxd picks up policies from.
func (r *ReconcileSelinux) policyDirectory() string {
	if r.policyDir != "" {
		return r.policyDir
	}

	return bindata.SelinuxDropDirectory
}

func (r *ReconcileSelinux) policyPath(sp selinuxprofileapi.SelinuxProfileObject) string {
	return filepath.Join(r.policyDirectory(), sp.GetPolicyName()+".cil")
}

// existenceChangedPredicate passes the creation and removal of objects.
var existenceChangedPredicate = predicate.Funcs{
	UpdateFunc:  func(event.UpdateEvent) bool { return false },
	GenericFunc: func(event.GenericEvent) bool { return false },
}

// kindOf returns the kind of a profile. Objects read without the cache do
// not carry their TypeMeta.
func kindOf(sp selinuxprofileapi.SelinuxProfileObject) string {
	switch sp.(type) {
	case *selinuxprofileapi.SelinuxProfile:
		return "SelinuxProfile"
	case *selinuxprofileapi.RawSelinuxProfile:
		return "RawSelinuxProfile"
	}

	return sp.GetObjectKind().GroupVersionKind().Kind
}

// otherKind returns an empty profile of the kind which shares policy names
// with sp: a SelinuxProfile and a RawSelinuxProfile of the same name get the
// same policy name, and so the same policy file and module.
func otherKind(sp selinuxprofileapi.SelinuxProfileObject) selinuxprofileapi.SelinuxProfileObject {
	switch sp.(type) {
	case *selinuxprofileapi.SelinuxProfile:
		return &selinuxprofileapi.RawSelinuxProfile{}
	case *selinuxprofileapi.RawSelinuxProfile:
		return &selinuxprofileapi.SelinuxProfile{}
	}

	return nil
}

// ownsPolicyBefore returns true if profile a takes precedence over profile b
// for the policy name they share. The profile created first owns it, on a tie
// the SelinuxProfile.
func ownsPolicyBefore(a, b selinuxprofileapi.SelinuxProfileObject) bool {
	ta, tb := a.GetCreationTimestamp(), b.GetCreationTimestamp()
	if !ta.Equal(&tb) {
		return ta.Before(&tb)
	}

	_, isSelinuxProfile := a.(*selinuxprofileapi.SelinuxProfile)

	return isSelinuxProfile
}

// policyOwner returns the profile of the other kind which owns the policy of
// sp, and false if sp owns it. Unlike a seccomp profile, a disabled profile or
// one which is being deleted keeps the policy: the other profile only takes it
// over once the owner removed the policy from the nodes and is gone, so that
// the removal cannot delete the policy of the other profile. The cache is
// enough: the creation and removal of the other profile enqueue sp again.
func (r *ReconcileSelinux) policyOwner(
	ctx context.Context, sp selinuxprofileapi.SelinuxProfileObject,
) (owner selinuxprofileapi.SelinuxProfileObject, found bool, err error) {
	other := otherKind(sp)
	if other == nil {
		return nil, false, nil
	}

	if err := r.client.Get(ctx, client.ObjectKeyFromObject(sp), other); err != nil {
		if kerrors.IsNotFound(err) {
			return nil, false, nil
		}

		return nil, false, fmt.Errorf("looking up %s %s: %w", kindOf(other), sp.GetName(), err)
	}

	if ownsPolicyBefore(sp, other) {
		return nil, false, nil
	}

	return other, true, nil
}

func (r *ReconcileSelinux) selinuxModuleStorePath() string {
	if r.moduleStorePath != "" {
		return r.moduleStorePath
	}

	return bindata.SelinuxModuleStorePath
}

// Setup adds a controller that reconciles selinux profiles.
func (r *ReconcileSelinux) Setup(
	_ context.Context,
	mgr ctrl.Manager,
	met *metrics.Metrics,
) error {
	r.log = logf.Log.WithName(r.controllerName)
	r.client = mgr.GetClient()
	r.clientReader = mgr.GetAPIReader()
	r.record = util.NewEventRecorder(mgr, r.controllerName)
	r.metrics = met
	r.nodeName = os.Getenv(config.NodeNameEnvKey)
	r.podName = os.Getenv(config.PodNameEnvKey)

	namespace, err := config.TryToGetOperatorNamespace()
	if err != nil {
		return fmt.Errorf("getting the operator namespace: %w", err)
	}

	r.namespace = namespace
	r.httpc = &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", bindata.SelinuxdSocketPath)
			},
		},
	}

	common.RemoveStaleTempFilesOnStart(r.log, r.policyDirectory())

	return r.ctrlBuilder(ctrl.NewControllerManagedBy(mgr), r)
}

// Name returns the name of the controller.
func (r *ReconcileSelinux) Name() string {
	return r.controllerName + "-spod"
}

// SchemeBuilder returns the API scheme of the controller.
func (r *ReconcileSelinux) SchemeBuilder() runtime.SchemeBuilder {
	return selinuxprofileapi.SchemeBuilder
}

// The daemon updates the finalizers and labels of the profiles, and the
// profile recorder creates recorded SelinuxProfiles. The profile status is
// written by the manager. The finalizers subresource allows the node statuses
// to block the deletion of their owner profile.
//nolint:lll // required for kubebuilder
// +kubebuilder:rbac:groups=security-profiles-operator.x-k8s.io,resources=selinuxprofiles,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups=security-profiles-operator.x-k8s.io,resources=selinuxprofiles/finalizers,verbs=get;update;patch

//nolint:lll // required for kubebuilder
// +kubebuilder:rbac:groups=security-profiles-operator.x-k8s.io,resources=rawselinuxprofiles,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=security-profiles-operator.x-k8s.io,resources=rawselinuxprofiles/finalizers,verbs=get;update;patch
// +kubebuilder:rbac:groups=security-profiles-operator.x-k8s.io,namespace=security-profiles-operator,resources=securityprofilesoperatordaemons,verbs=get;list;watch

// The policy reload Job is only ever created in the operator namespace, see
// createPolicyReloadJob. Keeping this namespaced prevents a compromised node
// from creating a Job with an arbitrary service account anywhere in the cluster.
//nolint:lll // required for kubebuilder
// +kubebuilder:rbac:groups=batch,namespace="security-profiles-operator",resources=jobs,verbs=create;delete;get;list;watch

// Reconcile reads that state of the cluster for a SelinuxProfile object and makes changes based on the state read
// and what is in the `SelinuxProfile.Spec`.
func (r *ReconcileSelinux) Reconcile(
	ctx context.Context,
	request reconcile.Request,
) (reconcile.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, reconcileTimeout)
	defer cancel()

	reqLogger := r.log.WithValues("profile", request.Name)
	reqLogger.V(config.VerboseLevel).Info("Reconciling object", "controller", r.controllerName)

	oh, err := r.objectHandlerInit(ctx, r.client, request.NamespacedName, r.namespace)
	if err != nil {
		if kerrors.IsNotFound(err) {
			// The object is gone. Continuing here would operate on the
			// zero-valued object the handler allocated and drive a reconcile
			// against an empty key, which can only fail and requeue forever.
			r.forgetProfile(request.NamespacedName)

			return reconcile.Result{}, nil
		}

		return reconcile.Result{}, err
	}

	instance := oh.GetProfileObject()

	nodeStatus, err := nodestatus.NewForProfileOnNode(instance, r.client, r.nodeName)
	if err != nil {
		return reconcile.Result{}, fmt.Errorf("cannot create nodeStatus instance: %w", err)
	}

	nodeStatus.WithAPIReader(r.clientReader)
	nodeStatus.WithWrittenStates(&r.writtenStates)

	if !instance.GetDeletionTimestamp().IsZero() {
		// The counted removal is kept until the profile is gone, a retry
		// must not count it again. The failed reload jobs of the removal
		// back off like the ones of an installation, whose failures do not
		// match the generation of the deletion.
		r.reported.Forget(request.NamespacedName)

		res, err := common.ReconcileDeletion(
			ctx, instance, nodeStatus, r.client, reqLogger, r.errorReporter(), deletionReasons(),
			func() (reconcile.Result, error) {
				owner, found, err := r.policyOwner(ctx, instance)
				if err != nil {
					return reconcile.Result{}, err
				}

				if found {
					reqLogger.Info("Keeping the policy of another profile",
						"kind", kindOf(owner), "name", owner.GetName())

					return reconcile.Result{}, nil
				}

				return r.reconcileDeletePolicy(ctx, instance, nodeStatus, reqLogger)
			},
		)

		// The node released the profile, which needs no reload anymore.
		if err == nil && res.IsZero() {
			r.forgetReloadNeeds(instance.GetUID(), installReload, removeReload, removeModuleReload)
			r.forgetReloadFailures(request.NamespacedName)
		}

		return res, err
	}

	// Unlike the other profile kinds, the policy is installed in the same
	// pass that creates the node status.
	if _, _, err := common.EnsureNodeStatus(ctx, nodeStatus, reqLogger); err != nil {
		return reconcile.Result{}, err
	}

	return r.reconcilePolicy(ctx, instance, oh, nodeStatus, reqLogger)
}

// errorReporter returns the reporter of the errors of this controller.
func (r *ReconcileSelinux) errorReporter() common.ErrorReporter {
	return common.ErrorReporter{
		Record:   r.record,
		IncError: r.metrics.IncSelinuxProfileError,
	}
}

// deletionReasons returns the event reasons for removing a policy. Unlike
// the other profile kinds, a failed update of the node status has a reason
// of its own.
func deletionReasons() common.DeletionReasons {
	return common.DeletionReasons{
		CannotUpdateProfile: reasonCannotUpdatePolicyStatus,
		CannotRemoveProfile: reasonCannotRemovePolicy,
		CannotUpdateStatus:  reasonCannotUpdatePolicyStatus,
	}
}

// reportError increments the error metric for reason and records a warning
// event with the message on obj.
func (r *ReconcileSelinux) reportError(obj runtime.Object, reason, action, msg string) {
	r.errorReporter().Report(obj, reason, action, msg)
}

// reportInstallError reports an error which keeps the profile from being
// installed, unless it is the error reported last for the generation of the
// profile. Nothing but a change of the profile or of the node fixes it, while
// the periodic resyncs of the daemon cache reconcile the profile again and
// again.
func (r *ReconcileSelinux) reportInstallError(
	sp selinuxprofileapi.SelinuxProfileObject, reason, msg string,
) {
	if !r.reported.ShouldReport(
		client.ObjectKeyFromObject(sp),
		common.NewRejection(sp, reason, msg),
	) {
		return
	}

	r.reportError(sp, reason, util.EventActionInstall, msg)
}

// forgetProfile forgets what got remembered about a profile which is gone.
func (r *ReconcileSelinux) forgetProfile(key types.NamespacedName) {
	r.reported.Forget(key)
	r.selinuxdReported.Forget(key)
	r.writtenStates.Forget(key)
	r.forgetReloadFailures(key)
	r.removalsCounted.Forget(key)
	r.reloadCreationReported.Forget(key)
	r.leftoverReported.Forget(key)
	r.removedPolicyFiles.Forget(key)
}

func (r *ReconcileSelinux) reconcilePolicy(
	ctx context.Context,
	sp selinuxprofileapi.SelinuxProfileObject,
	oh SelinuxObjectHandler,
	nodeStatus *nodestatus.StatusClient,
	l logr.Logger,
) (reconcile.Result, error) {
	if res, done, err := r.checkPreconditions(ctx, sp, oh, nodeStatus, l); done {
		return res, err
	}

	// A policy which cannot be generated, for example because it uses a type
	// which the SPOD denies, fails like an invalid profile. Only a change of
	// the profile or of the SPOD fixes it, which both trigger a reconcile.
	cil, err := oh.GetCILPolicy()
	if err != nil {
		return r.handleValidationError(
			ctx, sp, nodeStatus, fmt.Errorf("generating CIL: %w", err),
		)
	}

	if conflict, err := r.checkConflicts(ctx, sp, nodeStatus); conflict || err != nil {
		return reconcile.Result{}, err
	}

	if res, done, err := r.waitForAncestors(ctx, sp, oh, nodeStatus, cil, l); done {
		return res, err
	}

	// The policy got through checkConflicts, so a conflict with a system
	// module recorded before got resolved, and the module in the store is the
	// one of the profile from now on, see moduleLeftBehind.
	if err := nodeStatus.SetAnnotations(ctx, map[string]string{
		policyWrittenAnnotation:        "true",
		systemModuleConflictAnnotation: "",
	}); err != nil {
		r.reportError(sp, reasonCannotUpdatePolicyStatus, util.EventActionUpdate, err.Error())

		return reconcile.Result{}, fmt.Errorf("recording the policy file: %w", err)
	}

	policyUpdated, err := r.writePolicyFile(sp, cil, l)
	if err != nil {
		r.reportError(sp, reasonCannotWritePolicyFile, util.EventActionInstall, err.Error())

		// The node status would keep the state of the generation installed
		// before, which this one did not reach.
		msg := fmt.Sprintf("Cannot write the policy file on %s: %s", r.nodeName, err.Error())
		if statusErr := r.setNodeStatusWithMessage(
			ctx, sp, nodeStatus, secprofnodestatusapi.ProfileStateError, msg,
		); statusErr != nil {
			return reconcile.Result{}, errors.Join(
				fmt.Errorf("creating policy file: %w", err), statusErr,
			)
		}

		return reconcile.Result{}, fmt.Errorf("creating policy file: %w", err)
	}

	// If the policy file was just updated, requeue to give selinuxd time to detect
	// the change and reinstall the policy before we check status and trigger reload.
	// Without this, we might trigger the reload job before selinuxd has processed the update.
	if policyUpdated {
		l.Info("Policy file updated, requeuing to allow selinuxd to process the change")

		return r.waitForSelinuxd(ctx, sp, nodeStatus)
	}

	return r.handlePolicyStatus(ctx, sp, nodeStatus, policyHash(cil), l)
}

// waitForSelinuxd marks the policy as being installed and checks again after
// selinuxdPollInterval.
func (r *ReconcileSelinux) waitForSelinuxd(
	ctx context.Context,
	sp selinuxprofileapi.SelinuxProfileObject,
	nodeStatus *nodestatus.StatusClient,
) (reconcile.Result, error) {
	if err := r.setNodeStatus(
		ctx, sp, nodeStatus, secprofnodestatusapi.ProfileStateInProgress,
	); err != nil {
		return reconcile.Result{}, err
	}

	return reconcile.Result{RequeueAfter: selinuxdPollInterval}, nil
}

// checkPreconditions returns true with the result of the reconcile if the
// policy is not to be installed now: selinuxd is not ready, the profile is
// disabled, partial or invalid.
func (r *ReconcileSelinux) checkPreconditions(
	ctx context.Context,
	sp selinuxprofileapi.SelinuxProfileObject,
	oh SelinuxObjectHandler,
	nodeStatus *nodestatus.StatusClient,
	l logr.Logger,
) (reconcile.Result, bool, error) {
	selinuxdReady, outage, err := r.selinuxdState(ctx)
	if err != nil {
		// The resyncs and the retries would report the same outage for
		// every profile again and again.
		if r.selinuxdReported.ShouldReport(client.ObjectKeyFromObject(sp), outage) {
			r.reportError(sp, reasonCannotContactSelinuxd, util.EventActionInstall, err.Error())
		}

		return reconcile.Result{}, true, fmt.Errorf("contacting selinuxd: %w", err)
	}

	// selinuxd starts up with the daemon, which polls it for every profile.
	// An event per poll and profile would only be noise, like for a deleted
	// profile.
	if !selinuxdReady {
		// Polled every selinuxdPollInterval, and never up on a node without
		// SELinux, so this is not worth an info log per profile.
		l.V(config.VerboseLevel).Info("selinuxd not yet up, requeue")

		return reconcile.Result{RequeueAfter: selinuxdPollInterval}, true, nil
	}

	if sp.IsDisabled() && !sp.IsPartial() {
		res, err := r.reconcileDisabledPolicy(ctx, sp, nodeStatus, l)

		return res, true, err
	}

	if valErr := oh.Validate(ctx); valErr != nil {
		res, err := r.handleValidationError(ctx, sp, nodeStatus, valErr)

		return res, true, err
	}

	if !sp.IsReconcilable() {
		l.V(config.VerboseLevel).Info("Profile is partial, skipping")

		return reconcile.Result{}, true, nil
	}

	return reconcile.Result{}, false, nil
}

// checkConflicts returns true if the policy name is taken, by a profile of the
// other kind or by a system module. The profile is enqueued again once the
// other profile is gone, and a system module needs a new name.
func (r *ReconcileSelinux) checkConflicts(
	ctx context.Context,
	sp selinuxprofileapi.SelinuxProfileObject,
	nodeStatus *nodestatus.StatusClient,
) (bool, error) {
	owner, found, err := r.policyOwner(ctx, sp)
	if err != nil {
		return true, err
	}

	if found {
		msg := fmt.Sprintf(
			"Policy %q of %s %s is already used by %s %s, rename one of them",
			sp.GetPolicyName(), kindOf(sp), sp.GetName(), kindOf(owner), owner.GetName(),
		)

		if err := r.setNodeStatusWithMessage(
			ctx, sp, nodeStatus, secprofnodestatusapi.ProfileStateError, msg,
		); err != nil {
			return true, err
		}

		// The watch on the other kind enqueues this profile once the owner
		// is gone.
		r.reportInstallError(sp, reasonPolicyNameConflict, msg)

		return true, nil
	}

	conflict, err := r.conflictsWithSystemModule(ctx, sp, nodeStatus)
	if err != nil {
		return true, err
	}

	if !conflict {
		return false, nil
	}

	msg := fmt.Sprintf(
		"Profile name %q conflicts with a system SELinux module on %s; "+
			"use a different name (e.g. %q)",
		sp.GetPolicyName(), r.nodeName, "custom-"+sp.GetPolicyName(),
	)

	if err := r.setNodeStatusWithMessage(
		ctx, sp, nodeStatus, secprofnodestatusapi.ProfileStateError, msg,
	); err != nil {
		return true, err
	}

	// The deletion of the profile tells the module in the store apart from
	// the one of an earlier release by it, see reconcileDeletePolicy.
	if err := nodeStatus.SetAnnotation(ctx, systemModuleConflictAnnotation, "true"); err != nil {
		return true, fmt.Errorf("recording the system module conflict: %w", err)
	}

	r.reportInstallError(sp, reasonSystemModuleConflict, msg)

	return true, nil
}

// waitForAncestors returns true with the result of the reconcile if the
// profiles the policy inherits from are not installed yet: the policy inherits
// their blocks, so it can only be installed after them. An installed policy
// whose file stays the same does not get installed again, so it neither waits
// for an inherited profile which is being updated nor fails with one which
// became unusable: its module stays loaded and enforced.
func (r *ReconcileSelinux) waitForAncestors(
	ctx context.Context,
	sp selinuxprofileapi.SelinuxProfileObject,
	oh SelinuxObjectHandler,
	nodeStatus *nodestatus.StatusClient,
	cil string,
	l logr.Logger,
) (reconcile.Result, bool, error) {
	if r.installedAndUnchanged(ctx, sp, nodeStatus, cil) {
		return reconcile.Result{}, false, nil
	}

	installed, err := r.inheritedProfilesInstalled(ctx, oh, l)
	if errors.Is(err, errInheritedProfileUnusable) {
		msg := fmt.Sprintf("Profile cannot be installed on %s: %s", r.nodeName, err.Error())

		if err := r.setNodeStatusWithMessage(
			ctx, sp, nodeStatus, secprofnodestatusapi.ProfileStateError, msg,
		); err != nil {
			return reconcile.Result{}, true, err
		}

		r.reportInstallError(sp, reasonCannotInstallPolicy, msg)

		// The inherited profile may still be fixed.
		return reconcile.Result{RequeueAfter: inheritRetryInterval}, true, nil
	}

	if err != nil {
		return reconcile.Result{}, true, fmt.Errorf("checking inherited profiles: %w", err)
	}

	if installed {
		return reconcile.Result{}, false, nil
	}

	// The state stays pending, because nothing got installed yet, see
	// conflictsWithSystemModule.
	if err := r.setNodeStatus(
		ctx, sp, nodeStatus, secprofnodestatusapi.ProfileStatePending,
	); err != nil {
		return reconcile.Result{}, true, err
	}

	return reconcile.Result{RequeueAfter: common.Wait}, true, nil
}

// installedAndUnchanged returns true if the node status tells that the policy
// is installed and the policy file on disk holds the CIL policy already.
func (r *ReconcileSelinux) installedAndUnchanged(
	ctx context.Context,
	sp selinuxprofileapi.SelinuxProfileObject,
	nodeStatus *nodestatus.StatusClient,
	cil string,
) bool {
	installed, err := nodeStatus.Matches(ctx, secprofnodestatusapi.ProfileStateInstalled)
	if err != nil || !installed {
		return false
	}

	content, err := os.ReadFile(r.policyPath(sp))

	return err == nil && bytes.Equal(content, []byte(cil))
}

// handlePolicyStatus records the status of the policy which selinuxd reports
// and reloads an installed policy, whose hash is hash, see policyHash.
func (r *ReconcileSelinux) handlePolicyStatus(
	ctx context.Context,
	sp selinuxprofileapi.SelinuxProfileObject,
	nodeStatus *nodestatus.StatusClient,
	hash string,
	l logr.Logger,
) (reconcile.Result, error) {
	l.V(config.VerboseLevel).Info("Checking if policy deployed", "policyName", sp.GetPolicyName())
	polStatus, err := getPolicyStatus(ctx, sp, r.httpc)

	if errors.Is(err, errPolicyNotFound) {
		return r.waitForSelinuxd(ctx, sp, nodeStatus)
	}

	if err != nil {
		r.reportError(sp, reasonCannotGetPolicyStatus, util.EventActionInstall, err.Error())

		return reconcile.Result{}, fmt.Errorf("looking up policy status: %w", err)
	}

	var (
		polState  secprofnodestatusapi.ProfileState
		message   string
		reloadRes reconcile.Result
		reloadErr error
		// reportInstalled tells to count and report the installation once
		// the node status records it, so that a failed status write does
		// not report it again on the retry.
		reportInstalled bool
	)

	switch polStatus.Status {
	case installedStatus:
		// A resync of the installed profile passes here again, which must
		// not report the installation again.
		alreadyInstalled, err := nodeStatus.Matches(ctx, secprofnodestatusapi.ProfileStateInstalled)
		if err != nil {
			return reconcile.Result{}, fmt.Errorf("getting the current node status: %w", err)
		}

		r.reported.Forget(client.ObjectKeyFromObject(sp))
		r.removalsCounted.Forget(client.ObjectKeyFromObject(sp))

		// The module is ours from now on, even if its reload keeps failing,
		// see conflictsWithSystemModule.
		if err := r.recordPolicyInstalled(ctx, sp, nodeStatus); err != nil {
			return reconcile.Result{}, err
		}

		// The new policy is not active until the kernel policy got
		// reloaded, so the profile is only installed once the reload is
		// recorded. A reload which is still running or gets retried
		// requeues the profile.
		reloadRes, reloadErr = r.reloadInstalledPolicy(ctx, sp, nodeStatus, hash, l)
		if reloadErr != nil || !reloadRes.IsZero() {
			polState, message = r.pendingReloadState(sp, hash, reloadErr)

			break
		}

		polState = secprofnodestatusapi.ProfileStateInstalled
		reportInstalled = !alreadyInstalled
	case failedStatus:
		polState = secprofnodestatusapi.ProfileStateError
		message = fmt.Sprintf(
			"Failed to save profile to disk on %s: %s",
			r.nodeName,
			polStatus.Msg,
		)

		r.reportInstallError(sp, reasonCannotInstallPolicy, message)
	}

	l.V(config.VerboseLevel).Info("Policy deployed", "status", polState)

	if err := r.setNodeStatusWithMessage(ctx, sp, nodeStatus, polState, message); err != nil {
		return reconcile.Result{}, err
	}

	if reportInstalled {
		evstr := "Successfully saved profile to disk on " + r.nodeName

		r.metrics.IncSelinuxProfileUpdate()
		common.RecordInstalled(r.record, sp, reasonInstalledPolicy, evstr)
	}

	return reloadRes, reloadErr
}

// recordPolicyInstalled records that selinuxd installed the policy of the
// generation of the profile, see policyInstalledAnnotation.
func (r *ReconcileSelinux) recordPolicyInstalled(
	ctx context.Context,
	sp selinuxprofileapi.SelinuxProfileObject,
	nodeStatus *nodestatus.StatusClient,
) error {
	generation := strconv.FormatInt(sp.GetGeneration(), 10)

	recorded, err := nodeStatus.GetAnnotation(ctx, policyInstalledAnnotation)
	if err != nil {
		return fmt.Errorf("getting the policy installed annotation: %w", err)
	}

	if recorded == generation {
		return nil
	}

	if err := nodeStatus.SetAnnotation(ctx, policyInstalledAnnotation, generation); err != nil {
		return fmt.Errorf("recording the installed policy: %w", err)
	}

	return nil
}

// pendingReloadState returns the node status of an installed policy whose
// reload is not recorded yet: an error while the reload jobs fail or cannot be
// created, like when an admission webhook denies them, and in progress while
// they run or their creation failed for a transient reason. The reload gets
// retried either way, and the status turns to installed once it succeeded.
func (r *ReconcileSelinux) pendingReloadState(
	sp selinuxprofileapi.SelinuxProfileObject, hash string, reloadErr error,
) (state secprofnodestatusapi.ProfileState, message string) {
	if failure := r.reloadFailure(sp, hash); failure != "" {
		return secprofnodestatusapi.ProfileStateError, failure
	}

	if errors.Is(reloadErr, errCreateReloadJob) && !transientError(reloadErr) {
		return secprofnodestatusapi.ProfileStateError, fmt.Sprintf(
			"Cannot create the reload job of the kernel policy on %s, retrying: %s",
			r.nodeName, reloadErr.Error(),
		)
	}

	return secprofnodestatusapi.ProfileStateInProgress,
		"Waiting for the reload of the kernel policy on " + r.nodeName
}

// transientError returns true for the errors of the API server or the
// connection to it which go away on their own.
func transientError(err error) bool {
	var netErr net.Error

	return errors.As(err, &netErr) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		kerrors.IsServerTimeout(err) || kerrors.IsTimeout(err) ||
		kerrors.IsTooManyRequests(err) || kerrors.IsServiceUnavailable(err) ||
		kerrors.IsInternalError(err) || kerrors.IsConflict(err)
}

// reconcileDisabledPolicy removes the policy of a disabled profile, which the
// node may have installed before the profile got disabled.
func (r *ReconcileSelinux) reconcileDisabledPolicy(
	ctx context.Context,
	sp selinuxprofileapi.SelinuxProfileObject,
	nodeStatus *nodestatus.StatusClient,
	l logr.Logger,
) (reconcile.Result, error) {
	return common.ReconcileDisabled(
		ctx, sp, nodeStatus, l, r.errorReporter(), deletionReasons(),
		common.Removal{
			Installed: func(state secprofnodestatusapi.ProfileState) (bool, error) {
				return r.policyInstalled(ctx, sp, nodeStatus, state)
			},
			Remove: func() (reconcile.Result, error) {
				return r.reconcileDeletePolicy(ctx, sp, nodeStatus, l)
			},
			// The policy is not on the node anymore until it gets written
			// and installed again.
			AfterRemove: func() error {
				return nodeStatus.SetAnnotations(ctx, map[string]string{
					policyWrittenAnnotation:           "",
					policyInstalledAnnotation:         "",
					reloadInstallGenerationAnnotation: "",
					reloadInstallPolicyHashAnnotation: "",
				})
			},
		},
	)
}

// policyInstalled returns true if the node may have installed the policy of
// the profile: its file is on disk, the node status in state moved past
// pending, which it only does after the policy file got written, see
// conflictsWithSystemModule, or the node status tells that the policy file
// got written, see policyMayBeWritten. The latter covers a policy which got
// installed before its profile failed, and whose file got lost with the
// emptyDir of a restarted SPOd pod. A policy which belongs to the profile of
// the other kind is not the one of this profile.
func (r *ReconcileSelinux) policyInstalled(
	ctx context.Context,
	sp selinuxprofileapi.SelinuxProfileObject,
	nodeStatus *nodestatus.StatusClient,
	state secprofnodestatusapi.ProfileState,
) (bool, error) {
	_, statErr := os.Stat(r.policyPath(sp))
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return false, fmt.Errorf("checking policy file: %w", statErr)
	}

	if statErr != nil &&
		state != secprofnodestatusapi.ProfileStateInProgress &&
		state != secprofnodestatusapi.ProfileStateInstalled &&
		!r.policyMayBeWritten(ctx, nodeStatus) {
		return false, nil
	}

	_, found, err := r.policyOwner(ctx, sp)
	if err != nil {
		return false, err
	}

	return !found, nil
}

// conflictsWithSystemModule returns true if a module with the name of the
// policy is installed on the node which this operator did not install. The
// module is ours if the policy file is on disk, or if the node status shows
// that the policy got installed on the node before, for example by a SPOd pod
// which has been replaced since. The node status moves past pending only
// after the policy file got written, and it records the reload of an
// installation even if the profile failed afterwards.
func (r *ReconcileSelinux) conflictsWithSystemModule(
	ctx context.Context,
	sp selinuxprofileapi.SelinuxProfileObject,
	nodeStatus *nodestatus.StatusClient,
) (bool, error) {
	// The policy file gets checked first, because scanning the module store
	// is more expensive and the file exists on every resync of an installed
	// profile.
	_, statErr := os.Stat(r.policyPath(sp))
	if statErr == nil {
		return false, nil
	}

	if !isSELinuxModuleInstalled(r.selinuxModuleStorePath(), sp.GetPolicyName()) {
		return false, nil
	}

	if !errors.Is(statErr, os.ErrNotExist) {
		return false, fmt.Errorf("checking policy file: %w", statErr)
	}

	state, err := nodeStatus.State(ctx)
	if err != nil && !kerrors.IsNotFound(err) {
		return false, fmt.Errorf("getting node status: %w", err)
	}

	// A profile which failed or waits for its inherited profiles after it
	// got installed keeps its module when the emptyDir of a restarted SPOd
	// pod loses the policy file. The reload of the installation is only
	// recorded once selinuxd installed the policy, unlike the written policy
	// file, which may have failed to install. It is removed with the policy,
	// so it does not outlive a disabled profile.
	// A policy whose reload keeps failing is installed as well, see
	// policyInstalledAnnotation.
	for _, annotation := range []string{reloadInstallGenerationAnnotation, policyInstalledAnnotation} {
		installed, err := nodeStatus.GetAnnotation(ctx, annotation)
		if err != nil && !kerrors.IsNotFound(err) {
			return false, fmt.Errorf("getting the %s annotation: %w", annotation, err)
		}

		if installed != "" {
			return false, nil
		}
	}

	switch state {
	case secprofnodestatusapi.ProfileStateInProgress,
		secprofnodestatusapi.ProfileStateInstalled,
		secprofnodestatusapi.ProfileStateTerminating:
		return false, nil
	case secprofnodestatusapi.ProfileStatePending,
		secprofnodestatusapi.ProfileStateError,
		secprofnodestatusapi.ProfileStatePartial,
		secprofnodestatusapi.ProfileStateDisabled:
		return true, nil
	default:
		return true, nil
	}
}

// setNodeStatus sets the node status and reports a failure.
func (r *ReconcileSelinux) setNodeStatus(
	ctx context.Context,
	sp selinuxprofileapi.SelinuxProfileObject,
	nodeStatus *nodestatus.StatusClient,
	state secprofnodestatusapi.ProfileState,
) error {
	return r.setNodeStatusWithMessage(ctx, sp, nodeStatus, state, "")
}

// setNodeStatusWithMessage is setNodeStatus with a message which tells why
// the profile is in the state, see nodestatus.StatusClient.SetNodeStatusWithMessage.
func (r *ReconcileSelinux) setNodeStatusWithMessage(
	ctx context.Context,
	sp selinuxprofileapi.SelinuxProfileObject,
	nodeStatus *nodestatus.StatusClient,
	state secprofnodestatusapi.ProfileState,
	message string,
) error {
	return r.errorReporter().SetNodeStatus(
		ctx, nodeStatus, sp, reasonCannotUpdatePolicyStatus, state, message,
	)
}

// handleValidationError marks a profile which failed validation. Failures
// caused by the API server are retried with backoff, and a missing inherited
// profile is checked again later, because it may still be created.
func (r *ReconcileSelinux) handleValidationError(
	ctx context.Context,
	sp selinuxprofileapi.SelinuxProfileObject,
	nodeStatus *nodestatus.StatusClient,
	valErr error,
) (reconcile.Result, error) {
	if errors.Is(valErr, errTemporaryValidation) {
		return reconcile.Result{}, fmt.Errorf("validating profile: %w", valErr)
	}

	evstr := fmt.Sprintf("Profile failed validation on %s: %s", r.nodeName, valErr.Error())

	if err := r.setNodeStatusWithMessage(
		ctx,
		sp,
		nodeStatus,
		secprofnodestatusapi.ProfileStateError,
		evstr,
	); err != nil {
		return reconcile.Result{}, err
	}

	r.reportInstallError(sp, reasonCannotInstallPolicy, evstr)

	if errors.Is(valErr, errInheritNotFound) {
		return reconcile.Result{RequeueAfter: inheritRetryInterval}, nil
	}

	return reconcile.Result{}, nil
}

// inheritingHandler is implemented by object handlers whose policies inherit
// from other profiles of the operator.
type inheritingHandler interface {
	inheritedProfiles() []selinuxprofileapi.SelinuxProfileObject
}

// inheritedProfilesInstalled returns true if every profile of the operator
// which the policy inherits from is installed on this node.
func (r *ReconcileSelinux) inheritedProfilesInstalled(
	ctx context.Context, oh SelinuxObjectHandler, l logr.Logger,
) (bool, error) {
	ih, ok := oh.(inheritingHandler)
	if !ok {
		return true, nil
	}

	for _, ancestor := range ih.inheritedProfiles() {
		// A profile which is not installed now will never be without a change.
		if !ancestor.IsReconcilable() || !ancestor.GetDeletionTimestamp().IsZero() {
			return false, fmt.Errorf(
				"%w: %s is disabled, partial or being deleted",
				errInheritedProfileUnusable, ancestor.GetName(),
			)
		}

		nsc, err := nodestatus.NewForProfileOnNode(ancestor, r.client, r.nodeName)
		if err != nil {
			return false, fmt.Errorf(
				"creating node status client for %s: %w",
				ancestor.GetName(),
				err,
			)
		}

		state, err := nsc.State(ctx)
		if err != nil && !kerrors.IsNotFound(err) {
			return false, fmt.Errorf("getting node status of %s: %w", ancestor.GetName(), err)
		}

		// The module of an ancestor which selinuxd installed is in the store,
		// even while the reload of the kernel policy with it is pending or
		// fails, which a policy inheriting from it needs only.
		if state != secprofnodestatusapi.ProfileStateInstalled {
			installed, err := nsc.GetAnnotation(ctx, policyInstalledAnnotation)
			if err != nil && !kerrors.IsNotFound(err) {
				return false, fmt.Errorf(
					"getting the installed policy of %s: %w",
					ancestor.GetName(),
					err,
				)
			}

			if installed == strconv.FormatInt(ancestor.GetGeneration(), 10) {
				continue
			}
		}

		if state == secprofnodestatusapi.ProfileStateError {
			return false, fmt.Errorf(
				"%w: %s failed to install", errInheritedProfileUnusable, ancestor.GetName(),
			)
		}

		if state != secprofnodestatusapi.ProfileStateInstalled {
			l.Info("Waiting for inherited profile to be installed", "inherited", ancestor.GetName())

			return false, nil
		}
	}

	return true, nil
}

// errCreateReloadJob is returned if the reload job cannot be created.
var errCreateReloadJob = errors.New("creating policy reload job")

// reloadKind describes the reload of the kernel policy after an installation
// or a removal of the policy.
type reloadKind struct {
	// action is the action label of the reload jobs.
	action string
	// annotation of the node status records the reloaded generation.
	annotation string
	// hashAnnotation of the node status records the hash of the reloaded
	// policy, if the reload depends on the content of the policy.
	hashAnnotation string
	// eventAction is the action of the events about the reload.
	eventAction string
	// waitForCompletion records the reload only once the job completed, and
	// replaces a failed job. Otherwise the reload is recorded once the job
	// exists, even if it failed.
	waitForCompletion bool
	// removesModule makes the job remove the module of the policy from the
	// module store before the reload. Only its own job does that, so the
	// reload jobs of other policies do not count for it.
	removesModule bool
}

var (
	// installReload waits for the reload job: until it completed the new
	// policy is not active, and a failed job has to be retried.
	installReload = reloadKind{
		action:            "install",
		annotation:        reloadInstallGenerationAnnotation,
		hashAnnotation:    reloadInstallPolicyHashAnnotation,
		eventAction:       util.EventActionInstall,
		waitForCompletion: true,
	}

	// removeReload does not hold up the deletion of the profile until the job
	// completed: until then the kernel only keeps the removed module loaded,
	// which nothing uses anymore.
	removeReload = reloadKind{
		action:      "remove",
		annotation:  reloadRemoveGenerationAnnotation,
		eventAction: util.EventActionRemove,
	}

	// removeModuleReload removes a module which selinuxd does not know
	// anymore, see moduleLeftBehind. Unlike removeReload it holds up the
	// deletion of the profile until the job completed: otherwise the module
	// would stay in the store for good, where it conflicts with a profile of
	// the same name created later.
	removeModuleReload = reloadKind{
		action:            "remove-module",
		annotation:        reloadRemoveModuleGenerationAnnotation,
		eventAction:       util.EventActionRemove,
		waitForCompletion: true,
		removesModule:     true,
	}
)

// reloadPolicy makes sure that a job reloads the kernel policy once per
// generation of the profile and action, which it records in the annotations of
// the node status. The reload of an installation depends on the hash of the
// policy as well: an update of the operator can change the policy of a
// generation, which selinuxd installs again. A reload which an earlier
// release recorded without the hash gets done once more. A job of the node
// which completed after the reload became necessary did the reload already,
// see existingReloadJob. It requeues while another reload job runs on the
// node, so that the profiles of the node share the reloads, and while the job
// of an installation runs, which only the resyncs of the daemon cache would
// check otherwise. A failed job of an installation is deleted, and a new one
// gets created after a backoff, see retryFailedReload. A failure to record the
// reload is returned, so that the reconcile retries: the job carries the
// generation, so the retry does not create another one.
func (r *ReconcileSelinux) reloadPolicy(
	ctx context.Context,
	sp selinuxprofileapi.SelinuxProfileObject,
	nodeStatus *nodestatus.StatusClient,
	kind reloadKind,
	hash string,
	l logr.Logger,
) (reconcile.Result, error) {
	action, annotation := kind.action, kind.annotation
	generation := sp.GetGeneration()
	reloadGeneration := strconv.FormatInt(generation, 10)

	lastReloadGeneration, err := nodeStatus.GetAnnotation(ctx, annotation)
	if err != nil {
		l.Error(err, "Failed to read reload generation annotation")
	}

	lastReloadHash := ""
	if kind.hashAnnotation != "" {
		if lastReloadHash, err = nodeStatus.GetAnnotation(ctx, kind.hashAnnotation); err != nil {
			l.Error(err, "Failed to read reload hash annotation")
		}
	}

	// The hash of a kind without a hash annotation only tells its jobs and
	// failures apart, see removeLeftoverModule.
	if lastReloadGeneration == reloadGeneration &&
		(kind.hashAnnotation == "" || lastReloadHash == hash) {
		l.V(config.VerboseLevel).Info("Reload already performed for policy generation, skipping",
			"generation", reloadGeneration, "policyName", sp.GetPolicyName(), "action", action)

		return reconcile.Result{}, nil
	}

	neededSince := r.reloadNeededSince(sp.GetUID(), kind, generation, hash, time.Now())

	// The resyncs of the daemon cache reconcile the profile while a failed
	// reload waits for its retry, which must not create a job each time.
	if wait := r.reloadRetryDelay(sp, hash, time.Now()); wait > 0 {
		l.Info("Waiting to retry the failed policy reload",
			"generation", reloadGeneration, "policyName", sp.GetPolicyName(), "retryAfter", wait)

		return reconcile.Result{RequeueAfter: wait}, nil
	}

	state, failure, err := r.createPolicyReloadJob(
		ctx, sp.GetPolicyName(), kind, sp.GetUID(), generation, hash, neededSince, l,
	)
	if err != nil {
		return reconcile.Result{}, fmt.Errorf("%w: %w", errCreateReloadJob, err)
	}

	switch state {
	case reloadJobBusy:
		return reconcile.Result{RequeueAfter: reloadJobRetryInterval}, nil
	case reloadJobFailed:
		return r.retryFailedReload(sp, kind, hash, failure, l), nil
	case reloadJobCreated, reloadJobRunning:
		if kind.waitForCompletion {
			return reconcile.Result{RequeueAfter: reloadJobRetryInterval}, nil
		}
	case reloadJobDone:
		r.forgetReloadFailures(client.ObjectKeyFromObject(sp))
	}

	// A foreground deletion removes the node status before the profile, so
	// there is nothing to record the reload in. The label of the job still
	// keeps a retry from creating another one.
	reloaded := map[string]string{annotation: reloadGeneration}
	if kind.hashAnnotation != "" {
		reloaded[kind.hashAnnotation] = hash
	}

	if err := nodeStatus.SetAnnotations(ctx, reloaded); err != nil && !kerrors.IsNotFound(err) {
		return reconcile.Result{}, fmt.Errorf(
			"recording the %s reload of generation %s: %w", action, reloadGeneration, err,
		)
	}

	// A removed policy does not need the reload of its installation anymore.
	if kind.action != installReload.action {
		r.forgetReloadNeeds(sp.GetUID(), installReload, removeReload, removeModuleReload)
	} else {
		r.forgetReloadNeeds(sp.GetUID(), kind)
	}

	return reconcile.Result{}, nil
}

// retryFailedReload counts the failed reload job of the generation and policy
// hash of the profile and returns when to create a new one. The first failure
// of a generation and hash gets reported, the further ones only get logged, so that a
// reload which keeps failing does not flood the profile with events.
func (r *ReconcileSelinux) retryFailedReload(
	sp selinuxprofileapi.SelinuxProfileObject, kind reloadKind, hash, reason string, l logr.Logger,
) reconcile.Result {
	failures, delay := r.recordReloadFailure(sp, hash, reason, time.Now())

	l.Info("Policy reload job failed, retrying",
		"policyName", sp.GetPolicyName(), "failures", failures, "retryAfter", delay,
		"reason", reason)

	if failures == 1 {
		r.reportError(sp, reasonCannotReloadPolicy, kind.eventAction, fmt.Sprintf(
			"Policy reload job failed on %s, retrying: %s", r.nodeName, reason,
		))
	}

	return reconcile.Result{RequeueAfter: delay}
}

// reloadInstalledPolicy reloads the kernel policy after the installation of a
// new policy generation. On RHEL 9 and OpenShift 4.20+, semodule -i no longer
// reloads the in-memory policy. The module is installed even if this fails,
// just not active yet, so the reload gets retried: with backoff if the job
// cannot be created or the job of the generation failed, and after
// reloadJobRetryInterval while a reload job of the policy is still running.
// A zero result without an error tells that the reload is recorded.
func (r *ReconcileSelinux) reloadInstalledPolicy(
	ctx context.Context,
	sp selinuxprofileapi.SelinuxProfileObject,
	nodeStatus *nodestatus.StatusClient,
	hash string,
	l logr.Logger,
) (reconcile.Result, error) {
	res, err := r.reloadPolicy(ctx, sp, nodeStatus, installReload, hash, l)
	if errors.Is(err, errCreateReloadJob) {
		l.Error(
			err,
			"Failed to create policy reload job, the policy is not active until it got reloaded, retrying",
		)
		// Reported once per generation of the profile, like a failed job,
		// see retryFailedReload, while the creation gets retried.
		if r.reloadCreationReported.ShouldReport(
			client.ObjectKeyFromObject(sp),
			profileGeneration{uid: sp.GetUID(), generation: sp.GetGeneration()},
		) {
			r.reportError(sp, reasonCannotReloadPolicy, util.EventActionInstall, fmt.Sprintf(
				"Failed to create policy reload job on %s: %s", r.nodeName, err.Error(),
			))
		}
	}

	return res, err
}

// policyHash returns the hash of the CIL policy which tells apart the reloads
// of the installed policy. It is short enough to be a label value.
func policyHash(cil string) string {
	sum := sha256.Sum256([]byte(cil))

	return hex.EncodeToString(sum[:16])
}

// writePolicyFile writes the policy file with the CIL policy to the drop
// directory if the content differs. It returns true if the file got written.
func (r *ReconcileSelinux) writePolicyFile(
	sp selinuxprofileapi.SelinuxProfileObject,
	cil string,
	l logr.Logger,
) (bool, error) {
	const filePermissions = 0o600

	policyPath := r.policyPath(sp)

	written, err := util.WriteFileIfChanged(policyPath, []byte(cil), filePermissions)
	if err != nil {
		return false, fmt.Errorf("writing policy file: %w", err)
	}

	if written {
		l.Info("Wrote policy file", "policyPath", policyPath)
	}

	return written, nil
}

func (r *ReconcileSelinux) reconcileDeletePolicy(
	ctx context.Context,
	sp selinuxprofileapi.SelinuxProfileObject,
	nodeStatus *nodestatus.StatusClient,
	l logr.Logger,
) (reconcile.Result, error) {
	// A policy which the node status tells this node never wrote, like a
	// partial profile of a recording or one which only failed its
	// validation, was never installed, so it needs neither selinuxd nor a
	// privileged reload.
	// The module in the store of a profile which conflicted with a system
	// module is the system one.
	if r.policyNeverWritten(ctx, nodeStatus) {
		gone, goneErr := r.policyGone(sp, l)
		if goneErr != nil {
			return reconcile.Result{}, goneErr
		}

		if !gone {
			conflict, err := nodeStatus.GetAnnotation(ctx, systemModuleConflictAnnotation)
			gone = err == nil && conflict != "" && r.policyFileMissing(sp)
		}

		if gone {
			l.Info("Policy was never written on the node, not removing it")

			return reconcile.Result{}, nil
		}
	}

	selinuxdReady, err := r.selinuxdUp(ctx)
	if (err != nil || !selinuxdReady) && !r.policyMayBeWritten(ctx, nodeStatus) {
		// A node without SELinux never gets a ready selinuxd, but it never
		// wrote the policy either. Waiting for selinuxd would keep the
		// profile from being removed for good. A policy which got written
		// may have been installed, and has to be removed and reloaded by
		// selinuxd even if its file and module are gone already. Only a
		// module store which can be read tells that the module is gone.
		if gone, goneErr := r.policyGone(sp, l); goneErr != nil {
			return reconcile.Result{}, goneErr
		} else if gone {
			l.Info("Policy was never written on the node, not waiting for selinuxd")

			return reconcile.Result{}, nil
		}
	}

	if err != nil {
		return reconcile.Result{}, fmt.Errorf("contacting selinuxd: %w", err)
	}

	if !selinuxdReady {
		// Polled every selinuxdPollInterval, and never up on a node without
		// SELinux, so this is not worth an info log per profile.
		l.V(config.VerboseLevel).Info("selinuxd not yet up, requeue")

		return reconcile.Result{RequeueAfter: selinuxdPollInterval}, nil
	}

	leftover := r.moduleLeftBehind(ctx, sp, nodeStatus)

	// semodule cannot remove a module which another installed module
	// inherits, and selinuxd does not retry a removal which failed. The
	// policy stays until the policies which inherit it are gone. A policy
	// which this node never wrote, like one which conflicts with a system
	// module, is not installed and blocks nothing.
	if _, statErr := os.Stat(r.policyPath(sp)); statErr == nil || leftover {
		inheritor, err := r.inheritingProfile(ctx, sp)
		if err != nil {
			return reconcile.Result{}, err
		}

		if inheritor != "" {
			l.Info("Keeping the policy inherited by another profile", "name", inheritor)

			return reconcile.Result{RequeueAfter: common.InUseRetry}, nil
		}
	}

	res, err := r.reconcileDeletePolicyFile(sp, l)
	if res.RequeueAfter > 0 || err != nil {
		return res, err
	}

	l.Info("Checking if policy is removed", "policyName", sp.GetPolicyName())
	polStatus, err := getPolicyStatus(ctx, sp, r.httpc)

	if errors.Is(err, errPolicyNotFound) {
		// selinuxd only removes the module of a policy file which it saw,
		// which a selinuxd started after the policy file got lost never did.
		// The module is gone from the store once the job removed it, which
		// still reloads the policy then, see removeModuleReload. Without a
		// readable store, moduleLeftBehind does not change its answer while
		// the job runs.
		if !leftover && r.moduleStoreReadable() {
			if leftover, err = r.reloadJobExists(ctx, sp, removeModuleReload); err != nil {
				return reconcile.Result{}, err
			}
		}

		if leftover {
			return r.removeLeftoverModule(ctx, sp, nodeStatus, l)
		}

		// The reload is needed even if this profile never triggered one: the
		// reload of any other profile loads the whole policy store, and
		// releases before the reload annotation did not record one.
		//
		// Policy was successfully removed, trigger a reload to update kernel policy
		return r.reloadRemovedPolicy(ctx, sp, nodeStatus, l)
	}

	if err != nil {
		// The caller reports the error, see common.ReconcileDeletion.
		return reconcile.Result{}, fmt.Errorf("looking up policy status: %w", err)
	}

	switch polStatus.Status {
	case installedStatus:
		l.Info("Policy still installed, requeue")

		return reconcile.Result{RequeueAfter: selinuxdPollInterval}, nil
	case failedStatus:
		// selinuxd keeps a Failed status from an earlier install until it
		// processes the removal of the policy file, and it keeps the last
		// status if removing the module fails. The removal is only done
		// once the module is gone from the module store.
		policyName := sp.GetPolicyName()
		if isSELinuxModuleInstalled(r.selinuxModuleStorePath(), policyName) {
			return reconcile.Result{}, fmt.Errorf(
				"%w %s on %s: %s",
				errPolicyRemovalFailed,
				sp.GetPolicyName(),
				r.nodeName,
				polStatus.Msg,
			)
		}

		l.Info("Policy reported as failed but the module is not installed")
	}

	r.countRemoval(sp)
	l.Info("Policy removed")

	return reconcile.Result{}, nil
}

// policyMayBeWritten returns true unless the node status tells that the node
// never wrote the policy file, see policyWrittenAnnotation. A reload of the
// installed policy, which earlier releases recorded without the annotation,
// tells that it got written as well. A node status which cannot be read tells
// nothing, so the policy may be written. A node status which is gone, like
// after a foreground deletion, which removes it before the profile, does not
// tell either. It is handled like the status of an earlier release, which
// leaves it to the policy file and the module store, see policyGone.
func (r *ReconcileSelinux) policyMayBeWritten(
	ctx context.Context, nodeStatus *nodestatus.StatusClient,
) bool {
	mayBeWritten := func(key string) bool {
		value, err := nodeStatus.GetAnnotation(ctx, key)
		if err != nil {
			return !kerrors.IsNotFound(err)
		}

		return value != ""
	}

	return mayBeWritten(policyWrittenAnnotation) ||
		mayBeWritten(reloadInstallGenerationAnnotation)
}

// policyNeverWritten returns true if the node status exists and tells that
// the node never wrote the policy file, see policyMayBeWritten. A node status
// which is gone, like after a foreground deletion, or which cannot be read
// tells nothing: the policy may have been installed and need a reload after
// its removal.
func (r *ReconcileSelinux) policyNeverWritten(
	ctx context.Context, nodeStatus *nodestatus.StatusClient,
) bool {
	for _, key := range []string{policyWrittenAnnotation, reloadInstallGenerationAnnotation} {
		value, err := nodeStatus.GetAnnotation(ctx, key)
		if err != nil || value != "" {
			return false
		}
	}

	return true
}

// policyFileMissing returns true if the policy file of the profile is not on
// the node.
func (r *ReconcileSelinux) policyFileMissing(sp selinuxprofileapi.SelinuxProfileObject) bool {
	_, err := os.Stat(r.policyPath(sp))

	return errors.Is(err, os.ErrNotExist)
}

// policyGone returns true if neither the policy file nor the module of the
// profile is on the node. A module store which cannot be read may still hold
// the module, which is not gone then: dropping the finalizer would leave the
// module loaded for good.
func (r *ReconcileSelinux) policyGone(
	sp selinuxprofileapi.SelinuxProfileObject, l logr.Logger,
) (bool, error) {
	if _, err := os.Stat(r.policyPath(sp)); err == nil {
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("checking policy file: %w", err)
	}

	installed, err := selinuxModuleInstalled(
		r.selinuxModuleStorePath(), sp.GetPolicyName(),
	)
	if err != nil {
		l.V(config.VerboseLevel).Info(
			"Cannot tell if the module is installed, waiting for selinuxd", "error", err.Error(),
		)

		return false, nil
	}

	return !installed, nil
}

// countRemoval counts the removal of the policy in the metrics, unless it got
// counted since the policy got installed last. It reports whether it counted
// the removal.
func (r *ReconcileSelinux) countRemoval(sp selinuxprofileapi.SelinuxProfileObject) bool {
	if !r.removalsCounted.ShouldReport(client.ObjectKeyFromObject(sp), sp.GetUID()) {
		return false
	}

	r.metrics.IncSelinuxProfileDelete()

	return true
}

// reloadRemovedPolicy reloads the kernel policy after the removal of the
// policy, which keeps the removed module loaded until then.
func (r *ReconcileSelinux) reloadRemovedPolicy(
	ctx context.Context,
	sp selinuxprofileapi.SelinuxProfileObject,
	nodeStatus *nodestatus.StatusClient,
	l logr.Logger,
) (reconcile.Result, error) {
	res, err := r.reloadPolicy(ctx, sp, nodeStatus, removeReload, "", l)
	if errors.Is(err, errCreateReloadJob) {
		// Unlike a running job, a failure to create one may not go away, and
		// it must not keep the profile from being removed.
		l.Error(err, "Failed to create policy reload job after removal")
		r.reportError(sp, reasonCannotReloadPolicy, util.EventActionRemove, fmt.Sprintf(
			"Failed to create policy reload job after removal on %s: %s", r.nodeName, err.Error(),
		))

		res, err = reconcile.Result{}, nil
	}

	// A requeue means that a reload job of another generation still runs. A
	// retried deletion passes here again after the reload, which must not
	// count the removal again.
	if err == nil && res.IsZero() && r.countRemoval(sp) {
		l.Info("Policy removed")
	}

	return res, err
}

// moduleLeftBehind returns true if the module of the policy may be in the
// module store at a priority of selinuxd while its policy file is gone, and
// the node status tells that this node wrote the policy. That happens when the
// policy file got lost with the emptyDir of a replaced SPOd pod: selinuxd only
// removes the module of a policy file which it saw being deleted. A module of
// a node status which recorded a conflict with a system module, or which
// tells nothing, may be a system module, which must stay, like a module at
// another priority. A module store which cannot be read, which it usually
// cannot without root, does not tell whether the module is there: unless this
// daemon removed the policy file itself, see removedPolicyFiles, the module
// may have been left, and the reload job which removes it does nothing
// without it, see removeModuleScript.
func (r *ReconcileSelinux) moduleLeftBehind(
	ctx context.Context,
	sp selinuxprofileapi.SelinuxProfileObject,
	nodeStatus *nodestatus.StatusClient,
) bool {
	if !r.policyFileMissing(sp) || !r.policyMayBeWritten(ctx, nodeStatus) {
		return false
	}

	if conflict, err := nodeStatus.GetAnnotation(ctx, systemModuleConflictAnnotation); err != nil ||
		conflict != "" {
		return false
	}

	installed, err := selinuxModuleInstalledAt(
		r.selinuxModuleStorePath(), sp.GetPolicyName(), selinuxdModulePriorities,
	)
	if err != nil {
		removedUID, removed := r.removedPolicyFiles.Reported(client.ObjectKeyFromObject(sp))

		return !removed || removedUID != sp.GetUID()
	}

	return installed
}

// moduleStoreReadable returns true if the module store can be read, which it
// usually cannot without root.
func (r *ReconcileSelinux) moduleStoreReadable() bool {
	_, err := selinuxModuleInstalledAt(r.selinuxModuleStorePath(), "", selinuxdModulePriorities)

	return err == nil
}

// maxRemoveModuleFailures is the number of failed reload jobs after which the
// deletion leaves a module in the store which it cannot remove, like one which
// a leftover module of a profile which is gone inherits. The failures back off
// up to a couple of minutes, see reloadRetryInterval.
const maxRemoveModuleFailures = 5

// removeLeftoverModule removes the module which selinuxd left in the store,
// see moduleLeftBehind, with a reload job, and reloads the kernel policy. The
// deletion of the profile waits for it, see removeModuleReload, unless the
// removal failed maxRemoveModuleFailures times: then the module stays, which
// gets reported once, and the deletion goes on like for a removed module.
func (r *ReconcileSelinux) removeLeftoverModule(
	ctx context.Context,
	sp selinuxprofileapi.SelinuxProfileObject,
	nodeStatus *nodestatus.StatusClient,
	l logr.Logger,
) (reconcile.Result, error) {
	// The action tells the failed jobs apart from the ones of the reload
	// after the removal, which does not wait for the backoff of the removal.
	hash := removeModuleReload.action

	if failures, reason := r.reloadFailureCount(sp, hash); failures >= maxRemoveModuleFailures {
		if r.leftoverReported.ShouldReport(client.ObjectKeyFromObject(sp), sp.GetUID()) {
			msg := fmt.Sprintf(
				"Leaving the SELinux module %s in the module store of %s after %d failed removals, "+
					"remove it with semodule -r: %s",
				sp.GetPolicyName(),
				r.nodeName,
				failures,
				reason,
			)
			l.Info(msg)
			r.reportError(sp, reasonCannotRemovePolicy, util.EventActionRemove, msg)
		}

		return r.reloadRemovedPolicy(ctx, sp, nodeStatus, l)
	}

	l.Info("Removing the module which selinuxd left in the store", "policyName", sp.GetPolicyName())

	res, err := r.reloadPolicy(ctx, sp, nodeStatus, removeModuleReload, hash, l)
	if errors.Is(err, errReloadJobRejected) {
		// Like a failed job, a job whose creation got rejected, like because
		// of a quota, backs off and counts for maxRemoveModuleFailures.
		l.Error(err, "Failed to create the job which removes the module, retrying")

		return r.retryFailedReload(sp, removeModuleReload, hash, err.Error(), l), nil
	}

	if errors.Is(err, errCreateReloadJob) {
		// A failure to talk to the API server, like a timeout while listing
		// the reload jobs, does not tell anything about the removal, so it
		// backs off without counting for maxRemoveModuleFailures.
		failures, _ := r.reloadFailureCount(sp, hash)
		delay := reloadRetryInterval(max(failures, 1))
		l.Error(err, "Failed to create the job which removes the module, retrying",
			"retryAfter", delay)

		return reconcile.Result{RequeueAfter: delay}, nil
	}

	if err == nil && res.IsZero() && r.countRemoval(sp) {
		l.Info("Policy removed")
	}

	return res, err
}

// inheritingProfile returns the name of a profile whose policy on this node
// inherits the one of sp, or an empty string if there is none. The policy file
// of a profile tells it, like the module which selinuxd installed from it, and
// not its spec, which may have changed or failed to validate since. A profile
// without policy file, like after a restart of the daemon, whose policy no
// longer translates, may still have its module installed, so its spec tells it
// while the module store holds that module. A policy file which outlived its
// profile does not count.
func (r *ReconcileSelinux) inheritingProfile(
	ctx context.Context, sp selinuxprofileapi.SelinuxProfileObject,
) (string, error) {
	if _, ok := sp.(*selinuxprofileapi.SelinuxProfile); !ok {
		return "", nil
	}

	inherit := regexp.MustCompile(
		`\(blockinherit\s+` + regexp.QuoteMeta(sp.GetPolicyName()) + `\s*\)`,
	)

	profiles := &selinuxprofileapi.SelinuxProfileList{}
	if err := r.client.List(ctx, profiles); err != nil {
		return "", fmt.Errorf("listing the SelinuxProfiles: %w", err)
	}

	for i := range profiles.Items {
		other := &profiles.Items[i]
		if other.GetPolicyName() == sp.GetPolicyName() {
			continue
		}

		inherits, err := r.policyInherits(ctx, other, inherit, func() bool {
			return slices.ContainsFunc(
				other.Spec.Inherit,
				func(ref selinuxprofileapi.PolicyRef) bool {
					return ref.Kind == selinuxprofileapi.SelinuxProfilePolicyKind &&
						ref.Name == sp.GetName()
				},
			)
		})
		if err != nil {
			return "", err
		}

		if inherits {
			return other.GetName(), nil
		}
	}

	rawProfiles := &selinuxprofileapi.RawSelinuxProfileList{}
	if err := r.client.List(ctx, rawProfiles); err != nil {
		return "", fmt.Errorf("listing the RawSelinuxProfiles: %w", err)
	}

	for i := range rawProfiles.Items {
		other := &rawProfiles.Items[i]
		if other.GetPolicyName() == sp.GetPolicyName() {
			continue
		}

		inherits, err := r.policyInherits(ctx, other, inherit, func() bool {
			return inherit.MatchString(other.Spec.Policy)
		})
		if err != nil {
			return "", err
		}

		if inherits {
			return other.GetName(), nil
		}
	}

	return "", nil
}

// policyInherits reports whether the policy file of the profile matches
// inherit, or, without a policy file, whether specInherits while its module
// may be installed on this node. A profile without module, like a disabled,
// partial or pending one, or one which failed before it got installed,
// inherits nothing on this node. The module store tells whether the module is
// installed, and the node status of the profile tells it if the store cannot
// be read, which it usually cannot without root, see policyMayBeWritten.
func (r *ReconcileSelinux) policyInherits(
	ctx context.Context,
	sp selinuxprofileapi.SelinuxProfileObject,
	inherit *regexp.Regexp,
	specInherits func() bool,
) (bool, error) {
	content, err := os.ReadFile(r.policyPath(sp))
	if errors.Is(err, os.ErrNotExist) {
		if !specInherits() {
			return false, nil
		}

		installed, storeErr := selinuxModuleInstalled(
			r.selinuxModuleStorePath(), sp.GetPolicyName(),
		)
		if storeErr == nil {
			return installed, nil
		}

		nsc, err := nodestatus.NewForProfileOnNode(sp, r.client, r.nodeName)
		if err != nil {
			return false, fmt.Errorf(
				"creating node status client for %s: %w", sp.GetName(), err,
			)
		}

		return r.policyMayBeWritten(ctx, nsc), nil
	} else if err != nil {
		return false, fmt.Errorf("reading the policy which may inherit the policy: %w", err)
	}

	return inherit.Match(content), nil
}

func (r *ReconcileSelinux) reconcileDeletePolicyFile(sp selinuxprofileapi.SelinuxProfileObject,
	l logr.Logger,
) (reconcile.Result, error) {
	policyPath := r.policyPath(sp)

	l.Info("Removing policy file", "policyPath", policyPath)

	err := os.Remove(policyPath)
	if err == nil {
		r.removedPolicyFiles.ShouldReport(client.ObjectKeyFromObject(sp), sp.GetUID())

		return reconcile.Result{RequeueAfter: selinuxdPollInterval}, nil
	}

	if errors.Is(err, os.ErrNotExist) {
		return reconcile.Result{}, nil
	}

	// A requeue returned with an error is ignored by controller-runtime,
	// which retries with backoff instead.
	return reconcile.Result{}, fmt.Errorf("error removing policy file: %w", err)
}

func getPolicyStatus(
	ctx context.Context,
	sp selinuxprofileapi.SelinuxProfileObject,
	httpc *http.Client,
) (*sePolStatus, error) {
	polURL := selinuxdPoliciesBaseURL + sp.GetPolicyName()

	response, err := selinuxdGetRequest(ctx, httpc, polURL)
	if err != nil {
		return nil, fmt.Errorf("failed to send a request to selinuxd: %w", err)
	}

	defer response.Body.Close()

	if response.StatusCode == http.StatusNotFound {
		return nil, errPolicyNotFound
	} else if response.StatusCode != http.StatusOK {
		return nil, errors.New("unexpected HTTP error code " + strconv.Itoa(response.StatusCode))
	}

	var status sePolStatus

	err = json.NewDecoder(response.Body).Decode(&status)
	if err != nil {
		return nil, fmt.Errorf("failed to decode response from selinuxd: %w", err)
	}

	switch status.Status {
	case installedStatus, failedStatus:
		return &status, nil
	}

	return nil, errors.New("invalid sePolStatus value")
}

// selinuxdStartupGrace bounds how long a selinuxd whose socket is missing or
// refuses connections counts as starting up.
const selinuxdStartupGrace = 5 * time.Minute

// selinuxdUp returns true if selinuxd is ready. A selinuxd which does not
// listen on its socket yet is starting up, which is not ready either rather
// than an error, for the selinuxdStartupGrace since connecting to it started
// to fail. Other failures, and a selinuxd which does not come up, are errors.
func (r *ReconcileSelinux) selinuxdUp(ctx context.Context) (bool, error) {
	ready, _, err := r.selinuxdState(ctx)

	return ready, err
}

// selinuxdState is selinuxdUp which also returns the number of the current
// outage of selinuxd, which tells apart the outages which got reported
// already. An outage ends once selinuxd answers again.
func (r *ReconcileSelinux) selinuxdState(
	ctx context.Context,
) (ready bool, outage uint64, err error) {
	ready, err = isSelinuxdReady(ctx, r.httpc)

	r.selinuxdDownMu.Lock()
	defer r.selinuxdDownMu.Unlock()

	defer func() {
		switch {
		case err == nil:
			r.selinuxdFailing = false
		case !r.selinuxdFailing:
			r.selinuxdFailing = true
			r.selinuxdOutages++
		}

		outage = r.selinuxdOutages
	}()

	if !isSelinuxdStarting(err) {
		r.selinuxdDownSince = time.Time{}

		return ready, 0, err
	}

	if r.selinuxdDownSince.IsZero() {
		r.selinuxdDownSince = time.Now()
	}

	if time.Since(r.selinuxdDownSince) < selinuxdStartupGrace {
		return false, 0, nil
	}

	return false, 0, err
}

// isSelinuxdStarting returns true if the connection to selinuxd failed,
// because its socket does not exist yet or nothing listens on it.
func isSelinuxdStarting(err error) bool {
	opErr, ok := errors.AsType[*net.OpError](err)

	return ok && opErr.Op == "dial" &&
		(errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED))
}

func isSelinuxdReady(ctx context.Context, httpc *http.Client) (bool, error) {
	response, err := selinuxdGetRequest(ctx, httpc, selinuxdReadyURL)
	if err != nil {
		return false, fmt.Errorf("failed to send a request to selinuxd: %w", err)
	}
	defer response.Body.Close()

	// The body of an error response does not tell the readiness.
	if response.StatusCode != http.StatusOK {
		return false, errors.New("unexpected HTTP error code " + strconv.Itoa(response.StatusCode))
	}

	var status map[string]bool

	err = json.NewDecoder(response.Body).Decode(&status)
	if err != nil {
		return false, fmt.Errorf("failed to decode response from selinuxd: %w", err)
	}

	return status[selinuxdReadyKey], nil
}

func selinuxdGetRequest(
	ctx context.Context,
	httpc *http.Client,
	url string,
) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("failed to create a request to selinuxd: %w", err)
	}

	return httpc.Do(req)
}

// isSELinuxModuleInstalled checks whether an SELinux module with the given name
// is installed in the host's module store. A store which cannot be read counts
// as one without the module, see selinuxModuleInstalled.
func isSELinuxModuleInstalled(moduleStorePath, name string) bool {
	installed, err := selinuxModuleInstalled(moduleStorePath, name)

	return err == nil && installed
}

// selinuxdModulePriorities are the priorities which selinuxd installs the
// modules at: 350 with its default policycoreutils backend, which runs
// semodule -X 350, as it does in the SPOd pods. The default priority of
// semodule, 400, holds the modules which the init container of the SPOd pods
// installs, like the udica templates and selinuxrecording, which a profile of
// the same name must not remove. The modules of the distribution are at 100.
var selinuxdModulePriorities = []string{"350"}

// selinuxModuleInstalledAt is selinuxModuleInstalled for the priorities.
func selinuxModuleInstalledAt(moduleStorePath, name string, priorities []string) (bool, error) {
	var firstErr error

	stores, err := os.ReadDir(moduleStorePath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		firstErr = fmt.Errorf("reading SELinux module store: %w", err)
	}

	for _, store := range stores {
		if !store.IsDir() {
			continue
		}

		for _, priority := range priorities {
			fi, err := os.Stat(
				filepath.Join(moduleStorePath, store.Name(), "active", "modules", priority, name),
			)
			if err == nil && fi.IsDir() {
				return true, nil
			}

			if err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
				firstErr = fmt.Errorf("reading SELinux module store: %w", err)
			}
		}
	}

	return false, firstErr
}

// selinuxModuleInstalled checks whether an SELinux module with the given name
// is installed in the host's module store. The store layout is
// /var/lib/selinux/<policy_type>/active/modules/<priority>/<module_name>/. A
// missing directory of the store is one without the module. A directory which
// cannot be read is skipped, the module may be in another one. Only if the
// module is not found anywhere, the first such failure is returned, because
// the module may be in the directory which cannot be read: the directories of
// the store are usually only readable by root.
func selinuxModuleInstalled(moduleStorePath, name string) (bool, error) {
	var firstErr error

	// readDir returns the entries of dir, and remembers why it cannot be
	// read.
	readDir := func(dir string) []os.DirEntry {
		entries, err := os.ReadDir(dir)
		if err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = fmt.Errorf("reading SELinux module store: %w", err)
		}

		return entries
	}

	for _, pt := range readDir(moduleStorePath) {
		if !pt.IsDir() {
			continue
		}

		modulesDir := filepath.Join(moduleStorePath, pt.Name(), "active", "modules")

		for _, prio := range readDir(modulesDir) {
			if !prio.IsDir() {
				continue
			}

			fi, err := os.Stat(filepath.Join(modulesDir, prio.Name(), name))
			if err == nil && fi.IsDir() {
				return true, nil
			}

			if err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
				firstErr = fmt.Errorf("reading SELinux module store: %w", err)
			}
		}
	}

	return false, firstErr
}
