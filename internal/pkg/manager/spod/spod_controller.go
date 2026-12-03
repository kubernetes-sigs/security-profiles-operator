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

package spod

import (
	"context"
	stderrors "errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	monitoringv1 "github.com/prometheus-operator/prometheus-operator/pkg/apis/monitoring/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"sigs.k8s.io/security-profiles-operator/api/common"
	seccompprofileapi "sigs.k8s.io/security-profiles-operator/api/seccompprofile/v1"
	spodapi "sigs.k8s.io/security-profiles-operator/api/spod/v1"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/config"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/controller"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/manager/spod/bindata"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/seccompcheck"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/util"
)

const (
	// default reconcile timeout.
	reconcileTimeout = 1 * time.Minute
	// errorStatusTimeout bounds the status update which reports a failed
	// reconciliation.
	errorStatusTimeout = 10 * time.Second
	// conflictRequeueDelay is the delay before a reconciliation which lost a
	// conflict runs again, which gives the cache time to catch up.
	conflictRequeueDelay = time.Second
	// operatorDeploymentRetry is how often a SPOD gets reconciled again while
	// the operator Deployment, whose image the operands use, is missing.
	operatorDeploymentRetry = 30 * time.Second
	// serviceMonitorRetry is how often the ServiceMonitor gets created again
	// while its API is missing, as every attempt costs a discovery request,
	// and how often serviceMonitorWatcher checks for the API.
	serviceMonitorRetry = 5 * time.Minute
	// serviceMonitorResync is the time after which the ServiceMonitor gets
	// patched again, which recreates a deleted one, see ensureServiceMonitor.
	serviceMonitorResync = 10 * time.Minute

	reasonCannotCreateSPOD           string = "CannotCreateSPOD"
	reasonCannotUpdateSPOD           string = "CannotUpdateSPOD"
	reasonCannotMountCustomTemplates string = "CannotMountCustomTemplates"
	reasonInvalidKubeletDirLabel     string = "InvalidKubeletDirLabel"
	reasonIgnoredSelinuxTypeTag      string = "IgnoredSelinuxTypeTag"
	reasonNoDaemonScheduled          string = "NoDaemonScheduled"

	// reasonUnsupportedName is the reason of the Ready condition of a SPOD
	// which is not named spod.
	reasonUnsupportedName string = "UnsupportedName"

	reasonCannotApplyAdmissionPolicies string = "CannotApplyAdmissionPolicies"
	reasonWeakenedBindingWebhook       string = "WeakenedBindingWebhook"

	// reasonJsonEnricherLogVolumeTooSmall is the reason of the event of a
	// SPOD whose JSON enricher log volume cannot hold two audit log files.
	reasonJsonEnricherLogVolumeTooSmall string = "JsonEnricherLogVolumeTooSmall"

	// legacyAppArmorAnnotation got set on the DaemonSet by previous versions.
	// It never had an effect, because it is the removed seccomp annotation and
	// annotations on the DaemonSet do not apply to its pods. It gets removed
	// from existing DaemonSets.
	legacyAppArmorAnnotation = "container.seccomp.security.alpha.kubernetes.io/security-profiles-operator"
)

// errOperatorDeploymentMissing is returned while the operator Deployment does
// not exist.
var errOperatorDeploymentMissing = stderrors.New("operator deployment not found")

// errAdmissionPoliciesPending is returned once the operands got reconciled,
// but the admission policies could not be applied yet, because the deployed
// recording webhook could not be read.
var errAdmissionPoliciesPending = stderrors.New("admission policies not applied")

// errAdmissionPoliciesFailed is returned once the operands got reconciled, but
// applying the admission policies failed.
var errAdmissionPoliciesFailed = stderrors.New("applying the admission policies failed")

// NewController returns a new empty controller instance.
func NewController() controller.Controller {
	return &ReconcileSPOd{}
}

// blank assignment to verify that ReconcileSPOd implements `reconcile.Reconciler`.
var _ reconcile.Reconciler = &ReconcileSPOd{}

// ReconcileSPOd reconciles the SPOD and its operands, like the SPOd DaemonSet.
type ReconcileSPOd struct {
	// serviceMonitorSynced is the time in Unix nanoseconds when this process
	// last patched the ServiceMonitor, see ensureServiceMonitor.
	serviceMonitorSynced atomic.Int64
	// serviceMonitorMissing is the time in Unix nanoseconds of the last
	// attempt which found the ServiceMonitor API missing.
	serviceMonitorMissing atomic.Int64
	// This client, initialized using mgr.Client() above, is a split client
	// that reads objects from the cache and writes to the apiserver
	client client.Client
	// clientReader reads object directly from api-server, this is useful when
	// the cache is not ready (e.g. when listing the cluster nodes).
	clientReader client.Reader
	scheme       *runtime.Scheme
	baseSPOd     *appsv1.DaemonSet
	record       util.EventRecorder
	log          logr.Logger
	namespace    string
	// caInjectType is the certificate provider of the cluster, detected
	// once in Setup.
	caInjectType bindata.CAInjectType

	// skipAdmissionPolicies is set in Setup when the cluster does not serve
	// the ValidatingAdmissionPolicy API, so that the reconciler does not look
	// the kinds up again on every run.
	skipAdmissionPolicies bool

	// spodPolicies are the admission policies of the spod service account,
	// which remember when they got applied. They are set in Setup.
	spodPolicies *bindata.SpodAdmissionPolicies

	// watchesCertManager is set in Setup when the controller watches the
	// cert-manager resources of the operator, which requires the cluster to
	// serve the cert-manager API.
	watchesCertManager bool

	// kubeletDirMu guards invalidKubeletDirLabels, which maps the nodes with
	// an invalid kubelet directory label to the reported label value.
	kubeletDirMu            sync.Mutex
	invalidKubeletDirLabels map[string]string

	// typeTagWarningMu guards typeTagWarned, the SPOD and its generation for
	// which the ignored SELinux type tag got reported last, see
	// warnIgnoredSelinuxTypeTag.
	typeTagWarningMu sync.Mutex
	typeTagWarned    spodGeneration

	// customTemplatesWarningMu guards customTemplatesWarned, the SPOD and its
	// generation for which the ignored custom templates got logged last, see
	// configureSelinux.
	customTemplatesWarningMu sync.Mutex
	customTemplatesWarned    spodGeneration

	// noDaemonMu guards noDaemonWarned, the SPOD for which the DaemonSet
	// without a scheduled pod got reported, see warnNoDaemonScheduled.
	noDaemonMu     sync.Mutex
	noDaemonWarned *types.UID

	// logVolumeWarningMu guards logVolumeWarned, the configuration for which
	// the too small JSON enricher log volume got reported last, see
	// jsonEnricherLogVolumeTooSmall.
	logVolumeWarningMu sync.Mutex
	logVolumeWarned    logVolumeWarning

	// env holds the features which the environment of the operator enables.
	env envFlags
}

// spodGeneration identifies a generation of a SPOD.
type spodGeneration struct {
	uid        types.UID
	generation int64
}

// logVolumeWarning is the configuration for which the too small JSON enricher
// log volume got reported.
type logVolumeWarning struct {
	spodGeneration

	sizeLimit int64
	maxSizeMB int64
}

// Name returns the name of the controller.
func (r *ReconcileSPOd) Name() string {
	return "spod-config"
}

// SchemeBuilder returns the API scheme of the controller.
func (r *ReconcileSPOd) SchemeBuilder() runtime.SchemeBuilder {
	return spodapi.SchemeBuilder
}

// Security Profiles Operator RBAC permissions to manage its own configuration
//nolint:lll // required for kubebuilder
//
// Used for event generation. The leader election of controller-runtime still
// records its events through the core API:
// +kubebuilder:rbac:groups=core,resources=events,verbs=create
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch
//
// Operand, which lives in the operator namespace. The manager cache for these
// kinds is restricted to that namespace by the manager command. The services,
// the DaemonSet and the cert-manager resources are only merge patched, the
// webhook deployment gets its spec replaced by an update.
// +kubebuilder:rbac:groups="",namespace="security-profiles-operator",resources=services,verbs=get;list;watch;create;patch
// +kubebuilder:rbac:groups=apps,namespace="security-profiles-operator",resources=deployments,verbs=get;list;watch;create;update
// +kubebuilder:rbac:groups=apps,namespace="security-profiles-operator",resources=daemonsets,verbs=get;list;watch;create;patch
// +kubebuilder:rbac:groups=cert-manager.io,namespace="security-profiles-operator",resources=issuers;certificates,verbs=get;list;watch;create;patch
//
// The webhook deployment gets a pod disruption budget:
// +kubebuilder:rbac:groups=policy,namespace="security-profiles-operator",resources=poddisruptionbudgets,verbs=get;list;watch;create;patch
//
// Webhook configurations are cluster scoped. Create cannot be restricted by
// name, but everything else is limited to the operator owned configurations.
// The manager caches these kinds by name, so list and watch carry the name
// as field selector, which the API server authorizes like a get. They are
// only merge patched.
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=mutatingwebhookconfigurations;validatingwebhookconfigurations,verbs=create
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=mutatingwebhookconfigurations,resourceNames=spo-mutating-webhook-configuration,verbs=get;list;watch;patch
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=validatingwebhookconfigurations,resourceNames=spo-validating-webhook-configuration,verbs=get;list;watch;patch
//
// The SPOD is created with the defaults, and patched to record the allow
// lists which the operator enforced. Its status is only updated, and the
// operands block its deletion through their controller owner reference, which
// needs the update of its finalizers:
// +kubebuilder:rbac:groups=security-profiles-operator.x-k8s.io,namespace=security-profiles-operator,resources=securityprofilesoperatordaemons,verbs=get;list;watch;create;patch
// +kubebuilder:rbac:groups=security-profiles-operator.x-k8s.io,namespace=security-profiles-operator,resources=securityprofilesoperatordaemons/status,verbs=update
// +kubebuilder:rbac:groups=security-profiles-operator.x-k8s.io,namespace=security-profiles-operator,resources=securityprofilesoperatordaemons/finalizers,verbs=update
//
// Helpers:
// +kubebuilder:rbac:groups=coordination.k8s.io,namespace="security-profiles-operator",resources=leases,verbs=create;get;update
//
// Needed for default profiles, and to delete the profiles which the allowed
// syscalls of the SPOD reject:
// +kubebuilder:rbac:groups=security-profiles-operator.x-k8s.io,resources=seccompprofiles,verbs=get;list;watch;create;update;patch;delete
//
// Needed for the ServiceMonitor, which is created or merge patched without
// being read:
// +kubebuilder:rbac:groups=monitoring.coreos.com,namespace="security-profiles-operator",resources=servicemonitors,verbs=create;patch
//
// OpenShift (This is ignored in other distros):
//nolint:lll // required for kubebuilder
// +kubebuilder:rbac:groups=security.openshift.io,namespace="security-profiles-operator",resourceNames=restricted-v2,resources=securitycontextconstraints,verbs=use
// +kubebuilder:rbac:groups=config.openshift.io,resources=clusteroperators,verbs=get
// +kubebuilder:rbac:groups=config.openshift.io,resources=apiservers,verbs=get;list;watch
//
// Needed to detect which runtime is active and custom kubelet directories
// +kubebuilder:rbac:groups="",resources=nodes,verbs=get;list;watch
//
// Needed to detect the proper selinux image and the log volume of the JSON
// enricher. The manager caches the ConfigMap by name like the webhook
// configurations, in the operator namespace only:
// +kubebuilder:rbac:groups="",namespace="security-profiles-operator",resources=configmaps,resourceNames=security-profiles-operator-profile,verbs=get;list;watch
//
// Needed to authenticate and authorize metrics requests
// +kubebuilder:rbac:groups=authentication.k8s.io,resources=tokenreviews,verbs=create
// +kubebuilder:rbac:groups=authorization.k8s.io,resources=subjectaccessreviews,verbs=create
//
// Needed for the admission policies, see bindata.AdmissionPolicies. They are
// cached by name like the webhook configurations.
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=validatingadmissionpolicies;validatingadmissionpolicybindings,verbs=create
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=validatingadmissionpolicies;validatingadmissionpolicybindings,resourceNames=spo-recording-profiles,verbs=get;list;watch;update
//
// Needed for the spod admission policies, see bindata.SpodAdmissionPolicies.
// They are read uncached:
//nolint:lll // required for kubebuilder
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=validatingadmissionpolicies;validatingadmissionpolicybindings,resourceNames=spo-spod-jobs;spo-spod-node-statuses;spo-spod-profiles;spo-spod-recordings,verbs=get;update

// Reconcile reads that state of the cluster for a SPOD object and makes changes based on the state read
// and what is in the `SPOD.Spec`.
func (r *ReconcileSPOd) Reconcile(
	ctx context.Context,
	req reconcile.Request,
) (reconcile.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, reconcileTimeout)
	defer cancel()

	logger := r.log.WithValues("spod", req.Name, "namespace", req.Namespace)
	// Fetch the SPOD instance
	spod := &spodapi.SecurityProfilesOperatorDaemon{}
	if err := r.client.Get(ctx, req.NamespacedName, spod); err != nil {
		if errors.IsNotFound(err) {
			return reconcile.Result{}, nil
		}

		return reconcile.Result{}, fmt.Errorf("getting spod configuration: %w", err)
	}

	// The garbage collector deletes the operands of a SPOD which is being
	// deleted, for example in the foreground. Those deletions trigger
	// reconciles, which must not create the operands again.
	if !spod.GetDeletionTimestamp().IsZero() {
		logger.V(config.VerboseLevel).Info("Not reconciling the SPOD which is being deleted")

		return reconcile.Result{}, nil
	}

	// The daemons, the webhooks and the node statuses only read the SPOD
	// named spod. Another one would render a second daemonset for the same
	// pods and take the metrics service and the webhook configurations over,
	// so nothing gets rendered for it. The CRD rejects such names for new
	// objects, which only leaves the ones created before.
	if spod.GetName() != config.SPOdName {
		return statusResult(r.handleUnsupportedName(ctx, spod, logger), logger)
	}

	// Warn once per spec change, which the status records as the observed
	// generation once the SPOD got reconciled. A reconcile which fails or
	// conflicts does not record it, see warnIgnoredSelinuxTypeTag.
	if spod.Generation != spod.Status.ObservedGeneration {
		r.warnIgnoredSelinuxTypeTag(spod)
	}

	if spod.Status.State == "" {
		return statusResult(r.handleInitialStatus(ctx, spod, logger), logger)
	}

	if err := r.reconcileSPOD(ctx, spod, logger); err != nil {
		// The Deployment watch only covers the webhook, so nothing else
		// reconciles the SPOD once the operator Deployment shows up.
		if stderrors.Is(err, errOperatorDeploymentMissing) {
			logger.Info("Waiting for the operator deployment",
				"name", config.OperatorName, "namespace", r.namespace)

			return reconcile.Result{RequeueAfter: operatorDeploymentRetry}, nil
		}

		// The operands are fine, only the admission policies wait for the
		// recording webhook to be readable, which applyAdmissionPolicies
		// reported.
		if stderrors.Is(err, errAdmissionPoliciesPending) {
			return reconcile.Result{RequeueAfter: operatorDeploymentRetry}, nil
		}

		// The operands are fine, but applying the admission policies failed,
		// which applyAdmissionPolicies reported. The error retries with
		// backoff, so that a failure which does not go away, like a missing
		// permission, does not get reported again at a fixed interval.
		if stderrors.Is(err, errAdmissionPoliciesFailed) {
			return reconcile.Result{}, err
		}

		// A conflict only means that the cache is behind, which the next
		// reconciliation resolves, so it is neither reported nor logged as
		// an error.
		if errors.IsConflict(err) {
			logger.V(config.VerboseLevel).Info("Retrying after a conflict", "reason", err)

			return reconcile.Result{RequeueAfter: conflictRequeueDelay}, nil
		}

		r.handleErrorStatus(ctx, spod, logger, err)

		return reconcile.Result{}, err
	}

	return reconcile.Result{RequeueAfter: r.resyncInterval()}, nil
}

// resyncInterval returns the time after which the SPOD gets reconciled again
// to create the deleted operands which nothing watches, or zero if there are
// none: the spod admission policies, see bindata.SpodAdmissionPolicies, and
// the ServiceMonitor once it got patched, see ensureServiceMonitor. Without
// its API, serviceMonitorWatcher reconciles the SPODs once it gets installed.
// Like any reconciliation, the next one only changes operands which differ.
func (r *ReconcileSPOd) resyncInterval() time.Duration {
	var interval time.Duration

	if !r.skipAdmissionPolicies && r.spodPolicies != nil {
		interval = bindata.SpodPolicyResync
	}

	if r.serviceMonitorSynced.Load() != 0 && (interval == 0 || serviceMonitorResync < interval) {
		interval = serviceMonitorResync
	}

	return interval
}

// statusResult turns the error of a status write which ends the reconcile
// into its result. A conflict only means that the cache is behind, which the
// next reconciliation resolves, so it is requeued like a conflict of the
// operands instead of being reported and retried with backoff.
func statusResult(err error, logger logr.Logger) (reconcile.Result, error) {
	if errors.IsConflict(err) {
		logger.V(config.VerboseLevel).Info("Retrying after a conflict", "reason", err)

		return reconcile.Result{RequeueAfter: conflictRequeueDelay}, nil
	}

	return reconcile.Result{}, err
}

// operands are the objects rendered for a SPOD.
type operands struct {
	spod                 *appsv1.DaemonSet
	kubeletDirs          []string
	webhook              *bindata.Webhook
	metricsService       *corev1.Service
	serviceMonitor       *monitoringv1.ServiceMonitor
	certManagerResources *bindata.CertManagerResources
}

// renderOperands renders the operands of the SPOD. It returns false if the
// operator deployment, whose image the operands use, does not exist.
func (r *ReconcileSPOd) renderOperands(
	ctx context.Context, spod *spodapi.SecurityProfilesOperatorDaemon,
) (*operands, bool, error) {
	deploymentKey := types.NamespacedName{
		Name:      config.OperatorName,
		Namespace: r.namespace,
	}
	foundDeployment := &appsv1.Deployment{}

	if err := r.client.Get(ctx, deploymentKey, foundDeployment); err != nil {
		if errors.IsNotFound(err) {
			return nil, false, nil
		}

		return nil, false, fmt.Errorf("get operator deployment: %w", err)
	}
	// We use the same target image for the deamonset as which we have right
	// now running.
	image := foundDeployment.Spec.Template.Spec.Containers[0].Image
	pullPolicy := foundDeployment.Spec.Template.Spec.Containers[0].ImagePullPolicy

	configuredSPOd, err := r.getConfiguredSPOd(ctx, spod, image, pullPolicy, r.caInjectType)
	if err != nil {
		return nil, false, fmt.Errorf("get configured SPOD: %w", err)
	}

	kubeletDirs, err := r.nodeKubeletDirs(ctx, spod)
	if err != nil {
		return nil, false, fmt.Errorf("get node kubelet directories: %w", err)
	}

	// The metrics service is owned by the SPOD, so that it gets restored if
	// it gets deleted.
	metricsService := bindata.GetMetricsService(r.namespace, r.caInjectType)
	if err := controllerutil.SetControllerReference(spod, metricsService, r.scheme); err != nil {
		return nil, false, fmt.Errorf("setting metrics service controller reference: %w", err)
	}

	ops := &operands{
		spod:           configuredSPOd,
		kubeletDirs:    kubeletDirs,
		webhook:        r.getConfiguredWebook(spod, image, pullPolicy, r.caInjectType),
		metricsService: metricsService,
		serviceMonitor: bindata.ServiceMonitor(
			r.namespace, r.caInjectType, r.isInsecureMetricsEnabled(spod),
		),
	}

	if r.caInjectType == bindata.CAInjectTypeCertManager {
		ops.certManagerResources = bindata.GetCertManagerResources(r.namespace)

		// A static webhook configuration comes with its own certificate,
		// which may use another issuer, see SPODWebhookConfig.StaticConfig.
		if ptr.Deref(spod.Spec.Webhook.StaticConfig, false) {
			ops.certManagerResources = ops.certManagerResources.WithoutWebhookCert()
		}
	}

	return ops, true, nil
}

// reconcileSPOD creates or updates the operands of the SPOD and reports the
// rollout in its status.
func (r *ReconcileSPOd) reconcileSPOD(
	ctx context.Context, spod *spodapi.SecurityProfilesOperatorDaemon, logger logr.Logger,
) error {
	ops, found, err := r.renderOperands(ctx, spod)
	if err != nil {
		return err
	}

	if !found {
		return errOperatorDeploymentMissing
	}

	// A failure to read the recording webhook is retried after the rest of
	// the SPOD got reconciled.
	policyErr := r.applyAdmissionPolicies(ctx, spod, ops.webhook)

	if err := r.reconcileOperands(ctx, spod, ops, logger); err != nil {
		return err
	}

	return policyErr
}

// reconcileOperands creates or updates the DaemonSet, the webhook and the
// other operands of the SPOD, and reports the rollout in its status.
func (r *ReconcileSPOd) reconcileOperands(
	ctx context.Context,
	spod *spodapi.SecurityProfilesOperatorDaemon,
	ops *operands,
	logger logr.Logger,
) error {
	spodKey := types.NamespacedName{Name: spod.GetName(), Namespace: r.namespace}
	foundSPOd := &appsv1.DaemonSet{}

	if err := r.client.Get(ctx, spodKey, foundSPOd); err != nil {
		if !errors.IsNotFound(err) {
			return fmt.Errorf("getting spod DaemonSet: %w", err)
		}

		addKubeletDirVolumes(&ops.spod.Spec.Template.Spec, ops.kubeletDirs)

		if err := r.handleCreate(ctx, spod, ops); err != nil {
			r.record.Eventf(
				spod, nil, corev1.EventTypeWarning, reasonCannotCreateSPOD,
				util.EventActionReconcile, "%s", err.Error(),
			)

			return err
		}

		return r.handleCreatingStatus(ctx, spod, logger)
	}

	dirs, spodUpdate := kubeletDirsToMount(ops.spod, foundSPOd, ops.kubeletDirs)
	addKubeletDirVolumes(&ops.spod.Spec.Template.Spec, dirs)

	if err := r.ensureCertManagerResources(ctx, ops.certManagerResources); err != nil {
		return err
	}

	var hookUpdate bool

	if !ptr.Deref(spod.Spec.Webhook.StaticConfig, false) {
		var err error

		hookUpdate, err = ops.webhook.NeedsUpdate(ctx, r.client)
		if err != nil {
			return fmt.Errorf("determining if webhook needs update: %w", err)
		}
	}

	// The update strategy does not roll the pods, so it is compared on its
	// own, which also keeps it out of the kubelet directory decision above.
	strategyUpdate := updateStrategyDiffers(ops.spod, foundSPOd)

	if spodUpdate || hookUpdate || strategyUpdate {
		r.log.Info("Updating spod",
			"spodUpdate", spodUpdate, "hookUpdate", hookUpdate, "strategyUpdate", strategyUpdate)

		if err := r.handleUpdate(ctx, spod, foundSPOd, ops); err != nil {
			// A conflict is expected when the cache is behind, and the next
			// reconciliation resolves it without anyone having to act.
			if !errors.IsConflict(err) {
				r.record.Eventf(
					spod, nil, corev1.EventTypeWarning, reasonCannotUpdateSPOD,
					util.EventActionUpdate, "%s", err.Error(),
				)
			}

			return err
		}

		return r.handleUpdatingStatus(ctx, spod, logger)
	}

	// An update patches the metrics service and the webhook service anyway.
	// The SPOD owns the metrics service, so that its deletion is noticed.
	if err := bindata.UpdateService(ctx, r.client, r.log, ops.metricsService); err != nil {
		return fmt.Errorf("updating metrics service: %w", err)
	}

	if !ptr.Deref(spod.Spec.Webhook.StaticConfig, false) {
		if err := ops.webhook.UpdateService(ctx, r.client); err != nil {
			return fmt.Errorf("updating webhook service: %w", err)
		}
	}

	// An update patches the ServiceMonitor anyway.
	if err := r.ensureServiceMonitor(ctx, ops.serviceMonitor, false); err != nil {
		return err
	}

	// An update writes the default profiles anyway.
	if err := r.syncDefaultProfiles(ctx, spod, false); err != nil {
		return err
	}

	rolledOut := daemonSetRolledOut(foundSPOd)

	r.warnNoDaemonScheduled(spod, foundSPOd)

	// The managed webhook fails closed, so the SPOD is only Running once it
	// runs as well. A static webhook configuration is not managed here.
	if rolledOut && !ptr.Deref(spod.Spec.Webhook.StaticConfig, false) {
		var err error

		rolledOut, err = r.webhookRolledOut(ctx)
		if err != nil {
			return err
		}
	}

	if rolledOut {
		condready := spod.Status.GetReadyCondition()
		// Don't pollute the logs. Let's only update when needed.
		if condready.Status != metav1.ConditionTrue {
			return r.handleRunningStatus(ctx, spod, logger)
		}
	} else if spod.Status.State == spodapi.SPODStateRunning ||
		spod.Status.State == spodapi.SPODStateError {
		// Pods of the SPOd became unavailable, for example because they
		// crash or a node got added which cannot run them, or the last
		// reconciliation failed and the rollout continues now.
		return r.handleUpdatingStatus(ctx, spod, logger)
	}

	// Spec changes which touch neither the DaemonSet nor the webhook, like
	// the allowed syscalls, are reconciled as well, so the status reports
	// that the current generation got observed. The status is only written if
	// the generation changed.
	return r.updateStatus(
		ctx,
		spod,
		logger,
		"Updating the observed generation of the SPOD instance",
		func(*spodapi.SPODStatus) {},
	)
}

// daemonSetRolledOut returns true if the DaemonSet controller observed the
// current spec, scheduled a pod on at least one node and every scheduled pod
// is up to date and available. Without a scheduled pod no profile gets
// installed, for example because the scheduling settings of the SPOD match
// no node.
func daemonSetRolledOut(ds *appsv1.DaemonSet) bool {
	status := &ds.Status

	return status.ObservedGeneration >= ds.Generation &&
		status.DesiredNumberScheduled > 0 &&
		status.UpdatedNumberScheduled == status.DesiredNumberScheduled &&
		status.NumberAvailable == status.DesiredNumberScheduled &&
		status.NumberReady == status.DesiredNumberScheduled
}

// webhookRolledOut returns true if the Deployment of the managed webhook
// observed its current spec, runs no replica of an earlier spec anymore and
// has a replica available, which serves the admission requests. It does not
// wait for every replica, so that a node drain, which the disruption budget
// of the webhook lets evict all replicas but one, and a cluster which cannot
// schedule every replica keep the SPOD Running. A missing Deployment is not
// rolled out, the next update creates it again.
func (r *ReconcileSPOd) webhookRolledOut(ctx context.Context) (bool, error) {
	deployment := &appsv1.Deployment{}
	if err := r.client.Get(
		ctx, types.NamespacedName{Name: bindata.WebhookName, Namespace: r.namespace}, deployment,
	); err != nil {
		if errors.IsNotFound(err) {
			return false, nil
		}

		return false, fmt.Errorf("getting webhook deployment: %w", err)
	}

	status := &deployment.Status

	return status.ObservedGeneration >= deployment.Generation &&
		status.Replicas == status.UpdatedReplicas &&
		status.AvailableReplicas >= 1, nil
}

// ensureServiceMonitor patches the ServiceMonitor once per operator process,
// and again serviceMonitorResync later, which recreates it if it got
// deleted. With force, which the creation and the update of the operands
// use, it gets patched right away. The operator may not read it, so it
// cannot tell whether it is current, and an upgrade which changes neither
// the DaemonSet nor the webhook would keep the one of the previous version
// otherwise.
func (r *ReconcileSPOd) ensureServiceMonitor(
	ctx context.Context, serviceMonitor *monitoringv1.ServiceMonitor, force bool,
) error {
	if !force {
		if synced := r.serviceMonitorSynced.Load(); synced != 0 &&
			time.Since(time.Unix(0, synced)) < serviceMonitorResync {
			return nil
		}

		if missing := r.serviceMonitorMissing.Load(); missing != 0 &&
			time.Since(time.Unix(0, missing)) < serviceMonitorRetry {
			return nil
		}
	}

	if err := patchOrCreate(ctx, r.client, serviceMonitor.DeepCopy()); err != nil {
		// The API may get installed later on, so it gets retried.
		if bindata.IsNotFound(err) {
			r.log.V(config.VerboseLevel).
				Info("Service monitor resource does not seem to exist, ignoring")
			r.serviceMonitorMissing.Store(time.Now().UnixNano())

			return nil
		}

		return fmt.Errorf("updating service monitor: %w", err)
	}

	r.serviceMonitorSynced.Store(time.Now().UnixNano())

	return nil
}

// syncDefaultProfiles creates the default profiles which are missing, for
// example because they got deleted, as the recording webhook keeps referring
// to them. With updateSpec, the existing ones get the spec the operator
// ships. A default profile which the allow lists of the SPOD reject is
// skipped: the allow list controller deletes it on purpose, and the daemons
// would not install it.
func (r *ReconcileSPOd) syncDefaultProfiles(
	ctx context.Context,
	cfg *spodapi.SecurityProfilesOperatorDaemon,
	updateSpec bool,
) error {
	for _, profile := range r.defaultProfiles(cfg) {
		if seccompcheck.RejectedByAllowLists(profile, &cfg.Spec.Security) {
			r.log.V(config.VerboseLevel).Info(
				"Not deploying operator default profile, the allow lists reject it",
				"profile", profile.Name,
			)

			continue
		}

		// The daemons write the status and finalizers of the profile at the
		// same time, so a conflicting update gets retried with a fresh read.
		// Otherwise the spec of a new release would not be applied, because
		// only the reconciliation which updates the DaemonSet updates it.
		if err := util.RetryWithFreshReads(
			ctx,
			r.client,
			r.clientReader,
			func(c client.Client) error {
				return r.syncDefaultProfile(ctx, c, profile, updateSpec)
			},
			errors.IsConflict,
		); err != nil {
			return err
		}
	}

	return nil
}

// syncDefaultProfile creates the default profile if it is missing, and with
// updateSpec updates the spec of an existing one.
func (r *ReconcileSPOd) syncDefaultProfile(
	ctx context.Context,
	c client.Client,
	profile *seccompprofileapi.SeccompProfile,
	updateSpec bool,
) error {
	found := &seccompprofileapi.SeccompProfile{}
	err := c.Get(ctx, client.ObjectKeyFromObject(profile), found)

	switch {
	case errors.IsNotFound(err):
		r.log.Info("Creating operator default profile", "profile", profile.Name)

		if err := c.Create(ctx, profile.DeepCopy()); err != nil && !errors.IsAlreadyExists(err) {
			return fmt.Errorf("creating operator default profile %s: %w", profile.Name, err)
		}
	case err != nil:
		return fmt.Errorf("getting operator default profile %s: %w", profile.Name, err)
	case updateSpec && !reflect.DeepEqual(found.Spec, profile.Spec):
		updated := found.DeepCopy()
		updated.Spec = *profile.Spec.DeepCopy()

		if err := c.Update(ctx, updated); err != nil {
			return fmt.Errorf("updating operator default profile %s: %w", profile.Name, err)
		}
	}

	return nil
}

// ensureCertManagerResources creates the cert-manager resources which are
// missing, for example because they got deleted. They are not owned by the
// SPOD, so that deleting the SPOD does not remove the certificates of the
// webhook, which keeps running for the webhook configurations left behind.
// The resources are only checked if the controller watches them, because the
// cache can only read them then.
func (r *ReconcileSPOd) ensureCertManagerResources(
	ctx context.Context, resources *bindata.CertManagerResources,
) error {
	if resources == nil || !r.watchesCertManager {
		return nil
	}

	missing, err := resources.Missing(ctx, r.client)
	if err != nil {
		return fmt.Errorf("checking cert manager resources: %w", err)
	}

	if !missing {
		return nil
	}

	r.log.Info("Creating missing cert manager resources")

	if err := resources.Update(ctx, r.client); err != nil {
		return fmt.Errorf("updating cert manager resources: %w", err)
	}

	return nil
}

// recordingNamespaceSelector returns the namespace selector of the recording
// webhook which the admission policies follow. The operator leaves a static
// webhook configuration alone and does not apply the webhook options of the
// SPOD to it, so its selector is read from the deployed configuration, like
// the daemon does: a configuration without the recording webhook selects no
// namespace, and without the configuration, the static configuration as the
// operator ships it applies.
func (r *ReconcileSPOd) recordingNamespaceSelector(
	ctx context.Context,
	spod *spodapi.SecurityProfilesOperatorDaemon,
	webhook *bindata.Webhook,
) (*metav1.LabelSelector, error) {
	static := ptr.Deref(spod.Spec.Webhook.StaticConfig, false)
	if !static {
		return webhook.RecordingNamespaceSelector(), nil
	}

	selector, deployed, err := bindata.DeployedRecordingNamespaceSelector(ctx, r.client)
	if err != nil {
		return nil, fmt.Errorf("reading the static recording webhook: %w", err)
	}

	if deployed {
		return selector, nil
	}

	// The static configuration is not restricted to the watched namespaces
	// either.
	selector, _ = bindata.RecordingWebhookSelectors(spod.Spec.Webhook.Options, static, nil)

	return selector, nil
}

// applyAdmissionPolicies applies the admission policies of the operator,
// which for example restrict the use of the recording profiles to the
// namespaces selected by the recording webhook. The policies are watched, so
// changed or deleted ones are restored. Failures are reported but do not block
// the reconciliation of the operands. A failed apply is returned wrapped in
// errAdmissionPoliciesFailed, so that the caller retries once it reconciled the
// rest, because a failed apply does not trigger the watch. If the selector of
// a static recording webhook cannot be read, the deployed policies stay, and
// errAdmissionPoliciesPending is returned. A conflict is returned as well,
// without reporting it. The spod admission policies are not watched: missing
// ones get created again by the next reconciliation.
func (r *ReconcileSPOd) applyAdmissionPolicies(
	ctx context.Context,
	spod *spodapi.SecurityProfilesOperatorDaemon,
	webhook *bindata.Webhook,
) error {
	if r.skipAdmissionPolicies {
		return nil
	}

	selector, err := r.recordingNamespaceSelector(ctx, spod, webhook)
	if err != nil {
		r.log.Error(err, "Cannot apply the admission policies")
		r.record.Eventf(
			spod,
			nil,
			corev1.EventTypeWarning,
			reasonCannotApplyAdmissionPolicies,
			util.EventActionReconcile,
			"%s",
			err.Error(),
		)

		return fmt.Errorf("%w: %w", errAdmissionPoliciesPending, err)
	}

	policies := bindata.GetAdmissionPolicies(selector)

	apply := func() error {
		if err := policies.Apply(ctx, r.client); err != nil {
			return err
		}

		if r.spodPolicies == nil {
			return nil
		}

		return r.spodPolicies.Apply(ctx, r.client, r.clientReader)
	}

	if err := apply(); err != nil {
		// The API server may not serve the ValidatingAdmissionPolicy API, or
		// a policy got deleted while it got updated, which the next
		// reconciliation creates again. The error tells which.
		if bindata.IsNotFound(err) {
			r.log.V(config.VerboseLevel).Info(
				"Skipping the admission policies", "error", err.Error(),
			)

			return nil
		}

		// A conflict only means that the cache is behind, which the retry
		// of Reconcile resolves without anyone having to act.
		if errors.IsConflict(err) {
			return err
		}

		// The returned error gets logged by the controller.
		r.record.Eventf(
			spod,
			nil,
			corev1.EventTypeWarning,
			reasonCannotApplyAdmissionPolicies,
			util.EventActionReconcile,
			"%s",
			err.Error(),
		)

		return fmt.Errorf("%w: %w", errAdmissionPoliciesFailed, err)
	}

	return nil
}

// updateStatus applies set to a copy of the SPOD status, records the
// observed generation and writes the status if it changed.
func (r *ReconcileSPOd) updateStatus(
	ctx context.Context,
	spod *spodapi.SecurityProfilesOperatorDaemon,
	l logr.Logger,
	message string,
	set func(*spodapi.SPODStatus),
) error {
	sCopy := spod.DeepCopy()
	set(&sCopy.Status)
	sCopy.Status.SetObservedGeneration(spod.Generation)

	if apiequality.Semantic.DeepEqual(spod.Status, sCopy.Status) {
		return nil
	}

	l.Info(message)

	if err := r.client.Status().Update(ctx, sCopy); err != nil {
		return fmt.Errorf("updating spod status to %s: %w", sCopy.Status.State, err)
	}

	return nil
}

// handleUnsupportedName reports in the status of a SPOD which is not named
// spod that it does not get reconciled.
func (r *ReconcileSPOd) handleUnsupportedName(
	ctx context.Context,
	spod *spodapi.SecurityProfilesOperatorDaemon,
	l logr.Logger,
) error {
	message := fmt.Sprintf(
		"Only the SecurityProfilesOperatorDaemon named %s gets reconciled, "+
			"configure that one and delete %s",
		config.SPOdName, spod.GetName(),
	)

	return r.updateStatus(ctx, spod, l, "Adding 'Error' status to the unsupported SPOD instance",
		func(s *spodapi.SPODStatus) {
			condition := common.Unavailable(message)
			condition.Reason = reasonUnsupportedName
			s.State = spodapi.SPODStateError
			s.SetConditions(condition)
		})
}

func (r *ReconcileSPOd) handleInitialStatus(
	ctx context.Context,
	spod *spodapi.SecurityProfilesOperatorDaemon,
	l logr.Logger,
) error {
	return r.updateStatus(ctx, spod, l, "Adding an initial status to the SPOD instance",
		func(s *spodapi.SPODStatus) { s.StatePending() })
}

func (r *ReconcileSPOd) handleCreatingStatus(
	ctx context.Context,
	spod *spodapi.SecurityProfilesOperatorDaemon,
	l logr.Logger,
) error {
	return r.updateStatus(ctx, spod, l, "Adding 'Creating' status to the SPOD instance",
		func(s *spodapi.SPODStatus) { s.StateCreating() })
}

func (r *ReconcileSPOd) handleUpdatingStatus(
	ctx context.Context,
	spod *spodapi.SecurityProfilesOperatorDaemon,
	l logr.Logger,
) error {
	return r.updateStatus(ctx, spod, l, "Adding 'Updating' status to the SPOD instance",
		func(s *spodapi.SPODStatus) { s.StateUpdating() })
}

func (r *ReconcileSPOd) handleRunningStatus(
	ctx context.Context,
	spod *spodapi.SecurityProfilesOperatorDaemon,
	l logr.Logger,
) error {
	return r.updateStatus(ctx, spod, l, "Adding 'Running' status to the SPOD instance",
		func(s *spodapi.SPODStatus) { s.StateRunning() })
}

// handleErrorStatus reports a failed reconciliation in the status of the
// SPOD. It is best effort: the reconciliation error is what gets returned and
// retried, so a failed status update is only logged. The reconciliation
// context may have expired, so the update gets its own deadline.
func (r *ReconcileSPOd) handleErrorStatus(
	ctx context.Context,
	spod *spodapi.SecurityProfilesOperatorDaemon,
	l logr.Logger,
	reconcileErr error,
) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), errorStatusTimeout)
	defer cancel()

	if err := r.updateStatus(ctx, spod, l, "Adding 'Error' status to the SPOD instance",
		func(s *spodapi.SPODStatus) { s.StateError(reconcileErr.Error()) },
	); err != nil {
		l.Error(err, "Cannot report the reconciliation error in the SPOD status")
	}
}

func (r *ReconcileSPOd) defaultProfiles(
	cfg *spodapi.SecurityProfilesOperatorDaemon,
) (defaultProfiles []*seccompprofileapi.SeccompProfile) {
	// The recording webhook refers to the profile whenever the log enricher
	// runs, which the environment can enable as well.
	if r.isLogEnricherEnabled(cfg) {
		defaultProfiles = append(defaultProfiles, bindata.DefaultLogEnricherProfile())
	}

	return defaultProfiles
}

func (r *ReconcileSPOd) handleCreate(
	ctx context.Context,
	cfg *spodapi.SecurityProfilesOperatorDaemon,
	ops *operands,
) error {
	if ops.certManagerResources != nil {
		r.log.Info("Deploying cert manager resources")

		if err := ops.certManagerResources.Create(ctx, r.client); err != nil {
			return fmt.Errorf("creating cert manager resources: %w", err)
		}
	}

	if !ptr.Deref(cfg.Spec.Webhook.StaticConfig, false) {
		r.log.Info("Deploying operator webhook")
		r.warnWeakenedBinding(cfg, ops.webhook)

		if err := ops.webhook.Create(ctx, r.client); err != nil {
			return fmt.Errorf("creating webhook: %w", err)
		}
	}

	r.log.Info("Creating operator resources")

	if err := controllerutil.SetControllerReference(cfg, ops.spod, r.scheme); err != nil {
		return fmt.Errorf("setting spod controller reference: %w", err)
	}

	r.log.Info("Deploying operator daemonset")

	if err := r.client.Create(ctx, ops.spod); err != nil && !errors.IsAlreadyExists(err) {
		return fmt.Errorf("creating operator DaemonSet: %w", err)
	}

	r.log.Info("Deploying operator default profiles")

	if err := r.syncDefaultProfiles(ctx, cfg, false); err != nil {
		return err
	}

	r.log.Info("Deploying metrics service")

	if err := r.client.Create(ctx, ops.metricsService); err != nil && !errors.IsAlreadyExists(err) {
		return fmt.Errorf("creating metrics service: %w", err)
	}

	r.log.Info("Deploying operator service monitor")

	return r.ensureServiceMonitor(ctx, ops.serviceMonitor, true)
}

// handleUpdate updates the operands, starting with the pod template of the
// found SPOd DaemonSet, which gets replaced by the configured one.
func (r *ReconcileSPOd) handleUpdate(
	ctx context.Context,
	cfg *spodapi.SecurityProfilesOperatorDaemon,
	foundSPOd *appsv1.DaemonSet,
	ops *operands,
) error {
	if ops.certManagerResources != nil {
		r.log.Info("Updating cert manager resources")

		if err := ops.certManagerResources.Update(ctx, r.client); err != nil {
			return fmt.Errorf("updating cert manager resources: %w", err)
		}
	}

	if !ptr.Deref(cfg.Spec.Webhook.StaticConfig, false) {
		r.log.Info("Updating operator webhook")
		r.warnWeakenedBinding(cfg, ops.webhook)

		if err := ops.webhook.Update(ctx, r.client); err != nil {
			return fmt.Errorf("updating webhook: %w", err)
		}
	}

	r.log.Info("Updating operator daemonset")

	updatedSPOd := foundSPOd.DeepCopy()
	updatedSPOd.Spec.Template = ops.spod.Spec.Template
	applyUpdateStrategy(updatedSPOd, ops.spod)
	delete(updatedSPOd.Annotations, legacyAppArmorAnnotation)

	// The patch is the difference between the found and the updated
	// DaemonSet, so fields which got cleared in the configuration, like the
	// affinity, are removed by it. Unlike an update it does not carry the
	// resource version, so a cache which is behind the API server does not
	// cause a conflict. The operator owns the whole pod template, so nobody
	// else's change can get lost.
	if err := r.client.Patch(ctx, updatedSPOd, client.MergeFrom(foundSPOd)); err != nil {
		return fmt.Errorf("updating operator DaemonSet: %w", err)
	}

	r.log.Info("Updating operator default profiles")

	if err := r.syncDefaultProfiles(ctx, cfg, true); err != nil {
		return err
	}

	r.log.Info("Updating metrics service")

	if err := bindata.UpdateService(ctx, r.client, r.log, ops.metricsService); err != nil {
		return fmt.Errorf("updating metrics service: %w", err)
	}

	r.log.Info("Updating operator service monitor")

	return r.ensureServiceMonitor(ctx, ops.serviceMonitor, true)
}

// warnIgnoredSelinuxTypeTag reports a SELinux type tag of the SPOD which does
// not get applied, because AppArmor is enabled, see configureContainerDefaults.
// It reports every generation of the SPOD once, also if the reconciles which
// would record the generation in the status fail or conflict.
func (r *ReconcileSPOd) warnIgnoredSelinuxTypeTag(spod *spodapi.SecurityProfilesOperatorDaemon) {
	typeTag := spod.Spec.Selinux.TypeTag
	if !spod.AppArmorEnabled() ||
		typeTag == "" || typeTag == bindata.DefaultSelinuxTypeTag {
		return
	}

	current := spodGeneration{uid: spod.GetUID(), generation: spod.GetGeneration()}

	r.typeTagWarningMu.Lock()
	defer r.typeTagWarningMu.Unlock()

	if r.typeTagWarned == current {
		return
	}

	r.log.Info("Ignoring the SELinux type tag, because AppArmor is enabled", "typeTag", typeTag)
	r.record.Eventf(
		spod, nil, corev1.EventTypeWarning, reasonIgnoredSelinuxTypeTag, util.EventActionReconcile,
		"The SELinux type tag %s is ignored, because AppArmor is enabled", typeTag,
	)

	r.typeTagWarned = current
}

// warnNoDaemonScheduled reports a DaemonSet which the DaemonSet controller
// scheduled on no node, so that no profile gets installed. It reports it once
// when the DaemonSet gets into that state, not on every reconcile, and again
// after a pod got scheduled in between.
func (r *ReconcileSPOd) warnNoDaemonScheduled(
	spod *spodapi.SecurityProfilesOperatorDaemon, ds *appsv1.DaemonSet,
) {
	noDaemon := ds.Status.ObservedGeneration >= ds.Generation &&
		ds.Status.DesiredNumberScheduled == 0

	r.noDaemonMu.Lock()
	defer r.noDaemonMu.Unlock()

	if !noDaemon {
		r.noDaemonWarned = nil

		return
	}

	if r.noDaemonWarned != nil && *r.noDaemonWarned == spod.GetUID() {
		return
	}

	r.record.Eventf(
		spod, nil, corev1.EventTypeWarning, reasonNoDaemonScheduled, util.EventActionReconcile,
		"The %s DaemonSet runs on no node, so no profile gets installed, check "+
			"spec.scheduling of the SecurityProfilesOperatorDaemon and the taints of the nodes",
		config.SPOdName,
	)

	r.noDaemonWarned = new(spod.GetUID())
}

// logIgnoredCustomTemplates logs the custom templates of the SPOD which get
// ignored, because SELinux is disabled. Every reconcile renders the SPOD, so
// it only logs every generation of the SPOD once.
func (r *ReconcileSPOd) logIgnoredCustomTemplates(spod *spodapi.SecurityProfilesOperatorDaemon) {
	current := spodGeneration{uid: spod.GetUID(), generation: spod.GetGeneration()}

	r.customTemplatesWarningMu.Lock()
	defer r.customTemplatesWarningMu.Unlock()

	if r.customTemplatesWarned == current {
		return
	}

	r.log.Info("customTemplatesConfigMap is set but SELinux is disabled, the field will be ignored")

	r.customTemplatesWarned = current
}

// warnWeakenedBinding reports the webhook options of the SPOD which weaken the
// enforcement of the profile bindings. They are valid and get applied, so the
// report is a warning when the webhook configuration gets written.
func (r *ReconcileSPOd) warnWeakenedBinding(
	spod *spodapi.SecurityProfilesOperatorDaemon, webhook *bindata.Webhook,
) {
	for _, warning := range webhook.BindingWarnings() {
		r.log.Info("Webhook options weaken the profile bindings", "warning", warning)
		r.record.Eventf(
			spod, nil, corev1.EventTypeWarning, reasonWeakenedBindingWebhook,
			util.EventActionReconcile, "%s", warning,
		)
	}
}

// patchOrCreate merge patches the object and creates it if it does not exist.
func patchOrCreate(ctx context.Context, c client.Client, obj client.Object) error {
	err := c.Patch(ctx, obj, client.Merge)
	if errors.IsNotFound(err) {
		return c.Create(ctx, obj)
	}

	return err
}

// baseContainer returns a deep copy of the base SPOd container with the given
// index. Copying is required because the base SPOd is long lived and shared
// across reconciliations, while its containers carry pointer fields (most
// importantly SecurityContext) which the rendering below mutates. Handing out
// the base container directly would persist per-reconciliation configuration
// into the base and make it impossible to ever revert it.
func (r *ReconcileSPOd) baseContainer(id int) corev1.Container {
	return *r.baseSPOd.Spec.Template.Spec.Containers[id].DeepCopy()
}

// baseInitContainer returns a deep copy of the base SPOd init container with
// the given index. See baseContainer for why the copy is required.
func (r *ReconcileSPOd) baseInitContainer(id int) corev1.Container {
	return *r.baseSPOd.Spec.Template.Spec.InitContainers[id].DeepCopy()
}

// getConfiguredSPOd gets a fully configured SPOd instance from a desired
// configuration and the reference base SPOd.
func (r *ReconcileSPOd) getConfiguredSPOd(
	ctx context.Context,
	cfg *spodapi.SecurityProfilesOperatorDaemon,
	image string,
	pullPolicy corev1.PullPolicy,
	caInjectType bindata.CAInjectType,
) (*appsv1.DaemonSet, error) {
	newSPOd := r.baseSPOd.DeepCopy()

	newSPOd.SetName(cfg.GetName())
	newSPOd.SetNamespace(r.namespace)

	if strategy := cfg.Spec.DaemonUpdateStrategy; strategy != nil &&
		strategy.MaxUnavailable != nil {
		newSPOd.Spec.UpdateStrategy.RollingUpdate.MaxUnavailable = new(*strategy.MaxUnavailable)
	}

	templateSpec := &newSPOd.Spec.Template.Spec

	templateSpec.InitContainers = []corev1.Container{
		r.baseInitContainer(bindata.InitContainerIDNonRootenabler),
	}
	// Set Images
	// Base workload
	templateSpec.Containers = []corev1.Container{
		r.baseContainer(bindata.ContainerIDDaemon),
	}
	templateSpec.Containers[bindata.ContainerIDDaemon].Image = image

	// Non root enabler
	templateSpec.InitContainers[bindata.InitContainerIDNonRootenabler].Image = image

	// SPOD Name
	for envid := range templateSpec.Containers[bindata.ContainerIDDaemon].Env {
		env := &templateSpec.Containers[bindata.ContainerIDDaemon].Env[envid]
		if env.Name == config.SPOdNameEnvKey {
			env.Value = cfg.GetName()

			break
		}
	}

	// Overwrite the SPOD's default resource requirements
	if cfg.Spec.DaemonResourceRequirements != nil {
		templateSpec.Containers[bindata.ContainerIDDaemon].Resources = *cfg.Spec.DaemonResourceRequirements
	}

	if err := r.configureSelinux(cfg, templateSpec, caInjectType); err != nil {
		return nil, err
	}

	if err := r.configureRecording(ctx, cfg, templateSpec, image); err != nil {
		return nil, err
	}

	configureAppArmor(cfg, templateSpec)

	// Enable memory optimization for spod controller
	if ptr.Deref(cfg.Spec.EnableMemoryOptimization, false) {
		templateSpec.Containers[bindata.ContainerIDDaemon].Args = append(
			templateSpec.Containers[bindata.ContainerIDDaemon].Args,
			"--with-mem-optim=true")
	}

	if r.isInsecureMetricsEnabled(cfg) {
		templateSpec.Containers[bindata.ContainerIDDaemon].Args = append(
			templateSpec.Containers[bindata.ContainerIDDaemon].Args,
			"--with-insecure-metrics-access=true")
	}

	configureContainerDefaults(cfg, templateSpec, pullPolicy)

	// Like the webhook, the daemon keeps the tolerations of the base manifest
	// if the SPOD does not set them. An empty list tolerates nothing.
	if cfg.Spec.Scheduling.Tolerations != nil {
		templateSpec.Tolerations = cfg.Spec.Scheduling.Tolerations
	}

	templateSpec.Affinity = cfg.Spec.Scheduling.Affinity
	templateSpec.ImagePullSecrets = cfg.Spec.ImagePullSecrets
	templateSpec.PriorityClassName = cfg.Spec.Scheduling.PriorityClassName

	pruneUnmountedVolumes(templateSpec)

	return newSPOd, nil
}

// configureSelinux adds the SELinux containers and parameters if SELinux
// support is enabled, which is the default on OpenShift.
func (r *ReconcileSPOd) configureSelinux(
	cfg *spodapi.SecurityProfilesOperatorDaemon,
	templateSpec *corev1.PodSpec,
	caInjectType bindata.CAInjectType,
) error {
	enableSelinux := cfg.SelinuxEnabled(caInjectType == bindata.CAInjectTypeOpenShift)

	if !enableSelinux {
		if cfg.Spec.Selinux.CustomTemplatesConfigMap != "" {
			r.logIgnoredCustomTemplates(cfg)
		}

		return nil
	}

	templateSpec.InitContainers = append(
		templateSpec.InitContainers,
		r.baseInitContainer(bindata.InitContainerIDSelinuxSharedPoliciesCopier),
	)
	templateSpec.Containers = append(
		templateSpec.Containers,
		r.baseContainer(bindata.ContainerIDSelinuxd))

	daemon := &templateSpec.Containers[bindata.ContainerIDDaemon]
	daemon.VolumeMounts = append(daemon.VolumeMounts, corev1.VolumeMount{
		Name:      "host-varlibselinux-volume",
		MountPath: bindata.SelinuxModuleStorePath,
		ReadOnly:  true,
	})

	enableRawSelinux := ptr.Deref(cfg.Spec.Selinux.EnableRawSelinuxProfiles, true)
	daemon.Args = append(daemon.Args,
		"--with-selinux=true",
		fmt.Sprintf("--with-raw-selinux=%t", enableRawSelinux),
	)

	if err := addSelinuxCustomTemplatesVolume(cfg, templateSpec); err != nil {
		r.record.Eventf(
			cfg,
			nil,
			corev1.EventTypeWarning,
			reasonCannotMountCustomTemplates,
			util.EventActionReconcile,
			"%s",
			err.Error(),
		)

		return fmt.Errorf("unable to mount custom SELinux templates: %w", err)
	}

	return nil
}

// configureRecording adds the containers of the enabled recorders and
// enrichers and enables the profile recording controller of the daemon if
// any of them is enabled.
func (r *ReconcileSPOd) configureRecording(
	ctx context.Context,
	cfg *spodapi.SecurityProfilesOperatorDaemon,
	templateSpec *corev1.PodSpec,
	image string,
) error {
	// Custom host proc volume
	useCustomHostProc := cfg.Spec.HostProcVolumePath != bindata.DefaultHostProcPath &&
		cfg.Spec.HostProcVolumePath != ""
	volume, mount := bindata.CustomHostProcVolume(cfg.Spec.HostProcVolumePath)

	// Disable profile recording controller by default
	enableRecording := false

	if r.isLogEnricherEnabled(cfg) || r.isBpfRecorderEnabled(cfg) || r.isJsonEnricherEnabled(cfg) {
		if useCustomHostProc {
			templateSpec.Volumes = append(templateSpec.Volumes, volume)
		}

		// HostPID is required for the log-enricher and bpf recorder
		// and is used to access cgroup files to map Process IDs to Pod IDs
		templateSpec.HostPID = true

		// Enable profile recording controller which is disabled by default
		enableRecording = true
	}

	templateSpec.Containers[bindata.ContainerIDDaemon].Args = append(
		templateSpec.Containers[bindata.ContainerIDDaemon].Args,
		fmt.Sprintf("--with-recording=%t", enableRecording))

	// addContainer adds the base container with the provided ID and enables
	// its feature in the profile recorder of the daemon through the env var.
	// The profile recorder reads the SPOD as well, the env var makes it
	// independent of its cache. The profile recorder does not use the JSON
	// enricher, so it has no env var.
	addContainer := func(id int, envKey string, configure func(*corev1.Container)) {
		ctr := r.baseContainer(id)
		ctr.Image = image

		if useCustomHostProc {
			ctr.VolumeMounts = append(ctr.VolumeMounts, mount)
		}

		configure(&ctr)

		templateSpec.Containers = append(templateSpec.Containers, ctr)

		if envKey != "" {
			r.addEnvVar(templateSpec, envKey)
		}
	}

	if r.isLogEnricherEnabled(cfg) {
		addContainer(bindata.ContainerIDLogEnricher, config.EnableLogEnricherEnvKey,
			func(ctr *corev1.Container) { r.configureLogEnricher(cfg, ctr) })
	}

	if r.isBpfRecorderEnabled(cfg) {
		addContainer(bindata.ContainerIDBpfRecorder, config.EnableBpfRecorderEnvKey,
			func(ctr *corev1.Container) {
				// Confine the recorder with its own AppArmor profile when
				// AppArmor is enabled. It stays unprivileged, as CRI-O does
				// not apply AppArmor profiles to privileged containers.
				// Debian kernels allow attaching the tracepoints only with
				// CAP_SYS_ADMIN by default, see perf_event_paranoid. It ran
				// privileged with AppArmor before, so it keeps working there.
				if cfg.AppArmorEnabled() {
					addCapabilities(ctr.SecurityContext, "SYS_ADMIN")
					ctr.SecurityContext.AppArmorProfile = &corev1.AppArmorProfile{
						Type:             corev1.AppArmorProfileTypeLocalhost,
						LocalhostProfile: new(config.BpfRecorderApparmorProfileName),
					}
				}
			})
	}

	if r.isJsonEnricherEnabled(cfg) {
		var volumeErr error

		addContainer(bindata.ContainerIDJsonEnricher, "",
			func(ctr *corev1.Container) {
				var logVolume jsonEnricherLogVolume

				logVolume, volumeErr = r.addJsonEnricherLogVolume(ctx, templateSpec, ctr)
				r.configureJsonEnricher(cfg, ctr, &logVolume)
			})

		if volumeErr != nil {
			return volumeErr
		}
	}

	return nil
}

// addJsonEnricherLogVolume adds the optional log volume of the json enricher.
// Its configuration is read from the cached ConfigMap during each
// reconciliation, and a change of the ConfigMap triggers one, so ConfigMap
// updates apply without an operator restart. A ConfigMap
// which does not configure the volume is fine, while a failed read is an
// error: rendering the template without the volume would roll the SPOd, and
// the next successful read would roll it back.
//
// An emptyDir counts towards the ephemeral storage of the pod, whose limit is
// the sum of the limits of its containers. The size limit of the emptyDir
// gets added to the limit of the container, so that a volume which stays
// within its size limit does not get the pod evicted. Without a configured
// volume, the returned one has no source.
func (r *ReconcileSPOd) addJsonEnricherLogVolume(
	ctx context.Context,
	templateSpec *corev1.PodSpec,
	ctr *corev1.Container,
) (jsonEnricherLogVolume, error) {
	logVolumeSource, logVolumeMountPath, err := r.getJsonEnricherVolume(ctx)
	if isJsonEnricherVolumeNotConfigured(err) {
		return jsonEnricherLogVolume{}, nil
	} else if err != nil {
		return jsonEnricherLogVolume{}, fmt.Errorf("getting the JSON enricher log volume: %w", err)
	}

	logVolume, logMount := bindata.CustomLogVolume(logVolumeMountPath, logVolumeSource)
	templateSpec.Volumes = append(templateSpec.Volumes, logVolume)
	ctr.VolumeMounts = append(ctr.VolumeMounts, logMount)

	if sizeLimit := emptyDirSizeLimit(logVolumeSource); sizeLimit != nil {
		if limit, ok := ctr.Resources.Limits[corev1.ResourceEphemeralStorage]; ok {
			limit.Add(*sizeLimit)
			ctr.Resources.Limits[corev1.ResourceEphemeralStorage] = limit
		}
	}

	return jsonEnricherLogVolume{source: logVolumeSource, mountPath: logVolumeMountPath}, nil
}

// jsonEnricherLogVolume is the log volume of the JSON enricher.
type jsonEnricherLogVolume struct {
	source    *corev1.VolumeSource
	mountPath string
}

// emptyDirSizeLimit returns the size limit of an emptyDir volume on disk, or
// nil for other volumes and an emptyDir without a size limit.
func emptyDirSizeLimit(source *corev1.VolumeSource) *resource.Quantity {
	// A memory backed emptyDir counts towards the memory of the pod, not
	// towards its ephemeral storage.
	if source == nil || source.EmptyDir == nil || source.EmptyDir.SizeLimit == nil ||
		source.EmptyDir.SizeLimit.Sign() <= 0 ||
		source.EmptyDir.Medium == corev1.StorageMediumMemory {
		return nil
	}

	return source.EmptyDir.SizeLimit
}

// defaultAuditLogMaxSizeMB is the size in megabytes at which the JSON
// enricher rotates the audit log file by default. The rotation counts
// megabytes of 1024*1024 bytes.
const defaultAuditLogMaxSizeMB = 100

// jsonEnricherLogBackups returns the number of rotated audit log files which
// fit into four fifths of the log volume together with the current one, if
// the volume is an emptyDir on disk with a size limit. The JSON enricher
// otherwise keeps 10 of them, which exceed the size limit of the default
// volume and get the pod evicted, or fill the disk of the node when the pod is
// critical and does not get evicted. At least one rotated file is kept, a
// smaller number means the default of the JSON enricher. fits is false if
// not even the current and one rotated file fit.
func jsonEnricherLogBackups(
	logVolume *jsonEnricherLogVolume, auditLogPath string, maxSizeMB int64,
) (backups int64, fits, ok bool) {
	if logVolume == nil || maxSizeMB <= 0 {
		return 0, false, false
	}

	sizeLimit := emptyDirSizeLimit(logVolume.source)
	if sizeLimit == nil {
		return 0, false, false
	}

	rel, err := filepath.Rel(logVolume.mountPath, filepath.Clean(auditLogPath))
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return 0, false, false
	}

	const megabyte = 1024 * 1024

	files := sizeLimit.Value() * 4 / 5 / megabyte / maxSizeMB

	return max(files-1, 1), files >= 2, true
}

// jsonEnricherLogVolumeTooSmall reports that the emptyDir log volume of the
// JSON enricher cannot hold the audit log file and one rotated file, which
// gets the SPOd pod evicted once the files exceed the size limit. It reports
// every generation of the SPOD, volume size limit and maximum file size once.
func (r *ReconcileSPOd) jsonEnricherLogVolumeTooSmall(
	cfg *spodapi.SecurityProfilesOperatorDaemon, logVolume *jsonEnricherLogVolume, maxSizeMB int64,
) {
	const msg = "The JSON enricher log volume cannot hold the audit log file and one rotated " +
		"file of %d MiB, which gets the spod pods evicted once they exceed its size limit: " +
		"set spec.enricher.jsonEnricherOptions.auditLogMaxSize below half of the volume"

	current := logVolumeWarning{
		spodGeneration: spodGeneration{uid: cfg.GetUID(), generation: cfg.GetGeneration()},
		maxSizeMB:      maxSizeMB,
	}

	if sizeLimit := emptyDirSizeLimit(logVolume.source); sizeLimit != nil {
		current.sizeLimit = sizeLimit.Value()
	}

	r.logVolumeWarningMu.Lock()
	defer r.logVolumeWarningMu.Unlock()

	if r.logVolumeWarned == current {
		return
	}

	r.logVolumeWarned = current

	r.log.Info(fmt.Sprintf(msg, maxSizeMB))
	r.record.Eventf(
		cfg, nil, corev1.EventTypeWarning, reasonJsonEnricherLogVolumeTooSmall,
		util.EventActionReconcile, msg, maxSizeMB,
	)
}

// configureAppArmor configures the daemon and the non root enabler to manage
// AppArmor profiles, if enabled.
//
// Loading AppArmor profiles requires write access to the securityfs of the
// host and the host PID namespace, which is why both containers run
// privileged. Unprivileged, CRI-O confines them with its default AppArmor
// profile, which denies both, while it does not confine privileged
// containers. The non root enabler has to load the profiles of the SPOd
// before its containers can start with them.
func configureAppArmor(cfg *spodapi.SecurityProfilesOperatorDaemon, templateSpec *corev1.PodSpec) {
	if !cfg.AppArmorEnabled() {
		return
	}

	var userRoot int64

	sc := templateSpec.Containers[bindata.ContainerIDDaemon].SecurityContext
	sc.AllowPrivilegeEscalation = new(true)
	sc.Privileged = new(true)
	sc.ReadOnlyRootFilesystem = new(false)
	sc.RunAsUser = &userRoot
	sc.RunAsGroup = &userRoot
	sc.AppArmorProfile = &corev1.AppArmorProfile{
		Type:             corev1.AppArmorProfileTypeLocalhost,
		LocalhostProfile: new(config.SpoApparmorProfileName),
	}

	templateSpec.Containers[bindata.ContainerIDDaemon].Args = append(
		templateSpec.Containers[bindata.ContainerIDDaemon].Args,
		"--with-apparmor=true")

	// The init container installs the AppArmor profile of the operator itself.
	templateSpec.InitContainers[bindata.InitContainerIDNonRootenabler].Args = append(
		templateSpec.InitContainers[bindata.InitContainerIDNonRootenabler].Args,
		"--apparmor=true")
	isc := templateSpec.InitContainers[bindata.InitContainerIDNonRootenabler].SecurityContext
	isc.AllowPrivilegeEscalation = new(true)
	isc.Privileged = new(true)
	isc.ReadOnlyRootFilesystem = new(false)
	isc.RunAsUser = &userRoot
	isc.RunAsGroup = &userRoot

	// HostPID is required for AppArmor in order to get access to the host ns
	// when installing the Apparmor profiles.
	templateSpec.HostPID = true
}

// addCapabilities adds the capabilities which the security context does not
// have yet.
func addCapabilities(sc *corev1.SecurityContext, capabilities ...corev1.Capability) {
	if sc.Capabilities == nil {
		sc.Capabilities = &corev1.Capabilities{}
	}

	for _, capability := range capabilities {
		if !slices.Contains(sc.Capabilities.Add, capability) {
			sc.Capabilities.Add = append(sc.Capabilities.Add, capability)
		}
	}
}

// configureContainerDefaults sets the options which apply to all init
// containers and containers.
func configureContainerDefaults(
	cfg *spodapi.SecurityProfilesOperatorDaemon,
	templateSpec *corev1.PodSpec,
	pullPolicy corev1.PullPolicy,
) {
	// Update the SELinux type tag only when AppArmor is not enabled this is to prevent a crash.
	// The SELinux type tag needs to be configured independent of EnableSelinux flag, because the
	// SELinux can be active on the node regardless if the SELinux feature is enabled or not in the operator.
	// For instance, on Flatcar Linux SELinux type tag needs to be set to 'unconfined_t' instead of 'spc_t'
	// even though SELinux is disabled in order to get the containers to start.
	configureSelinuxTag := !cfg.AppArmorEnabled()

	// The API server only defaults the type tag if the SPOD has a selinux
	// section, and an empty type would drop the one of the base SPOd.
	typeTag := cfg.Spec.Selinux.TypeTag
	if typeTag == "" {
		typeTag = bindata.DefaultSelinuxTypeTag
	}

	for i := range templateSpec.InitContainers {
		ctr := &templateSpec.InitContainers[i]
		ctr.ImagePullPolicy = pullPolicy
		ctr.Env = append(ctr.Env, verbosityEnv(cfg.Spec.Verbosity))

		if configureSelinuxTag {
			configureSeLinuxTag(ctr.SecurityContext, typeTag)
		}
	}

	for i := range templateSpec.Containers {
		ctr := &templateSpec.Containers[i]
		ctr.ImagePullPolicy = pullPolicy
		ctr.Env = append(ctr.Env, verbosityEnv(cfg.Spec.Verbosity))

		if ptr.Deref(cfg.Spec.EnableProfiling, false) {
			enableContainerProfiling(templateSpec, i)
		}

		if configureSelinuxTag {
			configureSeLinuxTag(templateSpec.Containers[i].SecurityContext, typeTag)
		}
	}
}

// pruneUnmountedVolumes drops every volume which no init container or
// container of the rendered pod template uses, either as a volume mount or as
// a raw block volume device, like the kubelet counts volume usage. The base
// SPOd declares the volumes of all optional features (SELinux, log and JSON
// enricher, bpf recorder) unconditionally while their containers are only
// added when the feature is enabled. Without pruning, the hostPath volumes of
// disabled features, like /sys/fs/selinux, /var/log/audit or
// /sys/kernel/debug, stay part of the DaemonSet on every node.
func pruneUnmountedVolumes(templateSpec *corev1.PodSpec) {
	mounted := map[string]bool{}

	for _, containers := range [][]corev1.Container{
		templateSpec.InitContainers, templateSpec.Containers,
	} {
		for i := range containers {
			for _, mount := range containers[i].VolumeMounts {
				mounted[mount.Name] = true
			}

			for _, device := range containers[i].VolumeDevices {
				mounted[device.Name] = true
			}
		}
	}

	volumes := make([]corev1.Volume, 0, len(templateSpec.Volumes))

	for i := range templateSpec.Volumes {
		if mounted[templateSpec.Volumes[i].Name] {
			volumes = append(volumes, templateSpec.Volumes[i])
		}
	}

	templateSpec.Volumes = volumes
}

// bpfCapabilities are the capabilities required to load and attach BPF
// programs.
var bpfCapabilities = []corev1.Capability{"BPF", "PERFMON", "SYS_RESOURCE"}

// hostLogVolumes are the host log directories the log enricher reads with the
// auditd source, which the BPF source does not need.
var hostLogVolumes = []string{"host-auditlog-volume", "host-syslog-volume"}

// configureLogEnricher applies the log enricher configuration to ctr.
func (r *ReconcileSPOd) configureLogEnricher(
	cfg *spodapi.SecurityProfilesOperatorDaemon, ctr *corev1.Container,
) {
	if cfg.Spec.Enricher.LogEnricherFilters != "" {
		r.log.V(config.VerboseLevel).Info("Setting LogEnricherFilters",
			"LogEnricherFilters", cfg.Spec.Enricher.LogEnricherFilters)

		ctr.Args = addArgsConfig(
			ctr.Args,
			"--enricher-filters-json="+cfg.Spec.Enricher.LogEnricherFilters,
		)
	}

	if cfg.Spec.Enricher.LogEnricherSource != "" {
		r.log.V(config.VerboseLevel).Info(
			"Setting LogEnricherSource",
			"LogEnricherSource",
			cfg.Spec.Enricher.LogEnricherSource,
		)

		ctr.Args = addArgsConfig(
			ctr.Args,
			"--enricher-log-source="+string(cfg.Spec.Enricher.LogEnricherSource),
		)
	}

	// The BPF source reads the audit events from the kernel instead of the
	// host log files, so it needs the BPF capabilities but not the logs. It
	// attaches a kprobe to the AppArmor audit function, which Debian and
	// Ubuntu kernels only allow with CAP_SYS_ADMIN by default, see
	// perf_event_paranoid. Like for the bpf recorder, it gets it with
	// AppArmor enabled.
	if cfg.Spec.Enricher.LogEnricherSource == spodapi.LogEnricherSourceBpf {
		addCapabilities(ctr.SecurityContext, bpfCapabilities...)

		if cfg.AppArmorEnabled() {
			addCapabilities(ctr.SecurityContext, "SYS_ADMIN")
		}

		ctr.VolumeMounts = slices.DeleteFunc(ctr.VolumeMounts, func(m corev1.VolumeMount) bool {
			return slices.Contains(hostLogVolumes, m.Name)
		})
	}
}

// configureJsonEnricher applies the JSON enricher configuration to ctr.
func (r *ReconcileSPOd) configureJsonEnricher(
	cfg *spodapi.SecurityProfilesOperatorDaemon,
	ctr *corev1.Container,
	logVolume *jsonEnricherLogVolume,
) {
	if cfg.Spec.Enricher.JsonEnricherFilters != "" {
		r.log.V(config.VerboseLevel).Info("Setting JsonEnricherFilters",
			"JsonEnricherFilters", cfg.Spec.Enricher.JsonEnricherFilters)

		ctr.Args = addArgsConfig(
			ctr.Args,
			"--enricher-filters-json="+cfg.Spec.Enricher.JsonEnricherFilters,
		)
	}

	opts := cfg.Spec.Enricher.JsonEnricherOptions
	if opts == nil {
		return
	}

	r.log.V(config.VerboseLevel).Info(
		"Setting JsonEnricherOpt",
		"AuditLogIntervalSeconds", opts.AuditLogIntervalSeconds,
		"AuditLogPath", opts.AuditLogPath,
		"AuditLogMaxAge", opts.AuditLogMaxAge,
		"AuditLogMaxSize", opts.AuditLogMaxSize,
		"AuditLogMaxBackups", opts.AuditLogMaxBackups,
	)

	if opts.AuditLogIntervalSeconds != nil {
		ctr.Args = addArgsConfig(ctr.Args,
			fmt.Sprintf("--audit-log-interval-seconds=%d", *opts.AuditLogIntervalSeconds))
	}

	if opts.AuditLogMaxAge != nil {
		ctr.Args = addArgsConfig(ctr.Args,
			fmt.Sprintf("--audit-log-maxage=%d", *opts.AuditLogMaxAge))
	}

	if opts.AuditLogMaxSize != nil {
		ctr.Args = addArgsConfig(ctr.Args,
			fmt.Sprintf("--audit-log-maxsize=%d", *opts.AuditLogMaxSize))
	}

	if opts.AuditLogMaxBackups != nil {
		ctr.Args = addArgsConfig(ctr.Args,
			fmt.Sprintf("--audit-log-maxbackup=%d", *opts.AuditLogMaxBackups))
	}

	if opts.AuditLogPath != nil {
		ctr.Args = addArgsConfig(ctr.Args, "--audit-log-path="+*opts.AuditLogPath)

		// The number of rotated files only gets set if nothing limits it,
		// 0 means the default of the JSON enricher like unset. The API
		// defaults the maximum size.
		if ptr.Deref(opts.AuditLogMaxAge, 0) == 0 && ptr.Deref(opts.AuditLogMaxBackups, 0) == 0 {
			maxSize := int64(ptr.Deref(opts.AuditLogMaxSize, defaultAuditLogMaxSizeMB))
			if backups, fits, ok := jsonEnricherLogBackups(
				logVolume, *opts.AuditLogPath, maxSize,
			); ok {
				ctr.Args = addArgsConfig(ctr.Args, fmt.Sprintf("--audit-log-maxbackup=%d", backups))

				if !fits {
					r.jsonEnricherLogVolumeTooSmall(cfg, logVolume, maxSize)
				}
			}
		}
	}
}

// getConfiguredWebook gets a fully configured webhook instance from a desired
// configuration and the reference base SPOd.
func (r *ReconcileSPOd) getConfiguredWebook(cfg *spodapi.SecurityProfilesOperatorDaemon,
	image string, pullPolicy corev1.PullPolicy, caInjectType bindata.CAInjectType,
) *bindata.Webhook {
	webhookTolerations := cfg.Spec.Webhook.Tolerations
	if len(webhookTolerations) == 0 {
		webhookTolerations = cfg.Spec.Scheduling.Tolerations
	}

	webhook := bindata.GetWebhook(
		r.log,
		r.namespace,
		cfg.Spec.Webhook.Options,
		image,
		pullPolicy,
		caInjectType,
		webhookTolerations,
		cfg.Spec.ImagePullSecrets,
		r.isExecMetadataEnabled(cfg),
		config.WatchedNamespaces(r.namespace),
	)
	webhook.UseDaemonPriorityClass(cfg.Spec.Scheduling.PriorityClassName)

	return webhook
}

// isExecMetadataEnabled returns true if the exec metadata webhook gets
// deployed, which is the case if the JSON enricher is enabled and the
// webhook is not disabled explicitly.
func (r *ReconcileSPOd) isExecMetadataEnabled(cfg *spodapi.SecurityProfilesOperatorDaemon) bool {
	return r.isJsonEnricherEnabled(cfg) && ptr.Deref(cfg.Spec.Enricher.EnableExecMetadata, true)
}

func addSelinuxCustomTemplatesVolume(
	cfg *spodapi.SecurityProfilesOperatorDaemon,
	templateSpec *corev1.PodSpec,
) error {
	if cfg.Spec.Selinux.CustomTemplatesConfigMap == "" {
		return nil
	}

	idx := slices.IndexFunc(templateSpec.InitContainers, func(c corev1.Container) bool {
		return c.Name == bindata.SelinuxPoliciesCopierContainerName
	})
	if idx == -1 {
		return fmt.Errorf(
			"customTemplatesConfigMap is set but %s init container was not found",
			bindata.SelinuxPoliciesCopierContainerName,
		)
	}

	vol, mount := bindata.CustomTemplatesVolume(cfg.Spec.Selinux.CustomTemplatesConfigMap)
	templateSpec.Volumes = append(templateSpec.Volumes, vol)
	templateSpec.InitContainers[idx].VolumeMounts = append(
		templateSpec.InitContainers[idx].VolumeMounts,
		mount,
	)

	return nil
}

// envFlags are the features which the environment of the operator enables
// in addition to the SPOD. They are read once in Setup.
type envFlags struct {
	enableLogEnricher           bool
	enableJsonEnricher          bool
	enableBpfRecorder           bool
	enableInsecureMetricsAccess bool
}

// envFlagsFromEnvironment reads the feature flags from the environment of
// the operator. Values which are not a boolean disable the feature.
func envFlagsFromEnvironment() envFlags {
	return envFlags{
		enableLogEnricher:           config.EnvEnabled(config.EnableLogEnricherEnvKey),
		enableJsonEnricher:          config.EnvEnabled(config.EnableJsonEnricherEnvKey),
		enableBpfRecorder:           config.EnvEnabled(config.EnableBpfRecorderEnvKey),
		enableInsecureMetricsAccess: config.EnvEnabled(config.EnableInsecureMetricsAccessEnvKey),
	}
}

func (r *ReconcileSPOd) isLogEnricherEnabled(cfg *spodapi.SecurityProfilesOperatorDaemon) bool {
	return ptr.Deref(cfg.Spec.Enricher.EnableLogEnricher, false) || r.env.enableLogEnricher
}

func (r *ReconcileSPOd) isJsonEnricherEnabled(cfg *spodapi.SecurityProfilesOperatorDaemon) bool {
	return ptr.Deref(cfg.Spec.Enricher.EnableJsonEnricher, false) || r.env.enableJsonEnricher
}

func (r *ReconcileSPOd) isInsecureMetricsEnabled(cfg *spodapi.SecurityProfilesOperatorDaemon) bool {
	return ptr.Deref(cfg.Spec.EnableInsecureMetricsAccess, false) ||
		r.env.enableInsecureMetricsAccess
}

func (r *ReconcileSPOd) isBpfRecorderEnabled(cfg *spodapi.SecurityProfilesOperatorDaemon) bool {
	return ptr.Deref(cfg.Spec.Enricher.EnableBpfRecorder, false) || r.env.enableBpfRecorder
}

func addArgsConfig(args []string, argonfig string) []string {
	if replaced := sliceReplaceArg(args, argonfig); replaced {
		return args
	}

	if !slices.Contains(args, argonfig) {
		return append(args, argonfig)
	}

	return args
}

func sliceReplaceArg(slice []string, s string) bool {
	const argSeparator = "="

	newKey, _, ok := strings.Cut(s, argSeparator)
	if !ok {
		return false
	}

	for i := range slice {
		// The key of an existing item without separator is the whole item.
		if existingKey, _, _ := strings.Cut(slice[i], argSeparator); existingKey == newKey {
			slice[i] = s

			return true
		}
	}

	return false
}

// addEnvVar enables the feature of the env var in the daemon. It is only
// added together with the container of the feature, which the SPOD or the
// environment of the operator enables.
func (r *ReconcileSPOd) addEnvVar(templateSpec *corev1.PodSpec, envVarKey string) {
	envVar := corev1.EnvVar{
		Name:  envVarKey,
		Value: "true",
	}

	templateSpec.Containers[bindata.ContainerIDDaemon].Env = append(
		templateSpec.Containers[bindata.ContainerIDDaemon].Env,
		envVar)
}

func configureSeLinuxTag(secContext *corev1.SecurityContext, seLinuxTag string) {
	if secContext == nil {
		return
	}

	if secContext.SELinuxOptions == nil {
		secContext.SELinuxOptions = &corev1.SELinuxOptions{}
	}

	secContext.SELinuxOptions.Type = seLinuxTag
}

func verbosityEnv(value int32) corev1.EnvVar {
	return corev1.EnvVar{
		Name:  config.VerbosityEnvKey,
		Value: strconv.FormatInt(int64(value), 10),
	}
}

func enableContainerProfiling(templateSpec *corev1.PodSpec, cID int) {
	containerName := templateSpec.Containers[cID].Name
	switch containerName {
	case bindata.SelinuxContainerName:
		templateSpec.Containers[cID].Args = append(
			templateSpec.Containers[cID].Args,
			profilingArgsSelinuxd()...,
		)
	default:
		templateSpec.Containers[cID].Env = append(
			templateSpec.Containers[cID].Env,
			profilingEnvsSpo(cID)...,
		)
	}
}

func profilingArgsSelinuxd() []string {
	return []string{"--enable-profiling=true"}
}

// profilingEnvsSpo returns the profiling environment of a SPOd container.
// The profiling endpoint binds to the pod address, because enabling it in the
// SPOD is the explicit request to reach it from outside the pod, while the
// binary defaults to the loopback interface.
func profilingEnvsSpo(add int) []corev1.EnvVar {
	return []corev1.EnvVar{
		{
			Name:  config.ProfilingEnvKey,
			Value: "true",
		},
		{
			Name:  config.ProfilingPortEnvKey,
			Value: strconv.Itoa(config.DefaultProfilingPort + add),
		},
		{
			Name:  config.ProfilingAddressEnvKey,
			Value: config.AllInterfacesAddress,
		},
	}
}

// spodNeedsUpdate reports if the found DaemonSet differs from the configured
// one, see bindata.PodTemplateNeedsUpdate. The legacy AppArmor annotation only
// needs to be removed.
func spodNeedsUpdate(configured, found *appsv1.DaemonSet) bool {
	return bindata.PodTemplateNeedsUpdate(&configured.Spec.Template, &found.Spec.Template) ||
		found.Annotations[legacyAppArmorAnnotation] != ""
}

// updateStrategyDiffers reports if the found DaemonSet does not roll its pods
// out like the configured one. Only the type and the maximum of unavailable
// pods are compared, which are the fields the operator sets, while the API
// server defaults the others.
func updateStrategyDiffers(configured, found *appsv1.DaemonSet) bool {
	cStrategy, fStrategy := &configured.Spec.UpdateStrategy, &found.Spec.UpdateStrategy
	if cStrategy.Type != fStrategy.Type {
		return true
	}

	if cStrategy.RollingUpdate == nil || fStrategy.RollingUpdate == nil {
		return (cStrategy.RollingUpdate == nil) != (fStrategy.RollingUpdate == nil)
	}

	return !apiequality.Semantic.DeepEqual(
		cStrategy.RollingUpdate.MaxUnavailable, fStrategy.RollingUpdate.MaxUnavailable,
	)
}

// applyUpdateStrategy sets the fields of the update strategy which
// updateStrategyDiffers compares from the configured DaemonSet, and keeps
// the ones which the API server defaulted.
func applyUpdateStrategy(updated, configured *appsv1.DaemonSet) {
	strategy := &updated.Spec.UpdateStrategy
	strategy.Type = configured.Spec.UpdateStrategy.Type

	if configured.Spec.UpdateStrategy.RollingUpdate == nil {
		strategy.RollingUpdate = nil

		return
	}

	if strategy.RollingUpdate == nil {
		strategy.RollingUpdate = &appsv1.RollingUpdateDaemonSet{}
	}

	strategy.RollingUpdate.MaxUnavailable = configured.Spec.UpdateStrategy.RollingUpdate.MaxUnavailable
}
