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

package common

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	secprofnodestatusapi "sigs.k8s.io/security-profiles-operator/api/secprofnodestatus/v1"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/config"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/nodestatus"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/util"
)

const (
	Wait                     = 10 * time.Second
	ReasonCannotUpdateStatus = "CannotUpdateNodeStatus"

	// stuckFinalizerWarningAge is the deletion age after which a profile that
	// is still in use by pods gets a warning in the logs.
	stuckFinalizerWarningAge = 10 * time.Minute

	// InUseRetry is the time after which a disabled profile which pods still
	// use is checked again at the latest, so that it gets removed once they
	// are gone. The removal of the in-use finalizer usually reconciles it
	// sooner, see InUseReleasedPredicate.
	InUseRetry = time.Minute
)

// InUse returns true if running pods still use the profile. Removing it from
// the node would break them, for example on a container restart.
func InUse(profile client.Object) bool {
	return controllerutil.ContainsFinalizer(profile, util.HasActivePodsFinalizerString)
}

// ErrGetProfile is returned if a profile cannot be retrieved.
var ErrGetProfile = errors.New("cannot get profile")

// ErrorReporter increments the error metric of a controller and records a
// warning event for the affected object.
type ErrorReporter struct {
	Record   util.EventRecorder
	IncError func(reason string)
}

// Report increments the error metric for reason and records a warning event
// with the provided action and message on obj.
func (e ErrorReporter) Report(obj runtime.Object, reason, action, msg string) {
	e.report(obj, nil, reason, action, msg)
}

// report is Report for an event which may be about a related object.
func (e ErrorReporter) report(obj, related runtime.Object, reason, action, msg string) {
	if e.IncError != nil {
		e.IncError(reason)
	}

	if e.Record != nil {
		e.Record.Eventf(obj, related, corev1.EventTypeWarning, reason, action, "%s", msg)
	}
}

// RecordInstalled records the normal event of a profile which the node
// installed.
func RecordInstalled(record util.EventRecorder, obj runtime.Object, reason, msg string) {
	record.Eventf(obj, nil, corev1.EventTypeNormal, reason, util.EventActionInstall, "%s", msg)
}

// SetNodeStatus sets the state of the node status of profile, with a message
// which tells why the profile is in it, and reports a failure with reason.
func (e ErrorReporter) SetNodeStatus(
	ctx context.Context,
	nsc *nodestatus.StatusClient,
	profile runtime.Object,
	reason string,
	state secprofnodestatusapi.ProfileState,
	message string,
) error {
	if err := nsc.SetNodeStatusWithMessage(ctx, state, message); err != nil {
		e.Report(profile, reason, util.EventActionUpdate, err.Error())

		return fmt.Errorf("setting node status to %s: %w", strings.ToLower(string(state)), err)
	}

	return nil
}

// DeletionReasons holds profile-type-specific event reason strings used
// during deletion reconciliation.
type DeletionReasons struct {
	CannotUpdateProfile string
	CannotRemoveProfile string
	CannotUpdateStatus  string
}

// ReconcileDeletion implements the shared deletion reconciliation flow for
// profile controllers. reporter reports the failures with the error metric of
// the profile kind, and handleDeletion performs the actual profile removal
// (e.g., file delete or kernel unload). handleDeletion can request a requeue,
// for example to wait for an asynchronous removal, in which case the node
// status is kept. A profile which pods still use is checked again after
// InUseRetry, because removing it would break them.
func ReconcileDeletion(
	ctx context.Context,
	profile client.Object,
	nsc *nodestatus.StatusClient,
	cl client.Client,
	log logr.Logger,
	reporter ErrorReporter,
	reasons DeletionReasons,
	handleDeletion func() (reconcile.Result, error),
) (reconcile.Result, error) {
	// The node status API removes the finalizer of this node only after the
	// profile is gone from the node, so without it there is nothing left to
	// do. The node status alone is not a reliable signal: a foreground
	// deletion removes the owned node statuses before the profile.
	if !nsc.FinalizerExists() {
		// A profile which got deleted right after its partial label got
		// removed may only carry the finalizer of the partial profiles.
		if err := nsc.ReleasePartialFinalizer(ctx); err != nil {
			return ctrl.Result{}, fmt.Errorf("releasing the partial profile finalizer: %w", err)
		}

		return ctrl.Result{}, nil
	}

	hasStatus, err := nsc.Exists(ctx)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("checking if node status exists: %w", err)
	}

	if hasStatus {
		isTerminating, getErr := nsc.Matches(ctx, secprofnodestatusapi.ProfileStateTerminating)
		if getErr != nil {
			log.Error(getErr, "couldn't get current status")

			return reconcile.Result{}, fmt.Errorf("getting status for deleted profile: %w", getErr)
		}

		if !isTerminating {
			log.Info("setting status to terminating")

			if err := nsc.SetNodeStatus(
				ctx,
				secprofnodestatusapi.ProfileStateTerminating,
			); err != nil {
				log.Error(err, "cannot update profile status")
				reporter.Report(
					profile,
					reasons.CannotUpdateProfile,
					util.EventActionUpdate,
					err.Error(),
				)

				return reconcile.Result{}, fmt.Errorf(
					"updating status for deleted profile: %w",
					err,
				)
			}
		}
	}

	if InUse(profile) {
		if ts := profile.GetDeletionTimestamp(); ts != nil {
			age := time.Since(ts.Time)
			if age > stuckFinalizerWarningAge {
				log.Info("WARNING: profile stuck with active-pods finalizer for over 10 minutes, "+
					"check if pods using this profile are still running",
					"deletionAge", age.Round(time.Second).String())
			}
		}

		log.V(config.VerboseLevel).Info("Cannot delete profile in use by pods, requeuing")

		return reconcile.Result{RequeueAfter: InUseRetry}, nil
	}

	res, err := handleDeletion()
	if err != nil {
		log.Error(err, "cannot delete profile")
		reporter.Report(profile, reasons.CannotRemoveProfile, util.EventActionRemove, err.Error())

		// The result is dropped: controller-runtime ignores a requeue
		// returned with an error and retries with backoff instead.
		return ctrl.Result{}, fmt.Errorf("handling deletion for deleted profile: %w", err)
	}

	if res.RequeueAfter > 0 {
		log.Info("Requeuing the deletion to make sure the profile is gone")

		return res, nil
	}

	if err := nsc.Remove(ctx, cl); err != nil {
		log.Error(err, "cannot remove node status/finalizer from profile")
		reporter.Report(profile, reasons.CannotUpdateStatus, util.EventActionUpdate, err.Error())

		return ctrl.Result{}, fmt.Errorf(
			"deleting node status/finalizer for deleted profile: %w",
			err,
		)
	}

	return ctrl.Result{}, nil
}

// MarkInstalled sets the node status of the profile to installed unless it is
// already, and returns true if it changed. A failure to read or update the
// status is reported on the profile with ReasonCannotUpdateStatus.
func MarkInstalled(
	ctx context.Context,
	profile client.Object,
	nsc *nodestatus.StatusClient,
	log logr.Logger,
	reporter ErrorReporter,
) (bool, error) {
	isInstalled, err := nsc.Matches(ctx, secprofnodestatusapi.ProfileStateInstalled)
	if err != nil {
		log.Error(err, "couldn't get current status")

		return false, fmt.Errorf("getting status for installed profile: %w", err)
	}

	if isInstalled {
		log.V(config.VerboseLevel).Info("Already in the expected Installed state")

		return false, nil
	}

	if err := reporter.SetNodeStatus(
		ctx, nsc, profile, ReasonCannotUpdateStatus, secprofnodestatusapi.ProfileStateInstalled, "",
	); err != nil {
		return false, err
	}

	return true, nil
}

// Removal takes a disabled profile off the node, see ReconcileDisabled.
type Removal struct {
	// Installed reports whether the node may have installed the profile,
	// given the state of its node status. A profile which is not installed
	// on the node has nothing to remove, even while pods on other nodes use
	// it.
	Installed func(state secprofnodestatusapi.ProfileState) (bool, error)
	// Remove takes the profile off the node and can request a requeue, for
	// example to wait for an asynchronous removal, in which case the node
	// status is kept.
	Remove func() (reconcile.Result, error)
	// AfterRemove, which may be nil, runs once the profile is gone, before
	// the node status moves to disabled.
	AfterRemove func() error
}

// ReconcileDisabled removes a disabled profile from the node, which may have
// installed it before it got disabled, see Removal. A profile which pods
// still use is checked again after InUseRetry, because removing it would
// break them.
func ReconcileDisabled(
	ctx context.Context,
	profile client.Object,
	nsc *nodestatus.StatusClient,
	log logr.Logger,
	reporter ErrorReporter,
	reasons DeletionReasons,
	removal Removal,
) (reconcile.Result, error) {
	state, err := nsc.State(ctx)
	if err != nil {
		return reconcile.Result{}, fmt.Errorf("getting node status: %w", err)
	}

	if state == secprofnodestatusapi.ProfileStateDisabled {
		log.V(config.VerboseLevel).Info("Profile is disabled, skipping")

		return reconcile.Result{}, nil
	}

	installed, err := removal.Installed(state)
	if err != nil {
		return reconcile.Result{}, fmt.Errorf("checking if the profile is installed: %w", err)
	}

	if installed {
		if res, err := removeDisabled(profile, log, reporter, reasons, removal); err != nil ||
			res.RequeueAfter > 0 {
			return res, err
		}
	}

	if err := reporter.SetNodeStatus(
		ctx,
		nsc,
		profile,
		reasons.CannotUpdateStatus,
		secprofnodestatusapi.ProfileStateDisabled,
		"",
	); err != nil {
		return reconcile.Result{}, err
	}

	log.Info("Disabled profile is not on the node")

	return reconcile.Result{}, nil
}

// removeDisabled removes a disabled profile which the node installed, unless
// pods still use it.
func removeDisabled(
	profile client.Object,
	log logr.Logger,
	reporter ErrorReporter,
	reasons DeletionReasons,
	removal Removal,
) (reconcile.Result, error) {
	if InUse(profile) {
		log.Info("Not removing disabled profile which is in use by pods, requeuing")

		return reconcile.Result{RequeueAfter: InUseRetry}, nil
	}

	res, err := removal.Remove()
	if err != nil {
		log.Error(err, "cannot remove disabled profile")
		reporter.Report(profile, reasons.CannotRemoveProfile, util.EventActionRemove, err.Error())

		// The result is dropped: controller-runtime ignores a requeue
		// returned with an error and retries with backoff instead.
		return reconcile.Result{}, fmt.Errorf("removing disabled profile: %w", err)
	}

	if res.RequeueAfter > 0 {
		return res, nil
	}

	if removal.AfterRemove != nil {
		if err := removal.AfterRemove(); err != nil {
			reporter.Report(
				profile,
				reasons.CannotUpdateStatus,
				util.EventActionUpdate,
				err.Error(),
			)

			return reconcile.Result{}, fmt.Errorf("recording profile removal: %w", err)
		}
	}

	return reconcile.Result{}, nil
}

// EnsureNodeStatus checks whether the node status for a profile exists and
// creates it if it does not. created is true when the status was just
// created, and wasMigrated is true if it replaced a legacy status object
// from a previous operator version.
func EnsureNodeStatus(
	ctx context.Context,
	nsc *nodestatus.StatusClient,
	log logr.Logger,
) (created, wasMigrated bool, err error) {
	exists, err := nsc.Exists(ctx)
	if err != nil {
		return false, false, fmt.Errorf("checking if node status exists: %w", err)
	}

	if exists {
		// A status created by an earlier release may come with the legacy
		// finalizer of this node only, next to which the current one is
		// added. The legacy one can be shared with other nodes, so it stays.
		if err := nsc.MigrateLegacyFinalizer(ctx); err != nil {
			return false, false, err
		}

		// A node which did not support the kind before does now.
		if err := nsc.ClearUnsupported(ctx); err != nil {
			return false, false, err
		}

		return false, false, nil
	}

	wasMigrated, err = nsc.Create(ctx)
	if err != nil {
		return false, false, fmt.Errorf("cannot ensure node status: %w", err)
	}

	log.Info("Created an initial status for this node")

	return true, wasMigrated, nil
}
