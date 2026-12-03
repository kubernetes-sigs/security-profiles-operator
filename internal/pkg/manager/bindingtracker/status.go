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

package bindingtracker

import (
	"context"
	"fmt"
	"reflect"

	"github.com/go-logr/logr"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	apparmorprofileapi "sigs.k8s.io/security-profiles-operator/api/apparmorprofile/v1"
	"sigs.k8s.io/security-profiles-operator/api/common"
	profilebasev1 "sigs.k8s.io/security-profiles-operator/api/profilebase/v1"
	profilebindingapi "sigs.k8s.io/security-profiles-operator/api/profilebinding/v1"
	seccompprofileapi "sigs.k8s.io/security-profiles-operator/api/seccompprofile/v1"
	secprofnodestatusapi "sigs.k8s.io/security-profiles-operator/api/secprofnodestatus/v1"
	selinuxprofileapi "sigs.k8s.io/security-profiles-operator/api/selinuxprofile/v1"
	spodapi "sigs.k8s.io/security-profiles-operator/api/spod/v1"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/config"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/manager/spod/bindata"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/util"
)

// profileRefKey indexes bindings by the profile they refer to.
const profileRefKey = ".spec.profileRef"

// bindingStatusReconciler reports on the Ready condition of a ProfileBinding
// whether the profile it refers to exists and is installed. The binding
// webhook skips bindings to missing profiles, so this is the only place where
// the user can see it.
type bindingStatusReconciler struct {
	client client.Client
	reader client.Reader
	log    logr.Logger
	// operatorNamespace is the namespace of the SPOD configuration.
	operatorNamespace string
	// isOpenShift is true on OpenShift, where SELinux is enabled unless the
	// SPOD configuration disables it.
	isOpenShift bool
}

// profileRefValue returns the value of the profile reference index.
func profileRefValue(kind profilebindingapi.ProfileBindingKind, name string) string {
	return string(kind) + "/" + name
}

func profileRefIndex(obj client.Object) []string {
	binding, ok := obj.(*profilebindingapi.ProfileBinding)
	if !ok {
		return nil
	}

	return []string{profileRefValue(binding.Spec.ProfileRef.Kind, binding.Spec.ProfileRef.Name)}
}

// bindingRequests returns a map function which enqueues the bindings which
// refer to a profile of the provided kind.
func (r *bindingStatusReconciler) bindingRequests(
	kind profilebindingapi.ProfileBindingKind,
) handler.MapFunc {
	return func(ctx context.Context, obj client.Object) []reconcile.Request {
		return r.listBindings(ctx, client.MatchingFields{
			profileRefKey: profileRefValue(kind, obj.GetName()),
		})
	}
}

// allBindings maps an object to reconcile requests for all bindings.
func (r *bindingStatusReconciler) allBindings(
	ctx context.Context, _ client.Object,
) []reconcile.Request {
	return r.listBindings(ctx)
}

// bindingsInNamespace maps a namespace to reconcile requests for its
// bindings.
func (r *bindingStatusReconciler) bindingsInNamespace(
	ctx context.Context, obj client.Object,
) []reconcile.Request {
	return r.listBindings(ctx, client.InNamespace(obj.GetName()))
}

// listBindings returns reconcile requests for the cached bindings. A failing
// list is logged, as a map function cannot return an error.
func (r *bindingStatusReconciler) listBindings(
	ctx context.Context, opts ...client.ListOption,
) []reconcile.Request {
	bindings := &profilebindingapi.ProfileBindingList{}
	if err := r.client.List(
		ctx, bindings, append(opts, client.UnsafeDisableDeepCopy)...,
	); err != nil {
		r.log.Error(err, "cannot list bindings")

		return nil
	}

	requests := make([]reconcile.Request, 0, len(bindings.Items))
	for i := range bindings.Items {
		requests = append(requests, reconcile.Request{
			NamespacedName: client.ObjectKeyFromObject(&bindings.Items[i]),
		})
	}

	return requests
}

func (r *bindingStatusReconciler) Reconcile(
	ctx context.Context,
	req reconcile.Request,
) (reconcile.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, reconcileTimeout)
	defer cancel()

	binding := &profilebindingapi.ProfileBinding{}
	if err := r.client.Get(ctx, req.NamespacedName, binding); err != nil {
		return reconcile.Result{}, client.IgnoreNotFound(err)
	}

	// The binding webhook skips a binding which is being deleted for every
	// new pod. The deletion bumps the generation, so it gets reconciled.
	if !binding.GetDeletionTimestamp().IsZero() {
		condition := common.Unavailable(
			"the binding is being deleted, so it is not applied to new pods anymore",
		)
		condition.Reason = string(profilebindingapi.ReasonBindingDeleting)

		return reconcile.Result{}, r.setCondition(ctx, req, &condition)
	}

	// The binding webhook skips a binding with an invalid selector for every
	// pod, whatever the state of its profile.
	if _, err := metav1.LabelSelectorAsSelector(binding.Spec.PodSelector); err != nil {
		condition := common.Unavailable(
			"the podSelector is invalid, so the binding is not applied: " + err.Error(),
		)
		condition.Reason = string(profilebindingapi.ReasonInvalidPodSelector)

		return reconcile.Result{}, r.setCondition(ctx, req, &condition)
	}

	// The binding webhook does not apply the binding in a namespace which it
	// does not select, whatever the state of its profile.
	selected, err := bindata.WebhookSelectsNamespace(
		ctx, r.client, bindata.BindingWebhookName, binding.GetNamespace(),
	)
	if err != nil {
		return reconcile.Result{}, fmt.Errorf("checking whether binding is enabled: %w", err)
	}

	if !selected {
		condition := common.Unavailable(fmt.Sprintf(
			"the binding webhook does not select the namespace %s, so the binding is not "+
				"applied, by default namespaces need the %s label",
			binding.GetNamespace(), bindata.EnableBindingLabel,
		))
		condition.Reason = string(profilebindingapi.ReasonBindingNotEnabled)

		return reconcile.Result{}, r.setCondition(ctx, req, &condition)
	}

	condition, err := r.readyCondition(ctx, binding.Spec.ProfileRef)
	if err != nil {
		return reconcile.Result{}, fmt.Errorf("looking up profile of binding: %w", err)
	}

	return reconcile.Result{}, r.setCondition(ctx, req, &condition)
}

// readyCondition returns the Ready condition of a binding to the profile. The
// webhook binds a profile which is not installed yet, unless it has no status
// at all, so the condition tells about any state other than Installed. The
// profiles and the SPOD configuration, which tells if their kind is enabled,
// are watched, see Setup.
func (r *bindingStatusReconciler) readyCondition(
	ctx context.Context, ref profilebindingapi.ProfileRef,
) (metav1.Condition, error) {
	profile, found, err := r.getProfile(ctx, ref)
	if err != nil {
		return metav1.Condition{}, err
	}

	if !found {
		return common.Unavailable(fmt.Sprintf("%s %s not found", ref.Kind, ref.Name)), nil
	}

	notReady := func(reason common.ConditionReason, format string, args ...any) metav1.Condition {
		condition := common.Unavailable(
			fmt.Sprintf("%s %s ", ref.Kind, ref.Name) + fmt.Sprintf(format, args...),
		)
		condition.Reason = string(reason)

		return condition
	}

	state := profile.GetStatusBase().Status

	if state == "" {
		disabled, err := r.profileKindDisabled(ctx, ref.Kind)
		if err != nil {
			return metav1.Condition{}, err
		}

		if disabled {
			return notReady(
				profilebindingapi.ReasonProfileKindDisabled,
				"has no status because the kind is disabled in the SPOD configuration, "+
					"so the binding is not applied",
			), nil
		}

		return notReady(
			profilebindingapi.ReasonProfileNotInstalled,
			"has no status yet, so the pods the binding gets applied to are rejected",
		), nil
	}

	// The binding webhook checks the states in this order: no status, a
	// partial profile, which it rejects, and then the deletion.
	if state == secprofnodestatusapi.ProfileStatePartial {
		return notReady(
			profilebindingapi.ReasonProfileNotInstalled,
			"is not installed, its status is %s",
			state,
		), nil
	}

	// The binding webhook rejects the pods of a profile which is being
	// deleted once no pod uses it anymore, also while its status still says
	// Installed, for example because a node whose SPOd pod is unavailable
	// keeps its finalizer.
	if profileDeleting(profile) {
		return notReady(
			profilebindingapi.ReasonProfileDeleting,
			"is being deleted, so the pods the binding gets applied to are rejected",
		), nil
	}

	// The binding webhook keeps binding a profile which is being deleted
	// while pods use it, whose state is Terminating then.
	if !profile.GetDeletionTimestamp().IsZero() {
		return common.Available(), nil
	}

	if state == secprofnodestatusapi.ProfileStateInstalled {
		return common.Available(), nil
	}

	return notReady(
		profilebindingapi.ReasonProfileNotInstalled,
		"is not installed, its status is %s",
		state,
	), nil
}

// getProfile returns the profile the reference points to. It returns false if
// the profile does not exist.
func (r *bindingStatusReconciler) getProfile(
	ctx context.Context, ref profilebindingapi.ProfileRef,
) (profile profilebasev1.StatusBaseUser, found bool, err error) {
	switch ref.Kind {
	case profilebindingapi.ProfileBindingKindSeccompProfile:
		profile = &seccompprofileapi.SeccompProfile{}
	case profilebindingapi.ProfileBindingKindSelinuxProfile:
		profile = &selinuxprofileapi.SelinuxProfile{}
	case profilebindingapi.ProfileBindingKindAppArmorProfile:
		profile = &apparmorprofileapi.AppArmorProfile{}
	default:
		return nil, false, nil
	}

	if err := r.client.Get(ctx, util.NamespacedName(ref.Name, ""), profile); err != nil {
		return nil, false, client.IgnoreNotFound(err)
	}

	return profile, true, nil
}

// profileKindDisabled returns true if the SPOD configuration disables the
// profile kind, so that the binding webhook skips bindings to its profiles
// without status, see bindata.ProfileKindEnabled.
func (r *bindingStatusReconciler) profileKindDisabled(
	ctx context.Context, kind profilebindingapi.ProfileBindingKind,
) (bool, error) {
	enabled, err := bindata.ProfileKindEnabled(kind, r.isOpenShift,
		func() (*spodapi.SecurityProfilesOperatorDaemon, error) {
			spod := &spodapi.SecurityProfilesOperatorDaemon{}

			return spod, r.client.Get(
				ctx, util.NamespacedName(config.SPOdName, r.operatorNamespace), spod,
			)
		})
	if err != nil {
		return false, err
	}

	return !enabled, nil
}

// profileDeleting returns true if the profile is being deleted and no pod
// uses it anymore, which the binding webhook rejects.
func profileDeleting(profile client.Object) bool {
	return !profile.GetDeletionTimestamp().IsZero() &&
		!controllerutil.ContainsFinalizer(profile, util.HasActivePodsFinalizerString)
}

// profileState returns the state in the status of a profile.
func profileState(obj client.Object) secprofnodestatusapi.ProfileState {
	if profile, ok := obj.(profilebasev1.StatusBaseUser); ok {
		return profile.GetStatusBase().Status
	}

	return ""
}

// setCondition sets the condition on the binding. The first attempt reads the
// binding from the cache, so that a binding which has the condition already
// costs no request to the API server. A retry after a conflict reads it from
// the API server, the cache may still return the version which lost.
func (r *bindingStatusReconciler) setCondition(
	ctx context.Context, req reconcile.Request, condition *metav1.Condition,
) error {
	return util.RetryWithFreshReads(ctx, r.client, r.reader, func(c client.Client) error {
		binding := &profilebindingapi.ProfileBinding{}
		if err := c.Get(ctx, req.NamespacedName, binding); err != nil {
			return client.IgnoreNotFound(err)
		}

		updated := binding.DeepCopy()
		updated.Status.SetConditionForGeneration(condition, binding.GetGeneration())

		if reflect.DeepEqual(binding.Status, updated.Status) {
			return nil
		}

		r.log.V(config.VerboseLevel).
			Info("Updating binding condition", "binding", req.NamespacedName,
				"reason", condition.Reason)

		// Only the conditions get patched, not the active workloads.
		if err := c.Status().Patch(
			ctx, updated, client.MergeFromWithOptions(binding, client.MergeFromWithOptimisticLock{}),
		); err != nil {
			return fmt.Errorf("updating binding status: %w", err)
		}

		return nil
	}, apierrors.IsConflict)
}
