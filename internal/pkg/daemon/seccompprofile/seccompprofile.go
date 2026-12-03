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

package seccompprofile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/go-logr/logr"
	"github.com/jellydator/ttlcache/v3"
	v1 "github.com/opencontainers/image-spec/specs-go/v1"
	corev1 "k8s.io/api/core/v1"
	apiruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	seccompprofileapi "sigs.k8s.io/security-profiles-operator/api/seccompprofile/v1"
	secprofnodestatusapi "sigs.k8s.io/security-profiles-operator/api/secprofnodestatus/v1"
	spodapi "sigs.k8s.io/security-profiles-operator/api/spod/v1"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/artifact"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/config"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/controller"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/daemon/common"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/daemon/metrics"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/nodestatus"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/seccompcheck"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/util"
)

const (
	// default reconcile timeout.
	reconcileTimeout = 5 * time.Minute

	filePermissionMode os.FileMode = 0o644

	// The directories of the profiles need the execute bit for the owner,
	// otherwise MkdirAll cannot create the files and directories below
	// them, see https://github.com/golang/go/issues/22323. The container
	// runtime reads the profiles as root, so the others need no access.
	dirPermissionMode os.FileMode = 0o744

	reasonSeccompNotSupported   string = "SeccompNotSupportedOnNode"
	reasonInvalidSeccompProfile string = "InvalidSeccompProfile"
	reasonCannotPullProfile     string = "CannotPullSeccompProfile"
	reasonCannotSaveProfile     string = "CannotSaveSeccompProfile"
	reasonCannotRemoveProfile   string = "CannotRemoveSeccompProfile"
	reasonCannotUpdateProfile   string = "CannotUpdateSeccompProfile"
	reasonProfileNotAllowed     string = "ProfileNotAllowed"
	reasonSavedProfile          string = "SavedSeccompProfile"
	reasonProfileFileConflict   string = "SeccompProfileFileConflict"

	defaultCacheTimeout time.Duration = 24 * time.Hour
	maxCacheItems       uint64        = 1000

	allowedAllRegexp = artifact.AllowAllRegexp
)

var (
	errSeccompNotSupported = errors.New("seccomp not supported")
	errSavingProfile       = errors.New("cannot save profile")
	errCreatingOperatorDir = errors.New("cannot create operator directory")

	// errInvalidBaseProfile marks base profile errors which retrying cannot
	// fix, only a change of the profiles can.
	errInvalidBaseProfile = seccompcheck.ErrInvalidBaseProfile

	// errBaseProfileNotFound marks an invalid base profile which is missing.
	// It may be created again, so the profiles in use keep their files.
	errBaseProfileNotFound = errors.New("not found")

	// errMissingKey is returned if the Secret or ConfigMap of the signature
	// verification lacks the selected key.
	errMissingKey = errors.New("missing key")

	// errOfflineWithoutTrustedRoot is returned if the signature verification
	// is offline without a trusted root: the daemon has no TUF cache which
	// survives a restart to take the trusted root from.
	errOfflineWithoutTrustedRoot = errors.New(
		"spec.security.signatureVerification.offline requires trustedRootConfigMapRef",
	)
)

// syscallsAnnotation is the annotation which shows the syscalls of a profile
// merged with the ones of its base profiles.
const syscallsAnnotation = "syscalls"

// syscallsAnnotationKey returns the key of the annotation for the merged
// syscalls. A base profile from an OCI registry is pulled for the architecture
// of the node, so the result can differ between the nodes of a cluster with
// mixed architectures. Those results get one annotation per architecture,
// otherwise the nodes would overwrite each other forever.
func syscallsAnnotationKey(archSpecific bool) string {
	if archSpecific {
		return syscallsAnnotation + "-" + runtime.GOARCH
	}

	return syscallsAnnotation
}

// NewController returns a new empty controller instance.
func NewController() controller.Controller {
	return &Reconciler{
		impl:         &defaultImpl{},
		baseProfiles: newBaseProfileCache(),
	}
}

type saver func(string, []byte) (bool, error)

// newBaseProfileCache returns the cache of the pulled base profiles, by the
// reference and the pull settings of the SPOD, so that stricter settings, like
// an enabled signature verification, pull the base profile again.
func newBaseProfileCache() *ttlcache.Cache[pullKey, *seccompprofileapi.SeccompProfile] {
	return ttlcache.New(
		ttlcache.WithTTL[pullKey, *seccompprofileapi.SeccompProfile](defaultCacheTimeout),
		ttlcache.WithCapacity[pullKey, *seccompprofileapi.SeccompProfile](maxCacheItems),
		// A base profile referenced by tag has to be pulled again after
		// the TTL to pick up a new version, no matter how often it is
		// used in between. Touching on hit would keep a busy profile
		// stale forever.
		ttlcache.WithDisableTouchOnHit[pullKey, *seccompprofileapi.SeccompProfile](),
	)
}

// A Reconciler reconciles seccomp profiles.
type Reconciler struct {
	impl
	client       client.Client
	log          logr.Logger
	record       util.EventRecorder
	save         saver
	metrics      *metrics.Metrics
	baseProfiles *ttlcache.Cache[pullKey, *seccompprofileapi.SeccompProfile]
	nodeName     string
	// namespace is the namespace of the operator, which holds the key and
	// the trusted root for the signature verification of base profiles.
	namespace string
	// reader reads directly from the API server. It confirms which of two
	// profiles owns a shared file before the file gets written, which must
	// not depend on the cache.
	reader client.Reader
	// profileRoot overrides the directory of the profile files for testing.
	profileRoot string
	// unsupported remembers the profiles which got reported for a node
	// without seccomp.
	unsupported common.UnsupportedReports
	// rejections remembers the profiles which got reported as rejected.
	rejections common.Reports[rejection]
	// conflicts remembers the profiles which got reported for a file
	// conflict with another profile, by the name of the other profile.
	conflicts common.Reports[rejection]
	// pullFailures backs off the pulls of OCI base profiles which failed.
	pullFailures pullFailures
	// writtenStates keeps the node status states this node wrote.
	writtenStates nodestatus.WrittenStates
	// syscallsWritten keeps the architecture specific syscalls annotation
	// which this node wrote last for each profile, see annotateSyscalls.
	syscallsWritten sync.Map
}

// writtenSyscalls is the architecture specific syscalls annotation which a
// node wrote last for a profile.
type writtenSyscalls struct {
	uid   types.UID
	key   string
	value string
}

// profilePath returns the path of the file of the profile on the node.
func (r *Reconciler) profilePath(sp *seccompprofileapi.SeccompProfile) string {
	if r.profileRoot != "" {
		return filepath.Join(r.profileRoot, sp.GetProfileFile())
	}

	return sp.GetProfilePath()
}

// apiReader returns the reader for uncached lookups.
func (r *Reconciler) apiReader() client.Reader {
	if r.reader != nil {
		return r.reader
	}

	return r.client
}

// reportError increments the error metric for reason and records a warning
// event on obj.
func (r *Reconciler) reportError(obj apiruntime.Object, reason, action string, err error) {
	r.errorReporter().ReportError(obj, reason, action, err)
}

// Name returns the name of the controller.
func (r *Reconciler) Name() string {
	return "seccomp-spod"
}

// SchemeBuilder returns the API scheme of the controller.
func (r *Reconciler) SchemeBuilder() apiruntime.SchemeBuilder {
	return seccompprofileapi.SchemeBuilder
}

// Setup adds a controller that reconciles seccomp profiles.
func (r *Reconciler) Setup(
	ctx context.Context,
	mgr ctrl.Manager,
	met *metrics.Metrics,
) error {
	r.client = mgr.GetClient()
	r.log = ctrl.Log.WithName(r.Name())
	r.record = util.NewEventRecorder(mgr, "profile")
	r.save = saveProfileOnDisk
	r.metrics = met
	r.nodeName = os.Getenv(config.NodeNameEnvKey)
	r.reader = mgr.GetAPIReader()

	namespace, err := config.TryToGetOperatorNamespace()
	if err != nil {
		return fmt.Errorf("getting the operator namespace: %w", err)
	}

	r.namespace = namespace

	// Removes the expired base profiles, which can be large, instead of
	// keeping them until the cache is full.
	go r.baseProfiles.Start()

	// The temporary files of interrupted profile writes live next to the
	// profiles.
	common.RemoveStaleTempFilesOnStart(r.log, config.ProfilesRootPath())

	if err := mgr.GetFieldIndexer().IndexField(
		ctx, &seccompprofileapi.SeccompProfile{}, baseProfileIndex, indexBaseProfile,
	); err != nil {
		return fmt.Errorf("creating base profile index: %w", err)
	}

	// Register the regular reconciler to manage SeccompProfiles
	return ctrl.NewControllerManagedBy(mgr).
		Named("profile").
		For(
			&seccompprofileapi.SeccompProfile{},
			builder.WithPredicates(predicate.Or(profileChangedPredicate, common.ResyncPredicate)),
		).
		// Profiles named "foo" and "foo.json" share a file, so a change of
		// one of them can change which one owns the file. Ownership depends
		// on the spec, the partial label and the deletion only.
		Watches(
			&seccompprofileapi.SeccompProfile{},
			handler.EnqueueRequestsFromMapFunc(siblingRequests),
			builder.WithPredicates(profileChangedPredicate),
		).
		// A profile whose base profile is missing or invalid is not retried
		// on its own, so a change of the base profile has to wake it up.
		Watches(
			&seccompprofileapi.SeccompProfile{},
			handler.EnqueueRequestsFromMapFunc(r.derivedProfileRequests),
			builder.WithPredicates(predicate.GenerationChangedPredicate{}),
		).
		Watches(
			&spodapi.SecurityProfilesOperatorDaemon{},
			handler.EnqueueRequestsFromMapFunc(r.handleAllowedSyscallsChanged),
			builder.WithPredicates(seccompcheck.AllowListChangedPredicate{}),
		).
		Complete(r)
}

// profileChangedPredicate passes the changes of a profile which the node has
// to act on. Without it every node reconciles every profile on each write of
// its status by the manager, of the syscalls annotation and of the finalizers
// of the other nodes, and reads the profile file each time.
//
// An earlier version of this filter (8c13a1ee6) was reverted (e6c88a7d6) on
// the suspicion of breaking the e2e tests, which passed on a retry later. It
// used WithEventFilter, which also filtered the SPOD and base profile watches.
// This one only applies to the watches of the profile itself, where nothing
// else is lost:
//   - The API server bumps the generation when it sets the deletion
//     timestamp, so a deletion passes.
//   - Creation and removal always pass, which covers the initial list after a
//     restart of the daemon and a sibling profile going away.
//   - A partial profile being merged, and the status label added by the
//     node status client, are label changes.
//   - A disabled or deleted profile which pods still use waits for the
//     removal of the in-use finalizer, which InUseReleasedPredicate passes.
//     Everything else which waits for a change of the metadata requeues
//     itself after a delay.
var profileChangedPredicate = predicate.Or(
	predicate.GenerationChangedPredicate{},
	predicate.LabelChangedPredicate{},
	common.InUseReleasedPredicate,
)

// handleAllowedSyscallsChanged enqueues every profile when the allow lists of
// the SPOD change, so that each one gets validated again: the ones which got
// rejected before get installed if they are allowed now, and the ones which
// are not allowed anymore get rejected. Deleting the profiles which the new
// allow lists reject is left to the manager, which does it once for the
// cluster.
func (r *Reconciler) handleAllowedSyscallsChanged(
	ctx context.Context,
	obj client.Object,
) []reconcile.Request {
	if _, ok := obj.(*spodapi.SecurityProfilesOperatorDaemon); !ok {
		r.log.Info("cannot handle allowedSyscalls changed for no SPOD objects")

		return []reconcile.Request{}
	}

	ctx, cancel := context.WithTimeout(ctx, reconcileTimeout)
	defer cancel()

	seccompProfileList := &seccompprofileapi.SeccompProfileList{}
	if err := r.client.List(ctx, seccompProfileList); err != nil {
		r.log.Error(err, "cannot list seccomp profiles in the cluster")

		return []reconcile.Request{}
	}

	reconcileRequests := make([]reconcile.Request, 0, len(seccompProfileList.Items))
	for i := range seccompProfileList.Items {
		key := client.ObjectKeyFromObject(&seccompProfileList.Items[i])

		// A profile which is still rejected gets reported again, because
		// the reason may have changed.
		r.rejections.Forget(key)

		reconcileRequests = append(reconcileRequests, reconcile.Request{NamespacedName: key})
	}

	return reconcileRequests
}

// baseProfileIndex indexes the profiles by the name of their local base
// profile.
const baseProfileIndex = "spec.baseProfileName"

func indexBaseProfile(obj client.Object) []string {
	sp, ok := obj.(*seccompprofileapi.SeccompProfile)
	if !ok || sp.Spec.BaseProfileName == "" ||
		strings.HasPrefix(sp.Spec.BaseProfileName, config.OCIProfilePrefix) {
		return nil
	}

	return []string{sp.Spec.BaseProfileName}
}

// derivedProfileRequests enqueues the profiles which use obj as their base
// profile, directly or through other base profiles. A profile further down the
// chain has to be enqueued as well: the profiles in between do not change
// their generation when they get installed, so this watch would not see them.
func (r *Reconciler) derivedProfileRequests(
	ctx context.Context, obj client.Object,
) []reconcile.Request {
	var requests []reconcile.Request

	seen := map[string]bool{obj.GetName(): true}
	bases := []string{obj.GetName()}

	for len(bases) > 0 {
		base := bases[0]
		bases = bases[1:]

		list := &seccompprofileapi.SeccompProfileList{}
		if err := r.client.List(
			ctx, list,
			client.InNamespace(obj.GetNamespace()),
			client.MatchingFields{baseProfileIndex: base},
		); err != nil {
			r.log.Error(err, "cannot list seccomp profiles to find derived profiles")

			return requests
		}

		for i := range list.Items {
			name := list.Items[i].GetName()
			if seen[name] {
				continue
			}

			seen[name] = true
			bases = append(bases, name)
			key := client.ObjectKeyFromObject(&list.Items[i])

			// The base profile changed, so a rejection may have changed as
			// well and gets reported again.
			r.rejections.Forget(key)

			requests = append(requests, reconcile.Request{NamespacedName: key})
		}
	}

	return requests
}

// checkSeccomp returns an error if the node does not support seccomp.
func (r *Reconciler) checkSeccomp() error {
	if !r.IsSupported() {
		return fmt.Errorf("node %q: %w", r.nodeName, errSeccompNotSupported)
	}

	return nil
}

// Security Profiles Operator RBAC permissions to manage SeccompProfile
// The daemon updates the finalizers and labels and patches the annotations of
// the profiles, and the profile recorder creates recorded SeccompProfiles. The
// profile status is written by the manager. The finalizers subresource allows
// the node statuses to block the deletion of their owner profile.
//nolint:lll // required for kubebuilder
// +kubebuilder:rbac:groups=security-profiles-operator.x-k8s.io,resources=seccompprofiles,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups=security-profiles-operator.x-k8s.io,resources=seccompprofiles/finalizers,verbs=get;update;patch

//nolint:lll // required for kubebuilder
// +kubebuilder:rbac:groups=security-profiles-operator.x-k8s.io,resources=securityprofilenodestatuses,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=security-profiles-operator.x-k8s.io,resources=securityprofilenodestatuses/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=security-profiles-operator.x-k8s.io,namespace=security-profiles-operator,resources=securityprofilesoperatordaemons,verbs=get;list;watch
// The node is read uncached, by the non-root enabler:
// +kubebuilder:rbac:groups=core,resources=nodes,verbs=get
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch
//
// The public key and the trusted root for the signature verification of base
// profiles, which are read uncached from the operator namespace:
// +kubebuilder:rbac:groups=core,namespace="security-profiles-operator",resources=secrets;configmaps,verbs=get

// OpenShift ... This is ignored in other distros
//nolint:lll // required for kubebuilder
// +kubebuilder:rbac:groups=security.openshift.io,namespace="security-profiles-operator",resourceNames=privileged,resources=securitycontextconstraints,verbs=use

// Reconcile reconciles a SeccompProfile.
func (r *Reconciler) Reconcile(
	ctx context.Context,
	req reconcile.Request,
) (reconcile.Result, error) {
	logger := r.log.WithValues("profile", req.Name, "namespace", req.Namespace)

	ctx, cancel := context.WithTimeout(ctx, reconcileTimeout)
	defer cancel()

	if err := r.checkSeccomp(); err != nil {
		// Every profile is counted in the error metric and gets a warning
		// event once, and again if it is created again, instead of on
		// every reconcile.
		profile := &seccompprofileapi.SeccompProfile{}
		if r.unsupported.Report(
			ctx, r.client, req.NamespacedName, profile, logger,
			r.errorReporter(), r.nodeName, reasonSeccompNotSupported, err,
		) {
			r.writtenStates.Forget(req.NamespacedName)

			return reconcile.Result{}, nil
		}

		// A build without seccomp support tells nothing about the profiles
		// installed on the node, they keep their finalizer then.
		if !builtWithSeccomp {
			return reconcile.Result{}, nil
		}

		// The node status tells that the node cannot install the profile,
		// and a profile which is being deleted gets released.
		return reconcile.Result{}, common.ReconcileUnsupported(
			ctx, r.client, r.apiReader(), profile, r.nodeName, &r.writtenStates,
			err,
		)
	}

	seccompProfile := &seccompprofileapi.SeccompProfile{}
	if found, err := common.GetProfile(ctx, r.client, req.NamespacedName, seccompProfile); !found {
		if err == nil {
			r.rejections.Forget(req.NamespacedName)
			r.conflicts.Forget(req.NamespacedName)
			r.syscallsWritten.Delete(req.NamespacedName)
			r.writtenStates.Forget(req.NamespacedName)
		}

		return reconcile.Result{}, err
	}

	return r.reconcileSeccompProfile(ctx, seccompProfile, logger)
}

func (r *Reconciler) mergeBaseProfile(
	ctx context.Context,
	sp *seccompprofileapi.SeccompProfile,
	spod *spodapi.SecurityProfilesOperatorDaemon,
	l logr.Logger,
) (*seccompprofileapi.SeccompProfile, error) {
	// Recursively resolve the syscalls
	finalSyscalls, archSpecific, err := r.resolveSyscallsForProfile(
		ctx, sp, spod, sp.Spec.Syscalls, l, 0,
	)
	if err != nil {
		return nil, fmt.Errorf("resolve syscalls: %w", err)
	}

	// The annotation only shows the merged syscalls, so failing to write it
	// does not keep the profile from being installed. The next resync
	// writes it again.
	if err := r.annotateSyscalls(ctx, sp, finalSyscalls, archSpecific, l); err != nil {
		l.Error(err, "Cannot annotate the merged syscalls")
	}

	merged := sp.DeepCopy()
	merged.Spec.Syscalls = finalSyscalls

	return merged, nil
}

// annotateSyscalls shows the merged syscalls in an annotation of the profile,
// because the syscalls of the base profiles are hidden from the user
// otherwise.
func (r *Reconciler) annotateSyscalls(
	ctx context.Context,
	sp *seccompprofileapi.SeccompProfile,
	syscalls []seccompprofileapi.Syscall,
	archSpecific bool,
	l logr.Logger,
) error {
	scBytes, err := json.Marshal(syscalls)
	if err != nil {
		return fmt.Errorf("marshal syscalls to JSON: %w", err)
	}

	key := syscallsAnnotationKey(archSpecific)
	value := string(scBytes)

	// The annotation of the other kind is stale: the base profiles changed,
	// or the shared one got written by a version which put every result
	// into it.
	staleKey := syscallsAnnotationKey(!archSpecific)
	_, hasStale := sp.GetAnnotations()[staleKey]

	if sp.GetAnnotations()[key] == value && !hasStale {
		r.recordSyscalls(sp, key, value)

		return nil
	}

	// Another node of the same architecture can hold an older or a newer pull
	// of a base profile referenced by tag, until the cache of one of them
	// expires. Writing back a value which this node wrote before would make
	// both of them overwrite each other on every resync, so the value which
	// changed last stays.
	if archSpecific && !hasStale && r.wroteSyscalls(sp, key, value) {
		return nil
	}

	l.Info("Updating syscall annotations", "profile", sp.Name, "annotation", key)

	// The patch decodes the profile of the API server into the patched
	// object, whose spec may be newer than the one the syscalls got resolved
	// from. sp stays as it is, so that the installed profile does not mix
	// them.
	patched := sp.DeepCopy()
	patch := client.MergeFrom(sp)

	if patched.Annotations == nil {
		patched.Annotations = make(map[string]string)
	}

	patched.Annotations[key] = value
	delete(patched.Annotations, staleKey)

	// Patching only the annotations does not conflict with the other nodes
	// updating the profile at the same time.
	if err := r.client.Patch(ctx, patched, patch); err != nil {
		return fmt.Errorf("update seccomp profile annotations: %w", err)
	}

	r.recordSyscalls(sp, key, value)

	return nil
}

// recordSyscalls records the architecture specific syscalls annotation of
// the profile, which this node wrote or found up to date.
func (r *Reconciler) recordSyscalls(sp *seccompprofileapi.SeccompProfile, key, value string) {
	r.syscallsWritten.Store(
		client.ObjectKeyFromObject(sp), writtenSyscalls{uid: sp.GetUID(), key: key, value: value},
	)
}

// wroteSyscalls returns true if this node wrote or found the syscalls
// annotation of the profile with the value before.
func (r *Reconciler) wroteSyscalls(sp *seccompprofileapi.SeccompProfile, key, value string) bool {
	stored, ok := r.syscallsWritten.Load(client.ObjectKeyFromObject(sp))
	if !ok {
		return false
	}

	written, ok := stored.(writtenSyscalls)

	return ok && written == writtenSyscalls{uid: sp.GetUID(), key: key, value: value}
}

// resolveSyscallsForProfile recursively resolves the syscalls for base
// profiles up to a depth level of 15 is also caches the results when pulling
// from OCI artifacts with the pull settings of the SPOD. archSpecific is true
// if an OCI base profile got used, which is pulled for the architecture of
// the node.
func (r *Reconciler) resolveSyscallsForProfile(
	ctx context.Context,
	sp *seccompprofileapi.SeccompProfile,
	spod *spodapi.SecurityProfilesOperatorDaemon,
	inputSyscalls []seccompprofileapi.Syscall,
	l logr.Logger,
	level uint8,
) (syscalls []seccompprofileapi.Syscall, archSpecific bool, err error) {
	const maxLevel = seccompcheck.MaxBaseProfileDepth
	if level >= maxLevel {
		return nil, false, fmt.Errorf(
			"%w: max recursion level of %d is reached for resolving base profiles",
			errInvalidBaseProfile, maxLevel,
		)
	}

	baseProfileName := sp.Spec.BaseProfileName
	if baseProfileName == "" {
		// No base profile at all
		return inputSyscalls, false, nil
	}

	l.V(config.VerboseLevel).Info("Resolving syscalls for profile", "recursion", level)

	var baseProfile *seccompprofileapi.SeccompProfile

	if from, ok := strings.CutPrefix(baseProfileName, config.OCIProfilePrefix); ok {
		archSpecific = true

		// The pull settings of the SPOD are part of the key, so that
		// stricter ones pull the base profile again.
		key := newPullKey(from, &spod.Spec.Security)

		if item := r.baseProfiles.Get(key); item != nil {
			l.Info("Using cached base profile", "baseProfile", from)

			baseProfile = item.Value()
		} else {
			var err error

			baseProfile, err = r.pullBaseProfile(ctx, sp, spod, key, l)
			if err != nil {
				return nil, false, err
			}
		}

		// The local base profiles of a pulled profile resolve like the ones
		// of the profile using it, see seccompcheck, and not in the
		// namespace which the pulled YAML may name, like one exported from a
		// release with namespaced profiles. The copy keeps the cached
		// profile as pulled.
		baseProfile = baseProfile.DeepCopy()
		baseProfile.SetNamespace(sp.GetNamespace())
	} else {
		// Local base profile
		profile, err := r.ClientGetProfile(
			ctx, r.client, util.NamespacedName(baseProfileName, sp.GetNamespace()),
		)
		if err != nil {
			if client.IgnoreNotFound(err) == nil {
				// derivedProfileRequests enqueues the profile again once
				// the base profile gets created.
				return nil, false, fmt.Errorf(
					"%w: %s %w", errInvalidBaseProfile, baseProfileName, errBaseProfileNotFound,
				)
			}

			return nil, false, fmt.Errorf("retrieving base profile %s: %w", baseProfileName, err)
		}

		baseProfile = profile

		l.Info(
			"Set remote base seccomp profile",
			"baseProfile", baseProfile.Name,
			"seccompProfile", sp.Name,
		)
	}

	newSyscalls, err := util.UnionSyscalls(baseProfile.Spec.Syscalls, inputSyscalls)
	if err != nil {
		return nil, false, fmt.Errorf(
			"%w: merging base profile syscalls: %w", errInvalidBaseProfile, err,
		)
	}

	syscalls, baseArchSpecific, err := r.resolveSyscallsForProfile(
		ctx, baseProfile, spod, newSyscalls, l, level+1,
	)

	return syscalls, archSpecific || baseArchSpecific, err
}

// pullBaseProfile pulls the base profile of sp from the OCI artifact registry
// with the pull settings of the SPOD, and caches it under the key of these
// settings. A failed pull is not repeated with the same settings before its
// backoff passed, and returns the error of the failed pull until then, which
// is reported once per profile.
func (r *Reconciler) pullBaseProfile(
	ctx context.Context,
	sp *seccompprofileapi.SeccompProfile,
	spod *spodapi.SecurityProfilesOperatorDaemon,
	key pullKey,
	l logr.Logger,
) (*seccompprofileapi.SeccompProfile, error) {
	from := key.ref

	if err := r.pullFailures.check(key); err != nil {
		// A pulled base profile which is no seccomp profile rejects the
		// profile, which reports it.
		if !errors.Is(err, errInvalidBaseProfile) &&
			r.pullFailures.report(key, client.ObjectKeyFromObject(sp)) {
			r.reportError(sp, reasonCannotPullProfile, util.EventActionInstall, err)
		}

		return nil, err
	}

	if spod.Spec.Security.AllowedIdentityRegexp == "" {
		spod.Spec.Security.AllowedIdentityRegexp = allowedAllRegexp
	}

	if spod.Spec.Security.AllowedOidcIssuerRegexp == "" {
		spod.Spec.Security.AllowedOidcIssuerRegexp = allowedAllRegexp
	}

	pullOpts := &artifact.PullOptions{
		DisableSignatureVerification: ptr.Deref(
			spod.Spec.Security.DisableOCIArtifactSignatureVerification,
			false,
		),
		AllowedIdentityRegexp:   spod.Spec.Security.AllowedIdentityRegexp,
		AllowedOidcIssuerRegexp: spod.Spec.Security.AllowedOidcIssuerRegexp,
		// A base profile bigger than what container runtimes accept
		// is of no use, and the registry must not decide how much
		// memory the daemon allocates on every node.
		MaxBlobSize: artifact.MaxRuntimeProfileSize,
	}

	// The signer settings of signatureVerification are meant for private base
	// profiles. The official ones are verified against the official signers
	// instead, unless the regexps differ from the default, so that a key or
	// an identity for the private base profiles does not break them. The
	// trusted root and offline apply to both, so that air-gapped clusters
	// can verify the official base profiles as well.
	official := artifact.IsOfficialArtifact(from)

	if !pullOpts.DisableSignatureVerification {
		err := r.applySignatureVerification(
			ctx,
			spod.Spec.Security.SignatureVerification,
			pullOpts,
			official,
			l,
		)
		if err != nil {
			// A Secret or ConfigMap which is missing its key is fixed by a
			// change of the SPOD or of the object, not by a retry, which
			// would read the object uncached and warn again with every
			// reconcile. The failure backs off like a failed pull, and the
			// retry picks up a fixed object.
			r.reportError(sp, reasonCannotPullProfile, util.EventActionInstall, err)

			err = fmt.Errorf("configuring the signature verification: %w", err)
			r.pullFailures.failed(key, err, client.ObjectKeyFromObject(sp))

			return nil, err
		}
	}

	// The official repositories get verified against the official
	// signers while the regexps are left at the default. An exact identity
	// or issuer only replaces its own part.
	identity, issuer := pullOpts.Signer(from)
	l.Info(
		"Pulling base profile: "+from,
		"disableOCIArtifactSignatureVerification", pullOpts.DisableSignatureVerification,
		"allowedIdentityRegexp", pullOpts.AllowedIdentityRegexp,
		"allowedOidcIssuerRegexp", pullOpts.AllowedOidcIssuerRegexp,
		"verifiedIdentityRegexp", identity,
		"verifiedOidcIssuerRegexp", issuer,
		"allowedIdentity", pullOpts.CertIdentity,
		"allowedOidcIssuer", pullOpts.CertOidcIssuer,
		"publicKey", len(pullOpts.KeyPEM) > 0,
		"trustedRoot", len(pullOpts.TrustedRootJSON) > 0,
		"offline", pullOpts.Offline,
		"maxBlobSize", pullOpts.MaxBlobSize,
	)

	res, err := r.pullArtifact(ctx, from, pullOpts, official, l)
	if err != nil {
		l.Error(err, "cannot pull base profile", "profile", sp.Spec.BaseProfileName)
		r.reportError(sp, reasonCannotPullProfile, util.EventActionInstall, err)

		err = fmt.Errorf("retrieve base profile %s from OCI registry: %w", from, err)
		r.pullFailures.failed(key, err, client.ObjectKeyFromObject(sp))

		return nil, err
	}

	resType := r.PullResultType(res)
	if resType != artifact.PullResultTypeSeccompProfile {
		err := fmt.Errorf(
			"%w: pull result type %s is not a seccomp profile", errInvalidBaseProfile, resType,
		)
		r.pullFailures.failed(key, err, client.ObjectKeyFromObject(sp))

		return nil, err
	}

	baseProfile := r.PullResultSeccompProfile(res)
	r.baseProfiles.Set(key, baseProfile, ttlcache.DefaultTTL)
	r.pullFailures.succeeded(key)

	l.Info(
		"Set remote base seccomp profile",
		"baseProfile", baseProfile.Name,
	)

	return baseProfile, nil
}

// pullArtifact pulls the base profile artifact for the platform of the node.
// An official base profile which does not verify against the trusted root of
// the SPOD is pulled again with the public Sigstore trusted root of TUF, the
// way it got verified before the trusted root applied to it, so that a private
// trusted root does not break the official base profiles. The second pull
// still verifies the signature against the official signers, and it goes
// online even if the SPOD sets offline, like the official base profiles did
// before. Other errors, like an unreachable registry, are returned as they
// are.
func (r *Reconciler) pullArtifact(
	ctx context.Context,
	from string,
	pullOpts *artifact.PullOptions,
	official bool,
	l logr.Logger,
) (*artifact.PullResult, error) {
	platform := &v1.Platform{
		Architecture: runtime.GOARCH,
		OS:           runtime.GOOS,
	}

	// No credentials are passed: the pull only uses a docker config in the
	// daemon container, which is usually missing, so base profiles have to
	// be publicly readable.
	res, err := r.Pull(ctx, l, from, "", "", platform, pullOpts)
	if err == nil || !official || len(pullOpts.TrustedRootJSON) == 0 ||
		!errors.Is(err, artifact.ErrSignatureVerification) {
		return res, err
	}

	l.Info(
		"Cannot pull the official base profile with the trusted root of the SPOD, "+
			"retrying with the public Sigstore trusted root",
		"baseProfile", from,
		"error", err.Error(),
	)

	publicOpts := *pullOpts
	publicOpts.TrustedRootJSON = nil
	publicOpts.Offline = false

	res, publicErr := r.Pull(ctx, l, from, "", "", platform, &publicOpts)
	if publicErr != nil {
		return nil, errors.Join(err, publicErr)
	}

	return res, nil
}

// applySignatureVerification copies the signature verification settings of
// the SPOD into the pull options. The public key and the trusted root are read
// from the operator namespace. For the official base profiles, only the
// trusted root and offline apply: they stay pinned to the official signers.
func (r *Reconciler) applySignatureVerification(
	ctx context.Context,
	sv *spodapi.SPODSignatureVerification,
	opts *artifact.PullOptions,
	official bool,
	l logr.Logger,
) error {
	if sv == nil {
		return nil
	}

	if official {
		r.applyOfficialTrustedRoot(ctx, sv, opts, l)

		return nil
	}

	// Rejected by the API server as well, but not by the ones which do not
	// evaluate the CEL rules of the CRD. The TUF cache of the daemon lives in
	// an emptyDir, so offline verification needs an explicit trusted root.
	if ptr.Deref(sv.Offline, false) && sv.TrustedRootConfigMapRef == nil {
		return errOfflineWithoutTrustedRoot
	}

	opts.Offline = ptr.Deref(sv.Offline, false)

	if ref := sv.TrustedRootConfigMapRef; ref != nil {
		trustedRoot, err := r.configMapKey(ctx, ref)
		if err != nil {
			return err
		}

		opts.TrustedRootJSON = trustedRoot
	}

	opts.CertIdentity = sv.AllowedIdentity
	opts.CertOidcIssuer = sv.AllowedOidcIssuer

	if ref := sv.PublicKeySecretRef; ref != nil {
		key, err := r.secretKey(ctx, ref)
		if err != nil {
			return err
		}

		opts.KeyPEM = key
	}

	return nil
}

// applyOfficialTrustedRoot applies the trusted root and offline of the SPOD to
// an official base profile. A trusted root which cannot be read is ignored,
// like before it applied to the official base profiles, which then get
// verified online against the public Sigstore trusted root.
func (r *Reconciler) applyOfficialTrustedRoot(
	ctx context.Context,
	sv *spodapi.SPODSignatureVerification,
	opts *artifact.PullOptions,
	l logr.Logger,
) {
	ref := sv.TrustedRootConfigMapRef
	if ref == nil {
		return
	}

	trustedRoot, err := r.configMapKey(ctx, ref)
	if err != nil {
		l.Info(
			"Cannot read the trusted root of the SPOD, verifying the official base profile "+
				"with the public Sigstore trusted root",
			"error", err.Error(),
		)

		return
	}

	opts.TrustedRootJSON = trustedRoot
	opts.Offline = ptr.Deref(sv.Offline, false)
}

// secretKey returns the value of the selected key of a Secret in the operator
// namespace.
func (r *Reconciler) secretKey(
	ctx context.Context, ref *corev1.SecretKeySelector,
) ([]byte, error) {
	secret := &corev1.Secret{}

	// The Secret is read uncached, so that the daemon neither needs to list
	// nor to watch Secrets.
	if err := r.apiReader().Get(
		ctx, client.ObjectKey{Namespace: r.namespace, Name: ref.Name}, secret,
	); err != nil {
		return nil, fmt.Errorf(
			"getting the public key Secret %s/%s: %w",
			r.namespace,
			ref.Name,
			err,
		)
	}

	value, ok := secret.Data[ref.Key]
	if !ok || len(value) == 0 {
		return nil, fmt.Errorf(
			"%w: key %s in Secret %s/%s",
			errMissingKey,
			ref.Key,
			r.namespace,
			ref.Name,
		)
	}

	return value, nil
}

// configMapKey returns the value of the selected key of a ConfigMap in the
// operator namespace.
func (r *Reconciler) configMapKey(
	ctx context.Context, ref *corev1.ConfigMapKeySelector,
) ([]byte, error) {
	cm := &corev1.ConfigMap{}

	if err := r.apiReader().Get(
		ctx, client.ObjectKey{Namespace: r.namespace, Name: ref.Name}, cm,
	); err != nil {
		return nil, fmt.Errorf(
			"getting the trusted root ConfigMap %s/%s: %w",
			r.namespace,
			ref.Name,
			err,
		)
	}

	if value, ok := cm.Data[ref.Key]; ok && value != "" {
		return []byte(value), nil
	}

	if value, ok := cm.BinaryData[ref.Key]; ok && len(value) > 0 {
		return value, nil
	}

	return nil, fmt.Errorf(
		"%w: key %s in ConfigMap %s/%s",
		errMissingKey,
		ref.Key,
		r.namespace,
		ref.Name,
	)
}

func (r *Reconciler) reconcileSeccompProfile(
	ctx context.Context, sp *seccompprofileapi.SeccompProfile, l logr.Logger,
) (reconcile.Result, error) {
	nodeStatus, err := nodestatus.NewForProfileOnNode(sp, r.client, r.nodeName)
	if err != nil {
		return reconcile.Result{}, fmt.Errorf("cannot create nodeStatus: %w", err)
	}

	nodeStatus.WithAPIReader(r.apiReader())
	nodeStatus.WithWrittenStates(&r.writtenStates)

	if !sp.GetDeletionTimestamp().IsZero() { // object is being deleted
		return r.reconcileDeletion(ctx, sp, nodeStatus, l)
	}

	// The object is not being deleted. A status which just got created is
	// updated in the same reconcile.
	if _, _, err := common.EnsureNodeStatus(ctx, nodeStatus, l); err != nil {
		return reconcile.Result{}, err
	}

	if !sp.IsReconcilable() {
		if sp.IsDisabled() && !sp.IsPartial() {
			return r.reconcileDisabled(ctx, sp, nodeStatus, l)
		}

		l.V(config.VerboseLevel).Info("Profile is partial, skipping")

		return reconcile.Result{}, nil
	}

	profileContent, err := r.buildProfileContent(ctx, sp, nodeStatus, l)
	if profileContent == nil || err != nil {
		return reconcile.Result{}, err
	}

	if res, err := r.writeProfile(
		ctx,
		sp,
		nodeStatus,
		profileContent,
		l,
	); res.RequeueAfter > 0 ||
		err != nil {
		return res, err
	}

	l.V(config.VerboseLevel).Info("Checking node status")

	changed, err := common.MarkInstalled(ctx, sp, nodeStatus, l, r.errorReporter())
	if err != nil {
		return reconcile.Result{}, fmt.Errorf(
			"updating status in SeccompProfile reconciler: %w",
			err,
		)
	}

	if changed {
		l.Info(
			"Reconciled profile from SeccompProfile",
			"resource version", sp.GetResourceVersion(),
			"name", sp.GetName(),
		)
	}

	return reconcile.Result{}, nil
}

// buildProfileContent merges the base profiles into the profile, validates
// the result and returns it as the content of the profile file. A profile
// which cannot be installed until it, one of its base profiles or the SPOD
// changes gets rejected, which returns nil content without an error.
func (r *Reconciler) buildProfileContent(
	ctx context.Context,
	sp *seccompprofileapi.SeccompProfile,
	nodeStatus *nodestatus.StatusClient,
	l logr.Logger,
) ([]byte, error) {
	// The SPOD comes from the cache of the daemon. Its pull settings and
	// allow lists apply to the whole reconcile.
	spod, err := r.GetSPOD(ctx, r.client, r.namespace)
	if err != nil {
		err = fmt.Errorf("retrieving the SPOD configuration: %w", err)
		l.Error(err, "validate profile")
		r.setErrorStatus(ctx, sp, nodeStatus, err)

		return nil, fmt.Errorf("validating profile: %w", err)
	}

	l.V(config.VerboseLevel).Info("Merge possible base profile")

	outputProfile, err := r.mergeBaseProfile(ctx, sp, spod, l)
	if err != nil {
		if errors.Is(err, errInvalidBaseProfile) {
			return nil, r.rejectProfile(
				ctx, sp, spod, nodeStatus, reasonInvalidSeccompProfile, err, l,
			)
		}

		// For example the registry of an OCI base profile is unreachable,
		// which is retried with backoff.
		l.Error(err, "merge base profile")
		r.setErrorStatus(ctx, sp, nodeStatus, err)

		return nil, fmt.Errorf("merging base profile: %w", err)
	}

	l.V(config.VerboseLevel).Info("Validate profile")

	if err := validateProfile(outputProfile, spod); err != nil {
		if seccompcheck.NotAllowed(err) {
			return nil, r.rejectProfile(
				ctx, sp, spod, nodeStatus, reasonProfileNotAllowed, err, l,
			)
		}

		l.Error(err, "validate profile")
		r.setErrorStatus(ctx, sp, nodeStatus, err)

		return nil, fmt.Errorf("validating profile: %w", err)
	}

	l.V(config.VerboseLevel).Info("Got profile content")

	profileContent, err := json.Marshal(outputProfile.Spec)
	if err != nil {
		l.Error(err, "cannot validate profile", "profile", sp.GetName())
		r.reportError(sp, reasonInvalidSeccompProfile, util.EventActionInstall, err)

		return nil, fmt.Errorf("cannot validate profile: %w", err)
	}

	r.rejections.Forget(client.ObjectKeyFromObject(sp))

	return profileContent, nil
}

// setErrorStatus sets the node status to error with the message of err, for
// a profile which cannot be installed until a retry succeeds, like when the
// registry of an OCI base profile is unreachable. The file of an earlier
// version of the profile stays, and the status tells why it did not get
// updated.
func (r *Reconciler) setErrorStatus(
	ctx context.Context,
	sp *seccompprofileapi.SeccompProfile,
	nodeStatus *nodestatus.StatusClient,
	err error,
) {
	if statusErr := nodeStatus.SetNodeStatusWithMessage(
		ctx, secprofnodestatusapi.ProfileStateError, err.Error(),
	); statusErr != nil {
		r.reportError(sp, common.ReasonCannotUpdateStatus, util.EventActionUpdate, statusErr)
	}
}

// writeProfile writes the profile file unless another profile owns it, in
// which case the result requeues the profile.
func (r *Reconciler) writeProfile(
	ctx context.Context,
	sp *seccompprofileapi.SeccompProfile,
	nodeStatus *nodestatus.StatusClient,
	profileContent []byte,
	l logr.Logger,
) (reconcile.Result, error) {
	profilePath := r.profilePath(sp)

	conflict, upToDate, err := r.handleFileConflict(
		ctx,
		sp,
		nodeStatus,
		profilePath,
		profileContent,
		l,
	)
	if err != nil {
		return reconcile.Result{}, err
	}

	if conflict {
		return reconcile.Result{RequeueAfter: fileConflictRetry}, nil
	}

	// The conflict check read the file already.
	if upToDate {
		return reconcile.Result{}, nil
	}

	l.Info("Saving profile to disk")

	updated, err := r.save(profilePath, profileContent)
	if err != nil {
		l.Error(err, "cannot save profile into disk")
		r.reportError(sp, reasonCannotSaveProfile, util.EventActionInstall, err)

		// The controller retries it with backoff, the status tells why.
		r.setErrorStatus(ctx, sp, nodeStatus, err)

		return reconcile.Result{}, fmt.Errorf("cannot save profile into disk: %w", err)
	}

	if updated {
		evstr := "Successfully saved profile to disk on " + r.nodeName
		l.Info(evstr)
		r.metrics.IncSeccompProfileUpdate()
		r.record.Eventf(
			sp,
			nil,
			corev1.EventTypeNormal,
			reasonSavedProfile,
			util.EventActionInstall,
			"%s",
			evstr,
		)
	}

	return reconcile.Result{}, nil
}

// rejectProfile marks a profile which cannot be installed until it, one of
// its base profiles or the SPOD configuration changes. Each of them triggers
// a reconcile, so it is not retried. The resyncs of the daemon reconcile it
// all the same, which reports it only once per generation and reason. An
// earlier version of the profile may be installed already, for example before
// the allow list got tightened or an OCI base profile changed. Its file gets
// removed, so that new pods cannot use a profile which is not allowed anymore.
// A profile whose local base profile is missing keeps its file while pods use
// it and the allow lists allow it: the base profile may come back, and the
// containers of the pods would fail to restart without the file.
func (r *Reconciler) rejectProfile(
	ctx context.Context,
	sp *seccompprofileapi.SeccompProfile,
	spod *spodapi.SecurityProfilesOperatorDaemon,
	nodeStatus *nodestatus.StatusClient,
	reason string,
	rejectErr error,
	l logr.Logger,
) error {
	// Every resync rejects an unchanged profile again, which is only worth
	// an error once.
	if r.rejections.ShouldReport(client.ObjectKeyFromObject(sp), newRejection(sp, reason)) {
		l.Error(rejectErr, "Not installing profile")
		r.reportError(sp, reason, util.EventActionInstall, rejectErr)
	} else {
		l.V(config.VerboseLevel).Info(
			"Not installing profile, rejected already", "reason", reason, "error", rejectErr.Error(),
		)
	}

	keep := false

	if errors.Is(rejectErr, errBaseProfileNotFound) && common.InUse(sp) {
		allowed, err := r.installedProfileAllowed(sp, spod, l)
		if err != nil {
			return fmt.Errorf("checking installed profile: %w", err)
		}

		keep = allowed
	}

	if keep {
		l.Info(
			"Keeping the installed profile which is in use by pods until its base profile is back",
		)
	} else if err := r.handleDeletion(ctx, sp, l); err != nil {
		l.Error(err, "Cannot remove rejected profile")
		r.reportError(sp, reasonCannotRemoveProfile, util.EventActionRemove, err)

		return fmt.Errorf("removing rejected profile: %w", err)
	}

	if err := nodeStatus.SetNodeStatusWithMessage(
		ctx, secprofnodestatusapi.ProfileStateError, rejectErr.Error(),
	); err != nil {
		r.reportError(sp, common.ReasonCannotUpdateStatus, util.EventActionUpdate, err)

		return fmt.Errorf("setting node status to error: %w", err)
	}

	return nil
}

// installedProfileAllowed reports whether the installed file of the profile is
// allowed by the allow lists of the SPOD, which may have been tightened since
// the file got written. A file which is missing or cannot be parsed is not.
func (r *Reconciler) installedProfileAllowed(
	sp *seccompprofileapi.SeccompProfile,
	spod *spodapi.SecurityProfilesOperatorDaemon,
	l logr.Logger,
) (bool, error) {
	content, err := os.ReadFile(r.profilePath(sp))
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			l.Error(err, "Cannot read the installed profile")
		}

		return false, nil
	}

	installed := sp.DeepCopy()
	installed.Spec = seccompprofileapi.SeccompProfileSpec{}

	if err := json.Unmarshal(content, &installed.Spec); err != nil {
		l.Error(err, "Cannot parse the installed profile")

		return false, nil
	}

	if err := validateProfile(installed, spod); err != nil {
		if seccompcheck.NotAllowed(err) {
			l.Info("The installed profile is not allowed anymore", "error", err.Error())

			return false, nil
		}

		return false, err
	}

	return true, nil
}

// errorReporter returns the reporter of the errors of this controller.
func (r *Reconciler) errorReporter() common.ErrorReporter {
	return common.ErrorReporter{
		Record:   r.record,
		IncError: r.metrics.IncSeccompProfileError,
	}
}

// deletionReasons returns the event reasons for removing a profile.
func deletionReasons() common.DeletionReasons {
	return common.NewDeletionReasons(reasonCannotUpdateProfile, reasonCannotRemoveProfile)
}

// reconcileDisabled removes a disabled profile from the node, which may have
// installed it before it got disabled. This keeps the file if another profile
// owns it. A node without the file has nothing to remove, even while pods on
// other nodes use the profile, and neither has a node whose file belongs to
// the other profile, see fileOfSibling: the pods which use that file keep
// the disabled profile in use as well, which would keep it from ever turning
// Disabled.
func (r *Reconciler) reconcileDisabled(
	ctx context.Context,
	sp *seccompprofileapi.SeccompProfile,
	nodeStatus *nodestatus.StatusClient,
	l logr.Logger,
) (reconcile.Result, error) {
	return common.ReconcileDisabled(
		ctx,
		sp,
		nodeStatus,
		l,
		r.errorReporter(),
		deletionReasons(),
		common.Removal{
			Installed: func(state secprofnodestatusapi.ProfileState) (bool, error) {
				_, err := os.Lstat(r.profilePath(sp))
				if errors.Is(err, os.ErrNotExist) {
					return false, nil
				}

				// The profile owned the file before it got disabled, like
				// while the older sibling was disabled itself, and keeps
				// it for its pods.
				if err != nil || state == secprofnodestatusapi.ProfileStateInstalled {
					return err == nil, err
				}

				siblingFile, err := fileOfSibling(ctx, r.apiReader(), sp)

				return !siblingFile, err
			},
			Remove: func() (reconcile.Result, error) {
				return reconcile.Result{}, r.handleDeletion(ctx, sp, l)
			},
		},
	)
}

func (r *Reconciler) reconcileDeletion(
	ctx context.Context,
	sp *seccompprofileapi.SeccompProfile,
	nsc *nodestatus.StatusClient,
	l logr.Logger,
) (reconcile.Result, error) {
	return common.ReconcileDeletion(
		ctx,
		sp,
		nsc,
		r.client,
		l,
		r.errorReporter(),
		deletionReasons(),
		func() (reconcile.Result, error) { return reconcile.Result{}, r.handleDeletion(ctx, sp, l) },
	)
}

// fileConflictRetry is the time after which a profile whose file is owned by
// another profile is checked again at the latest, so that it gets installed
// once the other profile is gone. The resyncs of the daemon cache usually
// check it sooner.
const fileConflictRetry = time.Minute

// errProfileFileConflict is returned if the file of a profile is owned by
// another profile.
var errProfileFileConflict = errors.New("profile file is already used by another profile")

// siblingName returns the name of the other profile which can share the file
// of a profile with the provided name. The file of a profile gets a ".json"
// suffix unless its name already has it, so "foo" and "foo.json" share
// operator/foo.json.
func siblingName(name string) string {
	if trimmed, ok := strings.CutSuffix(name, seccompprofileapi.ExtJSON); ok {
		return trimmed
	}

	return name + seccompprofileapi.ExtJSON
}

// siblingRequests enqueues the profile which can share the file of obj.
func siblingRequests(_ context.Context, obj client.Object) []reconcile.Request {
	return []reconcile.Request{{
		NamespacedName: util.NamespacedName(siblingName(obj.GetName()), obj.GetNamespace()),
	}}
}

// sibling returns the other profile which is stored in the same file as sp,
// if there is one.
func sibling(
	ctx context.Context, reader client.Reader, sp *seccompprofileapi.SeccompProfile,
) (*seccompprofileapi.SeccompProfile, bool, error) {
	name := siblingName(sp.GetName())

	other := &seccompprofileapi.SeccompProfile{}
	if err := reader.Get(ctx, util.NamespacedName(name, sp.GetNamespace()), other); err != nil {
		if client.IgnoreNotFound(err) == nil {
			return nil, false, nil
		}

		return nil, false, fmt.Errorf("looking up profile %s: %w", name, err)
	}

	// A name with a doubled suffix, like "foo.json.json", is stored in a
	// file of its own, while siblingName returns "foo.json".
	if other.GetProfileFile() != sp.GetProfileFile() {
		return nil, false, nil
	}

	return other, true, nil
}

// fileOwner returns the name of the other profile which is stored in the same
// file as sp and owns it, or an empty string. A partial profile is never
// installed and owns nothing, like a profile which is being deleted or is
// disabled. A profile which is being deleted but still in use by pods keeps
// its file for them though, so it owns the file until its last pod is gone.
// So does a disabled profile in use whose file removalPending tells this node
// still has, see common.ReconcileDisabled, unless it is being deleted, which
// leaves its node status nothing to tell. The in-use finalizer is set for
// the pods using the file of either profile, so a disabled one which never
// got installed owns nothing. Otherwise the profile created first owns the
// file, and the name decides on a tie.
func fileOwner(
	ctx context.Context,
	reader client.Reader,
	sp *seccompprofileapi.SeccompProfile,
	removalPending func(*seccompprofileapi.SeccompProfile) bool,
) (string, error) {
	other, found, err := sibling(ctx, reader, sp)
	if err != nil || !found {
		return "", err
	}

	switch {
	case other.IsPartial():
		return "", nil
	case other.IsDisabled():
		// The node status of a disabled profile which is being deleted
		// turns Terminating, which tells nothing about its file any more.
		if !other.GetDeletionTimestamp().IsZero() || !common.InUse(other) ||
			!removalPending(other) {
			return "", nil
		}
	case !other.GetDeletionTimestamp().IsZero():
		if !common.InUse(other) {
			return "", nil
		}
	}

	if sp.IsReconcilable() && sp.GetDeletionTimestamp().IsZero() && !ownsFileBefore(other, sp) {
		return "", nil
	}

	return other.GetName(), nil
}

// fileOfSibling reports whether the file of the disabled profile sp belongs
// to the other profile stored in the same file, which is active and created
// before sp: sp never owned the file then, even before it got disabled, see
// fileOwner. A disabled profile which owned the file keeps it for its pods
// instead, until they are gone.
func fileOfSibling(
	ctx context.Context, reader client.Reader, sp *seccompprofileapi.SeccompProfile,
) (bool, error) {
	other, found, err := sibling(ctx, reader, sp)
	if err != nil || !found {
		return false, err
	}

	return other.IsReconcilable() && other.GetDeletionTimestamp().IsZero() &&
		ownsFileBefore(other, sp), nil
}

// removalPending returns a function which reports whether a disabled profile
// is still installed on this node: its node status turns Disabled once its
// file got removed, see reconcileDisabled, and a profile created disabled
// starts with that state. A node status which cannot be read tells nothing,
// the profile counts as removed then, like before it got disabled.
func (r *Reconciler) removalPending(
	ctx context.Context,
) func(*seccompprofileapi.SeccompProfile) bool {
	return func(sp *seccompprofileapi.SeccompProfile) bool {
		nodeStatus, err := nodestatus.NewForProfileOnNode(sp, r.client, r.nodeName)
		if err != nil {
			return false
		}

		// The cache may lag behind the state this node wrote last.
		nodeStatus.WithWrittenStates(&r.writtenStates)

		state, err := nodeStatus.State(ctx)

		return err == nil && state != secprofnodestatusapi.ProfileStateDisabled
	}
}

// fileDiffers returns true if the file at filePath does not hold content.
func fileDiffers(filePath string, content []byte) bool {
	existing, err := os.ReadFile(filePath)
	if err != nil {
		return true
	}

	return !bytes.Equal(existing, content)
}

// ownsFileBefore returns true if profile a takes precedence over profile b
// for a file they share.
func ownsFileBefore(a, b *seccompprofileapi.SeccompProfile) bool {
	ta, tb := a.GetCreationTimestamp(), b.GetCreationTimestamp()
	if !ta.Equal(&tb) {
		return ta.Before(&tb)
	}

	return a.GetName() < b.GetName()
}

// handleFileConflict marks the profile as failed if another profile owns its
// file on disk. It returns true if there is a conflict, and upToDate if it
// found the file to hold content already, so that it does not need to be read
// again.
func (r *Reconciler) handleFileConflict(
	ctx context.Context,
	sp *seccompprofileapi.SeccompProfile,
	nodeStatus *nodestatus.StatusClient,
	profilePath string,
	content []byte,
	l logr.Logger,
) (conflict, upToDate bool, err error) {
	// Usually there is no other profile with the same file, which the cache
	// shows without asking the API server on every reconcile. A profile
	// which is missing from the cache only matters if the file changes.
	_, cached, err := sibling(ctx, r.client, sp)
	if err != nil {
		return false, false, err
	}

	if !cached && !fileDiffers(profilePath, content) {
		r.conflicts.Forget(client.ObjectKeyFromObject(sp))

		return false, true, nil
	}

	owner, err := fileOwner(ctx, r.apiReader(), sp, r.removalPending(ctx))
	if err != nil {
		return false, false, err
	}

	if owner == "" {
		r.conflicts.Forget(client.ObjectKeyFromObject(sp))

		return false, false, nil
	}

	conflictErr := fmt.Errorf(
		"%w: %s is stored as %s like %s, rename one of them",
		errProfileFileConflict, sp.GetName(), sp.GetProfileFile(), owner,
	)

	// The conflict is checked again every fileConflictRetry, which is only
	// worth a warning once per generation and owner, like a rejection.
	if r.conflicts.ShouldReport(client.ObjectKeyFromObject(sp), newRejection(sp, owner)) {
		l.Error(conflictErr, "Not saving profile")
		r.reportError(sp, reasonProfileFileConflict, util.EventActionInstall, conflictErr)
	} else {
		l.V(config.VerboseLevel).
			Info("Not saving profile, conflict reported already", "owner", owner)
	}

	if err := nodeStatus.SetNodeStatusWithMessage(
		ctx, secprofnodestatusapi.ProfileStateError, conflictErr.Error(),
	); err != nil {
		return true, false, fmt.Errorf("setting node status to error: %w", err)
	}

	return true, false, nil
}

func (r *Reconciler) handleDeletion(
	ctx context.Context,
	sp *seccompprofileapi.SeccompProfile,
	l logr.Logger,
) error {
	profilePath := r.profilePath(sp)

	// Nothing is left to remove, which is usually the case for a rejected
	// profile on every resync. Looking up the owner of the file would read
	// from the API server each time.
	if _, err := os.Lstat(profilePath); errors.Is(err, os.ErrNotExist) {
		return nil
	}

	// The file belongs to another profile, which must keep it. This is also
	// the case if the other profile lost the file to this one, because it
	// takes the file over once this profile is gone.
	owner, err := fileOwner(ctx, r.apiReader(), sp, r.removalPending(ctx))
	if err != nil {
		return err
	}

	if owner != "" {
		return nil
	}

	err = os.Remove(profilePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("removing profile from host: %w", err)
	}

	l.Info("removed profile", "path", profilePath)
	r.metrics.IncSeccompProfileDelete()

	return nil
}

// validateProfile checks the profile against the allow lists of the SPOD.
func validateProfile(
	profile *seccompprofileapi.SeccompProfile,
	spod *spodapi.SecurityProfilesOperatorDaemon,
) error {
	return seccompcheck.AllowProfile(
		profile,
		spod.Spec.Security.AllowedSyscalls,
		spod.Spec.Security.AllowedSeccompActions,
	)
}

func saveProfileOnDisk(fileName string, content []byte) (updated bool, err error) {
	if err := os.MkdirAll(path.Dir(fileName), dirPermissionMode); err != nil {
		return false, fmt.Errorf("%w: %w", errCreatingOperatorDir, err)
	}

	updated, err = util.WriteFileIfChanged(fileName, content, filePermissionMode)
	if err != nil {
		return false, fmt.Errorf("%w: %w", errSavingProfile, err)
	}

	return updated, nil
}
