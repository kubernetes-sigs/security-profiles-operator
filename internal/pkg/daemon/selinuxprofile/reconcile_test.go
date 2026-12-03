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
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	profilebasev1 "sigs.k8s.io/security-profiles-operator/api/profilebase/v1"
	secprofnodestatusapi "sigs.k8s.io/security-profiles-operator/api/secprofnodestatus/v1"
	selinuxprofileapi "sigs.k8s.io/security-profiles-operator/api/selinuxprofile/v1"
	spodapi "sigs.k8s.io/security-profiles-operator/api/spod/v1"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/config"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/daemon/common"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/daemon/metrics"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/manager/spod/bindata"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/nodestatus"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/util"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/util/utiltest"
)

const (
	testReconcileNode      = "node-1"
	testReconcileNamespace = "security-profiles-operator"
	testReconcilePod       = "spod-abc"
	testReconcileImage     = "registry.example.com/selinuxd:test"
	testReconcileProfile   = "my-policy"
)

var errTestValidation = errors.New("invalid permission")

// fakeHandler is a SelinuxObjectHandler that serves the profile from the
// client, so that the reconciler sees the state the test prepared.
type fakeHandler struct {
	sp          *selinuxprofileapi.SelinuxProfile
	validateErr error
	cilErr      error
}

func (f *fakeHandler) Init(ctx context.Context, cli client.Client, key types.NamespacedName) error {
	return cli.Get(ctx, key, f.sp)
}

func (f *fakeHandler) GetProfileObject() selinuxprofileapi.SelinuxProfileObject {
	return f.sp
}

func (f *fakeHandler) Validate(context.Context) error {
	return f.validateErr
}

func (f *fakeHandler) GetCILPolicy() (string, error) {
	if f.cilErr != nil {
		return "", f.cilErr
	}

	return "(blockinherit container)", nil
}

type reconcileFixture struct {
	r        *ReconcileSelinux
	client   client.Client
	recorder *events.FakeRecorder
	request  reconcile.Request
}

func newReconcileFixture(
	t *testing.T,
	profile *selinuxprofileapi.SelinuxProfile,
	validateErr error,
	selinuxd http.HandlerFunc,
) *reconcileFixture {
	t.Helper()

	scheme := utiltest.NewScheme(t)
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: testReconcilePod, Namespace: testReconcileNamespace},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{
			Name:  bindata.SelinuxContainerName,
			Image: testReconcileImage,
		}}},
	}

	builder := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&secprofnodestatusapi.SecurityProfileNodeStatus{}).
		WithObjects(pod)
	if profile != nil {
		builder = builder.WithObjects(profile)
	}

	cli := builder.Build()
	recorder := events.NewFakeRecorder(20)

	r := &ReconcileSelinux{
		client:          cli,
		clientReader:    cli,
		record:          recorder,
		metrics:         metrics.New(),
		log:             logf.Log.WithName("test"),
		controllerName:  "selinuxprofile",
		nodeName:        testReconcileNode,
		namespace:       testReconcileNamespace,
		podName:         testReconcilePod,
		policyDir:       t.TempDir(),
		moduleStorePath: t.TempDir(),
		objectHandlerInit: func(
			ctx context.Context, c client.Client, key types.NamespacedName, _ string,
		) (SelinuxObjectHandler, error) {
			oh := &fakeHandler{sp: &selinuxprofileapi.SelinuxProfile{}, validateErr: validateErr}
			err := oh.Init(ctx, c, key)

			return oh, err
		},
		httpc: selinuxdTestClient(t, selinuxd),
	}

	return &reconcileFixture{
		r:        r,
		client:   cli,
		recorder: recorder,
		request: reconcile.Request{NamespacedName: types.NamespacedName{
			Namespace: testReconcileNamespace, Name: testReconcileProfile,
		}},
	}
}

func testProfile() *selinuxprofileapi.SelinuxProfile {
	return &selinuxprofileapi.SelinuxProfile{
		TypeMeta: metav1.TypeMeta{
			APIVersion: selinuxprofileapi.GroupVersion.String(),
			Kind:       "SelinuxProfile",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:       testReconcileProfile,
			Namespace:  testReconcileNamespace,
			Generation: 1,
		},
	}
}

// selinuxd returns a handler that answers the ready probe and, for a policy
// lookup, the given status code and body.
func selinuxd(t *testing.T, ready bool, policyCode int, policyBody string) http.HandlerFunc {
	t.Helper()

	return func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/ready") {
			if ready {
				writeBody(t, w, `{"ready": true}`)
			} else {
				writeBody(t, w, `{"ready": false}`)
			}

			return
		}

		w.WriteHeader(policyCode)

		if policyBody != "" {
			writeBody(t, w, policyBody)
		}
	}
}

func (f *reconcileFixture) profile(t *testing.T) *selinuxprofileapi.SelinuxProfile {
	t.Helper()

	sp := &selinuxprofileapi.SelinuxProfile{}
	require.NoError(t, f.client.Get(context.Background(), f.request.NamespacedName, sp))

	return sp
}

func (f *reconcileFixture) nodeStatus(
	t *testing.T,
) *secprofnodestatusapi.SecurityProfileNodeStatus {
	t.Helper()

	// The node statuses of other profiles, like inherited ones, do not count.
	list := &secprofnodestatusapi.SecurityProfileNodeStatusList{}
	require.NoError(t, f.client.List(context.Background(), list, client.MatchingLabels{
		secprofnodestatusapi.StatusToProfLabel: "SelinuxProfile-" + f.request.Name,
	}))
	require.Len(t, list.Items, 1, "expected exactly one node status")

	return &list.Items[0]
}

func (f *reconcileFixture) events() []string {
	var out []string

	for {
		select {
		case e := <-f.recorder.Events:
			out = append(out, e)
		default:
			return out
		}
	}
}

// prepareDeletion installs the node status and finalizer as a previous
// reconcile would have, then deletes the profile so that only the finalizer
// keeps it around. The node status is already terminating, like after the
// first deletion pass.
func (f *reconcileFixture) prepareDeletion(t *testing.T) {
	t.Helper()

	// The policy got loaded into the kernel.
	f.prepareDeletionWith(t, map[string]string{reloadInstallGenerationAnnotation: "1"})
}

// prepareDeletionWith is prepareDeletion with the annotations of the node
// status.
func (f *reconcileFixture) prepareDeletionWith(t *testing.T, annotations map[string]string) {
	t.Helper()

	ctx := context.Background()
	sp := f.profile(t)
	sp.SetGroupVersionKind(selinuxprofileapi.GroupVersion.WithKind("SelinuxProfile"))

	ns, err := nodestatus.NewForProfileOnNode(sp, f.client, testReconcileNode)
	require.NoError(t, err)

	_, err = ns.Create(ctx)
	require.NoError(t, err)
	require.NoError(t, ns.SetNodeStatus(ctx, secprofnodestatusapi.ProfileStateTerminating))

	for key, value := range annotations {
		require.NoError(t, ns.SetAnnotation(ctx, key, value))
	}

	require.NoError(t, f.client.Delete(ctx, f.profile(t)))

	deleted := f.profile(t)
	require.False(t, deleted.GetDeletionTimestamp().IsZero())
}

// The node status turns terminating and the removal of the policy starts in
// the same reconcile.
func TestReconcileDeletionMarksStatusTerminating(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`))
	ctx := context.Background()

	ns, err := nodestatus.NewForProfileOnNode(f.profile(t), f.client, testReconcileNode)
	require.NoError(t, err)
	_, err = ns.Create(ctx)
	require.NoError(t, err)
	// The node wrote the policy, which selinuxd reports as installed.
	require.NoError(t, ns.SetAnnotation(ctx, policyWrittenAnnotation, "true"))
	require.NoError(t, f.client.Delete(ctx, f.profile(t)))

	res, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{RequeueAfter: selinuxdPollInterval}, res)
	require.Equal(t, secprofnodestatusapi.ProfileStateTerminating, f.nodeStatus(t).Status.Status)
	require.Len(t, f.profile(t).GetFinalizers(), 1)
}

// A foreground deletion removes the owned node statuses before the profile.
// The policy must still be removed and the finalizer of the node dropped,
// otherwise the profile is stuck in deletion forever.
func TestReconcileDeletionWithoutNodeStatus(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil, selinuxd(t, true, http.StatusNotFound, ""))
	f.prepareDeletion(t)

	ctx := context.Background()
	require.NoError(t, f.client.Delete(ctx, f.nodeStatus(t)))

	// A reload which never happened is not needed anymore once the profile
	// is gone from the node.
	f.r.reloadNeededSince(f.profile(t).GetUID(), installReload, 1, "hash", time.Now())

	res, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)
	require.Empty(t, f.r.reloadNeeds)

	err = f.client.Get(ctx, f.request.NamespacedName, &selinuxprofileapi.SelinuxProfile{})
	require.True(t, kerrors.IsNotFound(err), "profile should be deleted, got %v", err)

	// Without the node status, nothing tells that the policy never got
	// installed, so the removed module gets reloaded out of the kernel.
	require.Len(t, f.reloadJobs(t), 1)
}

func TestReconcileProfileNotFound(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, nil, nil, selinuxd(t, true, http.StatusOK, ""))

	res, err := f.r.Reconcile(context.Background(), f.request)
	require.NoError(t, err, "a deleted profile must not be retried")
	require.Equal(t, reconcile.Result{}, res)
	require.Empty(t, f.events())
}

func TestReconcileHandlerInitError(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil, selinuxd(t, true, http.StatusOK, ""))
	f.r.objectHandlerInit = func(
		context.Context, client.Client, types.NamespacedName, string,
	) (SelinuxObjectHandler, error) {
		return nil, kerrors.NewServiceUnavailable("api server down")
	}

	_, err := f.r.Reconcile(context.Background(), f.request)
	require.Error(t, err)
}

func TestReconcileSelinuxdNotReady(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil, selinuxd(t, false, http.StatusOK, ""))

	res, err := f.r.Reconcile(context.Background(), f.request)
	require.NoError(t, err)
	require.Equal(t, selinuxdPollInterval, res.RequeueAfter)

	// The first reconcile registers this node on the profile even when
	// selinuxd cannot install anything yet.
	sp := f.profile(t)
	require.Len(t, sp.GetFinalizers(), 1)
	require.Equal(t, secprofnodestatusapi.ProfileStatePending, f.nodeStatus(t).Status.Status)
	require.Equal(t, testReconcileNode, f.nodeStatus(t).Spec.NodeName)
	// Waiting for selinuxd to start is no reason to warn on every poll.
	require.Empty(t, f.events())
}

func TestReconcileSelinuxdUnreachable(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		func(w http.ResponseWriter, _ *http.Request) {
			writeBody(t, w, "not json")
		})

	_, err := f.r.Reconcile(context.Background(), f.request)
	require.ErrorContains(t, err, "contacting selinuxd")

	evts := f.events()
	require.Len(t, evts, 1)
	require.True(t, strings.HasPrefix(evts[0], "Warning "+reasonCannotContactSelinuxd+" "))
}

func TestReconcileValidationFailure(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), errTestValidation,
		selinuxd(t, true, http.StatusOK, ""))

	res, err := f.r.Reconcile(context.Background(), f.request)
	require.NoError(t, err, "an invalid profile must not be retried until it changes")
	require.Equal(t, reconcile.Result{}, res)
	require.Equal(t, secprofnodestatusapi.ProfileStateError, f.nodeStatus(t).Status.Status)
	require.Equal(t,
		string(secprofnodestatusapi.ProfileStateError),
		f.nodeStatus(t).Labels[secprofnodestatusapi.StatusStateLabel])

	evts := f.events()
	require.Len(t, evts, 1)
	require.Contains(t, evts[0], "Warning "+reasonCannotInstallPolicy)
	require.Contains(t, evts[0], testReconcileNode)
	require.Contains(t, evts[0], errTestValidation.Error())
}

func TestReconcileMissingInheritIsRetried(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), errInheritNotFound,
		selinuxd(t, true, http.StatusOK, ""))

	res, err := f.r.Reconcile(context.Background(), f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{RequeueAfter: inheritRetryInterval}, res,
		"the inherited profile may still be created")
	require.Equal(t, secprofnodestatusapi.ProfileStateError, f.nodeStatus(t).Status.Status)
}

func TestReconcileTemporaryValidationFailure(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), errTemporaryValidation,
		selinuxd(t, true, http.StatusOK, ""))

	_, err := f.r.Reconcile(context.Background(), f.request)
	require.ErrorIs(t, err, errTemporaryValidation)
	require.Equal(t, secprofnodestatusapi.ProfileStatePending, f.nodeStatus(t).Status.Status,
		"an API server failure is not a problem of the profile")
	require.Empty(t, f.events())
}

// inheritingFakeHandler is a fakeHandler whose policy inherits from other
// profiles of the operator.
type inheritingFakeHandler struct {
	fakeHandler

	ancestors []selinuxprofileapi.SelinuxProfileObject
}

func (f *inheritingFakeHandler) inheritedProfiles() []selinuxprofileapi.SelinuxProfileObject {
	return f.ancestors
}

func TestReconcileWaitsForInheritedProfile(t *testing.T) {
	t.Parallel()

	ancestor := testProfile()
	ancestor.Name = "ancestor"

	f := newReconcileFixture(t, testProfile(), nil, selinuxd(t, true, http.StatusOK, ""))
	require.NoError(t, f.client.Create(context.Background(), ancestor))

	f.r.objectHandlerInit = func(
		ctx context.Context, c client.Client, key types.NamespacedName, _ string,
	) (SelinuxObjectHandler, error) {
		oh := &inheritingFakeHandler{
			fakeHandler: fakeHandler{sp: &selinuxprofileapi.SelinuxProfile{}},
			ancestors:   []selinuxprofileapi.SelinuxProfileObject{ancestor},
		}

		err := oh.Init(ctx, c, key)

		return oh, err
	}

	// The ancestor has no node status on this node yet.
	res, err := f.r.Reconcile(context.Background(), f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{RequeueAfter: common.Wait}, res)

	status := &secprofnodestatusapi.SecurityProfileNodeStatus{}
	require.NoError(t, f.client.Get(context.Background(), types.NamespacedName{
		Namespace: testReconcileNamespace,
		Name:      "selinuxprofile-" + testReconcileProfile + "-" + testReconcileNode,
	}, status))
	require.Equal(t, secprofnodestatusapi.ProfileStatePending, status.Status.Status)

	policyFile := filepath.Join(f.r.policyDir, testReconcileProfile+".cil")
	require.NoFileExists(t, policyFile)

	// Once the ancestor is installed on the node, the installation proceeds.
	ns, err := nodestatus.NewForProfileOnNode(ancestor, f.client, testReconcileNode)
	require.NoError(t, err)
	_, err = ns.Create(context.Background())
	require.NoError(t, err)
	require.NoError(
		t,
		ns.SetNodeStatus(context.Background(), secprofnodestatusapi.ProfileStateInstalled),
	)

	_, err = f.r.Reconcile(context.Background(), f.request)
	require.NoError(t, err)
	require.FileExists(t, policyFile)
}

func TestReconcileDisabledProfileIsSkipped(t *testing.T) {
	t.Parallel()

	sp := testProfile()
	sp.Spec.State = profilebasev1.SpecStateDisabled

	f := newReconcileFixture(t, sp, nil,
		func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasSuffix(r.URL.Path, "/ready") {
				t.Errorf("a disabled profile must not be looked up in selinuxd: %s", r.URL.Path)
			}

			writeBody(t, w, `{"ready": true}`)
		})

	res, err := f.r.Reconcile(context.Background(), f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)
	require.Equal(t, secprofnodestatusapi.ProfileStateDisabled, f.nodeStatus(t).Status.Status)
	require.Empty(t, f.events())
}

func TestReconcilePartialProfileIsSkipped(t *testing.T) {
	t.Parallel()

	sp := testProfile()
	sp.Labels = map[string]string{profilebasev1.ProfilePartialLabel: "true"}

	f := newReconcileFixture(t, sp, nil, selinuxd(t, true, http.StatusOK, ""))

	res, err := f.r.Reconcile(context.Background(), f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)
	require.Equal(t, secprofnodestatusapi.ProfileStatePartial, f.nodeStatus(t).Status.Status)
}

func TestReconcilePolicyFileWriteFailure(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil, selinuxd(t, true, http.StatusOK, ""))
	f.r.policyDir = filepath.Join(t.TempDir(), "missing")

	_, err := f.r.Reconcile(context.Background(), f.request)
	require.ErrorContains(t, err, "creating policy file")

	evts := f.events()
	require.Len(t, evts, 1)
	require.True(t, strings.HasPrefix(evts[0], "Warning "+reasonCannotWritePolicyFile+" "))
}

func (f *reconcileFixture) reloadJobs(t *testing.T) []batchv1.Job {
	t.Helper()

	jobs := &batchv1.JobList{}
	require.NoError(t, f.client.List(context.Background(), jobs,
		client.InNamespace(testReconcileNamespace)))

	return jobs.Items
}

// installPolicy reconciles the profile until its policy is installed, which
// includes the completed reload of the kernel policy.
func (f *reconcileFixture) installPolicy(t *testing.T) {
	t.Helper()

	ctx := context.Background()

	for range 2 {
		_, err := f.r.Reconcile(ctx, f.request)
		require.NoError(t, err)
	}

	f.finishReloadJobs(t, batchv1.JobComplete)

	_, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, secprofnodestatusapi.ProfileStateInstalled, f.nodeStatus(t).Status.Status)
}

// finishReloadJobs marks the reload jobs as completed, or as failed with a
// true condition.
func (f *reconcileFixture) finishReloadJobs(t *testing.T, condition batchv1.JobConditionType) {
	t.Helper()

	jobs := f.reloadJobs(t)
	for i := range jobs {
		job := &jobs[i]
		if condition == batchv1.JobComplete {
			job.Status.Succeeded = 1
		}

		withCondition(job, condition)
		require.NoError(t, f.client.Status().Update(context.Background(), job))
	}
}

func TestReconcileInstallsPolicy(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`))
	ctx := context.Background()

	// The first pass writes the policy and gives selinuxd time to install it.
	res, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, selinuxdPollInterval, res.RequeueAfter)
	require.Equal(t, secprofnodestatusapi.ProfileStateInProgress, f.nodeStatus(t).Status.Status)

	content, err := os.ReadFile(filepath.Join(f.r.policyDir, testReconcileProfile+".cil"))
	require.NoError(t, err)
	require.Equal(t, "(blockinherit container)", string(content))

	// Then selinuxd installed the module and the kernel policy gets
	// reloaded. The new policy is not active before the reload completed.
	res, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{RequeueAfter: reloadJobRetryInterval}, res)
	require.Equal(t, secprofnodestatusapi.ProfileStateInProgress, f.nodeStatus(t).Status.Status)
	require.Len(t, f.reloadJobs(t), 1)
	require.Equal(t, "install", f.reloadJobs(t)[0].Labels["action"])
	require.Empty(t, f.events())

	// The reload is recorded once the job completed.
	require.Empty(t, f.nodeStatus(t).Annotations[reloadInstallGenerationAnnotation])

	res, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{RequeueAfter: reloadJobRetryInterval}, res)
	require.Empty(t, f.nodeStatus(t).Annotations[reloadInstallGenerationAnnotation])
	require.Equal(t, secprofnodestatusapi.ProfileStateInProgress, f.nodeStatus(t).Status.Status)

	f.finishReloadJobs(t, batchv1.JobComplete)

	// Then the installation is reported.
	res, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)
	require.Equal(t, "1", f.nodeStatus(t).Annotations[reloadInstallGenerationAnnotation])
	require.Equal(t, secprofnodestatusapi.ProfileStateInstalled, f.nodeStatus(t).Status.Status)
	require.Equal(t, []string{
		"Normal " + reasonInstalledPolicy + " Successfully saved profile to disk on " + testReconcileNode,
	}, f.events())

	// The reload is done once per generation.
	_, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Len(t, f.reloadJobs(t), 1)
}

// A reload job which failed for good is replaced by a new one, instead of
// leaving the policy of the generation unloaded. The retries back off and
// only the first failure of the generation is reported.
func TestReconcileRetriesFailedReloadJob(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`))
	ctx := context.Background()

	for range 2 {
		_, err := f.r.Reconcile(ctx, f.request)
		require.NoError(t, err)
	}

	require.Len(t, f.reloadJobs(t), 1)
	f.events()

	f.finishReloadJobs(t, batchv1.JobFailed)

	// The failed job is deleted and reported.
	res, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{RequeueAfter: reloadJobRetryInterval}, res)
	require.Empty(t, f.reloadJobs(t))
	require.Empty(t, f.nodeStatus(t).Annotations[reloadInstallGenerationAnnotation])
	require.Equal(t, []string{
		"Warning " + reasonCannotReloadPolicy + " Policy reload job failed on " +
			testReconcileNode + ", retrying: the job failed",
	}, f.events())
	require.InDelta(t, 1, f.errorCount(t, reasonCannotReloadPolicy), 0)

	// The policy is not active while its reload fails.
	status := f.nodeStatus(t).Status
	require.Equal(t, secprofnodestatusapi.ProfileStateError, status.Status)
	require.Equal(t, "Failed to reload the kernel policy on "+testReconcileNode+
		" (failed reload jobs: 1), retrying: the job failed", status.Message)

	// A resync before the retry is due does not create a job.
	res, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Positive(t, res.RequeueAfter)
	require.LessOrEqual(t, res.RequeueAfter, reloadJobRetryInterval)
	require.Empty(t, f.reloadJobs(t))
	require.Empty(t, f.events())
	require.Equal(t, secprofnodestatusapi.ProfileStateError, f.nodeStatus(t).Status.Status)

	// The retry creates a new job. Its failure doubles the delay and is not
	// reported again.
	f.expireReloadBackoff(t)

	res, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{RequeueAfter: reloadJobRetryInterval}, res)
	require.Len(t, f.reloadJobs(t), 1)

	f.finishReloadJobs(t, batchv1.JobFailed)

	res, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{RequeueAfter: 2 * reloadJobRetryInterval}, res)
	require.Empty(t, f.reloadJobs(t))
	require.Empty(t, f.events())
	require.InDelta(t, 1, f.errorCount(t, reasonCannotReloadPolicy), 0,
		"only the reported failure counts")
	require.Contains(t, f.nodeStatus(t).Status.Message, " (failed reload jobs: 2), retrying")

	// The next job completes, which is recorded.
	f.expireReloadBackoff(t)

	res, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{RequeueAfter: reloadJobRetryInterval}, res)
	require.Len(t, f.reloadJobs(t), 1)

	f.finishReloadJobs(t, batchv1.JobComplete)

	res, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)
	require.Equal(t, "1", f.nodeStatus(t).Annotations[reloadInstallGenerationAnnotation])
	require.Equal(t, secprofnodestatusapi.ProfileStateInstalled, f.nodeStatus(t).Status.Status)
	require.Equal(t, []string{
		"Normal " + reasonInstalledPolicy + " Successfully saved profile to disk on " + testReconcileNode,
	}, f.events())
	require.Empty(t, f.r.reloadFailures)
}

// expireReloadBackoff lets the retry of the failed reload of the profile
// happen now.
func (f *reconcileFixture) expireReloadBackoff(t *testing.T) {
	t.Helper()

	f.r.reloadFailuresMu.Lock()
	defer f.r.reloadFailuresMu.Unlock()

	failures, ok := f.r.reloadFailures[f.request.NamespacedName]
	require.True(t, ok)

	failures.retryAt = time.Time{}
	f.r.reloadFailures[f.request.NamespacedName] = failures
}

func TestReloadRetryInterval(t *testing.T) {
	t.Parallel()

	for failures, want := range map[int]time.Duration{
		1:   reloadJobRetryInterval,
		2:   2 * reloadJobRetryInterval,
		6:   32 * reloadJobRetryInterval,
		7:   reloadJobMaxRetryInterval,
		100: reloadJobMaxRetryInterval,
	} {
		require.Equal(t, want, reloadRetryInterval(failures), failures)
	}
}

// A failure to read the node status must not report the installation again.
func TestReconcileInstalledNodeStatusReadError(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`))
	ctx := context.Background()

	_, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	f.events()

	// The node status cannot be read once selinuxd reported the policy as
	// installed.
	var policyLookedUp atomic.Bool

	installed := selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`)
	f.setSelinuxd(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/policies/") {
			policyLookedUp.Store(true)
		}

		installed(w, r)
	})

	errGet := errors.New("get failed")
	base, ok := f.client.(client.WithWatch)
	require.True(t, ok)

	f.r.client = interceptor.NewClient(base, interceptor.Funcs{
		Get: func(
			ctx context.Context, c client.WithWatch, key client.ObjectKey,
			obj client.Object, opts ...client.GetOption,
		) error {
			if _, isStatus := obj.(*secprofnodestatusapi.SecurityProfileNodeStatus); isStatus &&
				policyLookedUp.Load() {
				return errGet
			}

			return c.Get(ctx, key, obj, opts...)
		},
	})

	_, err = f.r.Reconcile(ctx, f.request)
	require.ErrorIs(t, err, errGet)
	require.Empty(t, f.events())
	require.Empty(t, f.reloadJobs(t))
	require.Equal(t, secprofnodestatusapi.ProfileStateInProgress, f.nodeStatus(t).Status.Status)
}

func TestReconcileInstallationFailed(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusOK, `{"status": "Failed", "msg": "semodule failed"}`))
	ctx := context.Background()

	_, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)

	res, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)
	require.Equal(t, secprofnodestatusapi.ProfileStateError, f.nodeStatus(t).Status.Status)
	require.Empty(t, f.reloadJobs(t))
	require.Contains(t, f.events(), "Warning "+reasonCannotInstallPolicy+
		" Failed to save profile to disk on "+testReconcileNode+": semodule failed")
}

func TestReconcilePolicyNotInstalledYet(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil, selinuxd(t, true, http.StatusNotFound, ""))
	ctx := context.Background()

	_, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)

	res, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, selinuxdPollInterval, res.RequeueAfter)
	require.Equal(t, secprofnodestatusapi.ProfileStateInProgress, f.nodeStatus(t).Status.Status)
}

func TestReconcileSystemModuleConflict(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil, selinuxd(t, true, http.StatusOK, ""))
	require.NoError(t, os.MkdirAll(filepath.Join(
		f.r.moduleStorePath, "targeted", "active", "modules", "100", testReconcileProfile,
	), 0o755))

	res, err := f.r.Reconcile(context.Background(), f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)
	require.Equal(t, secprofnodestatusapi.ProfileStateError, f.nodeStatus(t).Status.Status)

	evts := f.events()
	require.Len(t, evts, 1)
	require.True(t, strings.HasPrefix(evts[0], "Warning "+reasonSystemModuleConflict+" "))

	_, err = os.Stat(filepath.Join(f.r.policyDir, testReconcileProfile+".cil"))
	require.True(t, os.IsNotExist(err), "the system module must not be replaced")

	// Deleting the profile leaves the system module alone and does not
	// reload the policy, like for a policy which was never written.
	ctx := context.Background()
	require.NoError(t, f.client.Delete(ctx, f.profile(t)))

	for range 2 {
		_, err = f.r.Reconcile(ctx, f.request)
		require.NoError(t, err)
	}

	err = f.client.Get(ctx, f.request.NamespacedName, &selinuxprofileapi.SelinuxProfile{})
	require.True(t, kerrors.IsNotFound(err), "profile should be deleted, got %v", err)
	require.Empty(t, f.reloadJobs(t))
}

func TestReconcileDeletionSelinuxdNotReady(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil, selinuxd(t, false, http.StatusOK, ""))
	f.prepareDeletion(t)
	require.NoError(t, os.WriteFile(
		filepath.Join(f.r.policyDir, testReconcileProfile+".cil"), []byte("policy"), 0o600,
	))

	res, err := f.r.Reconcile(context.Background(), f.request)
	require.NoError(t, err)
	require.Equal(t, selinuxdPollInterval, res.RequeueAfter)
	require.Equal(t, secprofnodestatusapi.ProfileStateTerminating, f.nodeStatus(t).Status.Status)
	require.Len(t, f.profile(t).GetFinalizers(), 1,
		"the finalizer must stay until the policy is gone")
}

// A node without SELinux never gets a ready selinuxd. A policy which is not on
// the node does not wait for it, so that the profile can be deleted.
func TestReconcileDeletionSelinuxdNotReadyWithoutPolicy(t *testing.T) {
	t.Parallel()

	for name, selinuxdHandler := range map[string]http.HandlerFunc{
		"not ready": selinuxd(t, false, http.StatusOK, ""),
		"broken": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newReconcileFixture(t, testProfile(), nil, selinuxdHandler)
			f.prepareDeletionWith(t, nil)

			res, err := f.r.Reconcile(context.Background(), f.request)
			require.NoError(t, err)
			require.Equal(t, reconcile.Result{}, res)

			err = f.client.Get(
				context.Background(), f.request.NamespacedName, &selinuxprofileapi.SelinuxProfile{},
			)
			require.True(t, kerrors.IsNotFound(err), "profile should be deleted, got %v", err)
		})
	}

	// A module which is still installed, or a module store which cannot be
	// read and may hold it, keeps the profile around. So does a policy which
	// got written, because the reload after its removal is still missing,
	// even if its file and module are gone already.
	for name, prepareStore := range map[string]func(t *testing.T, store string){
		"policy written": nil,
		"module installed": func(t *testing.T, store string) {
			t.Helper()

			require.NoError(t, os.MkdirAll(filepath.Join(
				store, "targeted", "active", "modules", "400", testReconcileProfile,
			), 0o755))
		},
		"store cannot be read": func(t *testing.T, store string) {
			t.Helper()

			active := filepath.Join(store, "targeted", "active")
			require.NoError(t, os.MkdirAll(active, 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(active, "modules"), nil, 0o600))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newReconcileFixture(t, testProfile(), nil, selinuxd(t, false, http.StatusOK, ""))

			if prepareStore == nil {
				f.prepareDeletionWith(t, map[string]string{policyWrittenAnnotation: "true"})
			} else {
				f.prepareDeletionWith(t, nil)
				prepareStore(t, f.r.moduleStorePath)
			}

			res, err := f.r.Reconcile(context.Background(), f.request)
			require.NoError(t, err)
			require.Equal(t, selinuxdPollInterval, res.RequeueAfter)
			require.Len(t, f.profile(t).GetFinalizers(), 1,
				"the finalizer must stay while the module may be installed")
		})
	}
}

func TestReconcileDeletionPolicyStillInstalled(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`))
	f.prepareDeletion(t)

	res, err := f.r.Reconcile(context.Background(), f.request)
	require.NoError(t, err)
	require.Equal(t, selinuxdPollInterval, res.RequeueAfter)
	require.Len(t, f.profile(t).GetFinalizers(), 1)
	require.Equal(t, secprofnodestatusapi.ProfileStateTerminating, f.nodeStatus(t).Status.Status)
}

func TestReconcileDeletionSelinuxdError(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusInternalServerError, ""))
	f.prepareDeletion(t)

	_, err := f.r.Reconcile(context.Background(), f.request)
	require.ErrorContains(t, err, "looking up policy status")
	require.Len(t, f.profile(t).GetFinalizers(), 1)

	evts := f.events()
	require.Len(t, evts, 1)
	require.True(t, strings.HasPrefix(evts[0], "Warning "+reasonCannotRemovePolicy+" "))
}

func TestReconcileDeletionPolicyRemoved(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusNotFound, ""))
	f.prepareDeletion(t)

	res, err := f.r.Reconcile(context.Background(), f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)

	ctx := context.Background()

	// With the last finalizer gone the profile and its node status are gone.
	err = f.client.Get(ctx, f.request.NamespacedName, &selinuxprofileapi.SelinuxProfile{})
	require.True(t, kerrors.IsNotFound(err), "profile should be deleted, got %v", err)

	statuses := &secprofnodestatusapi.SecurityProfileNodeStatusList{}
	require.NoError(t, f.client.List(ctx, statuses))
	require.Empty(t, statuses.Items)

	// The kernel keeps the removed module loaded until the policy is
	// reloaded, so the removal has to schedule a reload on this node.
	jobs := &batchv1.JobList{}
	require.NoError(t, f.client.List(ctx, jobs, client.InNamespace(testReconcileNamespace)))
	require.Len(t, jobs.Items, 1)
	require.Equal(t, "remove", jobs.Items[0].Labels["action"])
	require.Equal(t, testReconcileProfile, jobs.Items[0].Labels["policy"])
	require.Equal(t, testReconcileNode, jobs.Items[0].Spec.Template.Spec.NodeName)
	require.Empty(t, f.events())
}

// A policy which this node never wrote, like a partial profile of a recording,
// was never installed and needs no privileged reload job when it is removed,
// even if selinuxd is ready.
//
// A module of the name in the store of a profile which conflicted with a
// system module is the system module.
func TestReconcileDeletionPolicyNeverWritten(t *testing.T) {
	t.Parallel()

	for name, systemModule := range map[string]bool{
		"without module":       false,
		"with a system module": true,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newReconcileFixture(t, testProfile(), nil,
				selinuxd(t, true, http.StatusNotFound, ""))

			if !systemModule {
				f.prepareDeletionWith(t, nil)
			} else {
				// The installation recorded the conflict, see checkConflicts.
				f.prepareDeletionWith(t, map[string]string{systemModuleConflictAnnotation: "true"})
				require.NoError(t, os.MkdirAll(filepath.Join(
					f.r.moduleStorePath,
					"targeted",
					"active",
					"modules",
					"100",
					testReconcileProfile,
				), 0o755))
			}

			res, err := f.r.Reconcile(context.Background(), f.request)
			require.NoError(t, err)
			require.Equal(t, reconcile.Result{}, res)

			ctx := context.Background()
			err = f.client.Get(ctx, f.request.NamespacedName, &selinuxprofileapi.SelinuxProfile{})
			require.True(t, kerrors.IsNotFound(err), "profile should be deleted, got %v", err)

			jobs := &batchv1.JobList{}
			require.NoError(t, f.client.List(ctx, jobs, client.InNamespace(testReconcileNamespace)))
			require.Empty(t, jobs.Items)
		})
	}
}

// semodule cannot remove a module which another one inherits, and selinuxd
// does not retry it, so the policy stays until the inheriting one is gone. The
// policy files of the existing profiles tell it, not the specs, which may have
// changed since. Only a profile without policy file, whose module may still be
// installed, counts by its spec.
func TestReconcileDeletionPolicyInherited(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`))
	ctx := context.Background()

	// A spec which inherits the policy, but whose policy on the node does
	// not, does not keep it.
	stale := testProfile()
	stale.Name = "stale"
	stale.Spec.Inherit = []selinuxprofileapi.PolicyRef{{
		Kind: selinuxprofileapi.SelinuxProfilePolicyKind, Name: testReconcileProfile,
	}}
	require.NoError(t, f.client.Create(ctx, stale))

	child := testProfile()
	child.Name = "child"
	require.NoError(t, f.client.Create(ctx, child))

	// The policy file of a profile which is gone, like one deleted while
	// the daemon was down, does not keep it either.
	orphan := testProfile()
	orphan.Name = "orphan"

	inheriting := []byte("(block inheriting\n(blockinherit " + testReconcileProfile + ")\n)\n")
	policyPath := f.r.policyPath(f.profile(t))
	require.NoError(t, os.WriteFile(policyPath, []byte("(block my-policy)"), 0o600))
	require.NoError(t, os.WriteFile(f.r.policyPath(stale), []byte("(block stale)"), 0o600))
	require.NoError(t, os.WriteFile(f.r.policyPath(child), inheriting, 0o600))
	require.NoError(t, os.WriteFile(f.r.policyPath(orphan), inheriting, 0o600))

	f.prepareDeletion(t)

	res, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{RequeueAfter: common.InUseRetry}, res)
	require.FileExists(t, policyPath)

	// A profile without policy file and without module, like a disabled
	// one, inherits nothing on the node, whatever its spec says.
	unwritten := testProfile()
	unwritten.Name = "unwritten"
	unwritten.Spec.Inherit = stale.Spec.Inherit
	require.NoError(t, f.client.Create(ctx, unwritten))
	require.NoError(t, os.Remove(f.r.policyPath(child)))

	res, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{RequeueAfter: selinuxdPollInterval}, res)
	require.NoFileExists(t, policyPath)

	// A profile whose policy does not translate anymore has no policy file
	// after a restart of the daemon, but its module may still be installed,
	// so it keeps the policy by its spec. The child without policy file
	// does not inherit it by its spec.
	require.NoError(t, os.WriteFile(policyPath, []byte("(block my-policy)"), 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(
		f.r.moduleStorePath, "targeted", "active", "modules", "400", unwritten.GetPolicyName(),
	), 0o755))

	res, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{RequeueAfter: common.InUseRetry}, res)
	require.FileExists(t, policyPath)

	// Once no other profile inherits it, the removal goes on.
	require.NoError(t, f.client.Delete(ctx, unwritten))

	res, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{RequeueAfter: selinuxdPollInterval}, res)
	require.NoFileExists(t, policyPath)
}

// A policy which the node never wrote, like one which conflicts with a system
// module of the same name, is not installed, so the policies which inherit the
// system module do not keep its deletion from completing.
func TestReconcileDeletionUnwrittenPolicyInherited(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusNotFound, ""))
	ctx := context.Background()

	child := testProfile()
	child.Name = "child"
	require.NoError(t, f.client.Create(ctx, child))
	require.NoError(t, os.WriteFile(f.r.policyPath(child), []byte(
		"(block child\n(blockinherit "+testReconcileProfile+")\n)\n"), 0o600))

	f.prepareDeletion(t)

	res, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)

	err = f.client.Get(ctx, f.request.NamespacedName, &selinuxprofileapi.SelinuxProfile{})
	require.True(t, kerrors.IsNotFound(err), "profile should be deleted, got %v", err)
}

func TestReconcileDeletionReloadJobFailure(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusNotFound, ""))
	f.prepareDeletion(t)

	// Without the own pod the reload job cannot find the selinuxd image.
	f.r.podName = "missing-pod"

	_, err := f.r.Reconcile(context.Background(), f.request)
	require.NoError(t, err, "a failed reload must not block the deletion")

	err = f.client.Get(
		context.Background(), f.request.NamespacedName, &selinuxprofileapi.SelinuxProfile{},
	)
	require.True(t, kerrors.IsNotFound(err), "profile should be deleted, got %v", err)

	evts := f.events()
	require.Len(t, evts, 1)
	require.True(t, strings.HasPrefix(evts[0], "Warning "+reasonCannotReloadPolicy+" "))
}

// A reload job which cannot be created gets retried, but reported once per
// generation of the profile.
func TestReconcileReportsFailedReloadJobCreationOnce(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`))

	// Without the own pod the reload job cannot find the selinuxd image.
	f.r.podName = "missing-pod"

	// The first reconcile only writes the policy, the creation of the reload
	// job fails on the later ones.
	failed := 0

	for range 5 {
		if _, err := f.r.Reconcile(context.Background(), f.request); err != nil {
			require.ErrorIs(t, err, errCreateReloadJob)

			failed++
		}
	}

	require.Greater(t, failed, 1)

	var reported int

	for _, evt := range f.events() {
		if strings.HasPrefix(evt, "Warning "+reasonCannotReloadPolicy+" ") {
			reported++
		}
	}

	require.Equal(t, 1, reported)
	require.InDelta(t, 1, f.errorCount(t, reasonCannotReloadPolicy), 0)
}

// runningReloadJob returns an unfinished reload job of the test policy.
func runningReloadJob(action string) *batchv1.Job {
	return createTestJob(
		testReconcileNamespace, "running-"+action,
		testReconcileNode, testReconcileProfile, action, 0, 0,
	)
}

// A reload which has to wait for a running job is retried, because nothing
// else triggers a reconcile of the installed profile.
func TestReconcileRetriesReloadAfterRunningJob(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`))
	ctx := context.Background()

	running := runningReloadJob("install")
	require.NoError(t, f.client.Create(ctx, running))

	_, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)

	res, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{RequeueAfter: reloadJobRetryInterval}, res)
	require.Equal(t, secprofnodestatusapi.ProfileStateInProgress, f.nodeStatus(t).Status.Status)
	require.Empty(t, f.nodeStatus(t).Annotations[reloadInstallGenerationAnnotation])
	require.Len(t, f.reloadJobs(t), 1)
	require.Empty(t, f.events())

	// Once the running job finished, the reload of this policy happens.
	running.Status.Succeeded = 1
	require.NoError(t, f.client.Status().Update(ctx, running))

	res, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{RequeueAfter: reloadJobRetryInterval}, res)
	require.Len(t, f.reloadJobs(t), 2)

	f.finishReloadJobs(t, batchv1.JobComplete)

	res, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)
	require.Equal(t, "1", f.nodeStatus(t).Annotations[reloadInstallGenerationAnnotation])
	require.Equal(t, secprofnodestatusapi.ProfileStateInstalled, f.nodeStatus(t).Status.Status)
	require.Len(t, f.reloadJobs(t), 2)
	require.Len(t, f.events(), 1)

	// A new generation is reloaded again, although the last job is recent.
	sp := f.profile(t)
	sp.Generation = 2
	require.NoError(t, f.client.Update(ctx, sp))

	res, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{RequeueAfter: reloadJobRetryInterval}, res)
	require.Len(t, f.reloadJobs(t), 3)

	f.finishReloadJobs(t, batchv1.JobComplete)

	res, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)
	require.Equal(t, "2", f.nodeStatus(t).Annotations[reloadInstallGenerationAnnotation])
	require.Len(t, f.reloadJobs(t), 3)
}

// A reload job which exceeded its deadline, for example because its pod
// cannot start, tells so in the status of the profile.
func TestReconcileReloadJobDeadlineExceeded(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`))
	ctx := context.Background()

	for range 2 {
		_, err := f.r.Reconcile(ctx, f.request)
		require.NoError(t, err)
	}

	jobs := f.reloadJobs(t)
	require.Len(t, jobs, 1)

	job := &jobs[0]
	job.Status.Conditions = []batchv1.JobCondition{{
		Type:    batchv1.JobFailed,
		Status:  corev1.ConditionTrue,
		Reason:  batchv1.JobReasonDeadlineExceeded,
		Message: "Job was active longer than specified deadline",
	}}
	require.NoError(t, f.client.Status().Update(ctx, job))

	_, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)

	status := f.nodeStatus(t).Status
	require.Equal(t, secprofnodestatusapi.ProfileStateError, status.Status)
	require.Contains(t, status.Message,
		"DeadlineExceeded: Job was active longer than specified deadline")
}

// A reload job which the API server rejects, like by an admission policy,
// keeps the profile in error until the job can be created and completed. A
// transient failure keeps it in progress.
func TestReconcileReloadJobCreationRejected(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		err       error
		wantState secprofnodestatusapi.ProfileState
	}{
		"forbidden": {
			err: kerrors.NewForbidden(
				batchv1.Resource("jobs"), "job", errors.New("violates PodSecurity"),
			),
			wantState: secprofnodestatusapi.ProfileStateError,
		},
		// A webhook which denies without a code.
		"bad request": {
			err:       kerrors.NewBadRequest("denied by the webhook"),
			wantState: secprofnodestatusapi.ProfileStateError,
		},
		"service unavailable": {
			err:       kerrors.NewServiceUnavailable("try again"),
			wantState: secprofnodestatusapi.ProfileStateInProgress,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newReconcileFixture(t, testProfile(), nil,
				selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`))
			ctx := context.Background()

			_, err := f.r.Reconcile(ctx, f.request)
			require.NoError(t, err)

			base, ok := f.client.(client.WithWatch)
			require.True(t, ok)

			f.r.client = interceptor.NewClient(base, interceptor.Funcs{
				Create: func(
					ctx context.Context, c client.WithWatch, obj client.Object,
					opts ...client.CreateOption,
				) error {
					if _, isJob := obj.(*batchv1.Job); isJob {
						return tc.err
					}

					return c.Create(ctx, obj, opts...)
				},
			})

			_, err = f.r.Reconcile(ctx, f.request)
			require.ErrorContains(t, err, "creating policy reload job")

			status := f.nodeStatus(t).Status
			require.Equal(t, tc.wantState, status.Status)

			if tc.wantState == secprofnodestatusapi.ProfileStateError {
				require.Contains(t, status.Message,
					"Cannot create the reload job of the kernel policy on "+testReconcileNode)
				require.Contains(t, status.Message, tc.err.Error())
			}

			// Once the job can be created and completed, the profile is
			// installed.
			f.r.client = base

			_, err = f.r.Reconcile(ctx, f.request)
			require.NoError(t, err)
			require.Equal(t, secprofnodestatusapi.ProfileStateInProgress,
				f.nodeStatus(t).Status.Status)

			f.finishReloadJobs(t, batchv1.JobComplete)

			_, err = f.r.Reconcile(ctx, f.request)
			require.NoError(t, err)
			require.Equal(t, secprofnodestatusapi.ProfileStateInstalled,
				f.nodeStatus(t).Status.Status)
		})
	}
}

// A policy whose reload fails is installed by selinuxd already, so its
// module is no system module once a restarted SPOd pod lost its file.
func TestReconcileFailedReloadIsNoSystemModuleConflict(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`))
	ctx := context.Background()

	for range 2 {
		_, err := f.r.Reconcile(ctx, f.request)
		require.NoError(t, err)
	}

	f.finishReloadJobs(t, batchv1.JobFailed)

	_, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, secprofnodestatusapi.ProfileStateError, f.nodeStatus(t).Status.Status)

	policyFile := filepath.Join(f.r.policyDir, testReconcileProfile+".cil")
	require.NoError(t, os.Remove(policyFile))
	require.NoError(t, os.MkdirAll(filepath.Join(
		f.r.moduleStorePath, "targeted", "active", "modules", "100", testReconcileProfile,
	), 0o755))

	_, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.FileExists(t, policyFile)
	require.NotContains(t, f.nodeStatus(t).Status.Message, "system")
	require.NotContains(t, strings.Join(f.events(), "\n"), reasonPolicyNameConflict)
}

func TestReconcileRetriesFailedReloadJobCreation(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`))
	ctx := context.Background()

	_, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)

	// Without the own pod the reload job cannot find the selinuxd image.
	f.r.podName = "missing-pod"

	_, err = f.r.Reconcile(ctx, f.request)
	require.ErrorContains(t, err, "creating policy reload job")
	require.Equal(t, secprofnodestatusapi.ProfileStateError, f.nodeStatus(t).Status.Status)
	require.Empty(t, f.nodeStatus(t).Annotations[reloadInstallGenerationAnnotation])
	require.Contains(t, strings.Join(f.events(), "\n"), "Warning "+reasonCannotReloadPolicy)
}

func TestReconcileDeletionWaitsForRunningReloadJob(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusNotFound, ""))
	f.prepareDeletion(t)

	require.NoError(t, f.client.Create(context.Background(), runningReloadJob("remove")))

	res, err := f.r.Reconcile(context.Background(), f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{RequeueAfter: reloadJobRetryInterval}, res)
	require.Len(t, f.profile(t).GetFinalizers(), 1,
		"the finalizer must stay until the removal got reloaded")
}

// setSelinuxd replaces the selinuxd the reconciler talks to.
func (f *reconcileFixture) setSelinuxd(t *testing.T, handler http.HandlerFunc) {
	t.Helper()

	f.r.httpc = selinuxdTestClient(t, handler)
}

// A policy which got installed and is disabled afterwards has to be removed
// from the node, but only once the pods using it are gone.
func TestReconcileEnabledToDisabled(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`))
	ctx := context.Background()

	f.installPolicy(t)

	policyFile := filepath.Join(f.r.policyDir, testReconcileProfile+".cil")
	require.FileExists(t, policyFile)

	sp := f.profile(t)
	sp.Spec.State = profilebasev1.SpecStateDisabled
	sp.Generation = 2
	sp.SetFinalizers(append(sp.GetFinalizers(), util.HasActivePodsFinalizerString))
	require.NoError(t, f.client.Update(ctx, sp))

	res, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{RequeueAfter: common.InUseRetry}, res)
	require.FileExists(t, policyFile)

	sp = f.profile(t)
	sp.SetFinalizers([]string{util.GetFinalizerNodeString(testReconcileNode)})
	require.NoError(t, f.client.Update(ctx, sp))

	// The policy file goes first, then selinuxd removes the module.
	res, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, selinuxdPollInterval, res.RequeueAfter)
	require.NoFileExists(t, policyFile)
	require.Equal(t, secprofnodestatusapi.ProfileStateInstalled, f.nodeStatus(t).Status.Status)

	f.setSelinuxd(t, selinuxd(t, true, http.StatusNotFound, ""))

	res, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)
	require.Equal(t, secprofnodestatusapi.ProfileStateDisabled, f.nodeStatus(t).Status.Status)
	require.Equal(t, "2", f.nodeStatus(t).Annotations[reloadRemoveGenerationAnnotation])

	var removeJobs int

	for _, job := range f.reloadJobs(t) {
		if job.Labels["action"] == "remove" {
			removeJobs++
		}
	}

	require.Equal(t, 1, removeJobs)

	// Nothing is left to do for the disabled profile.
	res, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)
	require.Len(t, f.reloadJobs(t), 2)
}

// testRawProfile returns a RawSelinuxProfile with the name of the test
// profile, which gives it the same policy name.
func testRawProfile(created int64) *selinuxprofileapi.RawSelinuxProfile {
	return &selinuxprofileapi.RawSelinuxProfile{
		ObjectMeta: metav1.ObjectMeta{
			Name:              testReconcileProfile,
			Namespace:         testReconcileNamespace,
			CreationTimestamp: metav1.Unix(created, 0),
		},
	}
}

// A SelinuxProfile and a RawSelinuxProfile of the same name share the policy
// file and module. The later one must not replace the policy of the other.
func TestReconcilePolicyNameConflict(t *testing.T) {
	t.Parallel()

	sp := testProfile()
	sp.CreationTimestamp = metav1.Unix(200, 0)

	f := newReconcileFixture(t, sp, nil,
		selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`))
	ctx := context.Background()

	raw := testRawProfile(100)
	require.NoError(t, f.client.Create(ctx, raw))

	policyFile := filepath.Join(f.r.policyDir, testReconcileProfile+".cil")
	require.NoError(t, os.WriteFile(policyFile, []byte("raw policy"), 0o600))

	res, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)
	require.Equal(t, secprofnodestatusapi.ProfileStateError, f.nodeStatus(t).Status.Status)

	evts := f.events()
	require.Len(t, evts, 1)
	require.True(t, strings.HasPrefix(evts[0], "Warning "+reasonPolicyNameConflict+" "), evts[0])
	require.Contains(t, evts[0], "RawSelinuxProfile "+testReconcileProfile)

	content, err := os.ReadFile(policyFile)
	require.NoError(t, err)
	require.Equal(t, "raw policy", string(content), "the policy of the owner must stay")

	// Deleting the later profile keeps the policy of the owner as well.
	f.prepareDeletion(t)

	res, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)
	require.FileExists(t, policyFile)
	require.Empty(t, f.reloadJobs(t))

	err = f.client.Get(ctx, f.request.NamespacedName, &selinuxprofileapi.SelinuxProfile{})
	require.True(t, kerrors.IsNotFound(err), "profile should be deleted, got %v", err)
}

func TestReconcilePolicyNameConflictResolved(t *testing.T) {
	t.Parallel()

	sp := testProfile()
	sp.CreationTimestamp = metav1.Unix(200, 0)

	f := newReconcileFixture(t, sp, nil,
		selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`))
	ctx := context.Background()

	raw := testRawProfile(100)
	require.NoError(t, f.client.Create(ctx, raw))

	_, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, secprofnodestatusapi.ProfileStateError, f.nodeStatus(t).Status.Status)

	// Once the owner is gone, the watch enqueues the profile, which then
	// installs its policy.
	require.NoError(t, f.client.Delete(ctx, raw))

	res, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, selinuxdPollInterval, res.RequeueAfter)
	require.FileExists(t, filepath.Join(f.r.policyDir, testReconcileProfile+".cil"))
}

func TestOwnsPolicyBefore(t *testing.T) {
	t.Parallel()

	older := testProfile()
	older.CreationTimestamp = metav1.Unix(100, 0)

	newer := testRawProfile(200)
	require.True(t, ownsPolicyBefore(older, newer))
	require.False(t, ownsPolicyBefore(newer, older))

	// On a tie the SelinuxProfile wins, whichever is asked.
	sameTime := testRawProfile(100)
	require.True(t, ownsPolicyBefore(older, sameTime))
	require.False(t, ownsPolicyBefore(sameTime, older))
}

func TestSelinuxOptionsChangedPredicate(t *testing.T) {
	t.Parallel()

	old := &spodapi.SecurityProfilesOperatorDaemon{}
	changed := old.DeepCopy()
	changed.Spec.Selinux.Options.AllowedSystemProfiles = []string{"container"}

	unrelated := old.DeepCopy()
	unrelated.Spec.Security.AllowedSyscalls = []string{"read"}

	require.True(t, selinuxOptionsChangedPredicate.Update(
		event.UpdateEvent{ObjectOld: old, ObjectNew: changed}))
	require.False(t, selinuxOptionsChangedPredicate.Update(
		event.UpdateEvent{ObjectOld: old, ObjectNew: unrelated}))
	require.False(t, selinuxOptionsChangedPredicate.Create(event.CreateEvent{Object: old}))
}

func TestSelinuxProfileRequests(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil, selinuxd(t, true, http.StatusOK, ""))

	reqs := f.r.selinuxProfileRequests(
		context.Background(), &spodapi.SecurityProfilesOperatorDaemon{},
	)
	require.Equal(t, []reconcile.Request{f.request}, reqs)
}

// A reload which cannot be recorded is retried, and the retry must not create
// another job: the job carries the generation it reloads.
func TestReconcileRetriesUnrecordedReload(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`))
	ctx := context.Background()

	for range 2 {
		_, err := f.r.Reconcile(ctx, f.request)
		require.NoError(t, err)
	}

	require.Len(t, f.reloadJobs(t), 1)
	f.finishReloadJobs(t, batchv1.JobComplete)

	errUpdate := errors.New("update failed")
	base, ok := f.client.(client.WithWatch)
	require.True(t, ok)

	f.r.client = interceptor.NewClient(base, interceptor.Funcs{
		Update: func(
			ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption,
		) error {
			if _, recorded := obj.GetAnnotations()[reloadInstallGenerationAnnotation]; recorded {
				return errUpdate
			}

			return c.Update(ctx, obj, opts...)
		},
	})

	_, err := f.r.Reconcile(ctx, f.request)
	require.ErrorIs(t, err, errUpdate)
	require.Len(t, f.reloadJobs(t), 1)
	require.Equal(t, "1", f.reloadJobs(t)[0].Labels[reloadJobLabelGeneration])
	require.Empty(t, f.nodeStatus(t).Annotations[reloadInstallGenerationAnnotation])

	f.r.client = f.client

	res, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)
	require.Len(t, f.reloadJobs(t), 1, "the job of the generation must be reused")
	require.Equal(t, "1", f.nodeStatus(t).Annotations[reloadInstallGenerationAnnotation])
}

// The periodic resyncs of the daemon cache reconcile an installed policy
// again. That must neither rewrite the policy file nor reload the policy, but
// a policy file which got removed from the node is written again.
func TestReconcileResyncOfInstalledPolicy(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`))
	ctx := context.Background()

	for range 2 {
		_, err := f.r.Reconcile(ctx, f.request)
		require.NoError(t, err)
	}

	f.finishReloadJobs(t, batchv1.JobComplete)

	res, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)
	f.events()

	policyFile := filepath.Join(f.r.policyDir, testReconcileProfile+".cil")
	written, err := os.Stat(policyFile)
	require.NoError(t, err)

	res, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)
	require.Empty(t, f.events())
	require.Len(t, f.reloadJobs(t), 1)
	require.Equal(t, secprofnodestatusapi.ProfileStateInstalled, f.nodeStatus(t).Status.Status)

	resynced, err := os.Stat(policyFile)
	require.NoError(t, err)
	require.True(t, os.SameFile(written, resynced), "the policy file must not be rewritten")

	require.NoError(t, os.Remove(policyFile))

	res, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, selinuxdPollInterval, res.RequeueAfter)
	require.FileExists(t, policyFile)
	require.Len(t, f.reloadJobs(t), 1)
}

// A profile which cannot be installed is reconciled again by every resync of
// the daemon cache, which must not report the same error again.
func TestReconcileReportsInstallErrorOnce(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), errTestValidation,
		selinuxd(t, true, http.StatusOK, ""))
	ctx := context.Background()

	for range 3 {
		_, err := f.r.Reconcile(ctx, f.request)
		require.NoError(t, err)
	}

	require.Len(t, f.events(), 1)
	require.Equal(t, secprofnodestatusapi.ProfileStateError, f.nodeStatus(t).Status.Status)

	// A new generation of the profile is reported again.
	sp := f.profile(t)
	sp.Generation = 2
	require.NoError(t, f.client.Update(ctx, sp))

	_, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)

	evts := f.events()
	require.Len(t, evts, 1)
	require.Contains(t, evts[0], "Warning "+reasonCannotInstallPolicy)

	// Once the profile is gone, the reported error is forgotten.
	sp = f.profile(t)
	sp.Finalizers = nil
	require.NoError(t, f.client.Update(ctx, sp))
	require.NoError(t, f.client.Delete(ctx, sp))

	_, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)

	_, reported := f.r.reported.Reported(f.request.NamespacedName)
	require.False(t, reported)
}

// removals returns the number of policy removals counted in the metrics.
func (f *reconcileFixture) removals(t *testing.T) float64 {
	t.Helper()

	return utiltest.CounterValue(t, f.r.metrics.Collectors(),
		"security_profiles_operator_selinux_profile_total",
		map[string]string{"operation": "delete"})
}

// A deletion which gets retried after the removal, because the finalizer of
// the node cannot be removed, must not count the removal again.
func TestReconcileDeletionRetryCountsRemovalOnce(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusNotFound, ""))
	f.prepareDeletion(t)

	ctx := context.Background()
	errUpdate := errors.New("update failed")

	base, ok := f.client.(client.WithWatch)
	require.True(t, ok)

	f.r.client = interceptor.NewClient(base, interceptor.Funcs{
		Update: func(
			ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption,
		) error {
			if _, isProfile := obj.(*selinuxprofileapi.SelinuxProfile); isProfile {
				return errUpdate
			}

			return c.Update(ctx, obj, opts...)
		},
		// The node finalizer gets removed with a patch.
		Patch: func(
			ctx context.Context, c client.WithWatch, obj client.Object,
			patch client.Patch, opts ...client.PatchOption,
		) error {
			if _, isProfile := obj.(*selinuxprofileapi.SelinuxProfile); isProfile {
				return errUpdate
			}

			return c.Patch(ctx, obj, patch, opts...)
		},
	})

	_, err := f.r.Reconcile(ctx, f.request)
	require.ErrorIs(t, err, errUpdate)
	require.InDelta(t, 1, f.removals(t), 0)

	f.r.client = f.client

	res, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)

	err = f.client.Get(ctx, f.request.NamespacedName, &selinuxprofileapi.SelinuxProfile{})
	require.True(t, kerrors.IsNotFound(err), "profile should be deleted, got %v", err)
	require.InDelta(t, 1, f.removals(t), 0)
}

// Every removal of an installed policy counts once: a removal is not counted
// again until the policy got installed again, for example when a profile
// gets disabled, enabled and disabled again.
func TestCountRemovalOncePerInstallation(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`))

	sp := f.profile(t)

	require.True(t, f.r.countRemoval(sp))
	require.False(t, f.r.countRemoval(sp))
	require.InDelta(t, 1, f.removals(t), 0)

	// The installation of the policy forgets the counted removal.
	f.installPolicy(t)

	require.True(t, f.r.countRemoval(sp))
	require.False(t, f.r.countRemoval(sp))
	require.InDelta(t, 2, f.removals(t), 0)

	// A profile created again under the same name counts on its own.
	sp.UID = "recreated"
	require.True(t, f.r.countRemoval(sp))
	require.InDelta(t, 3, f.removals(t), 0)
}

// A policy which cannot be generated, like one which uses a type the SPOD
// denies, fails like an invalid profile: the node status shows the error
// instead of an earlier installation, and it is reported once instead of on
// every retry.
func TestReconcilePolicyGenerationFailure(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`))
	errCIL := errors.New("type shadow_t is denied")
	f.r.objectHandlerInit = func(
		ctx context.Context, c client.Client, key types.NamespacedName, _ string,
	) (SelinuxObjectHandler, error) {
		oh := &fakeHandler{sp: &selinuxprofileapi.SelinuxProfile{}, cilErr: errCIL}
		err := oh.Init(ctx, c, key)

		return oh, err
	}

	ctx := context.Background()
	ns, err := nodestatus.NewForProfileOnNode(f.profile(t), f.client, testReconcileNode)
	require.NoError(t, err)
	_, err = ns.Create(ctx)
	require.NoError(t, err)
	require.NoError(t, ns.SetNodeStatus(ctx, secprofnodestatusapi.ProfileStateInstalled))

	for range 2 {
		res, err := f.r.Reconcile(ctx, f.request)
		require.NoError(t, err)
		require.Equal(t, reconcile.Result{}, res)
	}

	status := f.nodeStatus(t)
	require.Equal(t, secprofnodestatusapi.ProfileStateError, status.Status.Status)
	require.Contains(t, status.Status.Message, "type shadow_t is denied")

	evts := f.events()
	require.Len(t, evts, 1)
	require.True(t, strings.HasPrefix(evts[0], "Warning "+reasonCannotInstallPolicy+" "), evts[0])

	_, err = os.Stat(filepath.Join(f.r.policyDir, testReconcileProfile+".cil"))
	require.True(t, os.IsNotExist(err), "no policy file must be written")
}

// A deletion which removed the policy file waits for selinuxd to remove the
// module and reload the policy, even if selinuxd restarts after it removed
// the module: the file and the module are gone then, but the module is still
// loaded into the kernel.
func TestReconcileDeletionWaitsForReloadAfterSelinuxdRestart(t *testing.T) {
	t.Parallel()

	var ready atomic.Bool

	ready.Store(true)

	f := newReconcileFixture(t, testProfile(), nil, func(w http.ResponseWriter, r *http.Request) {
		selinuxd(t, ready.Load(), http.StatusOK, `{"status": "Installed", "msg": ""}`)(w, r)
	})
	ctx := context.Background()

	// The policy file gets written.
	res, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, selinuxdPollInterval, res.RequeueAfter)

	policyFile := filepath.Join(f.r.policyDir, testReconcileProfile+".cil")
	require.FileExists(t, policyFile)

	// The deletion removes the policy file and waits for selinuxd.
	require.NoError(t, f.client.Delete(ctx, f.profile(t)))

	res, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, selinuxdPollInterval, res.RequeueAfter)
	require.NoFileExists(t, policyFile)

	// selinuxd removed the module and restarts.
	ready.Store(false)

	res, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, selinuxdPollInterval, res.RequeueAfter)
	require.Len(t, f.profile(t).GetFinalizers(), 1,
		"the finalizer must stay until the removal got reloaded")
	require.Zero(t, f.removals(t))
}

// A disabled profile whose policy this node never installed has nothing to
// remove, so pods using it on other nodes do not keep it from being disabled
// here.
func TestReconcileDisabledNotInstalledInUse(t *testing.T) {
	t.Parallel()

	sp := testProfile()
	sp.Spec.State = profilebasev1.SpecStateDisabled
	sp.Finalizers = []string{util.HasActivePodsFinalizerString}

	f := newReconcileFixture(t, sp, nil, selinuxd(t, true, http.StatusOK, ""))
	ctx := context.Background()

	ns, err := nodestatus.NewForProfileOnNode(f.profile(t), f.client, testReconcileNode)
	require.NoError(t, err)
	_, err = ns.Create(ctx)
	require.NoError(t, err)
	require.NoError(t, ns.SetNodeStatus(ctx, secprofnodestatusapi.ProfileStateError))

	res, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)
	require.Equal(t, secprofnodestatusapi.ProfileStateDisabled, f.nodeStatus(t).Status.Status)
	require.Empty(t, f.reloadJobs(t))
}

// annotation returns an annotation of the node status.
func (f *reconcileFixture) annotation(t *testing.T, key string) string {
	t.Helper()

	return f.nodeStatus(t).GetAnnotations()[key]
}

// The node status records that the policy file gets written before it is
// written, so that a failed write cannot leave a policy behind unrecorded.
func TestReconcileRecordsPolicyFileBeforeWritingIt(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil, selinuxd(t, true, http.StatusOK, ""))
	f.r.policyDir = filepath.Join(t.TempDir(), "missing")

	_, err := f.r.Reconcile(context.Background(), f.request)
	require.ErrorContains(t, err, "creating policy file")
	require.Equal(t, "true", f.annotation(t, policyWrittenAnnotation))

	f = newReconcileFixture(t, testProfile(), nil, selinuxd(t, true, http.StatusOK, ""))

	_, err = f.r.Reconcile(context.Background(), f.request)
	require.NoError(t, err)
	require.FileExists(t, filepath.Join(f.r.policyDir, testReconcileProfile+".cil"))
	require.Equal(t, "true", f.annotation(t, policyWrittenAnnotation))
}

// A policy which got installed before its profile failed is removed once the
// profile gets disabled, even if its file got lost with the emptyDir of a
// restarted SPOd pod. The records of the written and installed policy are
// cleared afterwards.
func TestReconcileDisabledRemovesWrittenPolicyWithoutFile(t *testing.T) {
	t.Parallel()

	sp := testProfile()
	sp.Spec.State = profilebasev1.SpecStateDisabled

	f := newReconcileFixture(t, sp, nil, selinuxd(t, true, http.StatusNotFound, ""))
	ctx := context.Background()

	ns, err := nodestatus.NewForProfileOnNode(f.profile(t), f.client, testReconcileNode)
	require.NoError(t, err)
	_, err = ns.Create(ctx)
	require.NoError(t, err)
	require.NoError(t, ns.SetNodeStatus(ctx, secprofnodestatusapi.ProfileStateError))
	require.NoError(t, ns.SetAnnotations(ctx, map[string]string{
		policyWrittenAnnotation:           "true",
		reloadInstallGenerationAnnotation: "1",
		reloadInstallPolicyHashAnnotation: "hash",
	}))

	res, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)
	require.Len(t, f.reloadJobs(t), 1, "the removal has to be reloaded")
	require.Equal(t, secprofnodestatusapi.ProfileStateDisabled, f.nodeStatus(t).Status.Status)
	require.Empty(t, f.annotation(t, policyWrittenAnnotation))
	require.Empty(t, f.annotation(t, reloadInstallGenerationAnnotation))
	require.Empty(t, f.annotation(t, reloadInstallPolicyHashAnnotation))
	require.InDelta(t, 1, f.removals(t), 0)
}

// A foreground deletion removes the node status before the profile. On a
// node whose selinuxd never gets ready, only the policy file and the module
// store tell whether the policy is gone then.
func TestReconcileDeletionWithoutNodeStatusSelinuxdNotReady(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		moduleInstalled bool
		wantGone        bool
	}{
		"policy gone":      {wantGone: true},
		"module installed": {moduleInstalled: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newReconcileFixture(t, testProfile(), nil, selinuxd(t, false, http.StatusOK, ""))
			f.prepareDeletionWith(t, map[string]string{policyWrittenAnnotation: "true"})
			require.NoError(t, f.client.Delete(context.Background(), f.nodeStatus(t)))

			if tc.moduleInstalled {
				require.NoError(t, os.MkdirAll(filepath.Join(
					f.r.moduleStorePath,
					"targeted",
					"active",
					"modules",
					"400",
					testReconcileProfile,
				), 0o755))
			}

			res, err := f.r.Reconcile(context.Background(), f.request)
			require.NoError(t, err)

			err = f.client.Get(
				context.Background(), f.request.NamespacedName, &selinuxprofileapi.SelinuxProfile{},
			)

			if tc.wantGone {
				require.Equal(t, reconcile.Result{}, res)
				require.True(t, kerrors.IsNotFound(err), "profile should be deleted, got %v", err)

				return
			}

			require.Equal(t, selinuxdPollInterval, res.RequeueAfter)
			require.NoError(t, err)
		})
	}
}

// errorCount returns the number of errors counted in the metrics for reason.
func (f *reconcileFixture) errorCount(t *testing.T, reason string) float64 {
	t.Helper()

	return utiltest.CounterValue(t, f.r.metrics.Collectors(),
		"security_profiles_operator_selinux_profile_error_total",
		map[string]string{"reason": reason})
}

// unreachableSelinuxdClient returns a client of a selinuxd which does not
// listen on its socket yet.
func unreachableSelinuxdClient(t *testing.T) *http.Client {
	t.Helper()

	// The path of a socket is limited to about 100 bytes, which the temporary
	// directory of the test, named after it, exceeds on macOS: a dial of a
	// longer path fails with EINVAL instead of ENOENT. A short path which does
	// not exist fails with ENOENT everywhere.
	const socket = "/nonexistent-selinuxd/selinuxd.sock"

	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}}
}

// A selinuxd which cannot be dialed yet is starting up, like one which is not
// ready, so that is no error worth an event per poll and profile.
func TestReconcileSelinuxdNotListening(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil, selinuxd(t, true, http.StatusOK, ""))
	f.r.httpc = unreachableSelinuxdClient(t)

	res, err := f.r.Reconcile(context.Background(), f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{RequeueAfter: selinuxdPollInterval}, res)
	require.Equal(t, secprofnodestatusapi.ProfileStatePending, f.nodeStatus(t).Status.Status)
	require.Empty(t, f.events())
	require.Zero(t, f.errorCount(t, reasonCannotContactSelinuxd))

	f = newReconcileFixture(t, testProfile(), nil, selinuxd(t, true, http.StatusOK, ""))
	f.r.httpc = unreachableSelinuxdClient(t)
	f.prepareDeletion(t)

	res, err = f.r.Reconcile(context.Background(), f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{RequeueAfter: selinuxdPollInterval}, res)
	require.Len(t, f.profile(t).GetFinalizers(), 1)
	require.Empty(t, f.events())
	require.Zero(t, f.errorCount(t, reasonCannotRemovePolicy))
}

// A selinuxd which does not come up within the startup grace period gets
// reported, like any other failure to contact it.
func TestReconcileSelinuxdNotListeningAfterGrace(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil, selinuxd(t, true, http.StatusOK, ""))
	f.r.httpc = unreachableSelinuxdClient(t)
	f.r.selinuxdDownSince = time.Now().Add(-selinuxdStartupGrace)

	_, err := f.r.Reconcile(context.Background(), f.request)
	require.Error(t, err)
	require.InDelta(t, 1, f.errorCount(t, reasonCannotContactSelinuxd), 0)
	require.Len(t, f.events(), 1)

	// The same outage gets reported once per profile.
	_, err = f.r.Reconcile(context.Background(), f.request)
	require.Error(t, err)
	require.InDelta(t, 1, f.errorCount(t, reasonCannotContactSelinuxd), 0)
	require.Empty(t, f.events())

	// The next outage gets reported again.
	f.r.selinuxdFailing = false

	_, err = f.r.Reconcile(context.Background(), f.request)
	require.Error(t, err)
	require.InDelta(t, 2, f.errorCount(t, reasonCannotContactSelinuxd), 0)
	require.Len(t, f.events(), 1)
}

// A failed lookup of the removed policy is counted once, as a failed removal.
func TestReconcileDeletionSelinuxdErrorCountedOnce(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusInternalServerError, ""))
	f.prepareDeletion(t)

	_, err := f.r.Reconcile(context.Background(), f.request)
	require.ErrorContains(t, err, "looking up policy status")
	require.InDelta(t, 1, f.errorCount(t, reasonCannotRemovePolicy), 0)
	require.Zero(t, f.errorCount(t, reasonCannotGetPolicyStatus))
}

// A profile which failed after its policy got installed keeps its module when
// the emptyDir of a restarted SPOd pod loses the policy file. That module is
// not a system module, so the policy gets written again. A policy file which
// only got written may have failed to install, which tells nothing about the
// module.
func TestReconcileInstalledPolicyIsNoSystemModuleConflict(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`))
	ctx := context.Background()

	require.NoError(t, os.MkdirAll(filepath.Join(
		f.r.moduleStorePath, "targeted", "active", "modules", "400", testReconcileProfile,
	), 0o755))

	ns, err := nodestatus.NewForProfileOnNode(f.profile(t), f.client, testReconcileNode)
	require.NoError(t, err)
	_, err = ns.Create(ctx)
	require.NoError(t, err)
	require.NoError(t, ns.SetNodeStatus(ctx, secprofnodestatusapi.ProfileStateError))
	require.NoError(t, ns.SetAnnotation(ctx, policyWrittenAnnotation, "true"))

	_, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.NoFileExists(t, filepath.Join(f.r.policyDir, testReconcileProfile+".cil"))

	evts := f.events()
	require.Len(t, evts, 1)
	require.True(t, strings.HasPrefix(evts[0], "Warning "+reasonSystemModuleConflict+" "))

	require.NoError(t, ns.SetAnnotation(ctx, reloadInstallGenerationAnnotation, "1"))

	res, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{RequeueAfter: selinuxdPollInterval}, res)
	require.Equal(t, secprofnodestatusapi.ProfileStateInProgress, f.nodeStatus(t).Status.Status)
	require.FileExists(t, filepath.Join(f.r.policyDir, testReconcileProfile+".cil"))
	require.Empty(t, f.events())
}

// A node status of a release before the written policy annotation only
// carries the reload of the installation, which tells as well that the module
// is no system module after an update restarted the SPOd pod.
func TestReconcileUpgradedInstalledPolicyIsNoSystemModuleConflict(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`))
	ctx := context.Background()

	require.NoError(t, os.MkdirAll(filepath.Join(
		f.r.moduleStorePath, "targeted", "active", "modules", "400", testReconcileProfile,
	), 0o755))

	ns, err := nodestatus.NewForProfileOnNode(f.profile(t), f.client, testReconcileNode)
	require.NoError(t, err)
	_, err = ns.Create(ctx)
	require.NoError(t, err)
	require.NoError(t, ns.SetNodeStatus(ctx, secprofnodestatusapi.ProfileStatePending))
	require.NoError(t, ns.SetAnnotation(ctx, reloadInstallGenerationAnnotation, "1"))

	res, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{RequeueAfter: selinuxdPollInterval}, res)
	require.FileExists(t, filepath.Join(f.r.policyDir, testReconcileProfile+".cil"))
	require.Empty(t, f.events())
}

// An update of the operator can change the policy of a generation, which
// selinuxd installs again. The changed policy has to be reloaded as well, and
// so has a policy whose reload an earlier release recorded without its hash.
func TestReconcileReloadsChangedPolicyOfGeneration(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`))
	ctx := context.Background()

	for range 2 {
		_, err := f.r.Reconcile(ctx, f.request)
		require.NoError(t, err)
	}

	f.finishReloadJobs(t, batchv1.JobComplete)

	res, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)

	hash := policyHash("(blockinherit container)")

	require.Equal(t, "1", f.annotation(t, reloadInstallGenerationAnnotation))
	require.Equal(t, hash, f.annotation(t, reloadInstallPolicyHashAnnotation))
	require.Len(t, f.reloadJobs(t), 1)
	require.Equal(t, hash, f.reloadJobs(t)[0].Labels[reloadJobLabelPolicyHash])

	ns, err := nodestatus.NewForProfileOnNode(f.profile(t), f.client, testReconcileNode)
	require.NoError(t, err)

	for i, lastHash := range []string{policyHash("(blockinherit old)"), ""} {
		require.NoError(t, ns.SetAnnotation(ctx, reloadInstallPolicyHashAnnotation, lastHash))

		// The earlier jobs reloaded the policy of the last hash.
		for _, job := range f.reloadJobs(t) {
			if lastHash == "" {
				delete(job.Labels, reloadJobLabelPolicyHash)
			} else {
				job.Labels[reloadJobLabelPolicyHash] = lastHash
			}

			require.NoError(t, f.client.Update(ctx, &job))
		}

		res, err = f.r.Reconcile(ctx, f.request)
		require.NoError(t, err)
		require.Equal(t, reconcile.Result{RequeueAfter: reloadJobRetryInterval}, res)
		require.Len(t, f.reloadJobs(t), i+2)

		f.finishReloadJobs(t, batchv1.JobComplete)

		res, err = f.r.Reconcile(ctx, f.request)
		require.NoError(t, err)
		require.Equal(t, reconcile.Result{}, res)
		require.Equal(t, hash, f.annotation(t, reloadInstallPolicyHashAnnotation))
		require.Len(t, f.reloadJobs(t), i+2)
	}
}

// An installed profile does not turn pending while a profile it inherits from
// gets updated, as long as its own policy stays the same.
func TestReconcileInstalledProfileDoesNotWaitForInheritedProfile(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	ancestor := testProfile()
	ancestor.Name = "ancestor"

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`))
	require.NoError(t, f.client.Create(ctx, ancestor))

	f.r.objectHandlerInit = func(
		ctx context.Context, c client.Client, key types.NamespacedName, _ string,
	) (SelinuxObjectHandler, error) {
		oh := &inheritingFakeHandler{
			fakeHandler: fakeHandler{sp: &selinuxprofileapi.SelinuxProfile{}},
			ancestors:   []selinuxprofileapi.SelinuxProfileObject{ancestor},
		}

		err := oh.Init(ctx, c, key)

		return oh, err
	}

	ns, err := nodestatus.NewForProfileOnNode(ancestor, f.client, testReconcileNode)
	require.NoError(t, err)
	_, err = ns.Create(ctx)
	require.NoError(t, err)
	require.NoError(t, ns.SetNodeStatus(ctx, secprofnodestatusapi.ProfileStateInstalled))

	for range 2 {
		_, err = f.r.Reconcile(ctx, f.request)
		require.NoError(t, err)
	}

	f.finishReloadJobs(t, batchv1.JobComplete)

	_, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)

	status := func() secprofnodestatusapi.ProfileState {
		s := &secprofnodestatusapi.SecurityProfileNodeStatus{}
		require.NoError(t, f.client.Get(ctx, types.NamespacedName{
			Namespace: testReconcileNamespace,
			Name:      "selinuxprofile-" + testReconcileProfile + "-" + testReconcileNode,
		}, s))

		return s.Status.Status
	}

	require.Equal(t, secprofnodestatusapi.ProfileStateInstalled, status())

	// The inherited profile gets updated.
	require.NoError(t, ns.SetNodeStatus(ctx, secprofnodestatusapi.ProfileStateInProgress))

	res, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)
	require.Equal(t, secprofnodestatusapi.ProfileStateInstalled, status())

	// A policy which has to be written again still waits.
	require.NoError(t, os.Remove(filepath.Join(f.r.policyDir, testReconcileProfile+".cil")))

	res, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{RequeueAfter: common.Wait}, res)
	require.Equal(t, secprofnodestatusapi.ProfileStatePending, status())
}

// newPermissiveFixture returns a fixture which validates the profiles with
// the handler of SelinuxProfiles against a SPOD which sets whether permissive
// profiles are allowed.
func newPermissiveFixture(
	t *testing.T, profile *selinuxprofileapi.SelinuxProfile, allowPermissive bool,
	objs ...client.Object,
) (*reconcileFixture, *spodapi.SecurityProfilesOperatorDaemon) {
	t.Helper()

	f := newReconcileFixture(t, profile, nil,
		selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`))
	f.r.objectHandlerInit = newSelinuxProfileHandler

	spod := &spodapi.SecurityProfilesOperatorDaemon{
		ObjectMeta: metav1.ObjectMeta{Name: config.SPOdName, Namespace: testReconcileNamespace},
	}
	spod.Spec.Selinux.Options.AllowPermissiveProfiles = &allowPermissive
	require.NoError(t, f.client.Create(t.Context(), spod))

	for _, obj := range objs {
		require.NoError(t, f.client.Create(t.Context(), obj))
	}

	return f, spod
}

// A permissive profile bypasses the SELinux denylist, so a SPOD can reject
// permissive profiles. A rejected profile is not retried until the SPOD or
// the profile change, and an unset option allows them.
func TestReconcilePermissiveProfileNeedsSPODOption(t *testing.T) {
	t.Parallel()

	profile := testProfile()
	profile.Spec.Mode = selinuxprofileapi.SelinuxModePermissive

	f, spod := newPermissiveFixture(t, profile, false)

	res, err := f.r.Reconcile(t.Context(), f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)
	require.Equal(t, secprofnodestatusapi.ProfileStateError, f.nodeStatus(t).Status.Status)
	require.Contains(t, f.nodeStatus(t).Status.Message, "allowPermissiveProfiles")

	evts := f.events()
	require.Len(t, evts, 1)
	require.Contains(t, evts[0], "Warning "+reasonCannotInstallPolicy)
	require.Contains(t, evts[0], "allowPermissiveProfiles")

	policyFile := filepath.Join(f.r.policyDir, testReconcileProfile+".cil")
	_, err = os.Stat(policyFile)
	require.True(t, os.IsNotExist(err), "the policy must not be written")

	spod.Spec.Selinux.Options.AllowPermissiveProfiles = nil
	require.NoError(t, f.client.Update(t.Context(), spod))

	res, err = f.r.Reconcile(t.Context(), f.request)
	require.NoError(t, err)
	require.Equal(t, selinuxdPollInterval, res.RequeueAfter)
	require.Equal(t, secprofnodestatusapi.ProfileStateInProgress, f.nodeStatus(t).Status.Status)

	content, err := os.ReadFile(policyFile)
	require.NoError(t, err)
	require.Contains(t, string(content), "(typepermissive process)")
}

// An enforcing profile which inherits a permissive one would be permissive as
// well, because blockinherit copies the typepermissive statement, so it is
// rejected together with permissive profiles.
func TestReconcileInheritedPermissiveProfileNeedsSPODOption(t *testing.T) {
	t.Parallel()

	parent := testProfile()
	parent.Name = "parent"
	parent.Spec.Mode = selinuxprofileapi.SelinuxModePermissive

	profile := testProfile()
	profile.Spec.Inherit = []selinuxprofileapi.PolicyRef{{
		Kind: selinuxprofileapi.SelinuxProfilePolicyKind,
		Name: parent.Name,
	}}

	f, _ := newPermissiveFixture(t, profile, false, parent)

	res, err := f.r.Reconcile(t.Context(), f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)
	require.Equal(t, secprofnodestatusapi.ProfileStateError, f.nodeStatus(t).Status.Status)
	require.Contains(t, f.nodeStatus(t).Status.Message, errInheritPermissive.Error())
	require.Contains(t, f.nodeStatus(t).Status.Message, parent.Name)
}

// A policy file which cannot be written leaves the generation uninstalled, so
// the node status tells the error instead of the state of the generation
// installed before.
func TestReconcilePolicyFileWriteFailureSetsError(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil,
		selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`))
	f.installPolicy(t)
	f.events() // drains the events of the installation

	// A directory in place of the policy file fails the write.
	policyPath := f.r.policyPath(f.profile(t))
	require.NoError(t, os.Remove(policyPath))
	require.NoError(t, os.MkdirAll(filepath.Join(policyPath, "blocked"), 0o755))

	_, err := f.r.Reconcile(context.Background(), f.request)
	require.Error(t, err)

	status := f.nodeStatus(t).Status
	require.Equal(t, secprofnodestatusapi.ProfileStateError, status.Status)
	require.Contains(t, status.Message, "Cannot write the policy file")
	require.Len(t, f.events(), 1)
}

// The emptyDir of a replaced SPOd pod loses the policy file, and the new
// selinuxd never saw it, so it does not remove the module. The deletion has
// to remove the module with a reload job, and waits for it, so that the module
// does not stay in the store for good. Without a module there is nothing to
// remove beyond the usual reload.
func TestReconcileDeletionRemovesLeftoverModule(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		module      bool
		annotations map[string]string
		wantAction  string
	}{
		"module left behind": {
			module:      true,
			annotations: map[string]string{policyWrittenAnnotation: "true"},
			wantAction:  removeModuleReload.action,
		},
		"module removed by selinuxd": {
			annotations: map[string]string{policyWrittenAnnotation: "true"},
			wantAction:  removeReload.action,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newReconcileFixture(t, testProfile(), nil,
				selinuxd(t, true, http.StatusNotFound, ""))
			ctx := context.Background()

			if tc.module {
				require.NoError(t, os.MkdirAll(filepath.Join(
					f.r.moduleStorePath,
					"targeted",
					"active",
					"modules",
					"350",
					testReconcileProfile,
				), 0o755))
			}

			f.prepareDeletionWith(t, tc.annotations)

			res, err := f.r.Reconcile(ctx, f.request)
			require.NoError(t, err)

			jobs := f.reloadJobs(t)
			require.Len(t, jobs, 1)
			require.Equal(t, tc.wantAction, jobs[0].Labels["action"])

			if !tc.module {
				require.Equal(t, reconcile.Result{}, res)

				return
			}

			// The deletion waits for the job, whose script gets the name of
			// the policy from the environment.
			require.Equal(t, reconcile.Result{RequeueAfter: reloadJobRetryInterval}, res)
			require.Equal(t, removeModuleScript, jobs[0].Spec.Template.Spec.Containers[0].Args[0])
			require.Equal(t, []corev1.EnvVar{{
				Name: reloadJobPolicyNameEnv, Value: testReconcileProfile,
			}}, jobs[0].Spec.Template.Spec.Containers[0].Env)
			require.NoError(t, f.client.Get(ctx, f.request.NamespacedName,
				&selinuxprofileapi.SelinuxProfile{}))

			f.finishReloadJobs(t, batchv1.JobComplete)

			res, err = f.r.Reconcile(ctx, f.request)
			require.NoError(t, err)
			require.Equal(t, reconcile.Result{}, res)

			err = f.client.Get(ctx, f.request.NamespacedName, &selinuxprofileapi.SelinuxProfile{})
			require.True(t, kerrors.IsNotFound(err), "profile should be deleted, got %v", err)
		})
	}
}

// A module whose node status recorded a conflict with a system module is the
// system one, which the deletion must not remove.
func TestReconcileDeletionKeepsSystemModule(t *testing.T) {
	t.Parallel()

	f := newReconcileFixture(t, testProfile(), nil, selinuxd(t, true, http.StatusNotFound, ""))
	require.NoError(t, os.MkdirAll(filepath.Join(
		f.r.moduleStorePath, "targeted", "active", "modules", "350", testReconcileProfile,
	), 0o755))
	f.prepareDeletionWith(t, map[string]string{
		policyWrittenAnnotation:        "true",
		systemModuleConflictAnnotation: "true",
	})

	_, err := f.r.Reconcile(context.Background(), f.request)
	require.NoError(t, err)

	for _, job := range f.reloadJobs(t) {
		require.NotEqual(t, removeModuleReload.action, job.Labels["action"])
	}
}

// leftoverModuleFixture prepares the deletion of a profile whose policy file
// got lost while selinuxd left its module in the store. It returns the
// directory of the module.
func leftoverModuleFixture(t *testing.T) (f *reconcileFixture, module string) {
	t.Helper()

	f = newReconcileFixture(t, testProfile(), nil, selinuxd(t, true, http.StatusNotFound, ""))
	module = filepath.Join(
		f.r.moduleStorePath, "targeted", "active", "modules", "350", testReconcileProfile,
	)
	require.NoError(t, os.MkdirAll(module, 0o755))
	f.prepareDeletionWith(t, map[string]string{policyWrittenAnnotation: "true"})

	return f, module
}

// The module is gone from the store as soon as the job removed it, while the
// job still reloads the policy. The deletion keeps waiting for that job
// instead of starting another reload job next to it.
func TestReconcileDeletionWaitsForModuleRemovalJob(t *testing.T) {
	t.Parallel()

	f, module := leftoverModuleFixture(t)
	ctx := context.Background()

	res, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{RequeueAfter: reloadJobRetryInterval}, res)

	// semodule -r is done, semodule -R still runs.
	require.NoError(t, os.RemoveAll(module))

	res, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{RequeueAfter: reloadJobRetryInterval}, res)

	jobs := f.reloadJobs(t)
	require.Len(t, jobs, 1)
	require.Equal(t, removeModuleReload.action, jobs[0].Labels["action"])

	f.finishReloadJobs(t, batchv1.JobComplete)

	res, err = f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)
	require.Len(t, f.reloadJobs(t), 1)

	err = f.client.Get(ctx, f.request.NamespacedName, &selinuxprofileapi.SelinuxProfile{})
	require.True(t, kerrors.IsNotFound(err), "profile should be deleted, got %v", err)
}

// A failing removal of the module backs off like a failed reload of an
// installation, and after maxRemoveModuleFailures failures the module stays,
// which gets reported once, so that the deletion cannot hang forever.
func TestReconcileDeletionGivesUpOnModuleRemoval(t *testing.T) {
	t.Parallel()

	f, _ := leftoverModuleFixture(t)
	ctx := context.Background()

	for failure := 1; failure <= maxRemoveModuleFailures; failure++ {
		_, err := f.r.Reconcile(ctx, f.request)
		require.NoError(t, err)

		jobs := f.reloadJobs(t)
		require.Len(t, jobs, 1, "failure %d", failure)
		require.Equal(t, removeModuleReload.action, jobs[0].Labels["action"])

		f.finishReloadJobs(t, batchv1.JobFailed)

		res, err := f.r.Reconcile(ctx, f.request)
		require.NoError(t, err)
		require.Equal(t, reconcile.Result{RequeueAfter: reloadRetryInterval(failure)}, res)
		require.Empty(t, f.reloadJobs(t), "the failed job gets replaced")

		if failure == maxRemoveModuleFailures {
			break
		}

		// No new job before the backoff passed.
		res, err = f.r.Reconcile(ctx, f.request)
		require.NoError(t, err)
		require.Positive(t, res.RequeueAfter)
		require.Empty(t, f.reloadJobs(t))

		f.expireReloadBackoff(t)
	}

	require.Len(t, f.events(), 1, "the first failed job gets reported")

	// The deletion gives up right away, and the reload after the removal
	// does not wait for the backoff of the failed removals.
	res, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)

	jobs := f.reloadJobs(t)
	require.Len(t, jobs, 1)
	require.Equal(t, removeReload.action, jobs[0].Labels["action"])

	evts := f.events()
	require.Len(t, evts, 1)
	require.Contains(t, evts[0], "Leaving the SELinux module")

	err = f.client.Get(ctx, f.request.NamespacedName, &selinuxprofileapi.SelinuxProfile{})
	require.True(t, kerrors.IsNotFound(err), "profile should be deleted, got %v", err)
}

// A module of the name at another priority than the one of selinuxd, like a
// module of the distribution installed after the profile, or one which the
// init container of the SPOd pods installed, is not the one of the profile
// and stays.
func TestReconcileDeletionKeepsModuleOfOtherPriority(t *testing.T) {
	t.Parallel()

	for _, priority := range []string{"100", "400"} {
		t.Run(priority, func(t *testing.T) {
			t.Parallel()

			f := newReconcileFixture(t, testProfile(), nil,
				selinuxd(t, true, http.StatusNotFound, ""))
			require.NoError(t, os.MkdirAll(filepath.Join(
				f.r.moduleStorePath,
				"targeted",
				"active",
				"modules",
				priority,
				testReconcileProfile,
			), 0o755))
			f.prepareDeletionWith(t, map[string]string{policyWrittenAnnotation: "true"})

			res, err := f.r.Reconcile(context.Background(), f.request)
			require.NoError(t, err)
			require.Equal(t, reconcile.Result{}, res)

			jobs := f.reloadJobs(t)
			require.Len(t, jobs, 1)
			require.Equal(t, removeReload.action, jobs[0].Labels["action"])
		})
	}
}

// unreadableModuleStore makes the module store of the fixture unreadable,
// like the store of a node is for the daemon, which does not run as root.
func unreadableModuleStore(t *testing.T, f *reconcileFixture) {
	t.Helper()

	if os.Geteuid() == 0 {
		t.Skip("root reads the module store anyway")
	}

	require.NoError(t, os.MkdirAll(f.r.moduleStorePath, 0o755))
	require.NoError(t, os.Chmod(f.r.moduleStorePath, 0o000))
	t.Cleanup(func() {
		require.NoError(t, os.Chmod(f.r.moduleStorePath, 0o755))
	})
}

// Without a readable module store, a policy file which this daemon did not
// remove may have left its module behind, so the deletion runs the job which
// removes it if it is there. A policy file which the daemon removed itself got
// its module removed by selinuxd.
func TestReconcileDeletionUnreadableStore(t *testing.T) {
	t.Parallel()

	for name, removedByDaemon := range map[string]bool{
		"policy file lost":              false,
		"policy file removed by daemon": true,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newReconcileFixture(t, testProfile(), nil,
				selinuxd(t, true, http.StatusNotFound, ""))
			ctx := context.Background()

			unreadableModuleStore(t, f)

			if removedByDaemon {
				require.NoError(t, os.WriteFile(
					f.r.policyPath(f.profile(t)), []byte("(block my-policy)"), 0o600,
				))
			}

			f.prepareDeletionWith(t, map[string]string{policyWrittenAnnotation: "true"})

			res, err := f.r.Reconcile(ctx, f.request)
			require.NoError(t, err)

			if removedByDaemon {
				require.Equal(t, reconcile.Result{RequeueAfter: selinuxdPollInterval}, res)

				res, err = f.r.Reconcile(ctx, f.request)
				require.NoError(t, err)
				require.Equal(t, reconcile.Result{}, res)
			}

			jobs := f.reloadJobs(t)
			require.Len(t, jobs, 1)

			want := removeModuleReload.action
			if removedByDaemon {
				want = removeReload.action
			}

			require.Equal(t, want, jobs[0].Labels["action"])
		})
	}
}

// Without a readable module store, the node status of a profile without
// policy file tells whether its module may inherit the policy: a profile
// which never wrote its policy on the node, like a disabled or pending one,
// does not keep it, one which wrote it does.
func TestReconcileDeletionUnreadableStoreInheritor(t *testing.T) {
	t.Parallel()

	for name, written := range map[string]bool{
		"inheritor never written": false,
		"inheritor written":       true,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newReconcileFixture(t, testProfile(), nil,
				selinuxd(t, true, http.StatusOK, `{"status": "Installed", "msg": ""}`))
			ctx := context.Background()

			unreadableModuleStore(t, f)

			child := testProfile()
			child.Name = "child"
			child.Spec.Inherit = []selinuxprofileapi.PolicyRef{{
				Kind: selinuxprofileapi.SelinuxProfilePolicyKind, Name: testReconcileProfile,
			}}
			require.NoError(t, f.client.Create(ctx, child))

			childStatus, err := nodestatus.NewForProfileOnNode(child, f.client, testReconcileNode)
			require.NoError(t, err)
			_, err = childStatus.Create(ctx)
			require.NoError(t, err)

			if written {
				require.NoError(t, childStatus.SetAnnotation(ctx, policyWrittenAnnotation, "true"))
			}

			policyPath := f.r.policyPath(f.profile(t))
			require.NoError(t, os.WriteFile(policyPath, []byte("(block my-policy)"), 0o600))
			f.prepareDeletion(t)

			res, err := f.r.Reconcile(ctx, f.request)
			require.NoError(t, err)

			if written {
				require.Equal(t, reconcile.Result{RequeueAfter: common.InUseRetry}, res)
				require.FileExists(t, policyPath)

				return
			}

			require.Equal(t, reconcile.Result{RequeueAfter: selinuxdPollInterval}, res)
			require.NoFileExists(t, policyPath)
		})
	}
}

// rejectJobs makes the API server answer the creation of every job with err.
func rejectJobs(t *testing.T, f *reconcileFixture, err error) {
	t.Helper()

	base, ok := f.client.(client.WithWatch)
	require.True(t, ok)

	f.r.client = interceptor.NewClient(base, interceptor.Funcs{
		Create: func(
			ctx context.Context, c client.WithWatch, obj client.Object,
			opts ...client.CreateOption,
		) error {
			if _, isJob := obj.(*batchv1.Job); isJob {
				return err
			}

			return c.Create(ctx, obj, opts...)
		},
	})
}

// A job which removes the module but whose creation the API server rejects,
// like because of a quota, backs off and counts like a failed job, so that
// the deletion gives up after maxRemoveModuleFailures instead of retrying
// forever.
func TestReconcileDeletionModuleRemovalJobRejected(t *testing.T) {
	t.Parallel()

	f, _ := leftoverModuleFixture(t)
	ctx := context.Background()

	rejectJobs(t, f, kerrors.NewForbidden(
		schema.GroupResource{Group: "batch", Resource: "jobs"}, "", errors.New("exceeded quota"),
	))

	for failure := 1; failure <= maxRemoveModuleFailures; failure++ {
		res, err := f.r.Reconcile(ctx, f.request)
		require.NoError(t, err)
		require.Equal(t, reconcile.Result{RequeueAfter: reloadRetryInterval(failure)}, res)
		require.Empty(t, f.reloadJobs(t))

		f.expireReloadBackoff(t)
	}

	require.Len(t, f.events(), 1, "the first failure gets reported")

	// The reload after giving up cannot be created either, which does not
	// block the deletion, see reloadRemovedPolicy.
	res, err := f.r.Reconcile(ctx, f.request)
	require.NoError(t, err)
	require.Equal(t, reconcile.Result{}, res)

	evts := f.events()
	require.Len(t, evts, 2)
	require.Contains(t, evts[0], "Leaving the SELinux module")

	err = f.client.Get(ctx, f.request.NamespacedName, &selinuxprofileapi.SelinuxProfile{})
	require.True(t, kerrors.IsNotFound(err), "profile should be deleted, got %v", err)
}

// A failure to talk to the API server, like a timeout of the creation or a
// failed lookup of the own pod, backs off without counting, so that a while
// of API server trouble does not leave the module behind.
func TestReconcileDeletionModuleRemovalTransientFailures(t *testing.T) {
	t.Parallel()

	for name, prepare := range map[string]func(*testing.T, *reconcileFixture){
		"creation times out": func(t *testing.T, f *reconcileFixture) {
			t.Helper()
			rejectJobs(t, f, kerrors.NewServerTimeout(
				schema.GroupResource{Group: "batch", Resource: "jobs"}, "create", 1,
			))
		},
		"own pod not found": func(t *testing.T, f *reconcileFixture) {
			t.Helper()

			f.r.podName = "missing-pod"
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f, _ := leftoverModuleFixture(t)
			ctx := context.Background()

			prepare(t, f)

			for range 2 * maxRemoveModuleFailures {
				res, err := f.r.Reconcile(ctx, f.request)
				require.NoError(t, err)
				require.Equal(t, reconcile.Result{RequeueAfter: reloadRetryInterval(1)}, res)
			}

			failures, _ := f.r.reloadFailureCount(f.profile(t), removeModuleReload.action)
			require.Zero(t, failures)
			require.Empty(t, f.events())
			require.NoError(t, f.client.Get(ctx, f.request.NamespacedName,
				&selinuxprofileapi.SelinuxProfile{}))
		})
	}
}

// The job only removes the module at the priority of selinuxd, see
// selinuxdModulePriorities, and the shell expands the glob of each priority.
func TestRemoveModuleScript(t *testing.T) {
	t.Parallel()

	require.Contains(t, removeModuleScript,
		`for dir in /var/lib/selinux/*/active/modules/350/"$POLICY_NAME"; do`)
	require.NotContains(t, removeModuleScript, "modules/{")
	require.NotContains(t, removeModuleScript, "/400/")
}
