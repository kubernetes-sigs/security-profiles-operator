//go:build linux && !no_bpf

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

package bpfrecorder

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/aquasecurity/libbpfgo"
	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	"github.com/jellydator/ttlcache/v3"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	api "sigs.k8s.io/security-profiles-operator/api/grpc/bpfrecorder"
	apimetrics "sigs.k8s.io/security-profiles-operator/api/grpc/metrics"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/config"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/daemon/bpfrecorder/bpfrecorderfakes"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/daemon/podindex"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/daemon/podindex/podindextest"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/util"
)

// newClusterRecorder returns a recorder which runs in-cluster with fakes.
func newClusterRecorder(
	recordSeccomp, recordAppArmor bool,
) (*BpfRecorder, *bpfrecorderfakes.FakeImpl) {
	sut := New("", logr.Discard(), recordSeccomp, recordAppArmor)
	mock := &bpfrecorderfakes.FakeImpl{}
	sut.impl = mock
	sut.clientset = &kubernetes.Clientset{}

	return sut, mock
}

func pidKey(pid uint32, key uint64) []byte {
	raw := make([]byte, 16)
	binary.NativeEndian.PutUint32(raw[0:4], pid)
	binary.NativeEndian.PutUint64(raw[8:16], key)

	return raw
}

// TestFindProfileRemembersMissingContainers asserts that a container which is
// not in the cluster, like one of podman on the node, is waited for once and
// not with every process it starts.
func TestFindProfileRemembersMissingContainers(t *testing.T) {
	t.Parallel()

	sut, _ := newClusterRecorder(true, false)
	lw := watchPods(t, sut, podWithContainer(nil))

	const other = "0000000000000000000000000000000000000000000000000000000000000001"

	_, err := sut.findProfileForContainerID(other, sut.recordingGeneration.Load())
	require.ErrorIs(t, err, errContainerNotInCluster)
	require.True(t, sut.containersNotFound.Has(other))

	// Not waited for again, even if a pod has it by now.
	otherPod := podWithContainer(nil)
	otherPod.Name = "other"
	otherPod.Status.ContainerStatuses[0].ContainerID = crioPrefix + other
	lw.Add(otherPod)

	require.Eventually(t, func() bool {
		_, ok := sut.pods.Get(other)

		return ok
	}, time.Minute, time.Millisecond)

	_, err = sut.findProfileForContainerID(other, sut.recordingGeneration.Load())
	require.ErrorIs(t, err, errContainerNotInCluster)

	// A new recording looks again.
	require.NoError(t, sut.StopRecording())

	_, err = sut.findProfileForContainerID(other, sut.recordingGeneration.Load())
	require.ErrorIs(t, err, errNoProfileForContainer)
}

// TestFindProfileBoundsWaitingLookups asserts that only a few lookups wait for
// their containers at once. The containers of the pods include the sandbox
// containers, which never show up in the pod status and wait as long as a pod
// of the node has a pending container, and every handler would be blocked by
// a burst of them otherwise.
// TestFindProfileOfFinishedRecording asserts that a lookup which outlived its
// recording caches nothing about the pod, which belongs to the current one.
func TestFindProfileOfFinishedRecording(t *testing.T) {
	t.Parallel()

	sut, _ := newClusterRecorder(true, false)
	watchPods(t, sut, podWithContainer(map[string]string{
		config.SeccompProfileRecordBpfAnnotationKey + "ctr": profile,
	}))

	staleGeneration := sut.recordingGeneration.Load()
	sut.recordingGeneration.Add(1)
	sut.collectedProfiles.Store(profile, []string{"other-container"})

	_, err := sut.findProfileForContainerID(containerID, staleGeneration)
	require.ErrorIs(t, err, errRecordingEnded)
	require.Zero(t, sut.containerIDToProfileMap.Size())
	require.False(t, sut.containersWithoutProfile.Has(containerID))

	_, collected := sut.collectedProfiles.Load(profile)
	require.True(t, collected, "the current recording decides about collecting again")

	got, err := sut.findProfileForContainerID(containerID, sut.recordingGeneration.Load())
	require.NoError(t, err)
	require.Equal(t, profile, got)
}

// TestFindProfileOfRecordingStoppedWhileCaching asserts that a lookup whose
// recording stops while it caches the profiles of the pod does not put the
// recorded container into the negative cache of the next recording.
func TestFindProfileOfRecordingStoppedWhileCaching(t *testing.T) {
	t.Parallel()

	sut, _ := newClusterRecorder(true, false)
	watchPods(t, sut, podWithContainer(map[string]string{
		config.SeccompProfileRecordBpfAnnotationKey + "ctr": profile,
	}))

	// The recording stops right before the profile gets cached.
	sut.logger = funcr.New(func(_, args string) {
		if strings.Contains(args, "Cache this profile found in cluster") {
			sut.recordingGeneration.Add(1)
		}
	}, funcr.Options{})

	_, err := sut.findProfileForContainerID(containerID, sut.recordingGeneration.Load())
	require.ErrorIs(t, err, errRecordingEnded)
	require.False(t, sut.containersWithoutProfile.Has(containerID))
}

// TestCacheProfilesOfPodWithoutSessionsChecksContainer asserts that without
// the profiles of the sessions, an annotation whose value names another
// container, which the recording webhook never sets, is not cached.
func TestCacheProfilesOfPodWithoutSessionsChecksContainer(t *testing.T) {
	t.Parallel()

	sut, _ := newClusterRecorder(true, true)

	sut.cacheProfilesOfPod(podWithContainer(map[string]string{
		config.SeccompProfileRecordBpfAnnotationKey + "ctr": "profile_other_x_1",
	}), sut.recordingGeneration.Load())

	_, ok := sut.containerIDToProfileMap.Get(containerID)
	require.False(t, ok)
}

func TestFindProfileBoundsWaitingLookups(t *testing.T) {
	t.Parallel()

	// A pod with a container which is being created keeps the lookups
	// waiting.
	creating := podWithContainer(nil)
	creating.Name = "creating"
	creating.Status.ContainerStatuses[0].ContainerID = ""

	sut, _ := newClusterRecorder(true, false)
	watchPods(t, sut, creating, podWithContainer(nil))

	for range maxWaitingLookups {
		sut.waitingLookups <- struct{}{}
	}

	sut.containerLookupTimeout = time.Hour

	const sandbox = "0000000000000000000000000000000000000000000000000000000000000003"

	// Not waited for, and looked up again with the next process.
	_, err := sut.findProfileForContainerID(sandbox, sut.recordingGeneration.Load())
	require.ErrorIs(t, err, errContainerNotInCluster)
	require.False(t, sut.containersNotFound.Has(sandbox))

	// A container which a pod has is still found right away.
	_, err = sut.findProfileForContainerID(containerID, sut.recordingGeneration.Load())
	require.ErrorIs(t, err, errNoProfileForContainer)

	// Waited for once a lookup is done.
	<-sut.waitingLookups

	sut.containerLookupTimeout = 10 * time.Millisecond

	_, err = sut.findProfileForContainerID(sandbox, sut.recordingGeneration.Load())
	require.ErrorIs(t, err, errContainerNotInCluster)
	require.True(t, sut.containersNotFound.Has(sandbox))
	require.Len(t, sut.waitingLookups, maxWaitingLookups-1)
}

// TestFindProfileWaitsForContainers asserts that the lookup waits for the pod
// status to tell the container, which it does only once the container got
// created, or started again after a restart.
func TestFindProfileWaitsForContainers(t *testing.T) {
	t.Parallel()

	annotations := map[string]string{
		config.SeccompProfileRecordBpfAnnotationKey + "ctr": profile,
	}

	creating := podWithContainer(annotations)
	creating.Status.ContainerStatuses[0].ContainerID = ""

	// The status keeps the ID of the previous container until the new one
	// started.
	previousRun := podWithContainer(annotations)
	previousRun.Status.ContainerStatuses[0].ContainerID = crioPrefix +
		"0000000000000000000000000000000000000000000000000000000000000002"
	previousRun.Status.ContainerStatuses[0].State.Terminated = &v1.ContainerStateTerminated{
		ExitCode: 1,
	}

	for name, before := range map[string]*v1.Pod{
		"created":   creating,
		"restarted": previousRun,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			sut, _ := newClusterRecorder(true, false)
			lw := watchPods(t, sut, before)
			sut.containerLookupTimeout = time.Minute

			const lookups = 8

			// The handlers of the processes of the container share the
			// lookup.
			results := make(chan error, lookups)

			for range lookups {
				go func() {
					got, err := sut.findProfileForContainerID(
						containerID,
						sut.recordingGeneration.Load(),
					)
					if err == nil && got != profile {
						err = fmt.Errorf("got profile %q", got)
					}

					results <- err
				}()
			}

			lw.Modify(podWithContainer(annotations))

			for range lookups {
				require.NoError(t, <-results)
			}

			require.False(t, sut.containersNotFound.Has(containerID))
		})
	}
}

// TestFindProfileDoesNotWaitForUnknownContainers asserts that a container
// which no pod of the node is about to start, like one which is not managed
// by Kubernetes, is not waited for.
func TestFindProfileDoesNotWaitForUnknownContainers(t *testing.T) {
	t.Parallel()

	sut, _ := newClusterRecorder(true, false)
	watchPods(t, sut, podWithContainer(map[string]string{
		config.SeccompProfileRecordBpfAnnotationKey + "ctr": profile,
	}))

	sut.containerLookupTimeout = time.Minute

	const unknown = "0000000000000000000000000000000000000000000000000000000000000003"

	start := time.Now()
	_, err := sut.findProfileForContainerID(unknown, sut.recordingGeneration.Load())
	require.ErrorIs(t, err, errContainerNotInCluster)
	require.Less(t, time.Since(start), 30*time.Second)
	require.True(t, sut.containersNotFound.Has(unknown))
}

// TestCacheProfilesOfUnresolvedContainers asserts that a container whose lookup
// gave up gets its profile once the pod status tells its ID.
func TestCacheProfilesOfUnresolvedContainers(t *testing.T) {
	t.Parallel()

	sut, _ := newClusterRecorder(true, false)

	// Without pods, like spoc.
	sut.cacheProfilesOfUnresolvedContainers()

	annotations := map[string]string{
		config.SeccompProfileRecordBpfAnnotationKey + "ctr": profile,
	}

	creating := podWithContainer(annotations)
	creating.Status.ContainerStatuses[0].ContainerID = ""

	lw := watchPods(t, sut, creating)

	const key = 7

	sut.containerKeys.Insert(key, containerID)
	sut.containersNotFound.Set(containerID, struct{}{}, ttlcache.DefaultTTL)

	sut.cacheProfilesOfUnresolvedContainers()

	_, ok := sut.profileOfKey(key)
	require.False(t, ok)

	modifyPod(t, sut, lw, podWithContainer(annotations))

	sut.cacheProfilesOfUnresolvedContainers()

	got, ok := sut.profileOfKey(key)
	require.True(t, ok)
	require.Equal(t, profile, got)
}

// TestCacheProfilesOfUnresolvedContainersReports asserts that a container
// whose lookup gave up gets reported like a resolved one once its profile is
// cached: its processes reported before need no new event to count for the
// profile metric.
func TestCacheProfilesOfUnresolvedContainersReports(t *testing.T) {
	t.Parallel()

	const (
		key   = 7
		mntns = 4026533247
	)

	annotations := map[string]string{
		config.SeccompProfileRecordBpfAnnotationKey + "ctr": profile,
	}

	for name, tc := range map[string]struct {
		resolved   *v1.Pod
		wantReport bool
	}{
		"pod tells the container and its profile": {
			resolved:   podWithContainer(annotations),
			wantReport: true,
		},
		"pod tells the container without a profile": {
			resolved: podWithContainer(nil),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			logSink := &Logger{}
			sut, mock := newClusterRecorder(true, false)
			sut.logger = logr.New(logSink)

			var sent atomic.Int64

			mock.DialMetricsReturns(&grpc.ClientConn{}, nil)
			mock.SendMetricCalls(
				func(_ apimetrics.Metrics_BpfIncClient, req *apimetrics.BpfRequest) error {
					if req.GetMountNamespace() == mntns && req.GetProfile() == profile {
						sent.Add(1)
					}

					return nil
				},
			)

			require.NoError(t, sut.connectMetrics(t.Context()))

			go sut.metrics.Run(t.Context())

			creating := podWithContainer(annotations)
			creating.Status.ContainerStatuses[0].ContainerID = ""

			lw := watchPods(t, sut, creating)

			require.True(t, sut.containerKeys.InsertWithMntns(key, mntns, containerID))
			sut.containersNotFound.Set(containerID, struct{}{}, ttlcache.DefaultTTL)

			// Not resolved yet, nothing to report.
			sut.cacheProfilesOfUnresolvedContainers()
			require.NotContains(t, logSink.snapshot(), "Found profile in cluster for container ID")

			modifyPod(t, sut, lw, tc.resolved)
			sut.cacheProfilesOfUnresolvedContainers()

			if !tc.wantReport {
				require.NotContains(t, logSink.snapshot(),
					"Found profile in cluster for container ID")
				require.Never(t, func() bool { return sent.Load() > 0 },
					100*time.Millisecond, 10*time.Millisecond)

				return
			}

			require.Contains(t, logSink.snapshot(), "Found profile in cluster for container ID")
			require.Eventually(t, func() bool { return sent.Load() == 1 },
				time.Minute, time.Millisecond)

			// A resolved container is not reported again.
			sut.cacheProfilesOfUnresolvedContainers()
			require.Never(t, func() bool { return sent.Load() > 1 },
				100*time.Millisecond, 10*time.Millisecond)
		})
	}
}

// TestUnresolvedContainerReportedViaSibling asserts that a recorded container
// whose lookup gave up gets reported when its profile gets cached for another
// reason: by the lookup for a process of an unrecorded sibling container, or
// by the maintenance, which may look at the sibling first. The order of the
// containers in the maintenance is random, so it runs a few times.
func TestUnresolvedContainerReportedViaSibling(t *testing.T) {
	t.Parallel()

	const (
		key          = 7
		siblingKey   = 8
		mntns        = 4026533247
		siblingMntns = 4026533248
	)

	siblingID := strings.Repeat("5", 64)

	for name, resolve := range map[string]func(*BpfRecorder){
		"lookup of the sibling": func(sut *BpfRecorder) {
			_, err := sut.findProfileForContainerID(siblingID, sut.recordingGeneration.Load())
			require.ErrorIs(t, err, errNoProfileForContainer)
		},
		"maintenance": func(sut *BpfRecorder) {
			sut.cacheProfilesOfUnresolvedContainers()
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			for range 16 {
				logSink := &Logger{}
				sut, mock := newClusterRecorder(true, false)
				sut.logger = logr.New(logSink)

				var sent atomic.Int64

				mock.DialMetricsReturns(&grpc.ClientConn{}, nil)
				mock.SendMetricCalls(
					func(_ apimetrics.Metrics_BpfIncClient, req *apimetrics.BpfRequest) error {
						if req.GetMountNamespace() == mntns && req.GetProfile() == profile {
							sent.Add(1)
						}

						return nil
					},
				)

				require.NoError(t, sut.connectMetrics(t.Context()))

				ctx, cancel := context.WithCancel(t.Context())
				go sut.metrics.Run(ctx)

				resolved := podWithContainer(map[string]string{
					config.SeccompProfileRecordBpfAnnotationKey + "ctr": profile,
				})
				resolved.Status.ContainerStatuses = append(resolved.Status.ContainerStatuses,
					v1.ContainerStatus{Name: "sibling", ContainerID: crioPrefix + siblingID})

				watchPods(t, sut, resolved)

				require.True(t, sut.containerKeys.InsertWithMntns(key, mntns, containerID))
				require.True(t,
					sut.containerKeys.InsertWithMntns(siblingKey, siblingMntns, siblingID))

				resolve(sut)

				require.Contains(t, logSink.snapshot(),
					"Found profile in cluster for container ID")
				require.Eventually(t, func() bool { return sent.Load() == 1 },
					time.Minute, time.Millisecond)

				// Caching the profiles of the pod again reports nothing.
				sut.cacheProfilesOfUnresolvedContainers()
				sut.cacheProfilesOfPod(resolved, sut.recordingGeneration.Load())
				require.Never(t, func() bool { return sent.Load() > 1 },
					50*time.Millisecond, 10*time.Millisecond)

				cancel()
			}
		})
	}
}

// TestProfileMetricCountsSeccompProfiles asserts that the processes of a
// recorded container count for its seccomp profile in the seccomp profile
// metric, and never for an AppArmor profile recorded for it: whether the
// profiles got cached after the processes or before, and also if the seccomp
// profile got cached again after the AppArmor one, like after its collection.
func TestProfileMetricCountsSeccompProfiles(t *testing.T) {
	t.Parallel()

	const (
		key              = 7
		mntns            = 4026533247
		apparmorProfile  = "apparmor_ctr_x_1"
		seccompAnnotated = config.SeccompProfileRecordBpfAnnotationKey + "ctr"
		apparmorAnnotate = config.ApparmorProfileRecordBpfAnnotationKey + "ctr"
	)

	for name, tc := range map[string]struct {
		annotations map[string]string
		want        []string
	}{
		"seccomp and AppArmor": {
			annotations: map[string]string{seccompAnnotated: profile, apparmorAnnotate: apparmorProfile},
			want:        []string{profile, profile, profile},
		},
		"AppArmor only": {
			annotations: map[string]string{apparmorAnnotate: apparmorProfile},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			sut, mock := newClusterRecorder(true, true)

			var (
				mu   sync.Mutex
				sent []string
			)

			mock.DialMetricsReturns(&grpc.ClientConn{}, nil)
			mock.SendMetricCalls(
				func(_ apimetrics.Metrics_BpfIncClient, req *apimetrics.BpfRequest) error {
					mu.Lock()
					defer mu.Unlock()

					sent = append(sent, req.GetProfile())

					return nil
				},
			)

			require.NoError(t, sut.connectMetrics(t.Context()))

			go sut.metrics.Run(t.Context())

			recorded := podWithContainer(tc.annotations)
			watchPods(t, sut, recorded)

			// A process which recorded before the profiles got known.
			require.True(t, sut.containerKeys.InsertWithMntns(key, mntns, containerID))
			sut.cacheProfilesOfUnresolvedContainers()

			// Another process of the mapped key.
			newPid := func() {
				sut.handleNewPidEvent(newPidEvent{
					pid: 1, mntns: mntns, key: key, generation: sut.recordingGeneration.Load(),
				})
			}
			newPid()

			// The collected seccomp profile gets cached again, after the
			// AppArmor one.
			sut.containerIDToProfileMap.DeleteProfile(profile)
			sut.cacheProfilesOfPod(recorded, sut.recordingGeneration.Load())
			newPid()

			snapshot := func() []string {
				mu.Lock()
				defer mu.Unlock()

				return slices.Clone(sent)
			}

			if len(tc.want) > 0 {
				require.Eventually(t, func() bool { return len(snapshot()) == len(tc.want) },
					time.Minute, time.Millisecond)
			}

			require.Never(t, func() bool { return len(snapshot()) > len(tc.want) },
				100*time.Millisecond, 10*time.Millisecond)
			require.Equal(t, tc.want, snapshot())
		})
	}
}

// TestCacheProfilesOfPod asserts that the profiles of all recorded containers
// of a pod are cached, for seccomp and AppArmor.
func TestCacheProfilesOfPod(t *testing.T) {
	t.Parallel()

	const initContainerID = "0000000000000000000000000000000000000000000000000000000000000003"

	sut, _ := newClusterRecorder(true, true)

	p := podWithContainer(map[string]string{
		config.SeccompProfileRecordBpfAnnotationKey + "ctr":   profile,
		config.ApparmorProfileRecordBpfAnnotationKey + "init": "apparmor-profile_init_x_1",
		config.SeccompProfileRecordBpfAnnotationKey + "none":  "",
	})
	p.Status.InitContainerStatuses = []v1.ContainerStatus{
		{Name: "init", ContainerID: "containerd://" + initContainerID},
		{Name: "none", ContainerID: "containerd://" + strings.Repeat("4", 64)},
	}

	sut.cacheProfilesOfPod(p, sut.recordingGeneration.Load())

	got, ok := sut.containerIDToProfileMap.Get(containerID)
	require.True(t, ok)
	require.Equal(t, profile, got)

	got, ok = sut.containerIDToProfileMap.Get(initContainerID)
	require.True(t, ok)
	require.Equal(t, "apparmor-profile_init_x_1", got)

	_, ok = sut.containerIDToProfileMap.Get(strings.Repeat("4", 64))
	require.False(t, ok)
}

// TestCacheProfilesOfPodWithSessions asserts that only the pods the recording
// runs for get recorded once a client tells them: any pod can carry the
// recording annotations of another pod.
func TestCacheProfilesOfPodWithSessions(t *testing.T) {
	t.Parallel()

	sut, _ := newClusterRecorder(true, false)
	p := podWithContainer(
		map[string]string{config.SeccompProfileRecordBpfAnnotationKey + "ctr": profile},
	)
	p.UID = "copied-annotations"

	sut.startMu.Lock()
	sut.sessions["recorded-pod"] = struct{}{}
	sut.updateStartRequests()
	sut.startMu.Unlock()

	require.False(t, sut.cacheProfilesOfPod(p, sut.recordingGeneration.Load()))

	_, ok := sut.containerIDToProfileMap.Get(containerID)
	require.False(t, ok)

	p.UID = "recorded-pod"
	require.True(t, sut.cacheProfilesOfPod(p, sut.recordingGeneration.Load()))

	got, ok := sut.containerIDToProfileMap.Get(containerID)
	require.True(t, ok)
	require.Equal(t, profile, got)
}

// TestCacheProfilesOfPodWithSessionProfiles asserts that a recorded pod which
// carries the recording annotation of another pod on one of its containers
// does not record for the profile of the other pod: only the profiles of the
// session are trusted.
func TestCacheProfilesOfPodWithSessionProfiles(t *testing.T) {
	t.Parallel()

	sut, _ := newClusterRecorder(true, false)
	p := podWithContainer(
		map[string]string{config.SeccompProfileRecordBpfAnnotationKey + "ctr": "copied-profile"},
	)
	p.UID = "recorded-pod"

	sut.startMu.Lock()
	sut.sessions[string(p.UID)] = struct{}{}
	sut.addSessionProfiles(
		string(p.UID),
		[]*api.RecordedProfile{{Container: "ctr", Profile: profile}},
	)
	sut.updateStartRequests()
	sut.startMu.Unlock()

	sut.cacheProfilesOfPod(p, sut.recordingGeneration.Load())

	_, ok := sut.containerIDToProfileMap.Get(containerID)
	require.False(t, ok)

	p.Annotations[config.SeccompProfileRecordBpfAnnotationKey+"ctr"] = profile
	sut.cacheProfilesOfPod(p, sut.recordingGeneration.Load())

	got, ok := sut.containerIDToProfileMap.Get(containerID)
	require.True(t, ok)
	require.Equal(t, profile, got)
}

// TestCacheProfilesOfPodForgetsCollectedProfile asserts that a collected
// profile gets recorded again for a new container, like the one of a pod
// created again with the same recording annotation, but not for the
// containers it was collected from.
func TestCacheProfilesOfPodForgetsCollectedProfile(t *testing.T) {
	t.Parallel()

	sut, _ := newClusterRecorder(true, false)
	p := podWithContainer(
		map[string]string{config.SeccompProfileRecordBpfAnnotationKey + "ctr": profile},
	)

	sut.collectedProfiles.Store(profile, []string{containerID})
	sut.cacheProfilesOfPod(p, sut.recordingGeneration.Load())

	_, collected := sut.collectedProfiles.Load(profile)
	require.True(t, collected, "the collected container stays collected")

	sut.collectedProfiles.Store(profile, []string{strings.Repeat("5", 64)})
	sut.cacheProfilesOfPod(p, sut.recordingGeneration.Load())

	_, collected = sut.collectedProfiles.Load(profile)
	require.False(t, collected, "a new container gets recorded again")
}

// TestVerifyProcess asserts that a PID which belongs to another process than
// the reported one is detected.
func TestVerifyProcess(t *testing.T) {
	t.Parallel()

	startedAt := func(started time.Duration) func(int) (time.Duration, error) {
		return func(int) (time.Duration, error) { return started, nil }
	}

	inMntns := func(link string) func(string) (string, error) {
		return func(string) (string, error) { return link, nil }
	}

	require.NoError(
		t,
		verifyProcess(42, 7, 0, time.Hour, startedAt(time.Minute), inMntns("mnt:[7]")),
	)

	// The time is not known.
	require.NoError(t, verifyProcess(42, 7, 0, 0, startedAt(time.Minute), inMntns("mnt:[7]")))

	err := verifyProcess(42, 7, 0, time.Minute, startedAt(time.Hour), inMntns("mnt:[7]"))
	require.ErrorIs(t, err, errProcessChanged)

	err = verifyProcess(42, 7, 0, time.Hour, startedAt(time.Minute), inMntns("mnt:[8]"))
	require.ErrorIs(t, err, errProcessChanged)

	err = verifyProcess(42, 7, 0, time.Hour, func(int) (time.Duration, error) {
		return 0, os.ErrNotExist
	}, inMntns("mnt:[7]"))
	require.ErrorIs(t, err, os.ErrNotExist)

	// The reported start time identifies the process without its mount
	// namespace, which a confined process may not let the recorder read.
	unreadable := func(string) (string, error) { return "", os.ErrPermission }
	reported := time.Minute + 5*time.Millisecond
	tick := util.ProcessStartTimeTick

	err = verifyProcess(42, 7, reported, 0, startedAt(time.Minute), unreadable)
	require.ErrorIs(t, err, errMntnsDenied)
	require.ErrorIs(t, err, os.ErrPermission)

	err = verifyProcess(42, 7, reported, 0, startedAt(time.Minute-tick), unreadable)
	require.ErrorIs(t, err, errProcessChanged)

	err = verifyProcess(42, 7, reported, 0, startedAt(time.Minute+tick), unreadable)
	require.ErrorIs(t, err, errProcessChanged)

	// A readable mount namespace is still checked, as the process may have
	// left it after it got reported.
	err = verifyProcess(42, 7, reported, 0, startedAt(time.Minute), inMntns("mnt:[8]"))
	require.ErrorIs(t, err, errProcessChanged)

	// Without the start time, the mount namespace has to be readable.
	err = verifyProcess(42, 7, 0, time.Hour, startedAt(time.Minute), unreadable)
	require.ErrorIs(t, err, os.ErrPermission)
}

// TestNewPidEventOfReusedPid asserts that a key is neither mapped nor excluded
// when its reported PID belongs to another process by now.
func TestNewPidEventOfReusedPid(t *testing.T) {
	t.Parallel()

	for _, lookupErr := range []error{nil, util.ErrContainerIDNotFound} {
		sut, mock := newClusterRecorder(true, true)
		sut.uniqueKeys = true
		sut.excludeKeysBpfMap = &libbpfgo.BPFMap{}

		mock.ContainerIDForPIDReturns(containerID, lookupErr)
		mock.VerifyProcessReturns(errProcessChanged)
		watchPods(t, sut, podWithContainer(map[string]string{
			config.SeccompProfileRecordBpfAnnotationKey + "ctr": profile,
		}))

		sut.AppArmor.handleFileEvent(fileEvent(7, flagRead, "/etc/passwd"))

		sut.handleNewPidEvent(newPidEvent{
			pid: 42, mntns: 1, key: 7, generation: sut.recordingGeneration.Load(),
		})

		require.Zero(t, sut.containerKeys.Size())
		require.Zero(t, mock.UpdateValue64CallCount(), "the key must not be excluded")
		require.Contains(t, sut.AppArmor.recordedFiles, recordingKey(7))
	}
}

// TestNewPidEventWithDeniedMntns asserts that a process whose start time
// matches is mapped although its mount namespace could not be read, as the
// AppArmor profile of a confined process denies it.
func TestNewPidEventWithDeniedMntns(t *testing.T) {
	t.Parallel()

	sut, mock := newClusterRecorder(true, true)
	sut.uniqueKeys = true

	mock.ContainerIDForPIDReturns(containerID, nil)
	mock.VerifyProcessReturns(fmt.Errorf("%w: %w", errMntnsDenied, os.ErrPermission))
	watchPods(t, sut, podWithContainer(map[string]string{
		config.SeccompProfileRecordBpfAnnotationKey + "ctr": profile,
	}))

	for pid := range uint32(2) {
		sut.handleNewPidEvent(newPidEvent{
			pid:        42 + pid,
			mntns:      1,
			key:        7 + uint64(pid),
			generation: sut.recordingGeneration.Load(),
			startedAt:  time.Minute,
		})
	}

	require.ElementsMatch(t, []uint64{7, 8}, sut.containerKeys.Keys(containerID))
	require.Zero(t, mock.UpdateValue64CallCount(), "the keys must not be excluded")
}

// TestNewPidEventResolvesCgroup asserts that a cgroup key is mapped by its
// path, which works without the reported process.
func TestNewPidEventResolvesCgroup(t *testing.T) {
	t.Parallel()

	sut, mock := newClusterRecorder(true, false)
	sut.uniqueKeys = true
	sut.cgroupKeys = true

	mock.CgroupPathForIDReturns(
		"/kubepods.slice/kubepods-pod1.slice/crio-"+containerID+".scope", nil,
	)
	mock.ContainerIDForPIDReturns("", util.ErrProcessNotFound)
	watchPods(t, sut, podWithContainer(map[string]string{
		config.SeccompProfileRecordBpfAnnotationKey + "ctr": profile,
	}))

	sut.handleNewPidEvent(
		newPidEvent{pid: 42, mntns: 1, key: 7, generation: sut.recordingGeneration.Load()},
	)

	require.Zero(t, mock.ContainerIDForPIDCallCount())
	require.Equal(t, []uint64{7}, sut.containerKeys.Keys(containerID))

	// Another process of the container needs no lookup.
	sut.handleNewPidEvent(
		newPidEvent{pid: 43, mntns: 1, key: 7, generation: sut.recordingGeneration.Load()},
	)

	require.Equal(t, 1, mock.CgroupPathForIDCallCount())
}

// TestNewPidEventExcludesCgroupWithoutContainer asserts that a key whose
// cgroup has no container is excluded right away, without looking up its
// process.
func TestNewPidEventExcludesCgroupWithoutContainer(t *testing.T) {
	t.Parallel()

	sut, mock := newClusterRecorder(true, false)
	sut.uniqueKeys = true
	sut.cgroupKeys = true
	sut.excludeKeysBpfMap = &libbpfgo.BPFMap{}

	mock.CgroupPathForIDReturns("/system.slice/sshd.service", nil)

	sut.handleNewPidEvent(
		newPidEvent{pid: 42, mntns: 1, key: 7, generation: sut.recordingGeneration.Load()},
	)

	require.Zero(t, mock.ContainerIDForPIDCallCount())
	require.Zero(t, mock.VerifyProcessCallCount())
	require.Equal(t, 1, mock.UpdateValue64CallCount())
}

// TestNewPidEventOfMovedProcess asserts that a key whose cgroup has no
// container is not mapped to the container its process moved into, like the
// init process of the runtime does.
func TestNewPidEventOfMovedProcess(t *testing.T) {
	t.Parallel()

	sut, mock := newClusterRecorder(true, false)
	sut.uniqueKeys = true
	sut.cgroupKeys = true
	sut.excludeKeysBpfMap = &libbpfgo.BPFMap{}

	mock.CgroupPathForIDReturns("/system.slice/containerd.service", nil)
	mock.ContainerIDForPIDReturns(containerID, nil)
	watchPods(t, sut, podWithContainer(map[string]string{
		config.SeccompProfileRecordBpfAnnotationKey + "ctr": profile,
	}))

	sut.handleNewPidEvent(
		newPidEvent{pid: 42, mntns: 1, key: 7, generation: sut.recordingGeneration.Load()},
	)

	require.Zero(t, sut.containerKeys.Size())
	require.Zero(t, mock.ContainerIDForPIDCallCount())
}

// TestNewPidEventOfRemovedCgroup asserts that the key of a removed cgroup is
// not mapped to the container of its process, which moved out of the cgroup.
func TestNewPidEventOfRemovedCgroup(t *testing.T) {
	t.Parallel()

	sut, mock := newClusterRecorder(true, false)
	sut.uniqueKeys = true
	sut.cgroupKeys = true
	sut.excludeKeysBpfMap = &libbpfgo.BPFMap{}

	mock.CgroupPathForIDReturns("", fmt.Errorf("open cgroup 7: %w", syscall.ESTALE))
	mock.ContainerIDForPIDReturns(containerID, nil)
	watchPods(t, sut, podWithContainer(map[string]string{
		config.SeccompProfileRecordBpfAnnotationKey + "ctr": profile,
	}))

	sut.handleNewPidEvent(
		newPidEvent{pid: 42, mntns: 1, key: 7, generation: sut.recordingGeneration.Load()},
	)

	require.Zero(t, sut.containerKeys.Size())
	require.Zero(t, mock.ContainerIDForPIDCallCount())
	require.Zero(t, mock.UpdateValue64CallCount(), "the key must not be excluded")
}

// TestNewPidEventFallsBackToPid asserts that a cgroup which cannot be
// resolved, like one outside of the cgroup namespace of the recorder, is left
// to the lookup by PID, which verifies the process with its start time and
// mount namespace before it excludes the key.
func TestNewPidEventFallsBackToPid(t *testing.T) {
	t.Parallel()

	for _, cgroupErr := range []error{os.ErrPermission, errCgroupNotVisible} {
		t.Run(cgroupErr.Error(), func(t *testing.T) {
			t.Parallel()

			sut, mock := newClusterRecorder(true, false)
			sut.uniqueKeys = true
			sut.cgroupKeys = true
			sut.excludeKeysBpfMap = &libbpfgo.BPFMap{}

			mock.CgroupPathForIDReturns("", cgroupErr)
			mock.ContainerIDForPIDReturns("", util.ErrContainerIDNotFound)

			sut.handleNewPidEvent(newPidEvent{
				pid: 42, mntns: 1, key: 7, generation: sut.recordingGeneration.Load(),
				startedAt: time.Minute, seenAt: time.Hour,
			})

			require.Equal(t, 1, mock.ContainerIDForPIDCallCount())
			require.Equal(t, 1, mock.VerifyProcessCallCount())
			require.Equal(t, 1, mock.UpdateValue64CallCount())

			pid, mntns, startedAt, seenAt := mock.VerifyProcessArgsForCall(0)
			require.Equal(t, uint32(42), pid)
			require.Equal(t, uint32(1), mntns)
			require.Equal(t, time.Minute, startedAt)
			require.Equal(t, time.Hour, seenAt)
		})
	}
}

// TestScheduleNewPidEventReportsDroppedAgain asserts that a process whose event
// did not fit into the queue is removed from the active processes once the
// queue has room again, so that the BPF program reports it again, but not
// while the queue is still full.
func TestScheduleNewPidEventReportsDroppedAgain(t *testing.T) {
	t.Parallel()

	sut, mock := newClusterRecorder(true, false)
	sut.activePidsBpfMap = &libbpfgo.BPFMap{}

	sut.startPidHandlers.Do(func() {})

	for range newPidQueueSize {
		sut.newPidEvents <- newPidEvent{}
	}

	sut.scheduleNewPidEvent(42, 1, 7, 0)
	sut.scheduleNewPidEvent(42, 1, 7, 0)

	sut.reportDroppedPidsAgain()
	require.Zero(t, mock.DeleteActivePidCallCount())

	for range newPidQueueSize {
		<-sut.newPidEvents
	}

	sut.reportDroppedPidsAgain()
	require.Equal(t, 1, mock.DeleteActivePidCallCount())

	_, pid, key := mock.DeleteActivePidArgsForCall(0)
	require.Equal(t, uint32(42), pid)
	require.Equal(t, uint64(7), key)
}

// TestSweepStaleKeys asserts that the data of keys without container and
// processes is dropped after a grace period, and only theirs.
func TestSweepStaleKeys(t *testing.T) {
	t.Parallel()

	sut, mock := newClusterRecorder(false, true)
	sut.activePidsBpfMap = &libbpfgo.BPFMap{}
	atomic.StoreInt64(&sut.startRequests, 1)

	const (
		mapped uint64 = 1
		alive  uint64 = 2
		stale  uint64 = 3
	)

	for _, key := range []uint64{mapped, alive, stale} {
		sut.AppArmor.handleFileEvent(fileEvent(key, flagRead, "/etc/passwd"))
	}

	sut.containerKeys.Insert(mapped, containerID)
	sut.containerIDToProfileMap.Insert(containerID, profile)
	// A container which is not in the cluster.
	sut.containerKeys.Insert(stale, "unknown")

	mock.MapKeysReturns([][]byte{pidKey(100, alive), pidKey(200, stale)}, nil)
	mock.StatCalls(func(path string) (os.FileInfo, error) {
		if path == "/proc/100/stat" {
			return os.Stat("/")
		}

		return nil, os.ErrNotExist
	})

	sut.sweepStaleKeys()
	require.ElementsMatch(t, []uint64{mapped, alive, stale}, sut.AppArmor.GetKnownKeys())

	sut.sweepStaleKeys()
	require.ElementsMatch(t, []uint64{mapped, alive}, sut.AppArmor.GetKnownKeys())
	require.Empty(t, sut.staleKeys)

	_, found := sut.containerKeys.Get(stale)
	require.False(t, found)

	_, found = sut.containerKeys.Get(mapped)
	require.True(t, found)
}

// TestSweepStaleKeysDroppedOnly asserts that a key whose file events all got
// dropped for want of a slot is swept like any other key without container
// and processes.
func TestSweepStaleKeysDroppedOnly(t *testing.T) {
	t.Parallel()

	sut, mock := newClusterRecorder(false, true)
	sut.activePidsBpfMap = &libbpfgo.BPFMap{}
	atomic.StoreInt64(&sut.startRequests, 1)

	// Every slot is taken by a recorded container.
	for key := range uint64(maxTrackedKeys) {
		id := fmt.Sprintf("container-%d", key)

		sut.AppArmor.handleFileEvent(fileEvent(key, flagRead, "/etc/passwd"))
		sut.containerKeys.Insert(key, id)
		sut.containerIDToProfileMap.Insert(id, profile)
	}

	const dropped = uint64(maxTrackedKeys)

	sut.AppArmor.handleFileEvent(fileEvent(dropped, flagRead, "/etc/passwd"))
	require.Contains(t, sut.AppArmor.GetKnownKeys(), dropped)

	mock.MapKeysReturns(nil, nil)

	for range staleKeySweeps {
		sut.sweepStaleKeys()
	}

	known := sut.AppArmor.GetKnownKeys()
	require.NotContains(t, known, dropped)
	require.Len(t, known, maxTrackedKeys)
	require.Empty(t, sut.AppArmor.droppedFiles)
}

// TestPruneExcludedKeys asserts that excluded cgroups which are gone get
// removed from the kernel map, while the ones still around stay excluded.
func TestPruneExcludedKeys(t *testing.T) {
	t.Parallel()

	sut, mock := newClusterRecorder(false, true)
	sut.cgroupKeys = true
	sut.excludeKeysBpfMap = &libbpfgo.BPFMap{}

	const (
		gone  uint64 = 1
		alive uint64 = 2
	)

	sut.AppArmor.Exclude(gone)
	sut.AppArmor.Exclude(alive)

	key := func(k uint64) []byte {
		return binary.NativeEndian.AppendUint64(nil, k)
	}

	const hidden uint64 = 3

	sut.AppArmor.Exclude(hidden)
	mock.MapKeysReturns([][]byte{key(gone), key(alive), key(hidden)}, nil)
	mock.CgroupRemovedCalls(func(id uint64) (bool, error) {
		switch id {
		case alive:
			return false, nil
		case hidden:
			// A cgroup outside of the cgroup namespace of the daemon is not
			// known to be gone.
			return false, syscall.EPERM
		default:
			return true, nil
		}
	})

	sut.pruneRemovedCgroups(sut.recordingGeneration.Load())

	require.Equal(t, 1, mock.DeleteKey64CallCount())
	_, deleted := mock.DeleteKey64ArgsForCall(0)
	require.Equal(t, gone, deleted)
	require.False(t, sut.AppArmor.isExcluded(gone))
	require.True(t, sut.AppArmor.isExcluded(alive))
	require.True(t, sut.AppArmor.isExcluded(hidden))
}

// TestPruneRemovedCgroupsOfStartedContainers asserts that the started
// containers whose cgroup is gone are forgotten, so that the ones still
// running do not get evicted from the maps.
func TestPruneRemovedCgroupsOfStartedContainers(t *testing.T) {
	t.Parallel()

	sut, mock := newClusterRecorder(false, true)
	sut.cgroupKeys = true
	sut.seccompInitBpfMap = &libbpfgo.BPFMap{}
	sut.apparmorInitBpfMap = &libbpfgo.BPFMap{}

	const (
		gone  uint64 = 1
		alive uint64 = 2
	)

	mock.MapKeysReturns([][]byte{
		binary.NativeEndian.AppendUint64(nil, gone),
		binary.NativeEndian.AppendUint64(nil, alive),
	}, nil)
	mock.CgroupRemovedCalls(func(id uint64) (bool, error) { return id == gone, nil })

	sut.pruneRemovedCgroups(sut.recordingGeneration.Load())

	require.Equal(t, 2, mock.MapKeysCallCount(), "the map of excluded workloads is not loaded")
	require.Equal(t, 2, mock.CgroupRemovedCallCount(), "every cgroup is checked once")
	require.Equal(t, 2, mock.DeleteKey64CallCount())

	for i, want := range []*libbpfgo.BPFMap{sut.seccompInitBpfMap, sut.apparmorInitBpfMap} {
		bpfMap, deleted := mock.DeleteKey64ArgsForCall(i)
		require.Same(t, want, bpfMap)
		require.Equal(t, gone, deleted)
	}
}

// TestSweepStaleKeysUnknownProcesses asserts that no data is dropped while the
// recorded processes cannot be listed.
func TestSweepStaleKeysUnknownProcesses(t *testing.T) {
	t.Parallel()

	sut, mock := newClusterRecorder(false, true)
	sut.activePidsBpfMap = &libbpfgo.BPFMap{}
	atomic.StoreInt64(&sut.startRequests, 1)

	sut.AppArmor.handleFileEvent(fileEvent(3, flagRead, "/etc/passwd"))
	mock.MapKeysReturns(nil, errors.New("map error"))

	for range staleKeySweeps {
		sut.sweepStaleKeys()
	}

	require.Equal(t, []uint64{3}, sut.AppArmor.GetKnownKeys())
}

// TestSweepStaleKeysKeepsExistingCgroups asserts that the data of a cgroup
// which still exists is kept, it can get new processes.
func TestSweepStaleKeysKeepsExistingCgroups(t *testing.T) {
	t.Parallel()

	sut, mock := newClusterRecorder(false, true)
	sut.cgroupKeys = true
	atomic.StoreInt64(&sut.startRequests, 1)

	sut.AppArmor.handleFileEvent(fileEvent(3, flagRead, "/etc/passwd"))
	mock.CgroupPathForIDReturns("/system.slice/podman.service", nil)

	for range staleKeySweeps {
		sut.sweepStaleKeys()
	}

	require.Equal(t, []uint64{3}, sut.AppArmor.GetKnownKeys())
}

// TestForgetGoneContainers asserts that the collected profiles and the
// containers warned about are forgotten once their containers left the node,
// while the ones of containers on the node are kept.
func TestForgetGoneContainers(t *testing.T) {
	t.Parallel()

	sut := New("", logr.Discard(), false, false)
	sut.impl = &bpfrecorderfakes.FakeImpl{}

	const goneID = "gone-container"

	sut.collectedProfiles.Store("kept", []string{containerID})
	sut.collectedProfiles.Store("gone", []string{goneID})
	sut.keyLimitWarned.Store(containerID, struct{}{})
	sut.keyLimitWarned.Store(goneID, struct{}{})

	// Nothing is forgotten before the pods are known.
	sut.forgetGoneContainers()

	idx, err := podindex.New(podindextest.New())
	require.NoError(t, err)

	sut.pods = idx
	sut.forgetGoneContainers()

	for _, id := range []string{containerID, goneID} {
		_, warned := sut.keyLimitWarned.Load(id)
		require.True(t, warned, id)
	}

	_, collected := sut.collectedProfiles.Load("gone")
	require.True(t, collected, "nothing is forgotten before the pods are known")

	watchPods(t, sut, podWithContainer(nil))
	sut.forgetGoneContainers()

	_, kept := sut.collectedProfiles.Load("kept")
	require.True(t, kept)

	_, gone := sut.collectedProfiles.Load("gone")
	require.False(t, gone)

	_, warned := sut.keyLimitWarned.Load(containerID)
	require.True(t, warned)

	_, warned = sut.keyLimitWarned.Load(goneID)
	require.False(t, warned, "the warning is given again for a new container with the ID")
}

// TestDropGoneContainers asserts that the data of a container which left the
// node without its profile being collected is dropped once its collection
// would not be retried any more, while the recording runs on for other pods.
// The earlier runs of a restarted container stay, and the data of reusable
// keys is left to sweepStaleKeys.
func TestDropGoneContainers(t *testing.T) {
	t.Parallel()

	for name, uniqueKeys := range map[string]bool{"unique keys": true, "reusable keys": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			const (
				goneID      = "gone-container"
				restartedID = "earlier-run"
			)

			now := time.Now()

			sut, mock := newClusterRecorder(true, false)
			sut.uniqueKeys = uniqueKeys
			sut.now = func() time.Time { return now }

			generation := sut.recordingGeneration.Load()
			sut.containerIDToProfileMap.InsertAt(containerID, profile, generation)
			sut.containerIDToProfileMap.InsertAt(restartedID, profile, generation)
			sut.containerIDToProfileMap.InsertAt(goneID, "gone", generation)
			sut.containerKeys.Insert(1, containerID)
			sut.containerKeys.Insert(2, goneID)
			sut.containerKeys.Insert(3, restartedID)

			watchPods(t, sut, podWithContainer(nil))

			sut.forgetGoneContainers()

			now = now.Add(uncollectedRecordingTimeout - time.Second)

			sut.forgetGoneContainers()

			_, ok := sut.containerIDToProfileMap.Get(goneID)
			require.True(t, ok, "the collection may still be retried")

			now = now.Add(time.Second)

			sut.forgetGoneContainers()

			_, ok = sut.containerIDToProfileMap.Get(goneID)
			require.False(t, ok)
			require.Empty(t, sut.containerKeys.Keys(goneID))
			require.Empty(t, sut.goneSince)

			if uniqueKeys {
				require.Equal(t, 1, mock.DeleteKey64CallCount())

				_, key := mock.DeleteKey64ArgsForCall(0)
				require.Equal(t, uint64(2), key)
			} else {
				require.Zero(t, mock.DeleteKey64CallCount(),
					"a reused key may have data of a new container already")
			}

			for _, id := range []string{containerID, restartedID} {
				_, ok = sut.containerIDToProfileMap.Get(id)
				require.True(t, ok, id)
			}

			require.Equal(t, []uint64{3}, sut.containerKeys.Keys(restartedID))
		})
	}
}

// TestInsertProfileOfStoppedRecording asserts that a lookup which finishes
// after its recording stopped does not cache the profile for the next one.
func TestInsertProfileOfStoppedRecording(t *testing.T) {
	t.Parallel()

	sut := New("", logr.Discard(), false, false)

	stale := sut.recordingGeneration.Load()
	sut.recordingGeneration.Add(1)

	sut.insertProfile(containerID, "profile", stale, true)

	_, ok := sut.containerIDToProfileMap.Get(containerID)
	require.False(t, ok)

	sut.insertProfile(containerID, "profile", sut.recordingGeneration.Load(), true)

	profile, ok := sut.containerIDToProfileMap.Get(containerID)
	require.True(t, ok)
	require.Equal(t, "profile", profile)
}

// TestReleaseAbandonedRecording asserts that a recording nobody stopped is
// stopped once no pod on the node is recorded any more for a while.
func TestReleaseAbandonedRecording(t *testing.T) {
	t.Parallel()

	now := time.Now()

	sut, _ := newRecordingRecorder(t, false, false)
	sut.clientset = &kubernetes.Clientset{}
	sut.now = func() time.Time { return now }

	// Nothing is released before the pods are known.
	lw := podindextest.New()

	idx, err := podindex.New(lw)
	require.NoError(t, err)

	sut.pods = idx

	sut.releaseAbandonedRecording()

	now = now.Add(uncollectedRecordingTimeout)

	sut.releaseAbandonedRecording()
	require.EqualValues(t, 1, atomic.LoadInt64(&sut.startRequests))

	// A Stop got lost.
	_, err = sut.Start(t.Context(), &api.RecordingRequest{})
	require.NoError(t, err)

	recorded := podWithContainer(map[string]string{
		config.SeccompProfileRecordBpfAnnotationKey + "ctr": profile,
	})
	lw = watchPods(t, sut, recorded)

	now = now.Add(time.Hour)

	sut.releaseAbandonedRecording()
	require.EqualValues(t, 2, atomic.LoadInt64(&sut.startRequests))

	modifyPod(t, sut, lw, podWithContainer(nil))

	sut.releaseAbandonedRecording()

	now = now.Add(abandonedRecordingTimeout / 2)

	sut.releaseAbandonedRecording()
	require.EqualValues(t, 2, atomic.LoadInt64(&sut.startRequests))

	// A new recording starts the wait over.
	_, err = sut.Start(t.Context(), &api.RecordingRequest{})
	require.NoError(t, err)

	now = now.Add(abandonedRecordingTimeout)

	sut.releaseAbandonedRecording()
	require.EqualValues(t, 3, atomic.LoadInt64(&sut.startRequests))

	now = now.Add(abandonedRecordingTimeout)

	sut.releaseAbandonedRecording()
	require.Zero(t, atomic.LoadInt64(&sut.startRequests))

	// The client stops its recordings afterwards.
	_, err = sut.Stop(t.Context(), &api.RecordingRequest{})
	require.NoError(t, err)
	require.Zero(t, atomic.LoadInt64(&sut.startRequests))
}

// TestReleaseAbandonedRecordingRetriesFailedStop asserts that a stop which
// fails is tried again with the next tick, instead of waiting for the whole
// timeout once more.
func TestReleaseAbandonedRecordingRetriesFailedStop(t *testing.T) {
	t.Parallel()

	sut, mock := newRecordingRecorder(t, false, false)
	sut.clientset = &kubernetes.Clientset{}

	// After the Start, so that the node counts as idle since the first tick.
	now := time.Now()
	sut.now = func() time.Time { return now }

	watchPods(t, sut)

	sut.releaseAbandonedRecording()

	mock.UpdateValueReturns(errTest)

	updates := mock.UpdateValueCallCount()
	now = now.Add(abandonedRecordingTimeout)

	sut.releaseAbandonedRecording()
	require.Greater(t, mock.UpdateValueCallCount(), updates, "the stop was tried")
	require.EqualValues(t, 1, atomic.LoadInt64(&sut.startRequests), "the stop failed")

	mock.UpdateValueReturns(nil)

	now = now.Add(time.Minute)

	sut.releaseAbandonedRecording()
	require.Zero(t, atomic.LoadInt64(&sut.startRequests), "the next tick stops the recording")
}

// TestReleaseAbandonedRecordingKeepsUncollectedProfiles asserts that the data
// of profiles which are still to be collected is kept for the retries of the
// collection.
func TestReleaseAbandonedRecordingKeepsUncollectedProfiles(t *testing.T) {
	t.Parallel()

	now := time.Now()

	sut, _ := newRecordingRecorder(t, false, false)
	sut.clientset = &kubernetes.Clientset{}
	sut.now = func() time.Time { return now }

	watchPods(t, sut, podWithContainer(nil))
	sut.containerIDToProfileMap.Insert(containerID, profile)

	sut.releaseAbandonedRecording()

	now = now.Add(abandonedRecordingTimeout)

	sut.releaseAbandonedRecording()
	require.EqualValues(t, 1, atomic.LoadInt64(&sut.startRequests))

	now = now.Add(uncollectedRecordingTimeout)

	sut.releaseAbandonedRecording()
	require.Zero(t, atomic.LoadInt64(&sut.startRequests))
}

func TestRecordsBpf(t *testing.T) {
	t.Parallel()

	withAnnotations := func(phase v1.PodPhase, annotations map[string]string) *v1.Pod {
		return &v1.Pod{
			ObjectMeta: metav1.ObjectMeta{Annotations: annotations},
			Status:     v1.PodStatus{Phase: phase},
		}
	}

	require.True(t, recordsBpf(withAnnotations(v1.PodRunning, map[string]string{
		config.ApparmorProfileRecordBpfAnnotationKey + "ctr": profile,
	})))
	require.False(t, recordsBpf(withAnnotations(v1.PodRunning, map[string]string{
		config.SeccompProfileRecordLogsAnnotationKey + "ctr": profile,
	})))
	require.False(t, recordsBpf(withAnnotations(v1.PodSucceeded, map[string]string{
		config.SeccompProfileRecordBpfAnnotationKey + "ctr": profile,
	})))
	require.False(t, recordsBpf(withAnnotations(v1.PodRunning, nil)))
}
