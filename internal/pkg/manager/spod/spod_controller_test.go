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
	"encoding/json"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	spodapi "sigs.k8s.io/security-profiles-operator/api/spod/v1"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/config"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/manager/spod/bindata"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/util"
)

func Test_addAuditLogConfig(t *testing.T) {
	t.Parallel()

	args := []string{"mercury"}
	args = addArgsConfig(args, "venus")

	require.Contains(t, args, "venus")

	args = []string{"planet=earth"}
	args = addArgsConfig(args, "planet=mars")
	require.Contains(t, args, "planet=mars")
	require.NotContains(t, args, "planet=earth")

	// Add Once again to ensure its not duplicated
	args = addArgsConfig(args, "planet=mars")
	require.Contains(t, args, "planet=mars")
	require.NotContains(t, args, "planet=earth")
}

func newTestReconciler() *ReconcileSPOd {
	return &ReconcileSPOd{
		baseSPOd:  bindata.Manifest.DeepCopy(),
		record:    events.NewFakeRecorder(100),
		log:       logf.Log,
		namespace: "security-profiles-operator",
	}
}

func Test_configureJsonEnricher(t *testing.T) {
	t.Parallel()

	valTen := int32(10)
	valSixty := int32(60)
	valEmptyStr := ""

	cfg := &spodapi.SecurityProfilesOperatorDaemon{
		Spec: spodapi.SPODSpec{
			Enricher: spodapi.SPODEnricherConfig{
				JsonEnricherOptions: &spodapi.JsonEnricherOptions{
					AuditLogIntervalSeconds: &valSixty,
					AuditLogPath:            &valEmptyStr,
					AuditLogMaxSize:         &valTen,
					AuditLogMaxBackups:      &valTen,
					AuditLogMaxAge:          &valTen,
				},
			},
		},
	}

	ctr := v1.Container{Name: "json-enricher"}
	newTestReconciler().configureJsonEnricher(cfg, &ctr, nil)

	require.Contains(t, ctr.Args, "--audit-log-interval-seconds=60")
	require.Contains(t, ctr.Args, "--audit-log-maxsize=10")
}

func Test_configureJsonEnricherNilInterval(t *testing.T) {
	t.Parallel()

	valTen := int32(10)

	cfg := &spodapi.SecurityProfilesOperatorDaemon{
		Spec: spodapi.SPODSpec{
			Enricher: spodapi.SPODEnricherConfig{
				JsonEnricherOptions: &spodapi.JsonEnricherOptions{
					AuditLogMaxSize:    &valTen,
					AuditLogMaxBackups: &valTen,
					AuditLogMaxAge:     &valTen,
				},
			},
		},
	}

	ctr := v1.Container{Name: "json-enricher"}
	newTestReconciler().configureJsonEnricher(cfg, &ctr, nil)

	for _, arg := range ctr.Args {
		require.NotContains(t, arg, "--audit-log-interval-seconds")
	}

	require.Contains(t, ctr.Args, "--audit-log-maxsize=10")
}

// An audit log in an emptyDir with a size limit keeps as many rotated files as
// fit into it, unless their number or age is limited.
func Test_configureJsonEnricherRotationInEmptyDir(t *testing.T) {
	t.Parallel()

	emptyDir := &jsonEnricherLogVolume{
		source: &v1.VolumeSource{EmptyDir: &v1.EmptyDirVolumeSource{
			SizeLimit: new(resource.MustParse("500Mi")),
		}},
		mountPath: "/data/logs/jsonenricher",
	}
	hostPath := &jsonEnricherLogVolume{
		source:    &v1.VolumeSource{HostPath: &v1.HostPathVolumeSource{Path: "/var/log/spo"}},
		mountPath: "/data/logs/jsonenricher",
	}

	for name, tc := range map[string]struct {
		volume     *jsonEnricherLogVolume
		path       string
		maxSize    *int32
		maxAge     *int32
		maxBackups *int32
		wantArgs   []string
		// wantTooSmall is true if the volume cannot hold two files.
		wantTooSmall bool
	}{
		// 500Mi * 4/5 holds 4 files of the default 100 MB.
		"file in the emptyDir": {
			volume:   emptyDir,
			path:     "/data/logs/jsonenricher/audit.log",
			maxSize:  new(int32(100)),
			wantArgs: []string{"--audit-log-maxsize=100", "--audit-log-maxbackup=3"},
		},
		"smaller files": {
			volume:   emptyDir,
			path:     "/data/logs/jsonenricher/audit.log",
			maxSize:  new(int32(10)),
			wantArgs: []string{"--audit-log-maxsize=10", "--audit-log-maxbackup=39"},
		},
		"files larger than the volume keep one backup": {
			volume:       emptyDir,
			path:         "/data/logs/jsonenricher/audit.log",
			maxSize:      new(int32(1000)),
			wantArgs:     []string{"--audit-log-maxsize=1000", "--audit-log-maxbackup=1"},
			wantTooSmall: true,
		},
		// Four fifths of 500Mi hold one file of 300 MiB, but not two.
		"two files do not fit": {
			volume:       emptyDir,
			path:         "/data/logs/jsonenricher/audit.log",
			maxSize:      new(int32(300)),
			wantArgs:     []string{"--audit-log-maxsize=300", "--audit-log-maxbackup=1"},
			wantTooSmall: true,
		},
		"maximum size unset": {
			volume:   emptyDir,
			path:     "/data/logs/jsonenricher/audit.log",
			wantArgs: []string{"--audit-log-maxbackup=3"},
		},
		"maximum age configured": {
			volume:  emptyDir,
			path:    "/data/logs/jsonenricher/audit.log",
			maxSize: new(int32(100)),
			maxAge:  new(int32(1)),
			wantArgs: []string{
				"--audit-log-maxage=1", "--audit-log-maxsize=100",
			},
		},
		// 0 means the default of the JSON enricher, like unset.
		"backups and age set to 0": {
			volume:     emptyDir,
			path:       "/data/logs/jsonenricher/audit.log",
			maxSize:    new(int32(100)),
			maxAge:     new(int32(0)),
			maxBackups: new(int32(0)),
			wantArgs: []string{
				"--audit-log-maxage=0", "--audit-log-maxsize=100", "--audit-log-maxbackup=3",
			},
		},
		"memory backed emptyDir": {
			volume: &jsonEnricherLogVolume{
				source: &v1.VolumeSource{EmptyDir: &v1.EmptyDirVolumeSource{
					Medium:    v1.StorageMediumMemory,
					SizeLimit: new(resource.MustParse("500Mi")),
				}},
				mountPath: "/data/logs/jsonenricher",
			},
			path:     "/data/logs/jsonenricher/audit.log",
			maxSize:  new(int32(100)),
			wantArgs: []string{"--audit-log-maxsize=100"},
		},
		"backups configured": {
			volume:     emptyDir,
			path:       "/data/logs/jsonenricher/audit.log",
			maxBackups: new(int32(2)),
			wantArgs:   []string{"--audit-log-maxbackup=2"},
		},
		"file outside of the emptyDir": {
			volume: emptyDir,
			path:   "/data/logs/other/audit.log",
		},
		"file named like the emptyDir": {
			volume: emptyDir,
			path:   "/data/logs/jsonenricher.log",
		},
		"host path volume": {
			volume: hostPath,
			path:   "/data/logs/jsonenricher/audit.log",
		},
		"no volume": {
			path: "/data/logs/jsonenricher/audit.log",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := &spodapi.SecurityProfilesOperatorDaemon{
				Spec: spodapi.SPODSpec{
					Enricher: spodapi.SPODEnricherConfig{
						JsonEnricherOptions: &spodapi.JsonEnricherOptions{
							AuditLogPath:       &tc.path,
							AuditLogMaxSize:    tc.maxSize,
							AuditLogMaxAge:     tc.maxAge,
							AuditLogMaxBackups: tc.maxBackups,
						},
					},
				},
			}

			ctr := v1.Container{Name: "json-enricher"}
			r := newTestReconciler()
			r.configureJsonEnricher(cfg, &ctr, tc.volume)

			recorder, ok := r.record.(*events.FakeRecorder)
			require.True(t, ok)

			if tc.wantTooSmall {
				require.Len(t, recorder.Events, 1)
				require.Contains(t, <-recorder.Events, reasonJsonEnricherLogVolumeTooSmall)

				// The next reconcile of the same configuration does not
				// report it again, a new generation does.
				r.configureJsonEnricher(cfg, &v1.Container{Name: "json-enricher"}, tc.volume)
				require.Empty(t, recorder.Events)

				cfg.Generation++
				r.configureJsonEnricher(cfg, &v1.Container{Name: "json-enricher"}, tc.volume)
				require.Len(t, recorder.Events, 1)
			} else {
				require.Empty(t, recorder.Events)
			}

			var rotation []string

			for _, arg := range ctr.Args {
				if strings.HasPrefix(arg, "--audit-log-max") {
					rotation = append(rotation, arg)
				}
			}

			require.Equal(t, tc.wantArgs, rotation)
		})
	}
}

// Test_getConfiguredSPOdDoesNotMutateBase asserts that rendering the SPOd
// leaves the long lived base SPOd untouched. Rendering used to write through
// to the base, which made enabling AppArmor irreversible.
func Test_getConfiguredSPOdDoesNotMutateBase(t *testing.T) {
	t.Parallel()

	r := newTestReconciler()
	before := r.baseSPOd.DeepCopy()

	cfg := &spodapi.SecurityProfilesOperatorDaemon{
		Spec: spodapi.SPODSpec{
			EnableAppArmor:  new(true),
			EnableProfiling: new(true),
			Verbosity:       1,
			Selinux: spodapi.SPODSelinuxConfig{
				Enable:  new(true),
				TypeTag: "unconfined_t",
			},
		},
	}

	_, err := r.getConfiguredSPOd(
		t.Context(), cfg, "image", v1.PullAlways, bindata.CAInjectTypeCertManager,
	)
	require.NoError(t, err)
	require.Equal(t, before, r.baseSPOd, "rendering must not mutate the base SPOd")
}

// Test_getConfiguredSPOdAppArmorIsRevertible asserts that disabling AppArmor
// drops the elevated privileges the AppArmor code path grants to the daemon.
func Test_getConfiguredSPOdAppArmorIsRevertible(t *testing.T) {
	t.Parallel()

	r := newTestReconciler()

	render := func(apparmor bool) *v1.SecurityContext {
		t.Helper()

		cfg := &spodapi.SecurityProfilesOperatorDaemon{
			Spec: spodapi.SPODSpec{EnableAppArmor: &apparmor},
		}

		ds, err := r.getConfiguredSPOd(
			t.Context(), cfg, "image", v1.PullAlways, bindata.CAInjectTypeCertManager,
		)
		require.NoError(t, err)

		return ds.Spec.Template.Spec.Containers[bindata.ContainerIDDaemon].SecurityContext
	}

	off := render(false)
	require.False(t, ptr.Deref(off.Privileged, false))
	require.True(t, ptr.Deref(off.ReadOnlyRootFilesystem, false))
	require.Empty(t, off.Capabilities.Add)

	// AppArmor runs the daemon privileged, see configureAppArmor.
	on := render(true)
	require.True(t, ptr.Deref(on.Privileged, false))
	require.False(t, ptr.Deref(on.ReadOnlyRootFilesystem, true))
	require.Equal(t, int64(0), ptr.Deref(on.RunAsUser, -1))

	// Turning AppArmor back off must restore the unprivileged security context.
	again := render(false)
	require.False(t, ptr.Deref(again.Privileged, false),
		"daemon must not stay privileged after AppArmor is disabled")
	require.False(t, ptr.Deref(again.AllowPrivilegeEscalation, false))
	require.True(t, ptr.Deref(again.ReadOnlyRootFilesystem, false))
	require.Equal(t, off.RunAsUser, again.RunAsUser)
	require.Empty(t, again.Capabilities.Add)
}

// Test_getConfiguredSPOdAppArmorConfinesRecorder asserts that the recorder
// stays unprivileged with AppArmor, because CRI-O would not apply its profile
// to a privileged container.
func Test_getConfiguredSPOdAppArmorConfinesRecorder(t *testing.T) {
	t.Parallel()

	r := newTestReconciler()
	cfg := &spodapi.SecurityProfilesOperatorDaemon{
		Spec: spodapi.SPODSpec{
			EnableAppArmor: new(true),
			Enricher: spodapi.SPODEnricherConfig{
				EnableBpfRecorder: new(true),
			},
		},
	}

	ds, err := r.getConfiguredSPOd(
		t.Context(), cfg, "image", v1.PullAlways, bindata.CAInjectTypeCertManager,
	)
	require.NoError(t, err)

	var sc *v1.SecurityContext

	for i := range ds.Spec.Template.Spec.Containers {
		if ctr := &ds.Spec.Template.Spec.Containers[i]; ctr.Name == bindata.BpfRecorderContainerName {
			sc = ctr.SecurityContext
		}
	}

	require.NotNil(t, sc)
	require.False(t, ptr.Deref(sc.Privileged, true))
	require.False(t, ptr.Deref(sc.AllowPrivilegeEscalation, true))
	require.Equal(t, &v1.AppArmorProfile{
		Type:             v1.AppArmorProfileTypeLocalhost,
		LocalhostProfile: new(config.BpfRecorderApparmorProfileName),
	}, sc.AppArmorProfile)
	require.Contains(t, sc.Capabilities.Add, v1.Capability("SYS_ADMIN"))
}

// Test_getConfiguredSPOdPrivilegedAllowsEscalation asserts that every
// privileged container allows privilege escalation, because the API server
// rejects the DaemonSet otherwise.
func Test_getConfiguredSPOdPrivilegedAllowsEscalation(t *testing.T) {
	t.Parallel()

	r := newTestReconciler()

	for _, apparmor := range []bool{false, true} {
		cfg := &spodapi.SecurityProfilesOperatorDaemon{
			Spec: spodapi.SPODSpec{
				EnableAppArmor: &apparmor,
				Enricher: spodapi.SPODEnricherConfig{
					EnableBpfRecorder: new(true),
					EnableLogEnricher: new(true),
				},
			},
		}

		ds, err := r.getConfiguredSPOd(
			t.Context(), cfg, "image", v1.PullAlways, bindata.CAInjectTypeCertManager,
		)
		require.NoError(t, err)

		spec := ds.Spec.Template.Spec
		for _, ctr := range slices.Concat(spec.InitContainers, spec.Containers) {
			sc := ctr.SecurityContext
			if sc == nil || !ptr.Deref(sc.Privileged, false) {
				continue
			}

			require.True(t, ptr.Deref(sc.AllowPrivilegeEscalation, true),
				"apparmor %v: privileged container %s disallows privilege escalation",
				apparmor, ctr.Name)
		}
	}
}

// Test_getConfiguredSPOdEnricherArgsAreRevertible asserts that removing an
// enricher option from the SPOD removes the corresponding argument again.
func Test_getConfiguredSPOdEnricherArgsAreRevertible(t *testing.T) {
	t.Parallel()

	r := newTestReconciler()

	render := func(filters string) []string {
		t.Helper()

		cfg := &spodapi.SecurityProfilesOperatorDaemon{
			Spec: spodapi.SPODSpec{
				Enricher: spodapi.SPODEnricherConfig{
					EnableLogEnricher:  new(true),
					LogEnricherFilters: filters,
				},
			},
		}

		ds, err := r.getConfiguredSPOd(
			t.Context(), cfg, "image", v1.PullAlways, bindata.CAInjectTypeCertManager,
		)
		require.NoError(t, err)

		for i := range ds.Spec.Template.Spec.Containers {
			ctr := &ds.Spec.Template.Spec.Containers[i]
			if ctr.Name == bindata.LogEnricherContainerName {
				return ctr.Args
			}
		}

		t.Fatal("log enricher container not rendered")

		return nil
	}

	// The filter must be applied on the very first render, not one
	// reconciliation later.
	require.Contains(t, render(`{"a":1}`), `--enricher-filters-json={"a":1}`)

	for _, arg := range render("") {
		require.NotContains(t, arg, "--enricher-filters-json")
	}
}

// renderedPodSpec renders the SPOd for the given spec and CA injection type
// and returns its pod template spec. It also asserts that every volume mount
// and volume device of the rendered containers is still backed by a volume.
func renderedPodSpec(
	t *testing.T, r *ReconcileSPOd, spec *spodapi.SPODSpec, caInjectType bindata.CAInjectType,
) *v1.PodSpec {
	t.Helper()

	ds, err := r.getConfiguredSPOd(
		t.Context(), &spodapi.SecurityProfilesOperatorDaemon{Spec: *spec},
		"image", v1.PullAlways, caInjectType,
	)
	require.NoError(t, err)

	podSpec := &ds.Spec.Template.Spec

	volumes := map[string]bool{}
	for i := range podSpec.Volumes {
		volumes[podSpec.Volumes[i].Name] = true
	}

	for _, containers := range [][]v1.Container{podSpec.InitContainers, podSpec.Containers} {
		for i := range containers {
			for _, mount := range containers[i].VolumeMounts {
				require.True(t, volumes[mount.Name],
					"container %s mounts missing volume %s", containers[i].Name, mount.Name)
			}

			for _, device := range containers[i].VolumeDevices {
				require.True(t, volumes[device.Name],
					"container %s uses missing volume device %s", containers[i].Name, device.Name)
			}
		}
	}

	return podSpec
}

// renderedVolumeNames returns the names of every volume of the SPOd rendered
// for the given spec.
func renderedVolumeNames(
	t *testing.T, r *ReconcileSPOd, spec *spodapi.SPODSpec, caInjectType bindata.CAInjectType,
) map[string]bool {
	t.Helper()

	podSpec := renderedPodSpec(t, r, spec, caInjectType)

	volumes := map[string]bool{}
	for i := range podSpec.Volumes {
		volumes[podSpec.Volumes[i].Name] = true
	}

	return volumes
}

func requireVolumes(t *testing.T, volumes map[string]bool, names []string, present bool) {
	t.Helper()

	for _, name := range names {
		require.Equal(t, present, volumes[name], "volume %s", name)
	}
}

var (
	selinuxHostVolumes = []string{
		"host-fsselinux-volume", "host-etcselinux-volume", "host-varlibselinux-volume",
	}
	enricherHostVolumes = []string{"host-auditlog-volume", "host-syslog-volume"}
	bpfHostVolumes      = []string{
		"sys-kernel-debug-volume", "sys-kernel-security-volume", "sys-kernel-tracing-volume",
		"sys-fs-cgroup-volume",
	}
)

// Test_getConfiguredSPOdVolumesFollowFeatures asserts that the hostPath
// volumes backing optional features are only rendered when a container of
// that feature mounts them. The base SPOd declares all of them
// unconditionally, so a SPOD with SELinux, the enrichers and the bpf recorder
// disabled used to keep the SELinux, audit log and /sys/kernel host paths in
// the DaemonSet on every node.
func Test_getConfiguredSPOdVolumesFollowFeatures(t *testing.T) {
	t.Parallel()

	r := newTestReconciler()
	certManager := bindata.CAInjectTypeCertManager

	// Everything off: none of the SELinux, enricher or bpf host paths are needed.
	off := renderedVolumeNames(t, r, &spodapi.SPODSpec{
		Selinux: spodapi.SPODSelinuxConfig{Enable: new(false)},
	}, certManager)
	requireVolumes(t, off, selinuxHostVolumes, false)
	requireVolumes(t, off, enricherHostVolumes, false)
	requireVolumes(t, off, bpfHostVolumes, false)

	selinux := renderedVolumeNames(t, r, &spodapi.SPODSpec{
		Selinux: spodapi.SPODSelinuxConfig{Enable: new(true)},
	}, certManager)
	requireVolumes(t, selinux, selinuxHostVolumes, true)
	requireVolumes(t, selinux, enricherHostVolumes, false)
	requireVolumes(t, selinux, bpfHostVolumes, false)

	// OpenShift default: Selinux.Enable is unset and getConfiguredSPOd turns
	// SELinux on because of the CA injection type, so the SELinux volumes stay.
	openshift := renderedVolumeNames(t, r, &spodapi.SPODSpec{}, bindata.CAInjectTypeOpenShift)
	requireVolumes(t, openshift, selinuxHostVolumes, true)
	requireVolumes(t, openshift, enricherHostVolumes, false)
	requireVolumes(t, openshift, bpfHostVolumes, false)

	// The same unset Selinux.Enable outside OpenShift keeps SELinux off.
	noSelinux := renderedVolumeNames(t, r, &spodapi.SPODSpec{}, certManager)
	requireVolumes(t, noSelinux, selinuxHostVolumes, false)

	logEnricher := renderedVolumeNames(t, r, &spodapi.SPODSpec{
		Enricher: spodapi.SPODEnricherConfig{EnableLogEnricher: new(true)},
	}, certManager)
	requireVolumes(t, logEnricher, enricherHostVolumes, true)
	requireVolumes(t, logEnricher, selinuxHostVolumes, false)
	requireVolumes(t, logEnricher, bpfHostVolumes, false)

	bpfRecorder := renderedVolumeNames(t, r, &spodapi.SPODSpec{
		Enricher: spodapi.SPODEnricherConfig{EnableBpfRecorder: new(true)},
	}, certManager)
	requireVolumes(t, bpfRecorder, bpfHostVolumes, true)
	requireVolumes(t, bpfRecorder, selinuxHostVolumes, false)
	requireVolumes(t, bpfRecorder, enricherHostVolumes, false)

	// Every render starts from a fresh DeepCopy of baseSPOd, so pruning the
	// rendered copy must not have removed anything from the base itself: a
	// later render with the feature enabled still finds its volumes.
	requireVolumes(t, renderedVolumeNames(t, r, &spodapi.SPODSpec{
		Selinux: spodapi.SPODSelinuxConfig{Enable: new(true)},
	}, certManager), selinuxHostVolumes, true)
}

// Test_getConfiguredSPOdJsonEnricherVolumes asserts that the JSON enricher
// keeps exactly the host paths it mounts: the audit logs and the tracing
// filesystems, but neither /sys/kernel/security nor /etc/os-release, which
// only the bpf recorder needs. It also covers the log output volume read from
// the operator ConfigMap: it is rendered with the enricher enabled and dropped
// with the enricher disabled, where it used to stay in the DaemonSet.
func Test_getConfiguredSPOdJsonEnricherVolumes(t *testing.T) {
	t.Parallel()

	const (
		logVolumeName = "json-enricher-log-output-volume"
		logMountPath  = "/var/log/spo"
		logHostPath   = "/var/log/spo-json-enricher"
	)

	logVolumeSource := &v1.VolumeSource{
		HostPath: &v1.HostPathVolumeSource{Path: logHostPath},
	}
	logVolumeSourceJson, err := json.Marshal(logVolumeSource)
	require.NoError(t, err)

	operatorConfigMap := &v1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      util.OperatorConfigMap,
			Namespace: "security-profiles-operator",
		},
		Data: map[string]string{
			util.JsonEnricherLogVolumeSourceJson: string(logVolumeSourceJson),
			util.JsonEnricherLogVolumeMountPath:  logMountPath,
		},
	}

	r := newTestReconciler()
	r.client = fake.NewClientBuilder().WithObjects(operatorConfigMap).Build()
	r.baseSPOd = getEffectiveSPOd(&daemonTunables{})

	on := renderedPodSpec(t, r, &spodapi.SPODSpec{
		Enricher: spodapi.SPODEnricherConfig{EnableJsonEnricher: new(true)},
	}, bindata.CAInjectTypeCertManager)

	var logVolume *v1.Volume

	for i := range on.Volumes {
		if on.Volumes[i].Name == logVolumeName {
			logVolume = &on.Volumes[i]
		}
	}

	require.NotNil(t, logVolume, "volume %s", logVolumeName)
	require.NotNil(t, logVolume.HostPath)
	require.Equal(t, logHostPath, logVolume.HostPath.Path)

	jsonEnricher := map[string]bool{}
	for i := range on.Volumes {
		jsonEnricher[on.Volumes[i].Name] = true
	}

	requireVolumes(t, jsonEnricher, enricherHostVolumes, true)
	requireVolumes(t, jsonEnricher, []string{
		"sys-kernel-debug-volume", "sys-kernel-tracing-volume",
	}, true)
	requireVolumes(t, jsonEnricher, []string{
		"sys-kernel-security-volume", "sys-fs-cgroup-volume", "host-etc-osrelease-volume",
	}, false)
	requireVolumes(t, jsonEnricher, selinuxHostVolumes, false)

	// With the JSON enricher disabled its log output volume goes too.
	off := renderedVolumeNames(t, r, &spodapi.SPODSpec{
		Enricher: spodapi.SPODEnricherConfig{EnableJsonEnricher: new(false)},
	}, bindata.CAInjectTypeCertManager)
	requireVolumes(t, off, []string{logVolumeName}, false)
	requireVolumes(t, off, enricherHostVolumes, false)

	// A ConfigMap which does not configure the volume any more removes it
	// without an operator restart.
	operatorConfigMap.Data = nil
	require.NoError(t, r.client.Update(t.Context(), operatorConfigMap))

	removed := renderedPodSpec(t, r, &spodapi.SPODSpec{
		Enricher: spodapi.SPODEnricherConfig{EnableJsonEnricher: new(true)},
	}, bindata.CAInjectTypeCertManager)
	require.False(t, slices.ContainsFunc(removed.Volumes, func(v v1.Volume) bool {
		return v.Name == logVolumeName
	}))

	for i := range removed.Containers {
		require.False(t, slices.ContainsFunc(removed.Containers[i].VolumeMounts,
			func(m v1.VolumeMount) bool { return m.Name == logVolumeName }),
			"container %s", removed.Containers[i].Name)
	}
}

func Test_spodNeedsUpdateVolumeCount(t *testing.T) {
	t.Parallel()

	newDS := func(volumes ...string) *appsv1.DaemonSet {
		ds := &appsv1.DaemonSet{}

		podSpec := &ds.Spec.Template.Spec
		for _, name := range volumes {
			podSpec.Volumes = append(podSpec.Volumes, v1.Volume{Name: name})
		}

		return ds
	}

	require.False(t, spodNeedsUpdate(newDS("a", "b", "c"), newDS("a", "b", "c")))
	require.True(t, spodNeedsUpdate(newDS("a", "b"), newDS("a", "b", "c")),
		"dropping the trailing volume needs an update")
	require.True(t, spodNeedsUpdate(newDS("a", "c"), newDS("a", "b", "c")),
		"dropping a middle volume needs an update")
	require.True(t, spodNeedsUpdate(newDS("a", "b", "c", "d"), newDS("a", "b", "c")))
}

func Test_spodNeedsUpdateClearedFields(t *testing.T) {
	t.Parallel()

	for name, set := range map[string]func(*appsv1.DaemonSet){
		"affinity": func(ds *appsv1.DaemonSet) {
			ds.Spec.Template.Spec.Affinity = &v1.Affinity{NodeAffinity: &v1.NodeAffinity{}}
		},
		"tolerations": func(ds *appsv1.DaemonSet) {
			ds.Spec.Template.Spec.Tolerations = []v1.Toleration{{Key: "key"}}
		},
		"priorityClassName": func(ds *appsv1.DaemonSet) {
			ds.Spec.Template.Spec.PriorityClassName = "high"
		},
		"imagePullSecrets": func(ds *appsv1.DaemonSet) {
			ds.Spec.Template.Spec.ImagePullSecrets = []v1.LocalObjectReference{{Name: "secret"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			found := &appsv1.DaemonSet{}
			set(found)

			require.True(t, spodNeedsUpdate(&appsv1.DaemonSet{}, found), "clearing needs an update")
			require.True(t, spodNeedsUpdate(found, &appsv1.DaemonSet{}), "setting needs an update")
			require.False(t, spodNeedsUpdate(found.DeepCopy(), found))
		})
	}
}

// The legacy AppArmor annotation never had an effect and gets removed from
// existing DaemonSets.
func Test_spodNeedsUpdateLegacyAppArmorAnnotation(t *testing.T) {
	t.Parallel()

	found := &appsv1.DaemonSet{}
	found.Annotations = map[string]string{legacyAppArmorAnnotation: "unconfined"}

	require.True(t, spodNeedsUpdate(&appsv1.DaemonSet{}, found))
	require.False(t, spodNeedsUpdate(&appsv1.DaemonSet{}, &appsv1.DaemonSet{}))
}

// DeepDerivative accepts a configured slice which is a prefix of the found one,
// so a removed trailing argument, like the one of a disabled feature, has to be
// detected by the length checks.
func Test_spodNeedsUpdateRemovedTrailingContainerFields(t *testing.T) {
	t.Parallel()

	for name, set := range map[string]func(*v1.Container){
		"args": func(c *v1.Container) { c.Args = append(c.Args, "--flag") },
		"env":  func(c *v1.Container) { c.Env = append(c.Env, v1.EnvVar{Name: "ENV"}) },
		"volumeMounts": func(c *v1.Container) {
			c.VolumeMounts = append(c.VolumeMounts, v1.VolumeMount{Name: "vol"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			configured := &appsv1.DaemonSet{}
			configured.Spec.Template.Spec.Containers = []v1.Container{{Name: "ctr"}}
			configured.Spec.Template.Spec.InitContainers = []v1.Container{{Name: "init"}}

			foundCtr := configured.DeepCopy()
			set(&foundCtr.Spec.Template.Spec.Containers[0])
			require.True(t, spodNeedsUpdate(configured, foundCtr))

			foundInit := configured.DeepCopy()
			set(&foundInit.Spec.Template.Spec.InitContainers[0])
			require.True(t, spodNeedsUpdate(configured, foundInit))

			require.False(t, spodNeedsUpdate(foundCtr.DeepCopy(), foundCtr))
		})
	}
}

// Every reconcile renders the SPOD, so the ignored custom templates only get
// logged once per generation.
func Test_logIgnoredCustomTemplates(t *testing.T) {
	t.Parallel()

	var logged atomic.Int32

	r := &ReconcileSPOd{log: funcr.New(func(_, _ string) { logged.Add(1) }, funcr.Options{})}

	spod := bindata.DefaultSPOD.DeepCopy()
	spod.UID = "uid"
	spod.Generation = 1
	spod.Spec.Selinux.Enable = new(false)
	spod.Spec.Selinux.CustomTemplatesConfigMap = "templates"

	for range 3 {
		require.NoError(t, r.configureSelinux(spod, &v1.PodSpec{}, bindata.CAInjectTypeCertManager))
	}

	require.Equal(t, int32(1), logged.Load())

	spod.Generation = 2
	require.NoError(t, r.configureSelinux(spod, &v1.PodSpec{}, bindata.CAInjectTypeCertManager))
	require.Equal(t, int32(2), logged.Load())
}

func Test_addSelinuxCustomTemplatesVolumeEmpty(t *testing.T) {
	t.Parallel()

	cfg := &spodapi.SecurityProfilesOperatorDaemon{
		Spec: spodapi.SPODSpec{
			Selinux: spodapi.SPODSelinuxConfig{
				CustomTemplatesConfigMap: "",
			},
		},
	}

	templateSpec := &v1.PodSpec{
		InitContainers: []v1.Container{{Name: bindata.SelinuxPoliciesCopierContainerName}},
	}

	err := addSelinuxCustomTemplatesVolume(cfg, templateSpec)

	require.NoError(t, err)
	require.Empty(t, templateSpec.Volumes)
	require.Empty(t, templateSpec.InitContainers[0].VolumeMounts)
}

func Test_addSelinuxCustomTemplatesNoInitContainer(t *testing.T) {
	t.Parallel()

	cfg := &spodapi.SecurityProfilesOperatorDaemon{
		Spec: spodapi.SPODSpec{
			Selinux: spodapi.SPODSelinuxConfig{
				CustomTemplatesConfigMap: "test-templates",
			},
		},
	}

	templateSpec := &v1.PodSpec{
		InitContainers: []v1.Container{{Name: "some-other-container"}},
	}

	err := addSelinuxCustomTemplatesVolume(cfg, templateSpec)

	require.Error(t, err)
	require.Empty(t, templateSpec.Volumes)
	require.Empty(t, templateSpec.InitContainers[0].VolumeMounts)
}

func Test_addSelinuxCustomTemplatesVolume(t *testing.T) {
	t.Parallel()

	cfg := &spodapi.SecurityProfilesOperatorDaemon{
		Spec: spodapi.SPODSpec{
			Selinux: spodapi.SPODSelinuxConfig{
				CustomTemplatesConfigMap: "test-templates",
			},
		},
	}

	templateSpec := &v1.PodSpec{
		InitContainers: []v1.Container{
			{Name: "some-other-container"},
			{Name: bindata.SelinuxPoliciesCopierContainerName},
		},
	}

	err := addSelinuxCustomTemplatesVolume(cfg, templateSpec)

	require.NoError(t, err)
	require.Len(t, templateSpec.Volumes, 1)
	require.Equal(t, "test-templates", templateSpec.Volumes[0].ConfigMap.Name)
	require.Empty(t, templateSpec.InitContainers[0].VolumeMounts)
	require.Len(t, templateSpec.InitContainers[1].VolumeMounts, 1)
	require.Equal(
		t,
		templateSpec.Volumes[0].Name,
		templateSpec.InitContainers[1].VolumeMounts[0].Name,
	)
	require.Equal(
		t,
		"/usr/share/selinuxd/templates",
		templateSpec.InitContainers[1].VolumeMounts[0].MountPath,
	)
}

// Test_webhookTolerationsFallback asserts that the webhook inherits the
// tolerations of the daemon unless the SPOD sets its own, and that an empty
// list counts as unset, like in the released versions.
func Test_webhookTolerationsFallback(t *testing.T) {
	t.Parallel()

	daemonTolerations := []v1.Toleration{
		{Operator: v1.TolerationOpExists},
	}
	webhookTolerations := []v1.Toleration{
		{
			Key:    "dedicated",
			Value:  "webhook",
			Effect: v1.TaintEffectNoSchedule,
		},
	}
	baseTolerations := webhookDeploymentTolerations(t, bindata.GetWebhook(
		logr.Discard(), testNamespace, nil, "image", v1.PullAlways,
		bindata.CAInjectTypeCertManager, nil, nil, false, nil,
	))

	for _, tc := range []struct {
		name       string
		scheduling []v1.Toleration
		webhook    []v1.Toleration
		expected   []v1.Toleration
	}{
		{
			name:       "falls back to daemon tolerations when webhook tolerations not set",
			scheduling: daemonTolerations,
			expected:   daemonTolerations,
		},
		{
			name:       "uses webhook tolerations when set",
			scheduling: daemonTolerations,
			webhook:    webhookTolerations,
			expected:   webhookTolerations,
		},
		{
			name:     "keeps the base tolerations when neither is set",
			expected: baseTolerations,
		},
		{
			name:       "an empty list inherits the daemon tolerations",
			scheduling: daemonTolerations,
			webhook:    []v1.Toleration{},
			expected:   daemonTolerations,
		},
		{
			name:       "an empty daemon list keeps the base tolerations",
			scheduling: []v1.Toleration{},
			expected:   baseTolerations,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cfg := &spodapi.SecurityProfilesOperatorDaemon{
				Spec: spodapi.SPODSpec{
					Scheduling: spodapi.SPODSchedulingConfig{Tolerations: tc.scheduling},
					Webhook:    spodapi.SPODWebhookConfig{Tolerations: tc.webhook},
				},
			}

			r := &ReconcileSPOd{log: logr.Discard(), namespace: testNamespace}
			webhook := r.getConfiguredWebook(
				cfg,
				"image",
				v1.PullAlways,
				bindata.CAInjectTypeCertManager,
			)

			require.Equal(t, tc.expected, webhookDeploymentTolerations(t, webhook))
		})
	}
}

// webhookDeploymentTolerations returns the tolerations of the webhook
// Deployment, which the webhook creates in a fake client.
func webhookDeploymentTolerations(t *testing.T, webhook *bindata.Webhook) []v1.Toleration {
	t.Helper()

	cl := fake.NewClientBuilder().WithScheme(reconcileTestScheme(t)).Build()
	require.NoError(t, webhook.Create(t.Context(), cl))

	deployment := &appsv1.Deployment{}
	require.NoError(t, cl.Get(t.Context(), types.NamespacedName{
		Name: bindata.WebhookName, Namespace: testNamespace,
	}, deployment))

	tolerations := deployment.Spec.Template.Spec.Tolerations
	if tolerations == nil {
		// The fake client drops an empty list, like the API server.
		return []v1.Toleration{}
	}

	return tolerations
}

// A custom host /proc path gets mounted at the default path into the
// containers which need it, the default path needs no extra volume.
func Test_getConfiguredSPOdHostProcVolume(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		path       string
		wantVolume bool
	}{
		"default": {path: bindata.DefaultHostProcPath},
		"unset":   {},
		"custom":  {path: "/custom/proc", wantVolume: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := &spodapi.SecurityProfilesOperatorDaemon{}
			cfg.Spec.HostProcVolumePath = tc.path
			cfg.Spec.Enricher.EnableLogEnricher = new(true)

			ds, err := newTestReconciler().getConfiguredSPOd(
				t.Context(), cfg, "image", v1.PullAlways, bindata.CAInjectTypeCertManager,
			)
			require.NoError(t, err)

			spec := ds.Spec.Template.Spec
			volume, mount := bindata.CustomHostProcVolume(tc.path)

			hasVolume := slices.ContainsFunc(spec.Volumes, func(v v1.Volume) bool {
				return v.Name == volume.Name
			})
			require.Equal(t, tc.wantVolume, hasVolume)

			if !tc.wantVolume {
				return
			}

			i := slices.IndexFunc(
				spec.Volumes,
				func(v v1.Volume) bool { return v.Name == volume.Name },
			)
			require.Equal(t, tc.path, spec.Volumes[i].HostPath.Path)

			enricher := slices.IndexFunc(spec.Containers, func(c v1.Container) bool {
				return c.Name == bindata.LogEnricherContainerName
			})
			require.GreaterOrEqual(t, enricher, 0)
			require.Contains(t, spec.Containers[enricher].VolumeMounts, mount)
		})
	}
}

// A SPOD without tolerations keeps the ones of the base manifest, like the
// webhook does, while configured ones replace them. An empty list tolerates
// nothing.
func Test_getConfiguredSPOdTolerations(t *testing.T) {
	t.Parallel()

	configured := []v1.Toleration{{Operator: v1.TolerationOpExists}}

	for name, tc := range map[string]struct {
		tolerations []v1.Toleration
		want        []v1.Toleration
	}{
		"not set":    {want: bindata.Manifest.Spec.Template.Spec.Tolerations},
		"configured": {tolerations: configured, want: configured},
		"empty":      {tolerations: []v1.Toleration{}, want: []v1.Toleration{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := &spodapi.SecurityProfilesOperatorDaemon{}
			cfg.Spec.Scheduling.Tolerations = tc.tolerations

			ds, err := newTestReconciler().getConfiguredSPOd(
				t.Context(), cfg, "image", v1.PullAlways, bindata.CAInjectTypeCertManager,
			)
			require.NoError(t, err)
			require.Equal(t, tc.want, ds.Spec.Template.Spec.Tolerations)
		})
	}
}

// A SPOD without a selinux section gets no type tag from the API server, which
// must not drop the SELinux type of the containers.
func Test_getConfiguredSPOdDefaultSelinuxTypeTag(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		typeTag string
		want    string
	}{
		"default":    {want: bindata.DefaultSelinuxTypeTag},
		"configured": {typeTag: "unconfined_t", want: "unconfined_t"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := &spodapi.SecurityProfilesOperatorDaemon{}
			cfg.Spec.Selinux.TypeTag = tc.typeTag

			ds, err := newTestReconciler().getConfiguredSPOd(
				t.Context(), cfg, "image", v1.PullAlways, bindata.CAInjectTypeCertManager,
			)
			require.NoError(t, err)

			for _, ctrs := range [][]v1.Container{
				ds.Spec.Template.Spec.InitContainers, ds.Spec.Template.Spec.Containers,
			} {
				for i := range ctrs {
					seLinux := ctrs[i].SecurityContext.SELinuxOptions
					require.NotNil(t, seLinux, ctrs[i].Name)
					require.Equal(t, tc.want, seLinux.Type, ctrs[i].Name)
				}
			}
		})
	}
}

func Test_daemonSetRolledOut(t *testing.T) {
	t.Parallel()

	rolledOut := appsv1.DaemonSetStatus{
		ObservedGeneration:     2,
		DesiredNumberScheduled: 3,
		UpdatedNumberScheduled: 3,
		NumberAvailable:        3,
		NumberReady:            3,
	}

	for name, tc := range map[string]struct {
		mutate func(*appsv1.DaemonSetStatus)
		want   bool
	}{
		"rolled out":           {mutate: func(*appsv1.DaemonSetStatus) {}, want: true},
		"generation not seen":  {mutate: func(s *appsv1.DaemonSetStatus) { s.ObservedGeneration = 1 }},
		"pods not updated yet": {mutate: func(s *appsv1.DaemonSetStatus) { s.UpdatedNumberScheduled = 2 }},
		"pod unavailable":      {mutate: func(s *appsv1.DaemonSetStatus) { s.NumberAvailable = 2 }},
		"pod not ready":        {mutate: func(s *appsv1.DaemonSetStatus) { s.NumberReady = 2 }},
		"no node scheduled": {mutate: func(s *appsv1.DaemonSetStatus) {
			*s = appsv1.DaemonSetStatus{ObservedGeneration: 2}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ds := &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Generation: 2}, Status: rolledOut}
			tc.mutate(&ds.Status)
			require.Equal(t, tc.want, daemonSetRolledOut(ds))
		})
	}
}

// DeepDerivative ignores fields which are unset in the configured container,
// so cleared sub fields of the resources and security contexts, and a removed
// readiness probe, have to be detected explicitly.
func Test_spodNeedsUpdateClearedContainerSubFields(t *testing.T) {
	t.Parallel()

	newDS := func(set func(*v1.Container)) *appsv1.DaemonSet {
		ds := &appsv1.DaemonSet{}
		ctr := v1.Container{
			Name: "daemon",
			Resources: v1.ResourceRequirements{
				Requests: v1.ResourceList{v1.ResourceMemory: resource.MustParse("64Mi")},
			},
			SecurityContext: &v1.SecurityContext{RunAsNonRoot: new(true)},
		}

		if set != nil {
			set(&ctr)
		}

		ds.Spec.Template.Spec.Containers = []v1.Container{ctr}

		return ds
	}

	for name, set := range map[string]func(*v1.Container){
		"limits": func(c *v1.Container) {
			c.Resources.Limits = v1.ResourceList{v1.ResourceMemory: resource.MustParse("128Mi")}
		},
		"security context field": func(c *v1.Container) {
			c.SecurityContext.ReadOnlyRootFilesystem = new(true)
		},
		"readiness probe": func(c *v1.Container) {
			c.ReadinessProbe = &v1.Probe{}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			require.True(t, spodNeedsUpdate(newDS(nil), newDS(set)), "clearing needs an update")
			require.True(t, spodNeedsUpdate(newDS(set), newDS(nil)), "setting needs an update")
			require.False(t, spodNeedsUpdate(newDS(set), newDS(set)))
		})
	}

	// Equal quantities in another notation and a defaulted proc mount type
	// need no update.
	found := newDS(func(c *v1.Container) {
		c.Resources.Requests[v1.ResourceMemory] = resource.MustParse("65536Ki")
		c.SecurityContext.ProcMount = new(v1.DefaultProcMount)
	})
	require.False(t, spodNeedsUpdate(newDS(nil), found))
}

// The daemon reports ready once its caches are synced.
func Test_baseSPOdReadinessProbe(t *testing.T) {
	t.Parallel()

	probe := bindata.Manifest.Spec.Template.Spec.Containers[bindata.ContainerIDDaemon].ReadinessProbe
	require.NotNil(t, probe)
	require.Equal(t, "/readyz", probe.HTTPGet.Path)
}

// The health checks of the daemon ask selinuxd, which can be slow to answer,
// so a single slow or failed check does not restart the daemon.
func Test_baseSPOdLivenessProbe(t *testing.T) {
	t.Parallel()

	ctr := bindata.Manifest.Spec.Template.Spec.Containers[bindata.ContainerIDDaemon]

	for _, probe := range []*v1.Probe{ctr.LivenessProbe, ctr.StartupProbe} {
		require.NotNil(t, probe)
		require.Equal(t, "/healthz", probe.HTTPGet.Path)
		require.Greater(t, probe.TimeoutSeconds, int32(1))
		require.LessOrEqual(t, probe.TimeoutSeconds, probe.PeriodSeconds)
	}

	require.GreaterOrEqual(t, ctr.LivenessProbe.FailureThreshold, int32(3))
}

// The operator, the manager and the daemons restrict the recording webhook to
// the watched namespaces alike: the deployed webhook, the admission policy
// selector, and the selectors which the trackers use without a deployed
// webhook configuration. It sets the environment, so it cannot run in
// parallel.
func TestRecordingWebhookRestrictedToWatchedNamespaces(t *testing.T) {
	t.Setenv(config.RestrictNamespaceEnvKey, "team-a")

	restriction := metav1.LabelSelectorRequirement{
		Key:      v1.LabelMetadataName,
		Operator: metav1.LabelSelectorOpIn,
		Values:   []string{"team-a", testNamespace},
	}

	spod := testSPOD()
	recordingLabel := map[string]string{bindata.EnableRecordingLabel: ""}
	namespace := func(name string) *v1.Namespace {
		labels := map[string]string{v1.LabelMetadataName: name, bindata.EnableRecordingLabel: ""}

		return &v1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels}}
	}

	c := fake.NewClientBuilder().WithScheme(reconcileTestScheme(t)).
		WithObjects(spod, namespace("team-a"), namespace("other")).Build()
	r := &ReconcileSPOd{log: logr.Discard(), namespace: testNamespace, client: c}

	webhook := r.getConfiguredWebook(spod, "image", v1.PullAlways, bindata.CAInjectTypeCertManager)
	deployed := webhook.RecordingNamespaceSelector()
	require.Contains(t, deployed.MatchExpressions, restriction)

	policy, err := r.recordingNamespaceSelector(t.Context(), spod, webhook)
	require.NoError(t, err)
	require.Equal(t, deployed, policy)

	// Without a webhook configuration, the trackers use the selectors which
	// the operator deploys for the SPOD.
	pod := &v1.Pod{ObjectMeta: metav1.ObjectMeta{Labels: recordingLabel}}

	for ns, want := range map[string]bool{"team-a": true, "other": false} {
		selects, err := bindata.RecordingWebhookPodSelector(t.Context(), c, testNamespace, ns)
		require.NoError(t, err)
		require.Equal(t, want, selects(pod), ns)
	}
}
