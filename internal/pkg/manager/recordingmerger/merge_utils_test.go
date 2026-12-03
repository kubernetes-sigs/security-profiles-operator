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

package recordingmerger

import (
	"reflect"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	apparmorprofileapi "sigs.k8s.io/security-profiles-operator/api/apparmorprofile/v1"
	profilebase "sigs.k8s.io/security-profiles-operator/api/profilebase/v1"
	seccompprofile "sigs.k8s.io/security-profiles-operator/api/seccompprofile/v1"
	selinuxprofileapi "sigs.k8s.io/security-profiles-operator/api/selinuxprofile/v1"
)

func ifaceAsSortedSeccompProfile(iface client.Object) *seccompprofile.SeccompProfile {
	prof, ok := iface.(*seccompprofile.SeccompProfile)
	if !ok {
		return nil
	}

	for i := range prof.Spec.Syscalls {
		sort.Strings(prof.Spec.Syscalls[i].Names)
	}

	sort.Slice(prof.Spec.Syscalls, func(i, j int) bool {
		return prof.Spec.Syscalls[i].Action < prof.Spec.Syscalls[j].Action
	})

	return prof
}

func TestMergedObjectMetaIsClusterScoped(t *testing.T) {
	t.Parallel()

	meta := mergedObjectMeta("recording-container", "recording", "recording-ns")

	require.Equal(t, "recording-container", meta.Name)
	require.Empty(t, meta.Namespace)
	require.Equal(t, "recording", meta.Labels["spo.x-k8s.io/recording-id"])
	require.Equal(t, "recording-ns", meta.Labels["spo.x-k8s.io/recording-namespace"])
}

func ifaceAsSortedSelinuxProfile(iface client.Object) *selinuxprofileapi.SelinuxProfile {
	prof, ok := iface.(*selinuxprofileapi.SelinuxProfile)
	if !ok {
		return nil
	}

	for label, permMap := range prof.Spec.Allow {
		for oc, perms := range permMap {
			sort.Strings(perms)
			prof.Spec.Allow[label][oc] = perms
		}
	}

	return prof
}

func TestMergeProfiles(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		prepare func(*testing.T) []client.Object
		assert  func(profile client.Object) error
	}{
		{
			name: "Two seccomp profiles",
			prepare: func(t *testing.T) []client.Object {
				t.Helper()

				return []client.Object{
					&seccompprofile.SeccompProfile{
						ObjectMeta: metav1.ObjectMeta{
							Name: "test-abc",
						},
						Spec: seccompprofile.SeccompProfileSpec{
							BaseProfileName: "part1",
							DefaultAction:   seccompprofile.ActAllow,
							Syscalls: []seccompprofile.Syscall{
								{
									Names:  []string{"a", "b", "c"},
									Action: seccompprofile.ActErrno,
								},
							},
						},
					},
					&seccompprofile.SeccompProfile{
						ObjectMeta: metav1.ObjectMeta{
							Name: "test-ced",
						},
						Spec: seccompprofile.SeccompProfileSpec{
							BaseProfileName: "part1",
							DefaultAction:   seccompprofile.ActAllow,
							Syscalls: []seccompprofile.Syscall{
								{
									Names:  []string{"c", "e", "d"},
									Action: seccompprofile.ActErrno,
								},
							},
						},
					},
				}
			},
			assert: func(mergedProfIface client.Object) error {
				t.Helper()

				mergedProf := ifaceAsSortedSeccompProfile(mergedProfIface)
				require.Len(t, mergedProf.Spec.Syscalls, 1)
				require.Equal(t, seccompprofile.ActErrno, mergedProf.Spec.Syscalls[0].Action)
				require.Equal(t, []string{"a", "b", "c", "d", "e"}, mergedProf.Spec.Syscalls[0].Names)

				return nil
			},
		},
		{
			name: "Two selinux profiles",
			prepare: func(t *testing.T) []client.Object {
				t.Helper()

				return []client.Object{
					&selinuxprofileapi.SelinuxProfile{
						ObjectMeta: metav1.ObjectMeta{
							Name: "test-foobarbaz1",
						},
						Spec: selinuxprofileapi.SelinuxProfileSpec{
							Inherit: []selinuxprofileapi.PolicyRef{
								{
									Kind: selinuxprofileapi.SystemPolicyKind,
									Name: "container",
								},
							},
							Allow: selinuxprofileapi.Allow{
								"label_foo": {"oc_bar": {"do_bar"}, "oc_baz": {"do_baz"}},
							},
						},
					},
					&selinuxprofileapi.SelinuxProfile{
						ObjectMeta: metav1.ObjectMeta{
							Name: "test-foobarbaz2",
						},
						Spec: selinuxprofileapi.SelinuxProfileSpec{
							Inherit: []selinuxprofileapi.PolicyRef{
								{
									Kind: selinuxprofileapi.SystemPolicyKind,
									Name: "container",
								},
							},
							Allow: selinuxprofileapi.Allow{
								"label_foo": {"oc_bar": {"do_bar"}, "oc_bar2": {"do_bar2"}, "oc_baz2": {"do_baz2"}},
								"label_aaa": {"oc_aaa": {"do_aaa"}, "oc_bbb": {"do_bbb"}},
							},
						},
					},
				}
			},
			assert: func(profile client.Object) error {
				t.Helper()

				mergedProf := ifaceAsSortedSelinuxProfile(profile)
				require.Equal(t, selinuxprofileapi.Allow{
					"label_foo": {"oc_baz": {"do_baz"}, "oc_bar": {"do_bar"}, "oc_bar2": {"do_bar2"}, "oc_baz2": {"do_baz2"}},
					"label_aaa": {"oc_aaa": {"do_aaa"}, "oc_bbb": {"do_bbb"}},
				}, mergedProf.Spec.Allow)

				return nil
			},
		},
		{
			name: "Two apparmor profiles",
			prepare: func(t *testing.T) []client.Object {
				t.Helper()

				return []client.Object{
					&apparmorprofileapi.AppArmorProfile{
						ObjectMeta: metav1.ObjectMeta{
							Name: "test-foobarbaz1",
						},
						Spec: apparmorprofileapi.AppArmorProfileSpec{
							Abstract: apparmorprofileapi.AppArmorAbstract{
								Executable: &apparmorprofileapi.AppArmorExecutablesRules{
									AllowedExecutables: []string{"/execA", "/execB"},
									AllowedLibraries:   []string{"/libA"},
								},
								Filesystem: &apparmorprofileapi.AppArmorFsRules{
									ReadOnlyPaths:  []string{"/read1", "/merged-rw1"},
									WriteOnlyPaths: []string{"/write1", "/merged-rw2"},
									ReadWritePaths: []string{"/readwrite1"},
								},
								Network: &apparmorprofileapi.AppArmorNetworkRules{
									AllowRaw: func() *bool {
										b := true

										return &b
									}(),
								},
								Capability: &apparmorprofileapi.AppArmorCapabilityRules{
									AllowedCapabilities: []string{"sys_admin", "net_admin"},
								},
							},
						},
					},
					&apparmorprofileapi.AppArmorProfile{
						ObjectMeta: metav1.ObjectMeta{
							Name: "test-foobarbaz2",
						},
						Spec: apparmorprofileapi.AppArmorProfileSpec{
							Abstract: apparmorprofileapi.AppArmorAbstract{
								Executable: &apparmorprofileapi.AppArmorExecutablesRules{
									AllowedExecutables: []string{"/execA", "/execC"},
								},
								Filesystem: &apparmorprofileapi.AppArmorFsRules{
									WriteOnlyPaths: []string{"/merged-rw1"},
									ReadWritePaths: []string{"/merged-rw2"},
								},
								Network: &apparmorprofileapi.AppArmorNetworkRules{
									AllowRaw: func() *bool {
										b := false

										return &b
									}(),
									Protocols: &apparmorprofileapi.AppArmorAllowedProtocols{
										AllowTCP: func() *bool {
											b := true

											return &b
										}(),
									},
								},
								Capability: &apparmorprofileapi.AppArmorCapabilityRules{
									AllowedCapabilities: []string{"net_admin", "net_raw"},
								},
							},
						},
					},
				}
			},
			assert: func(profile client.Object) error {
				t.Helper()

				prof, ok := profile.(*apparmorprofileapi.AppArmorProfile)
				require.True(t, ok)

				require.Equal(t, apparmorprofileapi.AppArmorAbstract{
					Executable: &apparmorprofileapi.AppArmorExecutablesRules{
						AllowedExecutables: []string{"/execA", "/execB", "/execC"},
						AllowedLibraries:   []string{"/libA"},
					},
					Filesystem: &apparmorprofileapi.AppArmorFsRules{
						ReadOnlyPaths:  []string{"/read1"},
						WriteOnlyPaths: []string{"/write1"},
						ReadWritePaths: []string{"/merged-rw1", "/merged-rw2", "/readwrite1"},
					},
					Network: &apparmorprofileapi.AppArmorNetworkRules{
						AllowRaw: func() *bool {
							b := true

							return &b
						}(),
						Protocols: &apparmorprofileapi.AppArmorAllowedProtocols{
							AllowTCP: func() *bool {
								b := true

								return &b
							}(),
						},
					},
					Capability: &apparmorprofileapi.AppArmorCapabilityRules{
						AllowedCapabilities: []string{"net_admin", "net_raw", "sys_admin"},
					},
				}, prof.Spec.Abstract)

				return nil
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			partialProfiles := tc.prepare(t)
			mergedProfIface, err := MergeProfiles(partialProfiles)
			require.NoError(t, err)
			err = tc.assert(mergedProfIface)
			require.NoError(t, err)
		})
	}
}

func TestNormalizeSeccompProfile(t *testing.T) {
	t.Parallel()

	profile := &seccompprofile.SeccompProfile{
		Spec: seccompprofile.SeccompProfileSpec{
			DefaultAction: seccompprofile.ActErrno,
			Syscalls: []seccompprofile.Syscall{
				{
					Names:  []string{"write", "read"},
					Action: seccompprofile.ActAllow,
				},
			},
		},
	}

	require.NoError(t, NormalizeProfile(profile))
	require.Len(t, profile.Spec.Syscalls, 1)
	require.Equal(t, []string{"read", "write"}, profile.Spec.Syscalls[0].Names)
}

func TestNormalizeAppArmorProfile(t *testing.T) {
	t.Parallel()

	profile := &apparmorprofileapi.AppArmorProfile{
		Spec: apparmorprofileapi.AppArmorProfileSpec{
			Abstract: apparmorprofileapi.AppArmorAbstract{
				Executable: &apparmorprofileapi.AppArmorExecutablesRules{
					AllowedExecutables: []string{"/z-exec", "/a-exec"},
					AllowedLibraries:   []string{"/z-lib", "/a-lib"},
				},
				Filesystem: &apparmorprofileapi.AppArmorFsRules{
					ReadOnlyPaths:  []string{"/z", "/a//b"},
					WriteOnlyPaths: []string{"/y", "/c"},
					ReadWritePaths: []string{"/x", "/d"},
				},
				Capability: &apparmorprofileapi.AppArmorCapabilityRules{
					AllowedCapabilities: []string{"sys_admin", "CHOWN", "chown"},
				},
				Ptrace: &apparmorprofileapi.AppArmorPtraceRules{
					AllowedAccess: []apparmorprofileapi.AppArmorPtraceAccess{
						apparmorprofileapi.AppArmorPtraceAccessTrace,
						apparmorprofileapi.AppArmorPtraceAccessRead,
						apparmorprofileapi.AppArmorPtraceAccessTrace,
					},
				},
			},
		},
	}

	require.NoError(t, NormalizeProfile(profile))

	a := profile.Spec.Abstract
	require.Equal(t, []string{"/a-exec", "/z-exec"}, a.Executable.AllowedExecutables)
	require.Equal(t, []string{"/a-lib", "/z-lib"}, a.Executable.AllowedLibraries)
	require.Equal(t, []string{"/a/b", "/z"}, a.Filesystem.ReadOnlyPaths)
	require.Equal(t, []string{"/c", "/y"}, a.Filesystem.WriteOnlyPaths)
	require.Equal(t, []string{"/d", "/x"}, a.Filesystem.ReadWritePaths)
	require.Equal(t, []string{"chown", "sys_admin"}, a.Capability.AllowedCapabilities)
	require.Equal(t, []apparmorprofileapi.AppArmorPtraceAccess{
		apparmorprofileapi.AppArmorPtraceAccessRead,
		apparmorprofileapi.AppArmorPtraceAccessTrace,
	}, a.Ptrace.AllowedAccess)
}

// A merged AppArmor profile equals its normalized base when the base already
// allows everything, so that spoc merge --check reports no difference.
func TestNormalizeAppArmorProfileMatchesMerge(t *testing.T) {
	t.Parallel()

	newProfile := func(abstract apparmorprofileapi.AppArmorAbstract) *apparmorprofileapi.AppArmorProfile {
		return &apparmorprofileapi.AppArmorProfile{
			Spec: apparmorprofileapi.AppArmorProfileSpec{Abstract: abstract},
		}
	}

	base := newProfile(apparmorprofileapi.AppArmorAbstract{
		Filesystem: &apparmorprofileapi.AppArmorFsRules{
			// The merger spells it /a/b.
			ReadOnlyPaths: []string{"/a//b"},
		},
		Capability: &apparmorprofileapi.AppArmorCapabilityRules{
			AllowedCapabilities: []string{"sys_admin", "chown"},
		},
		Ptrace: &apparmorprofileapi.AppArmorPtraceRules{
			AllowedAccess: []apparmorprofileapi.AppArmorPtraceAccess{
				apparmorprofileapi.AppArmorPtraceAccessTrace,
				apparmorprofileapi.AppArmorPtraceAccessRead,
			},
			Peer: "@{profile_name}",
		},
	})
	other := newProfile(apparmorprofileapi.AppArmorAbstract{
		Capability: &apparmorprofileapi.AppArmorCapabilityRules{
			AllowedCapabilities: []string{"chown"},
		},
		Ptrace: &apparmorprofileapi.AppArmorPtraceRules{
			AllowedAccess: []apparmorprofileapi.AppArmorPtraceAccess{
				apparmorprofileapi.AppArmorPtraceAccessRead,
			},
			Peer: "@{profile_name}",
		},
	})

	normalizedBase := base.DeepCopy()
	require.NoError(t, NormalizeProfile(normalizedBase))

	merged, err := MergeProfiles([]client.Object{base, other})
	require.NoError(t, err)
	require.NoError(t, NormalizeProfile(merged))
	require.Equal(t, normalizedBase, merged)
}

// A merged seccomp profile equals its normalized base when the base already
// kills on every syscall the other profile does, so that spoc merge --check
// reports no difference.
func TestNormalizeSeccompProfileMatchesMerge(t *testing.T) {
	t.Parallel()

	newProfile := func(syscalls ...seccompprofile.Syscall) *seccompprofile.SeccompProfile {
		return &seccompprofile.SeccompProfile{
			Spec: seccompprofile.SeccompProfileSpec{
				DefaultAction: seccompprofile.ActErrno,
				Syscalls:      syscalls,
			},
		}
	}

	for _, tc := range []struct {
		name        string
		base, other *seccompprofile.SeccompProfile
	}{
		{
			name: "kill process on the same syscalls",
			base: newProfile(
				seccompprofile.Syscall{Names: []string{"x", "y"}, Action: seccompprofile.ActKillProcess},
				seccompprofile.Syscall{Names: []string{"read"}, Action: seccompprofile.ActAllow},
			),
			other: newProfile(
				seccompprofile.Syscall{Names: []string{"y"}, Action: seccompprofile.ActKillProcess},
			),
		},
		{
			// Killing the thread is less restrictive, which a union keeps.
			name: "kill thread where the other kills the process",
			base: newProfile(
				seccompprofile.Syscall{Names: []string{"x"}, Action: seccompprofile.ActKillThread},
			),
			other: newProfile(
				seccompprofile.Syscall{Names: []string{"x"}, Action: seccompprofile.ActKillProcess},
			),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			normalizedBase := tc.base.DeepCopy()
			require.NoError(t, NormalizeProfile(normalizedBase))

			merged, err := MergeProfiles([]client.Object{tc.base, tc.other})
			require.NoError(t, err)
			require.NoError(t, NormalizeProfile(merged))
			require.Equal(t, normalizedBase, merged)
		})
	}
}

func TestNormalizeCheckIdempotent(t *testing.T) {
	t.Parallel()

	profile := &seccompprofile.SeccompProfile{
		Spec: seccompprofile.SeccompProfileSpec{
			DefaultAction: seccompprofile.ActErrno,
			Syscalls: []seccompprofile.Syscall{
				{Names: []string{"read"}, Action: seccompprofile.ActAllow},
				{Names: []string{"write"}, Action: seccompprofile.ActAllow},
			},
		},
	}

	require.NoError(t, NormalizeProfile(profile))

	base := profile.DeepCopy()

	require.NoError(t, NormalizeProfile(profile))
	require.True(t, reflect.DeepEqual(base, profile))
}

func TestNormalizeCheckMergeComparison(t *testing.T) {
	t.Parallel()

	profiles := []client.Object{
		&seccompprofile.SeccompProfile{
			ObjectMeta: metav1.ObjectMeta{Name: "base"},
			Spec: seccompprofile.SeccompProfileSpec{
				DefaultAction: seccompprofile.ActErrno,
				Syscalls: []seccompprofile.Syscall{
					{Names: []string{"read", "write"}, Action: seccompprofile.ActAllow},
				},
			},
		},
	}

	base, ok := profiles[0].DeepCopyObject().(client.Object)
	require.True(t, ok)
	require.NoError(t, NormalizeProfile(base))

	merged, err := MergeProfiles(profiles)
	require.NoError(t, err)
	require.NoError(t, NormalizeProfile(merged))

	require.True(t, reflect.DeepEqual(base, merged))
}

// A partial profile without allow rules has a nil map after a round trip
// through the API server, which must not panic as the merge target.
func TestMergeSelinuxProfileWithoutAllow(t *testing.T) {
	t.Parallel()

	empty := &mergeableSelinuxProfile{}
	other := &mergeableSelinuxProfile{SelinuxProfile: selinuxprofileapi.SelinuxProfile{
		Spec: selinuxprofileapi.SelinuxProfileSpec{
			Allow: selinuxprofileapi.Allow{
				"self": {"file": {"read"}},
			},
		},
	}}

	require.NoError(t, empty.merge(other))
	require.Equal(t, selinuxprofileapi.PermissionSet{"read"}, empty.Spec.Allow["self"]["file"])

	require.NoError(t, other.merge(&mergeableSelinuxProfile{}))
	require.Len(t, other.Spec.Allow, 1)
}

// A partial profile only adds a permission once, even if it lists it twice.
func TestMergeSelinuxProfileDuplicatePermissions(t *testing.T) {
	t.Parallel()

	base := &mergeableSelinuxProfile{SelinuxProfile: selinuxprofileapi.SelinuxProfile{
		Spec: selinuxprofileapi.SelinuxProfileSpec{
			Allow: selinuxprofileapi.Allow{"self": {"file": {"read"}}},
		},
	}}
	other := &mergeableSelinuxProfile{SelinuxProfile: selinuxprofileapi.SelinuxProfile{
		Spec: selinuxprofileapi.SelinuxProfileSpec{
			Allow: selinuxprofileapi.Allow{
				"self":  {"file": {"read", "write", "write"}},
				"other": {"dir": {"search", "search"}},
			},
		},
	}}

	require.NoError(t, base.merge(other))
	require.Equal(t, selinuxprofileapi.Allow{
		"self":  {"file": {"read", "write"}},
		"other": {"dir": {"search"}},
	}, base.Spec.Allow)
}

// Partial profiles recorded on nodes of different architectures each list the
// architecture of their node, the merged profile needs all of them.
func TestMergeSeccompProfileArchitectures(t *testing.T) {
	t.Parallel()

	const (
		arm64 seccompprofile.Arch = "SCMP_ARCH_AARCH64"
		x86   seccompprofile.Arch = "SCMP_ARCH_X86"
		amd64 seccompprofile.Arch = "SCMP_ARCH_X86_64"
	)

	profile := func(archs ...seccompprofile.Arch) client.Object {
		return &seccompprofile.SeccompProfile{Spec: seccompprofile.SeccompProfileSpec{
			DefaultAction: seccompprofile.ActErrno,
			Architectures: archs,
		}}
	}

	merged, err := MergeProfiles([]client.Object{
		profile(amd64, x86), profile(arm64), profile(amd64), profile(),
	})
	require.NoError(t, err)

	sp, ok := merged.(*seccompprofile.SeccompProfile)
	require.True(t, ok)
	require.Equal(t, []seccompprofile.Arch{arm64, x86, amd64}, sp.Spec.Architectures)

	// The check of spoc merge compares normalized profiles.
	normalized, ok := profile(amd64, arm64, amd64).(*seccompprofile.SeccompProfile)
	require.True(t, ok)
	require.NoError(t, NormalizeProfile(normalized))
	require.Equal(t, []seccompprofile.Arch{arm64, amd64}, normalized.Spec.Architectures)

	merged, err = MergeProfiles([]client.Object{profile(), profile()})
	require.NoError(t, err)

	sp, ok = merged.(*seccompprofile.SeccompProfile)
	require.True(t, ok)
	require.Empty(t, sp.Spec.Architectures)
}

// SpecBaseOf returns the base spec of every profile kind, which the profiles
// get disabled through after their recording.
func TestSpecBaseOf(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		profile client.Object
		state   func(client.Object) profilebase.SpecState
	}{
		"seccomp": {
			profile: &seccompprofile.SeccompProfile{},
			state: func(obj client.Object) profilebase.SpecState {
				if prf, ok := obj.(*seccompprofile.SeccompProfile); ok {
					return prf.Spec.State
				}

				return ""
			},
		},
		"SELinux": {
			profile: &selinuxprofileapi.SelinuxProfile{},
			state: func(obj client.Object) profilebase.SpecState {
				if prf, ok := obj.(*selinuxprofileapi.SelinuxProfile); ok {
					return prf.Spec.State
				}

				return ""
			},
		},
		"AppArmor": {
			profile: &apparmorprofileapi.AppArmorProfile{},
			state: func(obj client.Object) profilebase.SpecState {
				if prf, ok := obj.(*apparmorprofileapi.AppArmorProfile); ok {
					return prf.Spec.State
				}

				return ""
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			SpecBaseOf(tc.profile).State = profilebase.SpecStateDisabled
			require.Equal(t, profilebase.SpecStateDisabled, tc.state(tc.profile))
		})
	}

	// A profile of another kind does not change anything.
	SpecBaseOf(&metav1.PartialObjectMetadata{}).State = profilebase.SpecStateDisabled
}
