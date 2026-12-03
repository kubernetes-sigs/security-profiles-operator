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

package util

import (
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"github.com/stretchr/testify/require"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/security-profiles-merger/seccomp"

	seccompprofileapi "sigs.k8s.io/security-profiles-operator/api/seccompprofile/v1"
)

func TestUnionSyscalls(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name            string
		baseSyscalls    []seccompprofileapi.Syscall
		appliedSyscalls []seccompprofileapi.Syscall
		want            []seccompprofileapi.Syscall
	}{
		{
			name:            "BothEmpty",
			baseSyscalls:    []seccompprofileapi.Syscall{},
			appliedSyscalls: []seccompprofileapi.Syscall{},
			want:            []seccompprofileapi.Syscall{},
		},
		{
			name:         "BaseEmpty",
			baseSyscalls: []seccompprofileapi.Syscall{},
			appliedSyscalls: []seccompprofileapi.Syscall{
				{
					Names:  []string{"a", "b", "c"},
					Action: seccompprofileapi.ActAllow,
				},
			},
			want: []seccompprofileapi.Syscall{
				{Names: []string{"a", "b", "c"}, Action: seccompprofileapi.ActAllow},
			},
		},
		{
			name: "AppliedEmpty",
			baseSyscalls: []seccompprofileapi.Syscall{
				{
					Names:  []string{"a", "b", "c"},
					Action: seccompprofileapi.ActAllow,
				},
			},
			appliedSyscalls: []seccompprofileapi.Syscall{},
			want: []seccompprofileapi.Syscall{
				{Names: []string{"a", "b", "c"}, Action: seccompprofileapi.ActAllow},
			},
		},
		{
			name: "Args",
			baseSyscalls: []seccompprofileapi.Syscall{
				{
					Names:  []string{"a", "b", "c"},
					Action: seccompprofileapi.ActAllow,
					Args: []seccompprofileapi.Arg{
						{Index: ptr.To[int32](1), Value: 2, Op: seccompprofileapi.OpEqualTo},
					},
				},
			},
			appliedSyscalls: []seccompprofileapi.Syscall{
				{
					Names:  []string{"a", "b", "c"},
					Action: seccompprofileapi.ActAllow,
					Args: []seccompprofileapi.Arg{
						{Index: ptr.To[int32](2), Value: 3, Op: seccompprofileapi.OpEqualTo},
					},
				},
			},
			want: []seccompprofileapi.Syscall{
				{
					Names:  []string{"a", "b", "c"},
					Action: seccompprofileapi.ActAllow,
					Args: []seccompprofileapi.Arg{
						{Index: ptr.To[int32](1), Value: 2, Op: seccompprofileapi.OpEqualTo},
					},
				},
				{
					Names:  []string{"a", "b", "c"},
					Action: seccompprofileapi.ActAllow,
					Args: []seccompprofileapi.Arg{
						{Index: ptr.To[int32](2), Value: 3, Op: seccompprofileapi.OpEqualTo},
					},
				},
			},
		},
		{
			name: "DifferentActionsPicksLessRestrictive",
			baseSyscalls: []seccompprofileapi.Syscall{
				{
					Names:  []string{"a", "b", "c"},
					Action: seccompprofileapi.ActAllow,
				},
			},
			appliedSyscalls: []seccompprofileapi.Syscall{
				{
					Names:  []string{"a", "b", "c"},
					Action: seccompprofileapi.ActLog,
				},
			},
			want: []seccompprofileapi.Syscall{
				{Names: []string{"a", "b", "c"}, Action: seccompprofileapi.ActAllow},
			},
		},
		{
			name: "SameActionUniqueNames",
			baseSyscalls: []seccompprofileapi.Syscall{
				{
					Names:  []string{"a", "c", "b"},
					Action: seccompprofileapi.ActAllow,
				},
			},
			appliedSyscalls: []seccompprofileapi.Syscall{
				{
					Names:  []string{"d", "f", "e"},
					Action: seccompprofileapi.ActAllow,
				},
			},
			want: []seccompprofileapi.Syscall{
				{Names: []string{"a", "b", "c", "d", "e", "f"}, Action: seccompprofileapi.ActAllow},
			},
		},
		{
			name: "OverlappingNamesDeduplicatedAndNormalized",
			baseSyscalls: []seccompprofileapi.Syscall{
				{
					Names:  []string{"a", "b", "c"},
					Action: seccompprofileapi.ActAllow,
				},
				{
					Names:  []string{"x", "y", "z"},
					Action: seccompprofileapi.ActLog,
				},
			},
			appliedSyscalls: []seccompprofileapi.Syscall{
				{
					Names:  []string{"b", "c", "d"},
					Action: seccompprofileapi.ActAllow,
				},
				{
					Names:  []string{"x", "y", "z"},
					Action: seccompprofileapi.ActLog,
				},
			},
			want: []seccompprofileapi.Syscall{
				{Names: []string{"a", "b", "c", "d"}, Action: seccompprofileapi.ActAllow},
				{Names: []string{"x", "y", "z"}, Action: seccompprofileapi.ActLog},
			},
		},
		{
			name: "KillProcessKeptWhereNothingAllows",
			baseSyscalls: []seccompprofileapi.Syscall{
				{
					Names:  []string{"a", "b"},
					Action: seccompprofileapi.ActKillProcess,
				},
			},
			appliedSyscalls: []seccompprofileapi.Syscall{
				{
					Names:  []string{"b", "c"},
					Action: seccompprofileapi.ActAllow,
				},
			},
			want: []seccompprofileapi.Syscall{
				{Names: []string{"a"}, Action: seccompprofileapi.ActKillProcess},
				{Names: []string{"b", "c"}, Action: seccompprofileapi.ActAllow},
			},
		},
		{
			// The other values of the argument keep getting killed, rather
			// than falling through to the default of the profile.
			name: "KillProcessKeptNextToCondition",
			baseSyscalls: []seccompprofileapi.Syscall{
				{Names: []string{"ptrace"}, Action: seccompprofileapi.ActKillProcess},
			},
			appliedSyscalls: []seccompprofileapi.Syscall{
				conditional("ptrace", seccompprofileapi.ActErrno, 1, seccompprofileapi.OpEqualTo),
			},
			want: []seccompprofileapi.Syscall{
				conditional("ptrace", seccompprofileapi.ActErrno, 1, seccompprofileapi.OpEqualTo),
				conditional(
					"ptrace",
					seccompprofileapi.ActKillProcess,
					1,
					seccompprofileapi.OpNotEqual,
				),
			},
		},
		{
			name: "ConditionalKillProcessKept",
			baseSyscalls: []seccompprofileapi.Syscall{
				conditional(
					"ptrace",
					seccompprofileapi.ActKillProcess,
					2,
					seccompprofileapi.OpEqualTo,
				),
			},
			appliedSyscalls: []seccompprofileapi.Syscall{
				conditional("ptrace", seccompprofileapi.ActErrno, 1, seccompprofileapi.OpEqualTo),
			},
			want: []seccompprofileapi.Syscall{
				conditional("ptrace", seccompprofileapi.ActErrno, 1, seccompprofileapi.OpEqualTo),
				conditional(
					"ptrace",
					seccompprofileapi.ActKillProcess,
					2,
					seccompprofileapi.OpEqualTo,
				),
			},
		},
		{
			// Both lists kill the process on y, which the result names once,
			// grouped with x as the base profile groups them.
			name: "KillProcessGroupedOnce",
			baseSyscalls: []seccompprofileapi.Syscall{
				{Names: []string{"x", "y"}, Action: seccompprofileapi.ActKillProcess},
			},
			appliedSyscalls: []seccompprofileapi.Syscall{
				{Names: []string{"y"}, Action: seccompprofileapi.ActKillProcess},
			},
			want: []seccompprofileapi.Syscall{
				{Names: []string{"x", "y"}, Action: seccompprofileapi.ActKillProcess},
			},
		},
		{
			// A syscall with entries of both kill actions keeps the less
			// restrictive one, as a union picks it.
			name: "KillThreadAndKillProcess",
			baseSyscalls: []seccompprofileapi.Syscall{
				{Names: []string{"a", "c"}, Action: seccompprofileapi.ActKill},
				conditional("c", seccompprofileapi.ActKillProcess, 1, seccompprofileapi.OpEqualTo),
			},
			appliedSyscalls: []seccompprofileapi.Syscall{
				{Names: []string{"b"}, Action: seccompprofileapi.ActAllow},
				{Names: []string{"x"}, Action: seccompprofileapi.ActKillProcess},
			},
			want: []seccompprofileapi.Syscall{
				{Names: []string{"a", "c"}, Action: seccompprofileapi.ActKill},
				{Names: []string{"b"}, Action: seccompprofileapi.ActAllow},
				{Names: []string{"x"}, Action: seccompprofileapi.ActKillProcess},
			},
		},
		{
			name: "KillThreadAndKillProcessOnConditions",
			baseSyscalls: []seccompprofileapi.Syscall{
				conditional("x", seccompprofileapi.ActKillProcess, 1, seccompprofileapi.OpEqualTo),
			},
			appliedSyscalls: []seccompprofileapi.Syscall{
				conditional("x", seccompprofileapi.ActKillThread, 2, seccompprofileapi.OpEqualTo),
			},
			want: []seccompprofileapi.Syscall{
				conditional("x", seccompprofileapi.ActKillProcess, 1, seccompprofileapi.OpEqualTo),
				conditional("x", seccompprofileapi.ActKill, 2, seccompprofileapi.OpEqualTo),
			},
		},
		{
			name: "KillProcessAndConditionalKillThread",
			baseSyscalls: []seccompprofileapi.Syscall{
				{Names: []string{"x"}, Action: seccompprofileapi.ActKillProcess},
			},
			appliedSyscalls: []seccompprofileapi.Syscall{
				conditional("x", seccompprofileapi.ActKillThread, 2, seccompprofileapi.OpEqualTo),
			},
			want: []seccompprofileapi.Syscall{
				conditional("x", seccompprofileapi.ActKill, 2, seccompprofileapi.OpEqualTo),
				conditional("x", seccompprofileapi.ActKillProcess, 2, seccompprofileapi.OpNotEqual),
			},
		},
		{
			// With SCMP_ACT_TRAP in use as well, no action is left to merge
			// SCMP_ACT_KILL as, and the kills become the less restrictive
			// SCMP_ACT_KILL.
			name: "KillProcessKillThreadAndTrap",
			baseSyscalls: []seccompprofileapi.Syscall{
				conditional("x", seccompprofileapi.ActKillProcess, 1, seccompprofileapi.OpEqualTo),
				conditional("x", seccompprofileapi.ActTrap, 3, seccompprofileapi.OpEqualTo),
			},
			appliedSyscalls: []seccompprofileapi.Syscall{
				conditional("x", seccompprofileapi.ActKillThread, 2, seccompprofileapi.OpEqualTo),
			},
			want: []seccompprofileapi.Syscall{
				conditional("x", seccompprofileapi.ActKill, 1, seccompprofileapi.OpEqualTo),
				conditional("x", seccompprofileapi.ActKill, 2, seccompprofileapi.OpEqualTo),
				conditional("x", seccompprofileapi.ActTrap, 3, seccompprofileapi.OpEqualTo),
			},
		},
		{
			// x86_64 merges the two as one syscall, which only the PowerPC
			// architectures have, as two.
			name: "AliasedSyscallsKeptApart",
			baseSyscalls: []seccompprofileapi.Syscall{
				{Names: []string{"read", "switch_endian"}, Action: seccompprofileapi.ActAllow},
			},
			appliedSyscalls: []seccompprofileapi.Syscall{
				{Names: []string{"sys_debug_setcontext"}, Action: seccompprofileapi.ActErrno},
			},
			want: []seccompprofileapi.Syscall{
				{Names: []string{"read", "switch_endian"}, Action: seccompprofileapi.ActAllow},
				{Names: []string{"sys_debug_setcontext"}, Action: seccompprofileapi.ActErrno},
			},
		},
		{
			name: "AliasedSyscallNotAdded",
			baseSyscalls: []seccompprofileapi.Syscall{
				{Names: []string{"switch_endian"}, Action: seccompprofileapi.ActAllow},
			},
			want: []seccompprofileapi.Syscall{
				{Names: []string{"switch_endian"}, Action: seccompprofileapi.ActAllow},
			},
		},
		{
			// The merge is done for x86_64 on every machine. Where the native
			// architecture multiplexes socket, like s390x, the merger would
			// collapse the rules to an unconditional SCMP_ACT_ALLOW.
			name: "MultiplexedSyscallKept",
			baseSyscalls: []seccompprofileapi.Syscall{
				conditional("socket", seccompprofileapi.ActAllow, 1, seccompprofileapi.OpEqualTo),
			},
			appliedSyscalls: []seccompprofileapi.Syscall{
				conditional("socket", seccompprofileapi.ActErrno, 1, seccompprofileapi.OpNotEqual),
			},
			want: []seccompprofileapi.Syscall{
				conditional("socket", seccompprofileapi.ActAllow, 1, seccompprofileapi.OpEqualTo),
				conditional("socket", seccompprofileapi.ActErrno, 1, seccompprofileapi.OpNotEqual),
			},
		},
		{
			name: "Notify",
			baseSyscalls: []seccompprofileapi.Syscall{
				{
					Names:  []string{"a"},
					Action: seccompprofileapi.ActNotify,
				},
			},
			appliedSyscalls: []seccompprofileapi.Syscall{
				{
					Names:  []string{"b"},
					Action: seccompprofileapi.ActAllow,
				},
			},
			want: []seccompprofileapi.Syscall{
				{Names: []string{"a"}, Action: seccompprofileapi.ActNotify},
				{Names: []string{"b"}, Action: seccompprofileapi.ActAllow},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := UnionSyscalls(tc.baseSyscalls, tc.appliedSyscalls)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

// conditional returns an entry for the syscall with the action, applying where
// the first argument compares to the value with the operator.
func conditional(
	name string, action seccompprofileapi.Action, value int64, op seccompprofileapi.Operator,
) seccompprofileapi.Syscall {
	return seccompprofileapi.Syscall{
		Names:  []string{name},
		Action: action,
		Args:   []seccompprofileapi.Arg{{Index: ptr.To[int32](0), Value: value, Op: op}},
	}
}

// A base profile pulled from a registry skips the CRD validation, a negative
// value must fail the merge instead of wrapping around.
func TestUnionSyscallsNegativeValue(t *testing.T) {
	t.Parallel()

	base := []seccompprofileapi.Syscall{{
		Names:  []string{"personality"},
		Action: seccompprofileapi.ActAllow,
		Args: []seccompprofileapi.Arg{
			{Index: ptr.To[int32](0), Value: -1, Op: seccompprofileapi.OpEqualTo},
		},
	}}
	applied := []seccompprofileapi.Syscall{{
		Names:  []string{"read"},
		Action: seccompprofileapi.ActAllow,
	}}

	_, err := UnionSyscalls(base, applied)
	require.ErrorIs(t, err, ErrSeccompArgOutOfRange)
	require.ErrorContains(t, err, "negative value -1")

	_, err = UnionSyscalls(applied, base)
	require.ErrorIs(t, err, ErrSeccompArgOutOfRange)
}

// The lists get loaded on nodes of every architecture, so the merge must not
// depend on the machine it runs on. A merge for s390x collapses the rules of
// MultiplexedSyscallKept, which the merge for x86_64 keeps, and on x86_64 the
// aliased syscalls are one.
func TestUnionSyscallsIndependentOfHost(t *testing.T) {
	t.Parallel()

	require.Equal(t, seccomp.ForArch(specs.ArchX86_64), unionOptions)
	require.Equal(t, seccomp.ForArch(specs.ArchPPC64LE), aliasOptions)

	socket := func(action specs.LinuxSeccompAction, op specs.LinuxSeccompOperator) []specs.LinuxSyscall {
		return []specs.LinuxSyscall{{
			Names:  []string{"socket"},
			Action: action,
			Args:   []specs.LinuxSeccompArg{{Index: 0, Value: 1, Op: op}},
		}}
	}
	allow := socket(specs.ActAllow, specs.OpEqualTo)
	deny := socket(specs.ActErrno, specs.OpNotEqual)

	merged, err := unionSyscallLists(seccomp.ForArch(specs.ArchS390X), aliasOptions, allow, deny)
	require.NoError(t, err)
	require.Len(t, merged, 1)
	require.Empty(t, merged[0].Args)

	merged, err = unionSyscallLists(unionOptions, aliasOptions, allow, deny)
	require.NoError(t, err)
	require.Len(t, merged, 2)

	aliased := []specs.LinuxSyscall{{Names: []string{"switch_endian"}, Action: specs.ActAllow}}

	merged, err = unionSyscallLists(unionOptions, unionOptions, aliased, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"switch_endian", "sys_debug_setcontext"}, merged[0].Names)

	merged, err = unionSyscallLists(unionOptions, aliasOptions, aliased, nil)
	require.NoError(t, err)
	require.Equal(t, aliased, merged)
}
