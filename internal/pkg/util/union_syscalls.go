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
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"sigs.k8s.io/security-profiles-merger/seccomp"

	seccompprofile "sigs.k8s.io/security-profiles-operator/api/seccompprofile/v1"
)

// unionDefaultAction is the default of the profiles the syscall lists are
// merged in. The merger reads a list relative to a default more restrictive
// than every action in it, as in an allowlist, and leaves out the entries
// equal to it. No action is more restrictive than SCMP_ACT_KILL_PROCESS, so
// the kill actions are merged as other actions, see killActions.
const unionDefaultAction = specs.ActKillProcess

// unionListenerPath is set on the profiles the syscall lists are merged in
// where an entry notifies, which the merger refuses without a listener. Only
// the syscalls of the result are kept.
const unionListenerPath = "/run/seccomp-listener.sock"

// unionOptions name the node the syscall lists are merged for. The lists name
// no architectures and the result is loaded on nodes of any architecture, so
// it must not depend on the machine the merge runs on. Where the native
// architecture multiplexes the socket and IPC syscalls, like s390x and
// ppc64le, or is a 32-bit one, the merger collapses conditional rules to their
// least restrictive action. x86_64 does neither, so the merge keeps the rules
// as the lists write them, except for the aliasedSyscalls.
var unionOptions = seccomp.ForArch(specs.ArchX86_64)

// aliasedSyscalls are the syscalls libseccomp gives one pseudo number on the
// architectures which have neither of them, x86_64 included, so the merger
// merges them as one syscall for those. Only the PowerPC architectures have
// them, as different syscalls, so they are merged for ppc64le (aliasOptions)
// apart from the other syscalls, which keeps their rules apart as the lists
// write them. Neither is multiplexed, so ppc64le changes nothing else about
// them.
var aliasedSyscalls = map[string]bool{
	"switch_endian":        true,
	"sys_debug_setcontext": true,
}

// aliasOptions name the node the aliasedSyscalls are merged for.
var aliasOptions = seccomp.ForArch(specs.ArchPPC64LE)

// UnionSyscalls merges two lists of syscalls into one, so that the result
// allows what either of them allows. Like the lists, the result is read
// relative to a default more restrictive than every action in it.
//
// The kill actions of a syscall are merged as the next actions in the order
// of the merger, see killActions, and get their action back afterwards,
// because the merger leaves out the entries equal to its default. That keeps
// them where the other list names the same syscall with a condition:
// SCMP_ACT_KILL_PROCESS on ptrace merged with SCMP_ACT_ERRNO on ptrace with
// arg0 == 1 kills the process for every other value of arg0.
func UnionSyscalls(
	syscalls, appliedSyscalls []seccompprofile.Syscall,
) ([]seccompprofile.Syscall, error) {
	left, err := syscallsToOCI(syscalls)
	if err != nil {
		return nil, err
	}

	right, err := syscallsToOCI(appliedSyscalls)
	if err != nil {
		return nil, err
	}

	merged, err := unionSyscallLists(unionOptions, aliasOptions, left, right)
	if err != nil {
		return nil, err
	}

	return syscallsFromOCI(merged)
}

// unionSyscallLists merges two lists of syscalls, the aliasedSyscalls for the
// node aliases names and the others for the node rest names.
func unionSyscallLists(
	rest, aliases seccomp.Options, left, right []specs.LinuxSyscall,
) ([]specs.LinuxSyscall, error) {
	kills := killActionsOf(left, right)

	restLeft, aliasLeft := splitAliased(kills.forward(left))
	restRight, aliasRight := splitAliased(kills.forward(right))

	merged, err := unionSyscallsFor(rest, restLeft, restRight)
	if err != nil {
		return nil, err
	}

	mergedAliases, err := unionSyscallsFor(aliases, aliasLeft, aliasRight)
	if err != nil {
		return nil, err
	}

	return regroupSyscalls(kills.backward(slices.Concat(merged, mergedAliases))), nil
}

// unionSyscallsFor merges two lists of syscalls for the node options names.
func unionSyscallsFor(
	options seccomp.Options, left, right []specs.LinuxSyscall,
) ([]specs.LinuxSyscall, error) {
	if len(left) == 0 && len(right) == 0 {
		return nil, nil
	}

	listenerPath := ""
	if notifies(left) || notifies(right) {
		listenerPath = unionListenerPath
	}

	merged, err := options.Union(
		unionProfile(left, listenerPath), unionProfile(right, listenerPath),
	)
	if err != nil {
		return nil, fmt.Errorf("union syscalls: %w", err)
	}

	return merged.Syscalls, nil
}

// splitAliased returns the entries for the syscalls which are not
// aliasedSyscalls and those for the aliasedSyscalls.
func splitAliased(syscalls []specs.LinuxSyscall) (rest, aliased []specs.LinuxSyscall) {
	for _, sc := range syscalls {
		var restNames, aliasedNames []string

		for _, name := range sc.Names {
			if aliasedSyscalls[name] {
				aliasedNames = append(aliasedNames, name)
			} else {
				restNames = append(restNames, name)
			}
		}

		if len(restNames) > 0 {
			entry := sc
			entry.Names = restNames
			rest = append(rest, entry)
		}

		if len(aliasedNames) > 0 {
			entry := sc
			entry.Names = aliasedNames
			aliased = append(aliased, entry)
		}
	}

	return rest, aliased
}

// unionProfile returns the profile a list of syscalls is merged in.
func unionProfile(syscalls []specs.LinuxSyscall, listenerPath string) *specs.LinuxSeccomp {
	return &specs.LinuxSeccomp{
		DefaultAction: unionDefaultAction,
		ListenerPath:  listenerPath,
		Syscalls:      syscalls,
	}
}

func notifies(syscalls []specs.LinuxSyscall) bool {
	return slices.ContainsFunc(syscalls, func(sc specs.LinuxSyscall) bool {
		return sc.Action == specs.ActNotify
	})
}

// killActions maps the kill actions of each syscall to the actions they are
// merged as and back. The merger orders the actions SCMP_ACT_KILL_PROCESS,
// SCMP_ACT_KILL (alias SCMP_ACT_KILL_THREAD), SCMP_ACT_TRAP, SCMP_ACT_ERRNO
// and on, so for a syscall with entries with
//
//   - SCMP_ACT_KILL_PROCESS and no other kill action, it is merged as
//     SCMP_ACT_KILL;
//   - SCMP_ACT_KILL_PROCESS and SCMP_ACT_KILL, and none with SCMP_ACT_TRAP,
//     they are merged as SCMP_ACT_KILL and SCMP_ACT_TRAP.
//
// Both keep the order of the actions the syscall uses, so the merge picks
// between them as between the actions themselves, and the actions are mapped
// back exactly. A syscall with entries with all three actions has no free
// action to map to, so SCMP_ACT_KILL_PROCESS is merged as SCMP_ACT_KILL and
// stays that, the less restrictive one, as a union picks it.
type killActions map[string]killMapping

// actionMap maps seccomp actions to other seccomp actions.
type actionMap = map[specs.LinuxSeccompAction]specs.LinuxSeccompAction

// killMapping maps the actions of one syscall to the actions they are merged
// as (forward) and back (backward).
type killMapping struct {
	forward, backward actionMap
}

// killActionsOf returns the killActions for the syscalls of the lists.
func killActionsOf(lists ...[]specs.LinuxSyscall) killActions {
	used := map[string]map[specs.LinuxSeccompAction]bool{}

	for _, list := range lists {
		for _, sc := range list {
			action := sc.Action
			if action == specs.ActKillThread {
				action = specs.ActKill
			}

			for _, name := range sc.Names {
				if used[name] == nil {
					used[name] = map[specs.LinuxSeccompAction]bool{}
				}

				used[name][action] = true
			}
		}
	}

	kills := killActions{}

	for name, actions := range used {
		switch {
		case !actions[specs.ActKillProcess]:
		case !actions[specs.ActKill]:
			kills[name] = killMapping{
				forward:  actionMap{specs.ActKillProcess: specs.ActKill},
				backward: actionMap{specs.ActKill: specs.ActKillProcess},
			}
		case !actions[specs.ActTrap]:
			kills[name] = killMapping{
				forward: actionMap{
					specs.ActKillProcess: specs.ActKill,
					specs.ActKill:        specs.ActTrap,
					specs.ActKillThread:  specs.ActTrap,
				},
				backward: actionMap{
					specs.ActKill: specs.ActKillProcess,
					specs.ActTrap: specs.ActKill,
				},
			}
		default:
			kills[name] = killMapping{
				forward:  actionMap{specs.ActKillProcess: specs.ActKill},
				backward: nil,
			}
		}
	}

	return kills
}

// forward returns the entries with the actions they are merged as, one entry
// per name.
func (kills killActions) forward(syscalls []specs.LinuxSyscall) []specs.LinuxSyscall {
	return kills.mapActions(syscalls, func(mapping killMapping) actionMap {
		return mapping.forward
	})
}

// backward returns the merged entries with the actions they were merged as
// mapped back, one entry per name. The merger spells SCMP_ACT_KILL_THREAD as
// SCMP_ACT_KILL.
func (kills killActions) backward(syscalls []specs.LinuxSyscall) []specs.LinuxSyscall {
	return kills.mapActions(syscalls, func(mapping killMapping) actionMap {
		return mapping.backward
	})
}

func (kills killActions) mapActions(
	syscalls []specs.LinuxSyscall, actions func(killMapping) actionMap,
) []specs.LinuxSyscall {
	if len(kills) == 0 {
		return syscalls
	}

	result := make([]specs.LinuxSyscall, 0, len(syscalls))

	for _, sc := range syscalls {
		for _, name := range sc.Names {
			entry := sc
			entry.Names = []string{name}

			if mapped, ok := actions(kills[name])[sc.Action]; ok {
				entry.Action = mapped
			}

			result = append(result, entry)
		}
	}

	return result
}

// regroupSyscalls joins the entries with the same action, errno and arguments
// into one entry, with the names sorted, and sorts the entries as the merger
// sorts its result: by first name, then by arguments, action and errno. The
// merged lists of the aliasedSyscalls and the entries killActions maps need
// it. The merger gives the arguments in canonical order.
func regroupSyscalls(syscalls []specs.LinuxSyscall) []specs.LinuxSyscall {
	var result []specs.LinuxSyscall

	groups := map[string]int{}

	for _, sc := range syscalls {
		key := fmt.Sprintf("%s|%s|%s", sc.Action, errnoKey(sc.ErrnoRet), argsKey(sc.Args))

		idx, ok := groups[key]
		if !ok {
			idx = len(result)
			groups[key] = idx
			entry := sc
			entry.Names = nil
			result = append(result, entry)
		}

		result[idx].Names = append(result[idx].Names, sc.Names...)
	}

	for idx := range result {
		slices.Sort(result[idx].Names)
		result[idx].Names = slices.Compact(result[idx].Names)
	}

	slices.SortFunc(result, func(a, b specs.LinuxSyscall) int {
		return cmp.Or(
			strings.Compare(a.Names[0], b.Names[0]),
			strings.Compare(argsKey(a.Args), argsKey(b.Args)),
			strings.Compare(string(a.Action), string(b.Action)),
			compareErrno(a.ErrnoRet, b.ErrnoRet),
		)
	})

	return result
}

// argsKey spells the arguments as the merger does to sort its result.
func argsKey(args []specs.LinuxSeccompArg) string {
	var key strings.Builder

	for _, arg := range args {
		fmt.Fprintf(&key, "%d:%s:%d:%d;", arg.Index, arg.Op, arg.Value, arg.ValueTwo)
	}

	return key.String()
}

func errnoKey(errnoRet *uint) string {
	if errnoRet == nil {
		return ""
	}

	return strconv.FormatUint(uint64(*errnoRet), 10)
}

// compareErrno orders an unset errno before every value, as the merger does.
func compareErrno(a, b *uint) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return -1
	case b == nil:
		return 1
	default:
		return cmp.Compare(*a, *b)
	}
}
