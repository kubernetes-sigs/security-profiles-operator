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
	"fmt"
	"slices"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"sigs.k8s.io/security-profiles-merger/seccomp"

	seccompprofile "sigs.k8s.io/security-profiles-operator/api/seccompprofile/v1"
)

// unionDefaultAction is the default of the profiles the syscall lists are
// merged in. The merger reads a list relative to a default more restrictive
// than every action in it, as in an allowlist.
const unionDefaultAction = specs.ActKillProcess

// unionListenerPath is set on the profiles the syscall lists are merged in
// where an entry notifies, which the merger refuses without a listener. Only
// the syscalls of the result are kept.
const unionListenerPath = "/run/seccomp-listener.sock"

// UnionSyscalls merges two lists of syscalls into one.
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

	listenerPath := ""
	if notifies(left) || notifies(right) {
		listenerPath = unionListenerPath
	}

	merged, err := seccomp.Union(
		unionProfile(left, listenerPath), unionProfile(right, listenerPath),
	)
	if err != nil {
		return nil, fmt.Errorf("union syscalls: %w", err)
	}

	return syscallsFromOCI(restoreDefaultEntries(merged.Syscalls, left, right))
}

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

// restoreDefaultEntries adds back the entries with the default action of the
// merge, which the merger leaves out as they equal it, for the syscalls the
// result does not name. Where the result names a syscall, it allows more
// than such an entry, which the result keeps that way.
func restoreDefaultEntries(
	merged []specs.LinuxSyscall,
	inputs ...[]specs.LinuxSyscall,
) []specs.LinuxSyscall {
	named := map[string]bool{}

	for _, sc := range merged {
		for _, name := range sc.Names {
			named[name] = true
		}
	}

	for _, input := range inputs {
		for _, sc := range input {
			if sc.Action != unionDefaultAction {
				continue
			}

			names := slices.DeleteFunc(slices.Clone(sc.Names), func(name string) bool {
				return named[name]
			})
			if len(names) == 0 || containsEntry(merged, names, sc) {
				continue
			}

			restored := sc
			restored.Names = names
			merged = append(merged, restored)
		}
	}

	return merged
}

func containsEntry(syscalls []specs.LinuxSyscall, names []string, entry specs.LinuxSyscall) bool {
	return slices.ContainsFunc(syscalls, func(sc specs.LinuxSyscall) bool {
		return slices.Equal(sc.Names, names) && sc.Action == entry.Action &&
			slices.Equal(sc.Args, entry.Args)
	})
}
