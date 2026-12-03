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

package cli

import (
	"log"
	"slices"
	"strings"

	"sigs.k8s.io/security-profiles-operator/internal/pkg/config"
)

// WarnExtraArgs logs the positional arguments after the first n, which the
// command ignores. A mistyped invocation, like a file passed as an argument
// instead of with its flag, gets noticed this way. Rejecting them would change
// the exit code of invocations which work today.
func WarnExtraArgs(args []string, n int) {
	if len(args) <= n {
		return
	}

	extra := args[n:]
	if slices.ContainsFunc(extra, LooksLikeFlag) {
		log.Printf("Ignoring extra arguments: %s (%s)", strings.Join(extra, " "), FlagOrderHint)

		return
	}

	log.Printf("Ignoring extra arguments: %s", strings.Join(extra, " "))
}

// FlagOrderHint tells why a flag after the positional arguments did not
// apply: the flags of a command are only parsed before its first positional
// argument.
const FlagOrderHint = "flags have to come before the positional arguments"

// LooksLikeFlag returns whether a positional argument looks like a flag which
// got passed after the positional arguments.
func LooksLikeFlag(arg string) bool {
	return len(arg) > 1 && strings.HasPrefix(arg, "-")
}

// RegistryReference returns the registry reference of the argument without
// the oci:// prefix of a base profile name, which gets copied from the
// baseProfileName of a profile. The reference parser would otherwise take the
// prefix for a part of the repository and fail on it.
func RegistryReference(arg string) string {
	ref, ok := strings.CutPrefix(arg, config.OCIProfilePrefix)
	if ok {
		log.Printf(
			"Removing the %s prefix of a base profile name from %s",
			config.OCIProfilePrefix,
			arg,
		)
	}

	return ref
}
