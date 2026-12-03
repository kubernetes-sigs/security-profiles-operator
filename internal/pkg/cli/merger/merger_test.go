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

package merger

import (
	"bytes"
	"errors"
	"log"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"sigs.k8s.io/security-profiles-merger/apparmor"

	"sigs.k8s.io/security-profiles-operator/internal/pkg/artifact"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/cli/merger/mergerfakes"
)

const SeccompA = `
apiVersion: security-profiles-operator.x-k8s.io/v1
kind: SeccompProfile
spec:
  defaultAction: SCMP_ACT_ERRNO
  syscalls:
    - action: SCMP_ACT_ALLOW
      names:
        - foo
`

const SeccompB = `
apiVersion: security-profiles-operator.x-k8s.io/v1
kind: SeccompProfile
spec:
  defaultAction: SCMP_ACT_ERRNO
  syscalls:
    - action: SCMP_ACT_ALLOW
      names:
        - bar
`

const SeccompMerged = `apiVersion: security-profiles-operator.x-k8s.io/v1
kind: SeccompProfile
metadata: {}
spec:
  defaultAction: SCMP_ACT_ERRNO
  syscalls:
  - action: SCMP_ACT_ALLOW
    names:
    - bar
    - foo
`

const SelinuxA = `
apiVersion: security-profiles-operator.x-k8s.io/v1
kind: SelinuxProfile
spec:
  inherit:
    - name: container
  allow:
    var_log_t:
      dir:
        - open
`

const SelinuxB = `
apiVersion: security-profiles-operator.x-k8s.io/v1
kind: SelinuxProfile
spec:
  inherit:
    - name: container
  allow:
    var_log_t:
      dir:
        - read
      file:
        - getattr
`

const AppArmorBase = `
apiVersion: security-profiles-operator.x-k8s.io/v1
kind: AppArmorProfile
spec:
  abstract:
    capability:
      allowedCapabilities:
        - sys_admin
        - chown
    ptrace:
      allowedAccess:
        - trace
        - read
      peer: "@{profile_name}"
`

const AppArmorSubset = `
apiVersion: security-profiles-operator.x-k8s.io/v1
kind: AppArmorProfile
spec:
  abstract:
    capability:
      allowedCapabilities:
        - chown
    ptrace:
      allowedAccess:
        - read
      peer: "@{profile_name}"
`

const AppArmorMerged = `apiVersion: security-profiles-operator.x-k8s.io/v1
kind: AppArmorProfile
metadata: {}
spec:
  abstract:
    capability:
      allowedCapabilities:
      - chown
      - net_raw
      - sys_admin
    ptrace:
      allowedAccess:
      - read
      - trace
      peer: '@{profile_name}'
`

const AppArmorDeprecatedPtrace = `
apiVersion: security-profiles-operator.x-k8s.io/v1
kind: AppArmorProfile
spec:
  abstract:
    filesystem:
      readOnlyPaths:
        - ptrace (read),
`

func TestRun(t *testing.T) {
	t.Parallel()

	defaultOptions := func() *Options {
		options := Default()
		options.inputFiles = []string{"foo.yaml", "bar.yaml"}

		return options
	}

	for _, tc := range []struct {
		name    string
		prepare func(*testing.T, *mergerfakes.FakeImpl) *Options
		assert  func(*testing.T, *mergerfakes.FakeImpl, error)
	}{
		{
			name: "successful seccomp merge",
			prepare: func(_ *testing.T, mock *mergerfakes.FakeImpl) *Options {
				mock.ReadFileReturnsOnCall(0, []byte(SeccompA), nil)
				mock.ReadFileReturnsOnCall(1, []byte(SeccompB), nil)

				return defaultOptions()
			},
			assert: func(t *testing.T, mock *mergerfakes.FakeImpl, err error) {
				t.Helper()

				require.NoError(t, err)

				_, merged, _ := mock.WriteFileArgsForCall(0)
				require.Equal(t, SeccompMerged, string(merged))
			},
		},
		{
			name: "successful apparmor merge",
			prepare: func(_ *testing.T, mock *mergerfakes.FakeImpl) *Options {
				mock.ReadFileReturnsOnCall(0, []byte(AppArmorBase), nil)
				mock.ReadFileReturnsOnCall(1, []byte(`
apiVersion: security-profiles-operator.x-k8s.io/v1
kind: AppArmorProfile
spec:
  abstract:
    capability:
      allowedCapabilities:
        - NET_RAW
`), nil)

				return defaultOptions()
			},
			assert: func(t *testing.T, mock *mergerfakes.FakeImpl, err error) {
				t.Helper()

				require.NoError(t, err)

				_, merged, _ := mock.WriteFileArgsForCall(0)
				require.Equal(t, AppArmorMerged, string(merged))
			},
		},
		{
			name: "apparmor base profile is up-to-date",
			prepare: func(_ *testing.T, mock *mergerfakes.FakeImpl) *Options {
				mock.ReadFileReturnsOnCall(0, []byte(AppArmorBase), nil)
				mock.ReadFileReturnsOnCall(1, []byte(AppArmorSubset), nil)

				options := defaultOptions()
				options.check = true

				return options
			},
			assert: func(t *testing.T, mock *mergerfakes.FakeImpl, err error) {
				t.Helper()

				require.NoError(t, err)
				require.Equal(t, 0, mock.WriteFileCallCount())
			},
		},
		{
			// A path in more than one filesystem category fails the check,
			// rather than getting widened.
			name: "apparmor base profile with a path in two categories",
			prepare: func(_ *testing.T, mock *mergerfakes.FakeImpl) *Options {
				mock.ReadFileReturnsOnCall(0, []byte(`
apiVersion: security-profiles-operator.x-k8s.io/v1
kind: AppArmorProfile
spec:
  abstract:
    filesystem:
      readOnlyPaths:
        - /etc/shadow
      writeOnlyPaths:
        - /etc/shadow
`), nil)
				mock.ReadFileReturnsOnCall(1, []byte(AppArmorSubset), nil)

				options := defaultOptions()
				options.check = true

				return options
			},
			assert: func(t *testing.T, mock *mergerfakes.FakeImpl, err error) {
				t.Helper()

				require.ErrorIs(t, err, apparmor.ErrDuplicatePathAcrossCategories)
				require.NotErrorIs(t, err, ErrBaseProfileOutdated)
				require.Equal(t, 0, mock.WriteFileCallCount())
			},
		},
		{
			// The read only file stays read only next to the read write glob
			// covering it, and the paths are compared in the spelling the
			// merger keeps.
			name: "apparmor base profile with paths in several categories is up-to-date",
			prepare: func(_ *testing.T, mock *mergerfakes.FakeImpl) *Options {
				mock.ReadFileReturnsOnCall(0, []byte(`
apiVersion: security-profiles-operator.x-k8s.io/v1
kind: AppArmorProfile
spec:
  abstract:
    filesystem:
      readOnlyPaths:
        - /data/file
        - /etc//passwd
      readWritePaths:
        - /data/**
`), nil)
				mock.ReadFileReturnsOnCall(1, []byte(`
apiVersion: security-profiles-operator.x-k8s.io/v1
kind: AppArmorProfile
spec:
  abstract:
    filesystem:
      readOnlyPaths:
        - /etc/passwd
`), nil)

				options := defaultOptions()
				options.check = true

				return options
			},
			assert: func(t *testing.T, mock *mergerfakes.FakeImpl, err error) {
				t.Helper()

				require.NoError(t, err)
				require.Equal(t, 0, mock.WriteFileCallCount())
			},
		},
		{
			name: "successful selinux merge",
			prepare: func(_ *testing.T, mock *mergerfakes.FakeImpl) *Options {
				mock.ReadFileReturnsOnCall(0, []byte(SelinuxA), nil)
				mock.ReadFileReturnsOnCall(1, []byte(SelinuxB), nil)

				return defaultOptions()
			},
			assert: func(t *testing.T, mock *mergerfakes.FakeImpl, err error) {
				t.Helper()

				require.NoError(t, err)

				_, merged, _ := mock.WriteFileArgsForCall(0)
				require.Contains(t, string(merged), "kind: SelinuxProfile")
				require.Contains(t, string(merged), "- name: container")
				require.Regexp(t, `(?s)var_log_t:.*dir:\s+- open\s+- read.*file:\s+- getattr`, string(merged))
			},
		},
		{
			name: "seccomp base profile is outdated",
			prepare: func(_ *testing.T, mock *mergerfakes.FakeImpl) *Options {
				mock.ReadFileReturnsOnCall(0, []byte(SeccompA), nil)
				mock.ReadFileReturnsOnCall(1, []byte(SeccompB), nil)

				options := defaultOptions()
				options.check = true

				return options
			},
			assert: func(t *testing.T, mock *mergerfakes.FakeImpl, err error) {
				t.Helper()

				require.ErrorIs(t, err, ErrBaseProfileOutdated)
				require.Equal(t, 0, mock.WriteFileCallCount())
			},
		},
		{
			name: "seccomp base profile is up-to-date",
			prepare: func(_ *testing.T, mock *mergerfakes.FakeImpl) *Options {
				mock.ReadFileReturnsOnCall(0, []byte(SeccompMerged), nil)
				mock.ReadFileReturnsOnCall(1, []byte(SeccompB), nil)

				options := defaultOptions()
				options.check = true

				return options
			},
			assert: func(t *testing.T, mock *mergerfakes.FakeImpl, err error) {
				t.Helper()

				require.NoError(t, err)
				require.Equal(t, 0, mock.WriteFileCallCount())
			},
		},
		{
			name: "cannot merge different formats",
			prepare: func(_ *testing.T, mock *mergerfakes.FakeImpl) *Options {
				mock.ReadFileReturnsOnCall(0, []byte(SeccompA), nil)
				mock.ReadFileReturnsOnCall(1, []byte(SelinuxA), nil)

				return defaultOptions()
			},
			assert: func(t *testing.T, mock *mergerfakes.FakeImpl, err error) {
				t.Helper()

				require.ErrorContains(t, err, "cannot merge SeccompProfile with *recordingmerger.mergeableSelinuxProfile")
				require.Equal(t, 0, mock.WriteFileCallCount())
			},
		},
		{
			name: "input file not found",
			prepare: func(_ *testing.T, mock *mergerfakes.FakeImpl) *Options {
				mock.ReadFileReturnsOnCall(0, nil, errors.New("file not found"))

				return defaultOptions()
			},
			assert: func(t *testing.T, mock *mergerfakes.FakeImpl, err error) {
				t.Helper()

				require.ErrorContains(t, err, "open profile: file not found")
			},
		},
		{
			name: "input file is not yaml",
			prepare: func(_ *testing.T, mock *mergerfakes.FakeImpl) *Options {
				mock.ReadFileReturnsOnCall(0, []byte("% this is not yaml"), nil)

				return defaultOptions()
			},
			assert: func(t *testing.T, mock *mergerfakes.FakeImpl, err error) {
				t.Helper()

				require.ErrorIs(t, err, artifact.ErrDecodeYAML)
			},
		},
	} {
		prepare := tc.prepare
		assert := tc.assert

		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mock := &mergerfakes.FakeImpl{}
			options := prepare(t, mock)

			sut := New(options)
			sut.impl = mock

			err := sut.Run()
			assert(t, mock, err)
		})
	}
}

// The test replaces the output of the global logger.
//
//nolint:paralleltest // see above
func TestRunWarnsAboutDeprecatedPtraceRules(t *testing.T) {
	logs := &bytes.Buffer{}
	log.SetOutput(logs)

	defer log.SetOutput(os.Stderr)

	mock := &mergerfakes.FakeImpl{}
	mock.ReadFileReturnsOnCall(0, []byte(AppArmorBase), nil)
	mock.ReadFileReturnsOnCall(1, []byte(AppArmorDeprecatedPtrace), nil)

	options := Default()
	options.inputFiles = []string{"base.yaml", "deprecated.yaml"}

	sut := New(options)
	sut.impl = mock

	require.NoError(t, sut.Run())
	require.Contains(t, logs.String(), "deprecated.yaml: DEPRECATED: ptrace rules")
	require.NotContains(t, logs.String(), "base.yaml: DEPRECATED")

	// The deprecated rule is kept as it is.
	_, merged, _ := mock.WriteFileArgsForCall(0)
	require.Contains(t, string(merged), "- ptrace (read),")
}

// The test replaces the output of the global logger.
//
//nolint:paralleltest // see above
func TestRunCheckWarnsAboutOutputFile(t *testing.T) {
	logs := &bytes.Buffer{}
	log.SetOutput(logs)

	defer log.SetOutput(os.Stderr)

	mock := &mergerfakes.FakeImpl{}
	mock.ReadFileReturns([]byte(SeccompA), nil)

	options := Default()
	options.inputFiles = []string{"base.yaml", "other.yaml"}
	options.check = true
	options.outputFile = "merged.yaml"
	options.outputFileSet = true

	sut := New(options)
	sut.impl = mock

	require.NoError(t, sut.Run())
	require.Contains(t, logs.String(), "Checking 1 profiles against base.yaml")
	require.Contains(
		t,
		logs.String(),
		"WARNING: --check writes no output file, ignoring the output file merged.yaml",
	)
	require.Zero(t, mock.WriteFileCallCount())
}

// The merged profile keeps the default action, the flags, the listener and
// the mode of the base profile. Which value is more permissive depends on the
// values, so a differing one only gets warned about, and the check result
// only depends on the merged rules.
//
//nolint:paralleltest // The test replaces the output of the global logger.
func TestRunCheckKeptFields(t *testing.T) {
	const seccompFlagsListener = `
apiVersion: security-profiles-operator.x-k8s.io/v1
kind: SeccompProfile
spec:
  defaultAction: SCMP_ACT_ERRNO
  flags:
    - SECCOMP_FILTER_FLAG_LOG
    - SECCOMP_FILTER_FLAG_SPEC_ALLOW
  listenerPath: /run/listener.sock
  listenerMetadata: metadata
  syscalls:
    - action: SCMP_ACT_ALLOW
      names:
        - foo
`

	const seccompFlagsReordered = `
apiVersion: security-profiles-operator.x-k8s.io/v1
kind: SeccompProfile
spec:
  defaultAction: SCMP_ACT_ERRNO
  flags:
    - SECCOMP_FILTER_FLAG_SPEC_ALLOW
    - SECCOMP_FILTER_FLAG_LOG
  listenerPath: /run/listener.sock
  listenerMetadata: metadata
`

	const seccompAllow = `
apiVersion: security-profiles-operator.x-k8s.io/v1
kind: SeccompProfile
spec:
  defaultAction: SCMP_ACT_ALLOW
`

	const seccompDisabled = `
apiVersion: security-profiles-operator.x-k8s.io/v1
kind: SeccompProfile
spec:
  defaultAction: SCMP_ACT_ERRNO
  state: Disabled
`

	const seccompEnabled = `
apiVersion: security-profiles-operator.x-k8s.io/v1
kind: SeccompProfile
spec:
  defaultAction: SCMP_ACT_ERRNO
  state: Enabled
`

	const appArmorComplain = `
apiVersion: security-profiles-operator.x-k8s.io/v1
kind: AppArmorProfile
spec:
  mode: Complain
`

	const appArmorEnforce = `
apiVersion: security-profiles-operator.x-k8s.io/v1
kind: AppArmorProfile
spec:
  mode: Enforce
`

	const selinuxSystemContainer = `
apiVersion: security-profiles-operator.x-k8s.io/v1
kind: SelinuxProfile
spec:
  inherit:
    - kind: System
      name: container
  allow:
    var_log_t:
      dir:
        - open
`

	const selinuxInheritTwo = `
apiVersion: security-profiles-operator.x-k8s.io/v1
kind: SelinuxProfile
spec:
  inherit:
    - name: container
    - kind: SelinuxProfile
      name: other
`

	const selinuxInheritTwoReordered = `
apiVersion: security-profiles-operator.x-k8s.io/v1
kind: SelinuxProfile
spec:
  inherit:
    - kind: SelinuxProfile
      name: other
    - kind: System
      name: container
    - name: container
`

	for _, tc := range []struct {
		name        string
		base, other string
		// fields are the fields which differ.
		fields []string
	}{
		{name: "seccomp default action", base: SeccompA, other: seccompAllow, fields: []string{"defaultAction"}},
		{name: "state", base: SeccompA, other: seccompDisabled, fields: []string{"state"}},
		{name: "default state", base: SeccompA, other: seccompEnabled},
		{
			name: "seccomp flags and listener", base: seccompFlagsListener, other: SeccompA,
			fields: []string{"flags", "listenerPath", "listenerMetadata"},
		},
		{name: "reordered seccomp flags", base: seccompFlagsListener, other: seccompFlagsReordered},
		{name: "apparmor mode", base: AppArmorBase, other: appArmorComplain, fields: []string{"mode"}},
		{name: "default apparmor mode", base: AppArmorBase, other: appArmorEnforce},
		{name: "default selinux inherit kind", base: SelinuxA, other: selinuxSystemContainer},
		{name: "reordered selinux inherit", base: selinuxInheritTwo, other: selinuxInheritTwoReordered},
		{name: "selinux inherit", base: SelinuxA, other: selinuxInheritTwo, fields: []string{"inherit"}},
	} {
		for _, check := range []bool{true, false} {
			logs := &bytes.Buffer{}
			log.SetOutput(logs)

			mock := &mergerfakes.FakeImpl{}
			mock.ReadFileReturnsOnCall(0, []byte(tc.base), nil)
			mock.ReadFileReturnsOnCall(1, []byte(tc.other), nil)

			options := Default()
			options.inputFiles = []string{"base.yaml", "other.yaml"}
			options.check = check

			sut := New(options)
			sut.impl = mock

			err := sut.Run()

			log.SetOutput(os.Stderr)

			// The other profile adds no rules, so the base profile stays
			// up to date.
			require.NoError(t, err, tc.name)

			if len(tc.fields) == 0 {
				require.NotContains(t, logs.String(), "differs from", tc.name)
			}

			for _, field := range tc.fields {
				require.Contains(
					t, logs.String(),
					"WARNING: other.yaml: the "+field+" differs from the one of base.yaml", tc.name,
				)
			}
		}
	}
}
