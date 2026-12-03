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

package artifact

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"sigs.k8s.io/security-profiles-merger/seccomp"

	seccompprofileapi "sigs.k8s.io/security-profiles-operator/api/seccompprofile/v1"
)

// runtimeSpecSeccompProfile reports whether content is a raw OCI runtime-spec
// seccomp profile and returns it if so. A profile CRD is not one, but content
// which is neither is an error, publishing it would create an artifact no
// consumer understands. The fields of a profile CRD which this version does
// not know get logged, like ReadSingleProfile does for the other commands: a
// misspelled field would get published without a word, and the consumers
// ignore it.
func (a *Artifact) runtimeSpecSeccompProfile(
	content []byte, path string,
) (*specs.LinuxSeccomp, bool, error) {
	profile, profileErr := a.ReadProfile(content)
	if profileErr == nil {
		if profile != nil {
			if err := unknownFields(content, profile); err != nil {
				a.logger.Info(
					"WARNING: Profile has fields this version does not know, "+
						"which the consumers ignore",
					"file", path,
					"error", err.Error(),
				)
			}
		}

		return nil, false, nil
	}

	runtimeSpec, err := DecodeRuntimeSpecSeccompProfile(content)
	if err != nil {
		return nil, false, errors.Join(ErrDecodeYAML, profileErr, err)
	}

	return runtimeSpec, true, nil
}

// validateRuntimeSpec runs the validation container runtimes apply to a
// KEP-6061 artifact and fails on content they reject, unless skip is set, in
// which case the findings are only logged. The size limit is runtime
// configuration rather than part of the format and only warns.
func (a *Artifact) validateRuntimeSpec(
	runtimeSpec *specs.LinuxSeccomp, content []byte, path string, skip bool,
) error {
	if err := validateArtifactForNodes(runtimeSpec); err != nil {
		if !skip {
			return fmt.Errorf(
				"profile %s: %w", path, errors.Join(ErrRuntimeRestrictions, err),
			)
		}

		a.logger.Info(
			"Profile contains content container runtimes reject, "+
				"pushing it anyway because artifact validation is disabled",
			"file", path,
			"error", err.Error(),
		)
	}

	if int64(len(content)) > MaxRuntimeProfileSize {
		a.logger.Info(
			"Profile is larger than container runtimes accept by default",
			"file", path,
			"size", len(content),
			"limit", MaxRuntimeProfileSize,
		)
	}

	return nil
}

// validateArtifactForNodes runs ValidateArtifact for a node of each
// architecture the profile lists, so the result does not depend on the machine
// pushing it: an s390x profile pushed from an amd64 machine passes. A runtime
// also adds the native architecture of its node, so a node of an architecture
// the profile does not list is not covered, for example the lost rules of an
// x86_64 profile loaded on arm64. A profile listing no architecture is
// validated for the machine pushing it. Validating it for a node of any
// architecture would refuse argument values above 32 bits, which every 64-bit
// node loads. An architecture the merger does not know is reported by
// validating for the machine pushing the profile.
//
// ValidateArtifact also refuses a profile which libseccomp before 2.6.2 loads
// with the rules of an architecture lost (ErrLostRules). The merger before
// v0.8.0 did not check that, but such a profile does not load as written on
// the nodes linking those releases, so refusing it breaks nothing that worked,
// and --disable-artifact-validation still pushes it.
func validateArtifactForNodes(profile *specs.LinuxSeccomp) error {
	if len(profile.Architectures) == 0 {
		return seccomp.ForHost().ValidateArtifact(profile)
	}

	for _, arch := range slices.Compact(slices.Sorted(slices.Values(profile.Architectures))) {
		err := seccomp.ForArch(arch).ValidateArtifact(profile)
		if errors.Is(err, seccomp.ErrInvalidOptions) {
			err = seccomp.ForHost().ValidateArtifact(profile)
		}

		if err != nil {
			return err
		}
	}

	return nil
}

// DecodeRuntimeSpecSeccompProfile decodes the content of a KEP-6061 artifact,
// a raw OCI runtime-spec seccomp profile. The content has to decode strictly
// into the runtime-spec type, so unknown fields and trailing data are
// rejected and defaultAction is required.
func DecodeRuntimeSpecSeccompProfile(content []byte) (*specs.LinuxSeccomp, error) {
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()

	runtimeSpec := &specs.LinuxSeccomp{}
	if err := decoder.Decode(runtimeSpec); err != nil {
		return nil, fmt.Errorf("decode runtime-spec seccomp profile: %w", err)
	}

	// More reports false for a closing bracket or brace, which is trailing
	// data as well, so only the end of the content is accepted.
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrTrailingData
	}

	if runtimeSpec.DefaultAction == "" {
		return nil, ErrNoDefaultAction
	}

	return runtimeSpec, nil
}

// runtimeSpecSeccompProfileSpec converts the content of a KEP-6061 artifact
// into a SeccompProfileSpec. Fields the CRD cannot express, such as
// defaultErrnoRet, are dropped in the conversion. Values which do not fit the
// CRD, for example syscall argument values beyond the signed 64 bit range,
// are an error wrapping ErrCRDConversion. Detection on push does not use this
// conversion, so profiles the CRD cannot hold are still published in the
// right format.
func runtimeSpecSeccompProfileSpec(
	content []byte,
) (*seccompprofileapi.SeccompProfileSpec, error) {
	if _, err := DecodeRuntimeSpecSeccompProfile(content); err != nil {
		return nil, err
	}

	spec := &seccompprofileapi.SeccompProfileSpec{}
	if err := json.Unmarshal(content, spec); err != nil {
		return nil, fmt.Errorf(
			"convert runtime-spec seccomp profile: %w",
			errors.Join(ErrCRDConversion, err),
		)
	}

	return spec, nil
}
