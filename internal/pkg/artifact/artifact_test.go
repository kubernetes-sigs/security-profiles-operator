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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/sign"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"oras.land/oras-go/v2"
	orascontent "oras.land/oras-go/v2/content"
	"oras.land/oras-go/v2/content/file"
	"oras.land/oras-go/v2/errdef"
	"oras.land/oras-go/v2/registry/remote"
	"oras.land/oras-go/v2/registry/remote/auth"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/security-profiles-merger/seccomp"

	apparmorprofileapi "sigs.k8s.io/security-profiles-operator/api/apparmorprofile/v1"
	seccompprofileapi "sigs.k8s.io/security-profiles-operator/api/seccompprofile/v1"
	selinuxprofileapi "sigs.k8s.io/security-profiles-operator/api/selinuxprofile/v1"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/artifact/artifactfakes"
)

var errTest = errors.New("test")

func defaultDescriptor() ocispec.Descriptor {
	return ocispec.Descriptor{Annotations: map[string]string{}}
}

func TestPushDisableSigning(t *testing.T) {
	testRef, err := name.ParseReference("docker.io/foo/bar:v1")
	require.NoError(t, err)

	t.Parallel()

	mock := &artifactfakes.FakeImpl{}
	mock.ParseReferenceReturns(testRef, nil)
	mock.NewRepositoryReturns(&remote.Repository{}, nil)
	// Signing would fail if it ran at all.
	mock.CheckKeylessSignerReturns(ErrNoKeylessSigner)
	mock.SigningConfigReturns(nil, errTest)

	sut := New(logr.Discard())
	sut.impl = mock

	require.NoError(t, sut.Push(
		t.Context(),
		map[*ocispec.Platform]string{
			{OS: runtime.GOOS, Architecture: runtime.GOARCH}: "test",
		},
		"",
		"",
		"",
		nil,
		&PushOptions{DisableSigning: true},
	))
	require.Zero(t, mock.SigningConfigCallCount())
	require.Zero(t, mock.IDTokenCallCount())
	require.Zero(t, mock.DSSESignerCallCount())
}

// A digest is the result of a push, it cannot be pushed to like a tag.
func TestPushDigestReference(t *testing.T) {
	t.Parallel()

	const testDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	for _, ref := range []string{
		"docker.io/foo/bar@" + testDigest,
		"docker.io/foo/bar:v1@" + testDigest,
	} {
		mock := &artifactfakes.FakeImpl{}
		mock.ParseReferenceStub = name.ParseReference

		sut := New(logr.Discard())
		sut.impl = mock

		err := sut.Push(
			t.Context(), map[*ocispec.Platform]string{nil: "test"}, ref, "", "", nil, nil,
		)
		require.ErrorIs(t, err, ErrDigestReference, ref)
		require.Zero(t, mock.MkdirTempCallCount())
		require.Zero(t, mock.CopyCallCount())
	}
}

func TestPush(t *testing.T) {
	testRef, err := name.ParseReference("docker.io/foo/bar:v1")
	require.NoError(t, err)

	t.Parallel()

	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, mock *artifactfakes.FakeImpl)
		assert  func(*testing.T, error)
	}{
		{
			name: "success with failed cleanup",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.ParseReferenceReturns(testRef, nil)
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.RemoveAllReturns(errTest)
				mock.FileCloseReturns(errTest)
			},
			assert: func(t *testing.T, err error) {
				t.Helper()

				require.NoError(t, err)
			},
		},
		{
			name: "success",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.ParseReferenceReturns(testRef, nil)
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
			},
			assert: func(t *testing.T, err error) {
				t.Helper()

				require.NoError(t, err)
			},
		},
		{
			name: "success without trusted root",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.ParseReferenceReturns(testRef, nil)
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.TrustedMaterialReturns(nil, errTest)
			},
			assert: func(t *testing.T, err error) {
				t.Helper()

				require.NoError(t, err)
			},
		},
		{
			name: "failure on signing",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.ParseReferenceReturns(testRef, nil)
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				stubDSSESigner(mock, nil, errTest)
			},
			assert: func(t *testing.T, err error) {
				t.Helper()

				require.ErrorIs(t, err, errTest)
			},
		},
		{
			name: "failure on SigningConfig",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.ParseReferenceReturns(testRef, nil)
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.SigningConfigReturns(nil, errTest)
			},
			assert: func(t *testing.T, err error) {
				t.Helper()

				require.ErrorIs(t, err, errTest)
			},
		},
		{
			name: "failure without SigningConfig",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.ParseReferenceReturns(testRef, nil)
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.SigningConfigReturns(nil, nil)
			},
			assert: func(t *testing.T, err error) {
				t.Helper()

				require.ErrorIs(t, err, ErrNoSigningConfig)
			},
		},
		{
			name: "failure on IDToken",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.ParseReferenceReturns(testRef, nil)
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.IDTokenReturns("", errTest)
			},
			assert: func(t *testing.T, err error) {
				t.Helper()

				require.ErrorIs(t, err, errTest)
			},
		},
		{
			name: "failure on RepositoryPush",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.ParseReferenceReturns(testRef, nil)
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.RepositoryPushReturns(errTest)
			},
			assert: func(t *testing.T, err error) {
				t.Helper()

				require.ErrorIs(t, err, errTest)
			},
		},
		{
			name: "failure on Copy",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.ParseReferenceReturns(testRef, nil)
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.CopyReturns(defaultDescriptor(), errTest)
			},
			assert: func(t *testing.T, err error) {
				t.Helper()

				require.ErrorIs(t, err, errTest)
			},
		},
		{
			name: "failure on NewRepository",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.ParseReferenceReturns(testRef, nil)
				mock.NewRepositoryReturns(nil, errTest)
			},
			assert: func(t *testing.T, err error) {
				t.Helper()

				require.ErrorIs(t, err, errTest)
			},
		},
		{
			name: "failure on StoreTag",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.ParseReferenceReturns(testRef, nil)
				mock.StoreTagReturns(errTest)
			},
			assert: func(t *testing.T, err error) {
				t.Helper()

				require.ErrorIs(t, err, errTest)
			},
		},
		{
			// An invalid reference fails before the sign in, which may be
			// interactive.
			name: "failure on ParseReferenceReturns",
			prepare: func(t *testing.T, mock *artifactfakes.FakeImpl) {
				t.Helper()

				mock.ParseReferenceReturns(nil, errTest)
				mock.IDTokenStub = func(context.Context, string, bool) (string, error) {
					t.Error("signed in for an invalid reference")

					return "", errTest
				}
			},
			assert: func(t *testing.T, err error) {
				t.Helper()

				require.ErrorIs(t, err, errTest)
				require.ErrorContains(t, err, "parse reference")
			},
		},
		{
			name: "failure on PackManifest",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.PackManifestReturns(defaultDescriptor(), errTest)
			},
			assert: func(t *testing.T, err error) {
				t.Helper()

				require.ErrorIs(t, err, errTest)
			},
		},
		{
			name: "failure on FilepathAbs",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.FilepathAbsReturns("", errTest)
			},
			assert: func(t *testing.T, err error) {
				t.Helper()

				require.ErrorIs(t, err, errTest)
			},
		},
		{
			name: "failure on adding the profile to the store",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.StorePushReturns(errTest)
			},
			assert: func(t *testing.T, err error) {
				t.Helper()

				require.ErrorIs(t, err, errTest)
			},
		},
		{
			name: "failure on FileNew",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.FileNewReturns(nil, errTest)
			},
			assert: func(t *testing.T, err error) {
				t.Helper()

				require.ErrorIs(t, err, errTest)
			},
		},
		{
			name: "failure on MkdirTemp",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.MkdirTempReturns("", errTest)
			},
			assert: func(t *testing.T, err error) {
				t.Helper()

				require.ErrorIs(t, err, errTest)
			},
		},
	} {
		prepare := tc.prepare
		assert := tc.assert

		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mock := &artifactfakes.FakeImpl{}
			stubSigning(t, mock)
			prepare(t, mock)

			sut := New(logr.Discard())
			sut.impl = mock

			err := sut.Push(
				t.Context(),
				map[*ocispec.Platform]string{
					{
						OS:           runtime.GOOS,
						Architecture: runtime.GOARCH,
						OSVersion:    "1.2.3",
					}: "test",
				},
				"",
				"foo",
				"bar",
				map[string]string{"foo": "bar"},
				nil,
			)
			assert(t, err)
		})
	}
}

func TestPull(t *testing.T) {
	testRef, err := name.ParseReference("docker.io/foo/bar:v1")
	require.NoError(t, err)

	t.Parallel()

	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, mock *artifactfakes.FakeImpl)
		assert  func(*testing.T, *PullResult, error)
	}{
		{
			name: "success with failed cleanup",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.ResolveRepositoryReturns(testSubject(), nil)
				mock.ParseReferenceReturns(testRef, nil)
				mock.ReadProfileReturns(&seccompprofileapi.SeccompProfile{}, nil)
				mock.RemoveAllReturns(errTest)
				mock.FileCloseReturns(errTest)
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.NoError(t, err)
				require.NotNil(t, res)
				require.NotNil(t, res.Content())
				require.Equal(t, PullResultTypeSeccompProfile, res.Type())
				require.NotNil(t, res.SeccompProfile())
			},
		},
		{
			name: "success seccomp",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.ResolveRepositoryReturns(testSubject(), nil)
				mock.ParseReferenceReturns(testRef, nil)
				mock.ReadProfileReturns(&seccompprofileapi.SeccompProfile{}, nil)
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.NoError(t, err)
				require.NotNil(t, res)
				require.NotNil(t, res.Content())
				require.Equal(t, PullResultTypeSeccompProfile, res.Type())
				require.NotNil(t, res.SeccompProfile())
			},
		},
		{
			name: "success selinux",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.ResolveRepositoryReturns(testSubject(), nil)
				mock.ParseReferenceReturns(testRef, nil)
				mock.ReadProfileReturns(&selinuxprofileapi.SelinuxProfile{}, nil)
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.NoError(t, err)
				require.NotNil(t, res)
				require.NotNil(t, res.Content())
				require.Equal(t, PullResultTypeSelinuxProfile, res.Type())
				require.NotNil(t, res.SelinuxProfile())
			},
		},
		{
			name: "success apparmor",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.ResolveRepositoryReturns(testSubject(), nil)
				mock.ParseReferenceReturns(testRef, nil)
				mock.ReadProfileReturns(&apparmorprofileapi.AppArmorProfile{}, nil)
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.NoError(t, err)
				require.NotNil(t, res)
				require.NotNil(t, res.Content())
				require.Equal(t, PullResultTypeAppArmorProfile, res.Type())
				require.NotNil(t, res.ApparmorProfile())
			},
		},
		{
			name: "success runtime-spec seccomp profile",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.ResolveRepositoryReturns(testSubject(), nil)
				mock.ParseReferenceReturns(testRef, nil)
				stubProfile(mock, rawSeccompJSON)
				mock.ReadProfileReturns(nil, errTest)
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.NoError(t, err)
				require.NotNil(t, res)
				require.Equal(t, PullResultTypeSeccompProfile, res.Type())
				require.JSONEq(t, rawSeccompJSON, string(res.Content()))
				require.Equal(t, "SeccompProfile", res.SeccompProfile().Kind)
				require.NotEmpty(t, res.SeccompProfile().GetName())
				require.Equal(t, seccompprofileapi.Action("SCMP_ACT_ERRNO"), res.SeccompProfile().Spec.DefaultAction)
				require.Len(t, res.SeccompProfile().Spec.Syscalls, 1)
			},
		},
		{
			name: "failure on all YAML decodes",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.ResolveRepositoryReturns(testSubject(), nil)
				mock.ParseReferenceReturns(testRef, nil)
				mock.ReadProfileReturns(nil, errTest)
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.ErrorIs(t, err, ErrDecodeYAML)
				require.ErrorIs(t, err, errTest)
				require.Nil(t, res)
			},
		},
		{
			name: "success on runtime format artifact",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.ResolveRepositoryReturns(testSubject(), nil)
				mock.ParseReferenceReturns(testRef, nil)
				// No layer name, no title annotation and no file on disk.
				stubManifest(mock, &ocispec.Manifest{
					Config: ocispec.Descriptor{MediaType: MediaTypeSeccompProfile},
					Layers: []ocispec.Descriptor{testLayer("")},
				}, map[digest.Digest]string{testLayer("").Digest: rawSeccompJSON})
				mock.ReadProfileReturns(nil, errTest)
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.NoError(t, err)
				require.NotNil(t, res)
				require.Equal(t, PullResultTypeSeccompProfile, res.Type())
				require.JSONEq(t, rawSeccompJSON, string(res.Content()))
			},
		},
		{
			name: "success on runtime format artifact identified by artifactType",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.ResolveRepositoryReturns(testSubject(), nil)
				mock.ParseReferenceReturns(testRef, nil)
				stubManifest(mock, &ocispec.Manifest{
					Config:       ocispec.Descriptor{MediaType: ocispec.MediaTypeEmptyJSON},
					ArtifactType: MediaTypeSeccompProfile,
					Layers:       []ocispec.Descriptor{testLayer("")},
				}, map[digest.Digest]string{testLayer("").Digest: rawSeccompJSON})
				mock.ReadProfileReturns(nil, errTest)
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.NoError(t, err)
				require.Equal(t, PullResultTypeSeccompProfile, res.Type())
				require.JSONEq(t, rawSeccompJSON, string(res.Content()))
			},
		},
		{
			name: "failure on runtime format artifact with multiple layers",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.ResolveRepositoryReturns(testSubject(), nil)
				mock.ParseReferenceReturns(testRef, nil)
				stubManifest(mock, &ocispec.Manifest{
					Config: ocispec.Descriptor{MediaType: MediaTypeSeccompProfile},
					Layers: []ocispec.Descriptor{testLayer("a"), testLayer("b")},
				}, nil)
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.ErrorIs(t, err, ErrNoSingleLayer)
				require.Nil(t, res)
			},
		},
		{
			name: "failure on undecodable runtime format artifact",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.ResolveRepositoryReturns(testSubject(), nil)
				mock.ParseReferenceReturns(testRef, nil)
				stubManifest(mock, &ocispec.Manifest{
					Config: ocispec.Descriptor{MediaType: MediaTypeSeccompProfile},
					Layers: []ocispec.Descriptor{testLayer("")},
				}, map[digest.Digest]string{testLayer("").Digest: `{"syscalls":[]}`})
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.ErrorIs(t, err, ErrNoDefaultAction)
				require.ErrorContains(t, err, MediaTypeSeccompProfile)
				require.Nil(t, res)
			},
		},
		{
			name: "success on single layer with unknown name",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.ResolveRepositoryReturns(testSubject(), nil)
				mock.ParseReferenceReturns(testRef, nil)
				stubManifest(mock, &ocispec.Manifest{
					Layers: []ocispec.Descriptor{testLayer("seccomp.json")},
				}, map[digest.Digest]string{testLayer("seccomp.json").Digest: rawSeccompJSON})
				mock.ReadProfileReturns(nil, errTest)
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.NoError(t, err)
				require.NotNil(t, res)
				require.Equal(t, PullResultTypeSeccompProfile, res.Type())
				require.JSONEq(t, rawSeccompJSON, string(res.Content()))
			},
		},
		{
			name: "failure on platform qualified single layer",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.ResolveRepositoryReturns(testSubject(), nil)
				mock.ParseReferenceReturns(testRef, nil)
				stubManifest(mock, &ocispec.Manifest{
					Layers: []ocispec.Descriptor{testLayer("profile-linux-arm64.yaml")},
				}, nil)
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.ErrorIs(t, err, ErrPlatformMismatch)
				require.Nil(t, res)
			},
		},
		{
			name: "failure on single layer bound to another platform",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.ResolveRepositoryReturns(testSubject(), nil)
				mock.ParseReferenceReturns(testRef, nil)

				layer := testLayer("seccomp.json")
				layer.Platform = &ocispec.Platform{OS: "linux", Architecture: "arm64"}

				stubManifest(mock, &ocispec.Manifest{
					Layers: []ocispec.Descriptor{layer},
				}, nil)
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.ErrorIs(t, err, ErrPlatformMismatch)
				require.Nil(t, res)
			},
		},
		{
			name: "failure on ReadFile without single layer",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.ResolveRepositoryReturns(testSubject(), nil)
				mock.ParseReferenceReturns(testRef, nil)
				stubManifest(mock, &ocispec.Manifest{
					Layers: []ocispec.Descriptor{
						testLayer("profile-linux-amd64.yaml"),
						testLayer("profile-linux-arm64.yaml"),
					},
				}, nil)
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.ErrorIs(t, err, ErrPlatformMismatch)
				require.Nil(t, res)
			},
		},
		{
			name: "failure on StoreFetch of the manifest",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.ResolveRepositoryReturns(testSubject(), nil)
				mock.ParseReferenceReturns(testRef, nil)
				mock.StoreFetchReturns(nil, errTest)
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.ErrorIs(t, err, errTest)
				require.Nil(t, res)
			},
		},
		{
			name: "failure on unparsable manifest",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.ResolveRepositoryReturns(testSubject(), nil)
				mock.ParseReferenceReturns(testRef, nil)
				mock.StoreFetchStub = func(
					_ context.Context, _ *file.Store, _ *ocispec.Descriptor,
				) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader("not json")), nil
				}
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.ErrorContains(t, err, "unmarshal manifest")
				require.Nil(t, res)
			},
		},
		{
			name: "failure on StoreFetch of the single layer",
			prepare: func(t *testing.T, mock *artifactfakes.FakeImpl) {
				t.Helper()

				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.ResolveRepositoryReturns(testSubject(), nil)
				mock.ParseReferenceReturns(testRef, nil)

				manifest, err := json.Marshal(ocispec.Manifest{
					Layers: []ocispec.Descriptor{testLayer("seccomp.json")},
				})
				require.NoError(t, err)

				first := true
				mock.StoreFetchStub = func(
					_ context.Context, _ *file.Store, _ *ocispec.Descriptor,
				) (io.ReadCloser, error) {
					if first {
						first = false

						return io.NopCloser(bytes.NewReader(manifest)), nil
					}

					return nil, errTest
				}
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.ErrorIs(t, err, errTest)
				require.Nil(t, res)
			},
		},
		{
			name: "failure on Copy",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.ResolveRepositoryReturns(testSubject(), nil)
				mock.ParseReferenceReturns(testRef, nil)
				mock.CopyReturns(defaultDescriptor(), errTest)
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.ErrorIs(t, err, errTest)
				require.Nil(t, res)
			},
		},
		{
			// The copy into the new store of a pull always selects the
			// layer, nothing else may be read instead.
			name: "failure on Copy without a selected layer",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.ResolveRepositoryReturns(testSubject(), nil)
				mock.ParseReferenceReturns(testRef, nil)
				mock.CopyReturns(testSubject(), nil)
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.ErrorIs(t, err, errNoLayerSelected)
				require.Nil(t, res)
			},
		},
		{
			name: "failure on NewRepository",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.ParseReferenceReturns(testRef, nil)
				mock.NewRepositoryReturns(nil, errTest)
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.ErrorIs(t, err, errTest)
				require.Nil(t, res)
			},
		},
		{
			name: "failure on ParseReference",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.ParseReferenceReturns(nil, errTest)
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.ErrorIs(t, err, errTest)
				require.Nil(t, res)
			},
		},
		{
			name: "failure on ResolveRepository",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.ParseReferenceReturns(testRef, nil)
				mock.ResolveRepositoryReturns(ocispec.Descriptor{}, errTest)
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.ErrorIs(t, err, errTest)
				require.Nil(t, res)
			},
		},
		{
			name: "failure on FileNew",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.ResolveRepositoryReturns(testSubject(), nil)
				mock.ParseReferenceReturns(testRef, nil)
				mock.FileNewReturns(nil, errTest)
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.ErrorIs(t, err, errTest)
				require.Nil(t, res)
			},
		},
		{
			name: "failure on MkdirTemp",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.ResolveRepositoryReturns(testSubject(), nil)
				mock.ParseReferenceReturns(testRef, nil)
				mock.MkdirTempReturns("", errTest)
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.ErrorIs(t, err, errTest)
				require.Nil(t, res)
			},
		},
		{
			name: "failure on VerifyEntity",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.ResolveRepositoryReturns(testSubject(), nil)
				mock.ParseReferenceReturns(testRef, nil)
				mock.VerifyEntityReturns(errTest)
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.ErrorIs(t, err, errTest)
				require.ErrorContains(t, err, "verify signature")
				require.Nil(t, res)
			},
		},
		{
			name: "failure on TrustedMaterial",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.ResolveRepositoryReturns(testSubject(), nil)
				mock.ParseReferenceReturns(testRef, nil)
				mock.TrustedMaterialReturns(nil, errTest)
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.ErrorIs(t, err, errTest)
				require.Nil(t, res)
			},
		},
		{
			name: "failure on FetchAll",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.ResolveRepositoryReturns(testSubject(), nil)
				mock.ParseReferenceReturns(testRef, nil)
				mock.FetchAllReturns(nil, errTest)
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.ErrorIs(t, err, errTest)
				require.Nil(t, res)
			},
		},
		{
			name: "failure without signature",
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.NewRepositoryReturns(&remote.Repository{}, nil)
				mock.ParseReferenceReturns(testRef, nil)
				mock.ResolveRepositoryReturns(testSubject(), nil)
				mock.SignatureReferrersReturns(nil, errTest)
				mock.FetchReferenceReturns(ocispec.Descriptor{}, nil, errdef.ErrNotFound)
			},
			assert: func(t *testing.T, res *PullResult, err error) {
				t.Helper()

				require.ErrorIs(t, err, ErrNoSignature)
				require.ErrorIs(t, err, errTest)
				require.Nil(t, res)
			},
		},
	} {
		prepare := tc.prepare
		assert := tc.assert

		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mock := &artifactfakes.FakeImpl{}
			stubProfile(mock, "")
			prepare(t, mock)

			sut := New(logr.Discard())
			sut.impl = mock

			res, err := sut.Pull(t.Context(), "", "foo", "bar", nil, &PullOptions{})
			assert(t, res, err)
		})
	}
}

// TestPullWithoutVerificationWarns verifies that a pull without signature
// verification logs a warning naming the image, since the verification may
// be disabled through the environment.
func TestPullWithoutVerificationWarns(t *testing.T) {
	t.Parallel()

	const image = "registry.example.com/foo/bar:v1"

	testRef, err := name.ParseReference(image)
	require.NoError(t, err)

	mock := &artifactfakes.FakeImpl{}
	stubProfile(mock, "")
	mock.NewRepositoryReturns(&remote.Repository{}, nil)
	mock.ResolveRepositoryReturns(testSubject(), nil)
	mock.ParseReferenceReturns(testRef, nil)
	mock.ReadProfileReturns(&seccompprofileapi.SeccompProfile{}, nil)

	logs := &bytes.Buffer{}
	sut := New(funcr.New(func(_, args string) {
		logs.WriteString(args + "\n")
	}, funcr.Options{}))
	sut.impl = mock

	_, err = sut.Pull(
		t.Context(), image, "", "", nil, &PullOptions{DisableSignatureVerification: true},
	)
	require.NoError(t, err)
	require.Zero(t, mock.SignatureReferrersCallCount())
	require.Contains(t, logs.String(), "WARNING: signature verification is disabled")
	require.Contains(t, logs.String(), image)
}

const rawSeccompJSON = `{"defaultAction":"SCMP_ACT_ERRNO","architectures":["SCMP_ARCH_X86_64"],` +
	`"syscalls":[{"names":["read","write"],"action":"SCMP_ACT_ALLOW"}]}`

// rawSeccompArgJSON uses an unsigned 64 bit argument value, which is valid in
// the runtime-spec but does not fit the CRD.
const rawSeccompArgJSON = `{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[{"names":["clone"],` +
	`"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":18446744073709551615,` +
	`"op":"SCMP_CMP_MASKED_EQ"}]}]}`

const profileCRDYAML = "apiVersion: security-profiles-operator.x-k8s.io/v1\nkind: SeccompProfile\n"

func TestPushMediaTypes(t *testing.T) {
	t.Parallel()

	testRef, err := name.ParseReference("docker.io/foo/bar:v1")
	require.NoError(t, err)

	platform := &ocispec.Platform{OS: "linux", Architecture: "amd64"}

	for _, tc := range []struct {
		name               string
		content            []byte
		readProfileErr     error
		wantLayerName      string
		wantLayerMediaType string
		wantLayerPlatform  *ocispec.Platform
		wantMediaType      string
		wantConfig         bool
	}{
		{
			name:               "runtime-spec seccomp profile",
			content:            []byte(rawSeccompJSON),
			readProfileErr:     errTest,
			wantLayerName:      defaultProfileJSON,
			wantLayerMediaType: layerMediaTypeJSON,
			wantLayerPlatform:  nil,
			wantMediaType:      MediaTypeSeccompProfile,
			wantConfig:         true,
		},
		{
			name:               "profile CRD",
			content:            []byte(profileCRDYAML),
			readProfileErr:     nil,
			wantLayerName:      "profile-linux-amd64.yaml",
			wantLayerMediaType: ocispec.MediaTypeImageLayer,
			wantLayerPlatform:  platform,
			wantMediaType:      oras.MediaTypeUnknownConfig,
			wantConfig:         false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mock := &artifactfakes.FakeImpl{}
			mock.ReadFileReturns(tc.content, nil)
			mock.ReadProfileReturns(&seccompprofileapi.SeccompProfile{}, tc.readProfileErr)
			mock.ParseReferenceReturns(testRef, nil)
			mock.NewRepositoryReturns(&remote.Repository{}, nil)

			sut := New(logr.Discard())
			sut.impl = mock

			err := sut.Push(
				t.Context(),
				map[*ocispec.Platform]string{platform: "profile"},
				"",
				"",
				"",
				nil,
				&PushOptions{DisableSigning: true},
			)
			require.NoError(t, err)

			// The layer gets pushed first, the config afterwards.
			_, _, layer, layerReader := mock.StorePushArgsForCall(0)
			require.Equal(t, tc.wantLayerName, layer.Annotations[ocispec.AnnotationTitle])
			require.Equal(t, tc.wantLayerMediaType, layer.MediaType)

			// The validated content is pushed, the file is not read again.
			layerContent, err := io.ReadAll(layerReader)
			require.NoError(t, err)
			require.Equal(t, tc.content, layerContent)
			require.Equal(t, digest.FromBytes(tc.content), layer.Digest)
			require.Equal(t, 1, mock.ReadFileCallCount())

			require.Equal(t, 1, mock.PackManifestCallCount())
			_, _, _, mediaType, opts := mock.PackManifestArgsForCall(0)
			require.Equal(t, tc.wantMediaType, mediaType)
			require.Len(t, opts.Layers, 1)
			require.Equal(t, tc.wantLayerPlatform, opts.Layers[0].Platform)

			if !tc.wantConfig {
				require.Nil(t, opts.ConfigDescriptor)
				require.Equal(t, 1, mock.StorePushCallCount())

				return
			}

			// The config media type has to be set explicitly, ORAS would
			// otherwise default to the empty OCI config descriptor.
			require.NotNil(t, opts.ConfigDescriptor)
			require.Equal(t, tc.wantMediaType, opts.ConfigDescriptor.MediaType)

			require.Equal(t, 2, mock.StorePushCallCount())
			_, _, configDescriptor, _ := mock.StorePushArgsForCall(1)
			require.Equal(t, opts.ConfigDescriptor, configDescriptor)
		})
	}
}

// TestPushManifest verifies the manifest ORAS produces for the options built
// by Push, because the config media type and the artifact type are set from
// different inputs, and the annotations of the caller belong to the manifest.
func TestPushManifest(t *testing.T) {
	t.Parallel()

	testRef, err := name.ParseReference("docker.io/foo/bar:v1")
	require.NoError(t, err)

	mock := &artifactfakes.FakeImpl{}
	mock.ReadFileReturns([]byte(rawSeccompJSON), nil)
	mock.ReadProfileReturns(nil, errTest)
	mock.ParseReferenceReturns(testRef, nil)
	mock.NewRepositoryReturns(&remote.Repository{}, nil)

	sut := New(logr.Discard())
	sut.impl = mock

	annotations := map[string]string{
		"org.example.profile":     "runc",
		ocispec.AnnotationCreated: "2026-09-11T07:00:00Z",
	}
	require.NoError(t, sut.Push(
		t.Context(),
		map[*ocispec.Platform]string{nil: "profile.json"},
		"", "", "", annotations, &PushOptions{DisableSigning: true},
	))

	require.Equal(t, 1, mock.PackManifestCallCount())
	_, _, version, artifactType, packOptions := mock.PackManifestArgsForCall(0)

	pusher := &testPusher{blobs: map[digest.Digest][]byte{}}

	descriptor, err := oras.PackManifest(t.Context(), pusher, version, artifactType, packOptions)
	require.NoError(t, err)

	manifest := ocispec.Manifest{}
	require.NoError(t, json.Unmarshal(pusher.blobs[descriptor.Digest], &manifest))

	// KEP-6061 identifies seccomp artifacts by the config media type, with
	// the artifact type as fallback for the empty OCI config descriptor.
	require.Equal(t, MediaTypeSeccompProfile, manifest.Config.MediaType)
	require.Equal(t, MediaTypeSeccompProfile, manifest.ArtifactType)
	require.NotEqual(t, ocispec.MediaTypeEmptyJSON, manifest.Config.MediaType)

	// KEP-6061 artifacts contain exactly one layer holding the raw profile.
	require.Len(t, manifest.Layers, 1)
	//nolint:testifylint // this compares a media type, not encoded JSON
	require.Equal(t, layerMediaTypeJSON, manifest.Layers[0].MediaType)
	require.Nil(t, manifest.Layers[0].Platform)

	// The annotations of the caller land on the manifest, the layers only
	// carry their title.
	require.Equal(t, annotations, manifest.Annotations)
	require.Equal(t,
		map[string]string{ocispec.AnnotationTitle: defaultProfileJSON},
		manifest.Layers[0].Annotations,
	)
}

// TestPushLayerOrder verifies that the layers of a multi-platform artifact
// are packed in a deterministic order, because the manifest digest would
// otherwise change between pushes of identical content.
func TestPushLayerOrder(t *testing.T) {
	t.Parallel()

	testRef, err := name.ParseReference("docker.io/foo/bar:v1")
	require.NoError(t, err)

	platforms := []*ocispec.Platform{
		{OS: "linux", Architecture: "s390x"},
		{OS: "linux", Architecture: "arm64"},
		{OS: "linux", Architecture: "amd64"},
		{OS: "linux", Architecture: "arm", Variant: "v7"},
		nil,
	}
	expected := []string{
		"profile-linux-amd64.yaml",
		"profile-linux-arm-v7.yaml",
		"profile-linux-arm64.yaml",
		"profile-linux-s390x.yaml",
		"profile.yaml",
	}

	// The layers come from a map, so a wrong order would only show up
	// eventually.
	for range 20 {
		mock := &artifactfakes.FakeImpl{}
		mock.ReadFileReturns([]byte(profileCRDYAML), nil)
		mock.ReadProfileReturns(&seccompprofileapi.SeccompProfile{}, nil)
		mock.ParseReferenceReturns(testRef, nil)
		mock.NewRepositoryReturns(&remote.Repository{}, nil)

		files := map[*ocispec.Platform]string{}
		for _, platform := range platforms {
			files[platform] = "profile.yaml"
		}

		sut := New(logr.Discard())
		sut.impl = mock

		require.NoError(t, sut.Push(
			t.Context(), files, "", "", "", nil, &PushOptions{DisableSigning: true},
		))

		require.Equal(t, 1, mock.PackManifestCallCount())
		_, _, _, _, packOptions := mock.PackManifestArgsForCall(0)

		names := make([]string, 0, len(packOptions.Layers))
		for _, layer := range packOptions.Layers {
			names = append(names, layer.Annotations[ocispec.AnnotationTitle])
		}

		require.Equal(t, expected, names)

		for i, layer := range packOptions.Layers {
			require.Equal(t, ProfileName(layer.Platform), expected[i])
		}
	}
}

// testPusher is a content.Pusher which keeps all pushed blobs in memory.
type testPusher struct {
	blobs map[digest.Digest][]byte
}

//nolint:gocritic // the signature is defined by content.Pusher
func (t *testPusher) Push(
	_ context.Context, desc ocispec.Descriptor, content io.Reader,
) error {
	blob, err := io.ReadAll(content)
	if err != nil {
		return err
	}

	t.blobs[desc.Digest] = blob

	return nil
}

func TestPushRuntimeSpecSeccompProfileErrors(t *testing.T) {
	t.Parallel()

	amd64 := &ocispec.Platform{OS: "linux", Architecture: "amd64"}
	arm64 := &ocispec.Platform{OS: "linux", Architecture: "arm64"}

	for _, tc := range []struct {
		name    string
		files   map[*ocispec.Platform]string
		prepare func(t *testing.T, mock *artifactfakes.FakeImpl)
		wantErr error
	}{
		{
			name:  "multiple runtime-spec profiles",
			files: map[*ocispec.Platform]string{amd64: "raw-amd64", arm64: "raw-arm64"},
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.ReadFileReturns([]byte(rawSeccompJSON), nil)
				mock.ReadProfileReturns(nil, errTest)
			},
			wantErr: ErrMultipleRuntimeSpecProfiles,
		},
		{
			name:  "mixed formats",
			files: map[*ocispec.Platform]string{amd64: "raw", arm64: "crd"},
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.ReadFileStub = func(path string) ([]byte, error) {
					if strings.HasSuffix(path, "raw") {
						return []byte(rawSeccompJSON), nil
					}

					return []byte(profileCRDYAML), nil
				}
				mock.ReadProfileStub = func(content []byte) (client.Object, error) {
					if string(content) == rawSeccompJSON {
						return nil, errTest
					}

					return &seccompprofileapi.SeccompProfile{}, nil
				}
			},
			wantErr: ErrMixedProfileFormats,
		},
		{
			name:  "failure on ReadFile",
			files: map[*ocispec.Platform]string{amd64: "raw"},
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.ReadFileReturns(nil, errTest)
			},
			wantErr: errTest,
		},
		{
			name:  "neither a profile CRD nor a runtime-spec profile",
			files: map[*ocispec.Platform]string{amd64: "moby"},
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				// The moby superset format used by the default profiles of
				// containers/common and docker.
				mock.ReadFileReturns([]byte(
					`{"defaultAction":"SCMP_ACT_ERRNO","archMap":[],"syscalls":[]}`,
				), nil)
				mock.ReadProfileReturns(nil, errTest)
			},
			wantErr: ErrDecodeYAML,
		},
		{
			name:  "garbage input",
			files: map[*ocispec.Platform]string{amd64: "garbage"},
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.ReadFileReturns([]byte("not a profile at all"), nil)
				mock.ReadProfileReturns(nil, errTest)
			},
			wantErr: ErrDecodeYAML,
		},
		{
			name:  "failure on StorePush",
			files: map[*ocispec.Platform]string{amd64: "raw"},
			prepare: func(_ *testing.T, mock *artifactfakes.FakeImpl) {
				mock.ReadFileReturns([]byte(rawSeccompJSON), nil)
				mock.ReadProfileReturns(nil, errTest)
				mock.StorePushReturns(errTest)
			},
			wantErr: errTest,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mock := &artifactfakes.FakeImpl{}
			mock.FilepathAbsStub = func(path string) (string, error) { return path, nil }
			tc.prepare(t, mock)

			sut := New(logr.Discard())
			sut.impl = mock

			err := sut.Push(t.Context(), tc.files, "", "", "", nil, nil)
			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}

func TestDecodeRuntimeSpecSeccompProfile(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name        string
		content     string
		wantErr     error
		wantErrText string
	}{
		{name: "valid", content: rawSeccompJSON},
		{
			name: "valid with fields the CRD drops",
			content: `{"defaultAction":"SCMP_ACT_ERRNO","defaultErrnoRet":1,` +
				`"flags":["SECCOMP_FILTER_FLAG_LOG"]}`,
		},
		{
			name:    "valid with values the CRD cannot hold",
			content: rawSeccompArgJSON,
		},
		{
			name:    "missing defaultAction",
			content: `{"syscalls":[]}`,
			wantErr: ErrNoDefaultAction,
		},
		{
			name:    "trailing data",
			content: rawSeccompJSON + `{"defaultAction":"SCMP_ACT_ALLOW"}`,
			wantErr: ErrTrailingData,
		},
		{
			name:    "trailing closing bracket",
			content: rawSeccompJSON + `]`,
			wantErr: ErrTrailingData,
		},
		{
			name:    "trailing closing brace",
			content: rawSeccompJSON + "\n}\n",
			wantErr: ErrTrailingData,
		},
		{
			name:    "valid with trailing whitespace",
			content: rawSeccompJSON + "\n\t ",
		},
		{
			name:        "unknown field",
			content:     `{"defaultAction":"SCMP_ACT_ERRNO","bogus":1}`,
			wantErrText: "unknown field",
		},
		{
			name:        "not JSON",
			content:     profileCRDYAML,
			wantErrText: "invalid character",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			runtimeSpec, err := DecodeRuntimeSpecSeccompProfile([]byte(tc.content))

			switch {
			case tc.wantErr != nil:
				require.ErrorIs(t, err, tc.wantErr)
				require.Nil(t, runtimeSpec)
			case tc.wantErrText != "":
				require.ErrorContains(t, err, tc.wantErrText)
				require.Nil(t, runtimeSpec)
			default:
				require.NoError(t, err)
				require.Equal(t,
					specs.LinuxSeccompAction("SCMP_ACT_ERRNO"),
					runtimeSpec.DefaultAction,
				)
			}
		})
	}
}

func TestRuntimeSpecSeccompProfileSpec(t *testing.T) {
	t.Parallel()

	t.Run("success", func(t *testing.T) {
		t.Parallel()

		spec, err := runtimeSpecSeccompProfileSpec([]byte(rawSeccompJSON))
		require.NoError(t, err)
		require.Equal(t, seccompprofileapi.Action("SCMP_ACT_ERRNO"), spec.DefaultAction)
		require.Len(t, spec.Syscalls, 1)
	})

	t.Run("failure on decode", func(t *testing.T) {
		t.Parallel()

		spec, err := runtimeSpecSeccompProfileSpec([]byte(`{"syscalls":[]}`))
		require.ErrorIs(t, err, ErrNoDefaultAction)
		require.Nil(t, spec)
	})

	t.Run("failure on values the CRD cannot hold", func(t *testing.T) {
		t.Parallel()

		// The runtime-spec allows unsigned 64 bit argument values, the CRD
		// only signed ones. Push does not use this conversion, so such
		// profiles are still published in the runtime format.
		sut := New(logr.Discard())
		sut.impl = &artifactfakes.FakeImpl{ReadProfileStub: func([]byte) (client.Object, error) {
			return nil, errTest
		}}

		runtimeSpec, isRuntimeSpec, err := sut.runtimeSpecSeccompProfile(
			[]byte(rawSeccompArgJSON), "profile.json",
		)
		require.NoError(t, err)
		require.True(t, isRuntimeSpec)
		require.NotNil(t, runtimeSpec)

		spec, specErr := runtimeSpecSeccompProfileSpec([]byte(rawSeccompArgJSON))
		require.ErrorIs(t, specErr, ErrCRDConversion)
		require.Nil(t, spec)
	})
}

// TestRuntimeSpecSeccompProfileUnknownFields verifies that push warns about
// the fields of a profile CRD which this version does not know, and still
// publishes it.
func TestRuntimeSpecSeccompProfileUnknownFields(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		content string
		warns   bool
	}{
		"known fields":     {content: profileCRDYAML + "spec:\n  defaultAction: SCMP_ACT_ERRNO\n"},
		"misspelled field": {content: profileCRDYAML + "spec:\n  defaultActon: SCMP_ACT_ERRNO\n", warns: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			logs := &bytes.Buffer{}
			sut := New(funcr.New(func(_, args string) {
				logs.WriteString(args + "\n")
			}, funcr.Options{}))

			runtimeSpec, isRuntimeSpec, err := sut.runtimeSpecSeccompProfile(
				[]byte(tc.content), "profile.yaml",
			)
			require.NoError(t, err)
			require.False(t, isRuntimeSpec)
			require.Nil(t, runtimeSpec)

			if tc.warns {
				require.Contains(t, logs.String(), "fields this version does not know")
				require.Contains(t, logs.String(), "defaultActon")
				require.Contains(t, logs.String(), "profile.yaml")
			} else {
				require.Empty(t, logs.String())
			}
		})
	}
}

func TestPullResultValuesTheCRDCannotHold(t *testing.T) {
	t.Parallel()

	for _, runtimeFormat := range []bool{true, false} {
		t.Run(fmt.Sprintf("runtimeFormat=%v", runtimeFormat), func(t *testing.T) {
			t.Parallel()

			sut := New(logr.Discard())
			sut.impl = &artifactfakes.FakeImpl{
				ReadProfileStub: func([]byte) (client.Object, error) {
					return nil, errTest
				},
			}

			// The daemon needs the spec, so the pull fails by default.
			result, err := sut.pullResult(
				"registry.example.com/profile:v1",
				[]byte(rawSeccompArgJSON),
				runtimeFormat,
				false,
			)
			require.ErrorIs(t, err, ErrCRDConversion)
			require.Nil(t, result)

			// spoc pull writes the content out as is, so it keeps the profile.
			result, err = sut.pullResult(
				"registry.example.com/profile:v1",
				[]byte(rawSeccompArgJSON),
				runtimeFormat,
				true,
			)
			require.NoError(t, err)
			require.Equal(t, PullResultTypeSeccompProfile, result.Type())
			require.True(t, result.IsRuntimeFormat())
			require.Equal(t, "profile", result.SeccompProfile().GetName())
			require.Empty(t, result.SeccompProfile().Spec.DefaultAction)
			require.JSONEq(t, rawSeccompArgJSON, string(result.Content()))
		})
	}

	t.Run("invalid content still fails", func(t *testing.T) {
		t.Parallel()

		sut := New(logr.Discard())
		result, err := sut.pullResult("profile", []byte(`{"syscalls":[]}`), true, true)
		require.ErrorIs(t, err, ErrNoDefaultAction)
		require.Nil(t, result)
	})
}

func TestPullResultSeveralDocuments(t *testing.T) {
	t.Parallel()

	content := []byte("kind: SeccompProfile\n---\nkind: ClusterRoleBinding\n")
	sut := New(logr.Discard())
	sut.impl = &artifactfakes.FakeImpl{
		ReadProfileStub: func([]byte) (client.Object, error) {
			return &seccompprofileapi.SeccompProfile{}, nil
		},
	}

	// The daemon only uses the decoded profile.
	result, err := sut.pullResult("profile", content, false, false)
	require.NoError(t, err)
	require.Equal(t, PullResultTypeSeccompProfile, result.Type())

	// spoc pull writes the content out as is.
	result, err = sut.pullResult("profile", content, false, true)
	require.ErrorIs(t, err, ErrMultipleDocuments)
	require.Nil(t, result)
}

func TestNameFromReference(t *testing.T) {
	t.Parallel()

	for ref, want := range map[string]string{
		"registry.example.com/security/profiles/api-server-seccomp@sha256:abc": "api-server-seccomp",
		"localhost:5000/my_profile:v1":                                         "my-profile",
		"registry.k8s.io/security-profiles-operator/base/runc:v1.5.1":          "runc",
		"registry.example.com/UPPER/-Weird_Name-:tag":                          "weird-name",
		"registry.example.com/...":                                             "profile",
		"profile":                                                              "profile",
		"":                                                                     "profile",
	} {
		require.Equal(t, want, nameFromReference(ref), ref)
	}
}

// testLayer returns a layer descriptor with the provided title, which the
// ORAS file store uses as the file name, and no title at all if it is empty.
func testLayer(title string) ocispec.Descriptor {
	descriptor := ocispec.Descriptor{
		MediaType: layerMediaTypeJSON,
		Digest:    digest.FromString(title),
	}

	if title != "" {
		descriptor.Annotations = map[string]string{ocispec.AnnotationTitle: title}
	}

	return descriptor
}

// stubProfile makes StoreFetch return an artifact with a platform
// independent profile layer of the content.
func stubProfile(mock *artifactfakes.FakeImpl, content string) {
	stubSignature(mock)

	layer := testLayer(defaultProfileYAML)
	stubManifest(mock, &ocispec.Manifest{
		Layers: []ocispec.Descriptor{layer},
	}, map[digest.Digest]string{layer.Digest: content})
}

// stubManifest makes StoreFetch return the manifest for every descriptor
// except the ones in blobs, which stand for the layers of the artifact.
func stubManifest(
	mock *artifactfakes.FakeImpl, manifest *ocispec.Manifest, blobs map[digest.Digest]string,
) {
	raw, err := json.Marshal(manifest)
	if err != nil {
		panic(err)
	}

	mock.StoreFetchStub = func(
		_ context.Context, _ *file.Store, descriptor *ocispec.Descriptor,
	) (io.ReadCloser, error) {
		if blob, ok := blobs[descriptor.Digest]; ok {
			return io.NopCloser(strings.NewReader(blob)), nil
		}

		return io.NopCloser(bytes.NewReader(raw)), nil
	}

	mock.CopyStub = func(
		ctx context.Context, _ oras.ReadOnlyTarget, _ string,
		_ oras.Target, _ string, opts oras.CopyOptions,
	) (ocispec.Descriptor, error) {
		return copyManifest(ctx, mock, opts)
	}
}

// copyManifest runs the FindSuccessors hook of opts on the manifest which
// StoreFetch returns, like ORAS does when it copies the manifest into the new
// store of a pull, which selects the profile layer.
func copyManifest(
	ctx context.Context, mock *artifactfakes.FakeImpl, opts oras.CopyOptions,
) (ocispec.Descriptor, error) {
	subject := testSubject()

	reader, err := mock.StoreFetch(ctx, nil, &subject)
	if err != nil {
		return ocispec.Descriptor{}, err
	}

	defer reader.Close()

	raw, err := io.ReadAll(reader)
	if err != nil {
		return ocispec.Descriptor{}, err
	}

	manifest := orascontent.NewDescriptorFromBytes(ocispec.MediaTypeImageManifest, raw)

	if opts.FindSuccessors != nil {
		if _, err := opts.FindSuccessors(ctx, manifestFetcher(raw), manifest); err != nil {
			return ocispec.Descriptor{}, err
		}
	}

	return manifest, nil
}

// manifestFetcher fetches the manifest it holds.
type manifestFetcher []byte

func (m manifestFetcher) Fetch(context.Context, ocispec.Descriptor) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(m)), nil
}

// testSubject is the descriptor of the artifact manifest.
func testSubject() ocispec.Descriptor {
	return ocispec.Descriptor{
		MediaType: ocispec.MediaTypeImageManifest,
		Digest:    digest.FromString("artifact"),
		Size:      8,
	}
}

// testBundle is a valid signature bundle, which the fakes of the
// verification accept.
var testBundle = sync.OnceValue(func() []byte {
	statement, err := signatureStatement(testSubject().Digest)
	if err != nil {
		panic(err)
	}

	keypair, err := sign.NewEphemeralKeypair(nil)
	if err != nil {
		panic(err)
	}

	bundle, err := sign.Bundle(
		&sign.DSSEData{
			Data:        statement,
			PayloadType: inTotoPayloadType,
		},
		keypair,
		sign.BundleOptions{},
	)
	if err != nil {
		panic(err)
	}

	raw, err := protojson.Marshal(bundle)
	if err != nil {
		panic(err)
	}

	return raw
})

// stubSignature makes the artifact have a signature bundle referrer.
func stubSignature(mock *artifactfakes.FakeImpl) {
	manifest, err := json.Marshal(ocispec.Manifest{
		Layers: []ocispec.Descriptor{
			orascontent.NewDescriptorFromBytes(bundleMediaType, testBundle()),
		},
	})
	if err != nil {
		panic(err)
	}

	referrer := orascontent.NewDescriptorFromBytes(ocispec.MediaTypeImageManifest, manifest)
	referrer.Annotations = map[string]string{annotationBundlePredicateType: cosignSignPredicateType}

	mock.TrustedMaterialReturns(&root.BaseTrustedMaterial{}, nil)
	mock.SignatureReferrersReturns([]ocispec.Descriptor{referrer}, nil)
	mock.FetchAllStub = func(
		_ context.Context, _ *remote.Repository, desc *ocispec.Descriptor,
	) ([]byte, error) {
		if desc.Digest == referrer.Digest {
			return manifest, nil
		}

		return testBundle(), nil
	}
}

// dsseSigner is a fake of the function which signs DSSE payloads.
type dsseSigner struct {
	bundle *protobundle.Bundle
	err    error
	calls  atomic.Int32
}

func (s *dsseSigner) sign(context.Context, []byte, string) (*protobundle.Bundle, error) {
	s.calls.Add(1)

	return s.bundle, s.err
}

// stubDSSESigner makes signing return the bundle and the error.
func stubDSSESigner(
	mock *artifactfakes.FakeImpl, bundle *protobundle.Bundle, err error,
) *dsseSigner {
	signer := &dsseSigner{bundle: bundle, err: err}
	mock.DSSESignerReturns(signer.sign, nil)

	return signer
}

// stubSigning makes signing succeed.
func stubSigning(t *testing.T, mock *artifactfakes.FakeImpl) *dsseSigner {
	t.Helper()

	mock.CopyReturns(testSubject(), nil)
	mock.SigningConfigReturns(testSigningConfig(t), nil)
	mock.IDTokenReturns("token", nil)

	return stubDSSESigner(mock, &protobundle.Bundle{}, nil)
}

// TestPushConfigBlob verifies that the config blob of a runtime format
// artifact ends up in the store, because it is only referenced by the
// manifest and would otherwise fail the copy to the registry.
func TestPushConfigBlob(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	store, err := file.New(dir)
	require.NoError(t, err)

	defer func() { require.NoError(t, store.Close()) }()

	sut := New(logr.Discard())

	config, err := sut.pushConfig(t.Context(), store, MediaTypeSeccompProfile)
	require.NoError(t, err)
	require.Equal(t, MediaTypeSeccompProfile, config.MediaType)

	reader, err := store.Fetch(t.Context(), config)
	require.NoError(t, err)

	defer func() { require.NoError(t, reader.Close()) }()

	blob, err := io.ReadAll(reader)
	require.NoError(t, err)
	require.Equal(t, emptyConfig, blob)
}

func TestValidateRuntimeSpec(t *testing.T) {
	t.Parallel()

	manyNames := make([]string, 0, seccomp.MaxArtifactEntriesPerSyscall+1)
	for i := range seccomp.MaxArtifactEntriesPerSyscall + 1 {
		manyNames = append(manyNames, "syscall"+strconv.Itoa(i))
	}

	for _, tc := range []struct {
		name        string
		runtimeSpec *specs.LinuxSeccomp
		content     []byte
		skip        bool
		wantErr     error
		wantLogs    []string
	}{
		{
			name:        "valid profile",
			runtimeSpec: &specs.LinuxSeccomp{DefaultAction: specs.ActErrno},
		},
		{
			name: "listener fields",
			runtimeSpec: &specs.LinuxSeccomp{
				DefaultAction: specs.ActErrno,
				ListenerPath:  "/var/run/agent.sock",
			},
			wantErr: seccomp.ErrListenerNotAllowed,
		},
		{
			name: "listener metadata only",
			runtimeSpec: &specs.LinuxSeccomp{
				DefaultAction:    specs.ActErrno,
				ListenerMetadata: "meta",
			},
			wantErr: seccomp.ErrListenerMetadataWithoutPath,
		},
		{
			name: "notify as default action",
			runtimeSpec: &specs.LinuxSeccomp{
				DefaultAction: specs.ActNotify,
			},
			wantErr: seccomp.ErrNotifyNotAllowed,
		},
		{
			name: "notify as syscall action",
			runtimeSpec: &specs.LinuxSeccomp{
				DefaultAction: specs.ActErrno,
				Syscalls: []specs.LinuxSyscall{
					{Names: []string{"openat"}, Action: specs.ActNotify},
				},
			},
			wantErr: seccomp.ErrNotifyNotAllowed,
		},
		{
			name: "too many entries for one syscall",
			runtimeSpec: &specs.LinuxSeccomp{
				DefaultAction: specs.ActErrno,
				Syscalls:      manyEntriesFor("openat"),
			},
			wantErr: seccomp.ErrTooManyEntriesPerSyscall,
		},
		{
			name: "unknown architecture",
			runtimeSpec: &specs.LinuxSeccomp{
				DefaultAction: specs.ActErrno,
				Architectures: []specs.Arch{"SCMP_ARCH_BOGUS"},
			},
			wantErr: seccomp.ErrUnknownArch,
		},
		{
			name: "architecture of either byte order",
			runtimeSpec: &specs.LinuxSeccomp{
				DefaultAction: specs.ActErrno,
				Architectures: []specs.Arch{specs.ArchS390X},
			},
		},
		{
			// Every 64-bit node loads it, so it passed before the merger
			// checked for a node of any architecture.
			name: "argument value above 32 bits on a 64-bit architecture",
			runtimeSpec: &specs.LinuxSeccomp{
				DefaultAction: specs.ActErrno,
				Architectures: []specs.Arch{specs.ArchX86_64},
				Syscalls: []specs.LinuxSyscall{{
					Names:  []string{"personality"},
					Action: specs.ActAllow,
					Args: []specs.LinuxSeccompArg{
						{Index: 0, Value: 0x100000000, Op: specs.OpEqualTo},
					},
				}},
			},
		},
		{
			name: "argument value above 32 bits on a 32-bit architecture",
			runtimeSpec: &specs.LinuxSeccomp{
				DefaultAction: specs.ActErrno,
				Architectures: []specs.Arch{specs.ArchX86_64, specs.ArchX86},
				Syscalls: []specs.LinuxSyscall{{
					Names:  []string{"personality"},
					Action: specs.ActAllow,
					Args: []specs.LinuxSeccompArg{
						{Index: 0, Value: 0x100000000, Op: specs.OpEqualTo},
					},
				}},
			},
			wantErr: seccomp.ErrValueTooWide,
		},
		{
			name: "architectures of both byte orders",
			runtimeSpec: &specs.LinuxSeccomp{
				DefaultAction: specs.ActErrno,
				Architectures: []specs.Arch{specs.ArchS390X, specs.ArchX86_64},
			},
			wantErr: seccomp.ErrMixedByteOrder,
		},
		{
			name: "validation disabled logs instead of failing",
			runtimeSpec: &specs.LinuxSeccomp{
				DefaultAction: specs.ActErrno,
				ListenerPath:  "/var/run/agent.sock",
				Syscalls: []specs.LinuxSyscall{
					{Names: []string{"openat"}, Action: specs.ActNotify},
				},
			},
			skip:     true,
			wantLogs: []string{"artifact validation is disabled", "listenerPath", string(specs.ActNotify)},
		},
		{
			name:        "oversized profile",
			runtimeSpec: &specs.LinuxSeccomp{DefaultAction: specs.ActErrno},
			content:     make([]byte, MaxRuntimeProfileSize+1),
			wantLogs:    []string{"larger than container runtimes accept"},
		},
		{
			name:        "profile at the size limit",
			runtimeSpec: &specs.LinuxSeccomp{DefaultAction: specs.ActErrno},
			content:     make([]byte, MaxRuntimeProfileSize),
		},
		{
			name: "many distinct syscalls are fine",
			runtimeSpec: &specs.LinuxSeccomp{
				DefaultAction: specs.ActErrno,
				Syscalls: []specs.LinuxSyscall{
					{Names: manyNames, Action: specs.ActAllow},
				},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			logs := &bytes.Buffer{}
			sut := New(funcr.New(func(_, args string) {
				logs.WriteString(args + "\n")
			}, funcr.Options{}))

			err := sut.validateRuntimeSpec(tc.runtimeSpec, tc.content, "profile.json", tc.skip)

			if tc.wantErr != nil {
				require.ErrorIs(t, err, ErrRuntimeRestrictions)
				require.ErrorIs(t, err, tc.wantErr)
				// An architecture the merger does not know fails the
				// profile rather than the options of the check.
				require.NotErrorIs(t, err, seccomp.ErrInvalidOptions)
				require.Contains(t, err.Error(), "profile.json")
			} else {
				require.NoError(t, err)
			}

			if len(tc.wantLogs) == 0 {
				require.Empty(t, logs.String())

				return
			}

			for _, want := range tc.wantLogs {
				require.Contains(t, logs.String(), want)
			}
		})
	}
}

// manyEntriesFor returns more rule entries for the syscall than container
// runtimes accept.
func manyEntriesFor(syscall string) []specs.LinuxSyscall {
	entries := make([]specs.LinuxSyscall, 0, seccomp.MaxArtifactEntriesPerSyscall+1)
	for range seccomp.MaxArtifactEntriesPerSyscall + 1 {
		entries = append(entries, specs.LinuxSyscall{
			Names:  []string{syscall},
			Action: specs.ActAllow,
		})
	}

	return entries
}

// Not parallel: it sets SOURCE_DATE_EPOCH, which the other push tests must
// not observe.
func TestPushCreatedAnnotation(t *testing.T) {
	push := func(t *testing.T, annotations map[string]string) (string, error) {
		t.Helper()

		mock := &artifactfakes.FakeImpl{}
		mock.ReadFileReturns([]byte(`{"defaultAction":"SCMP_ACT_ERRNO"}`), nil)

		ref, err := name.ParseReference("docker.io/foo/bar:v1")
		require.NoError(t, err)
		mock.ParseReferenceReturns(ref, nil)
		mock.NewRepositoryReturns(&remote.Repository{}, nil)

		sut := New(logr.Discard())
		sut.impl = mock

		err = sut.Push(
			t.Context(),
			map[*ocispec.Platform]string{nil: "profile.json"},
			"", "", "", annotations, &PushOptions{DisableSigning: true},
		)
		if err != nil {
			return "", err
		}

		require.Equal(t, 1, mock.PackManifestCallCount())
		_, _, _, _, opts := mock.PackManifestArgsForCall(0)

		return opts.ManifestAnnotations[ocispec.AnnotationCreated], nil
	}

	// Build environments such as nix-shell export SOURCE_DATE_EPOCH; empty
	// counts as unset, so the default case is exercised regardless.
	t.Setenv(envSourceDateEpoch, "")

	created, err := push(t, nil)
	require.NoError(t, err)
	require.Equal(t, "1970-01-01T00:00:00Z", created,
		"default must be fixed for reproducible digests")

	created, err = push(t, map[string]string{ocispec.AnnotationCreated: "2026-09-11T07:00:00Z"})
	require.NoError(t, err)
	require.Equal(t, "2026-09-11T07:00:00Z", created, "an explicit annotation wins")

	t.Setenv("SOURCE_DATE_EPOCH", "1789110000")

	created, err = push(t, nil)
	require.NoError(t, err)
	require.Equal(t, "2026-09-11T07:00:00Z", created, "SOURCE_DATE_EPOCH is honored")

	t.Setenv("SOURCE_DATE_EPOCH", "yesterday")

	_, err = push(t, nil)
	require.ErrorIs(t, err, ErrInvalidSourceDateEpoch)
}

func TestPushPlainHTTP(t *testing.T) {
	t.Parallel()

	repo := &remote.Repository{}
	mock := &artifactfakes.FakeImpl{}
	mock.ReadFileReturns([]byte(`{"defaultAction":"SCMP_ACT_ERRNO"}`), nil)

	ref, err := name.ParseReference("docker.io/foo/bar:v1")
	require.NoError(t, err)
	mock.ParseReferenceReturns(ref, nil)
	mock.NewRepositoryReturns(repo, nil)

	sut := New(logr.Discard())
	sut.impl = mock

	err = sut.Push(
		t.Context(),
		map[*ocispec.Platform]string{nil: "profile.json"},
		"", "", "", nil, &PushOptions{DisableSigning: true, PlainHTTP: true},
	)
	require.NoError(t, err)
	require.True(t, repo.PlainHTTP, "the repository must use plain HTTP when asked")
}

// TestPullBlobSizeLimit verifies that the pull refuses to copy blobs above
// the size limit before fetching them, and that the limit defaults when the
// options do not set one.
func TestPullBlobSizeLimit(t *testing.T) {
	t.Parallel()

	testRef, err := name.ParseReference("docker.io/foo/bar:v1")
	require.NoError(t, err)

	for _, tc := range []struct {
		name      string
		opts      *PullOptions
		limit     int64
		blobSize  int64
		expectErr bool
	}{
		{
			name:     "default limit accepts blob at the limit",
			opts:     &PullOptions{},
			limit:    DefaultMaxBlobSize,
			blobSize: DefaultMaxBlobSize,
		},
		{
			name:      "default limit rejects blob above the limit",
			opts:      &PullOptions{},
			limit:     DefaultMaxBlobSize,
			blobSize:  DefaultMaxBlobSize + 1,
			expectErr: true,
		},
		{
			name:     "custom limit accepts blob at the limit",
			opts:     &PullOptions{MaxBlobSize: 512},
			limit:    512,
			blobSize: 512,
		},
		{
			name:      "custom limit rejects blob above the limit",
			opts:      &PullOptions{MaxBlobSize: 512},
			limit:     512,
			blobSize:  513,
			expectErr: true,
		},
		{
			name:      "nil options use the default limit",
			limit:     DefaultMaxBlobSize,
			blobSize:  DefaultMaxBlobSize + 1,
			expectErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mock := &artifactfakes.FakeImpl{}
			mock.NewRepositoryReturns(&remote.Repository{}, nil)
			mock.ResolveRepositoryReturns(testSubject(), nil)
			mock.ParseReferenceReturns(testRef, nil)
			mock.ReadProfileReturns(&seccompprofileapi.SeccompProfile{}, nil)
			stubProfile(mock, "")

			// Run the size check the way ORAS does for every node of the
			// artifact and fail the copy on its error.
			mock.CopyStub = func(
				ctx context.Context, _ oras.ReadOnlyTarget, _ string,
				_ oras.Target, _ string, opts oras.CopyOptions,
			) (ocispec.Descriptor, error) {
				require.NotNil(t, opts.PreCopy)

				descriptor := testLayer("")
				descriptor.Size = tc.blobSize

				if err := opts.PreCopy(ctx, descriptor); err != nil {
					return ocispec.Descriptor{}, err
				}

				return copyManifest(ctx, mock, opts)
			}

			sut := New(logr.Discard())
			sut.impl = mock

			res, err := sut.Pull(t.Context(), "", "", "", nil, tc.opts)
			if tc.expectErr {
				require.ErrorIs(t, err, ErrBlobTooLarge)
				require.ErrorContains(t, err, strconv.FormatInt(tc.limit, 10))
				require.Nil(t, res)

				return
			}

			require.NoError(t, err)
			require.NotNil(t, res)
		})
	}
}

// TestRegistryOptions verifies that signing and verification use the
// repository of the push or pull, so that signatures of private artifacts
// are reachable with the same login as the artifact itself.
func TestRegistryOptions(t *testing.T) {
	t.Parallel()

	testRef, err := name.ParseReference("docker.io/foo/bar:v1")
	require.NoError(t, err)

	requireCredentials := func(t *testing.T, repo *remote.Repository) {
		t.Helper()

		require.True(t, repo.PlainHTTP)

		client, ok := repo.Client.(*auth.Client)
		require.True(t, ok)

		credential, err := client.Credential(t.Context(), repo.Reference.Registry)
		require.NoError(t, err)
		require.Equal(t, "user", credential.Username)
		require.Equal(t, "secret", credential.Password)
	}

	t.Run("push", func(t *testing.T) {
		t.Parallel()

		repo := &remote.Repository{}

		mock := &artifactfakes.FakeImpl{}
		signer := stubSigning(t, mock)
		mock.ReadFileReturns([]byte(`{"defaultAction":"SCMP_ACT_ERRNO"}`), nil)
		mock.ParseReferenceReturns(testRef, nil)
		mock.NewRepositoryReturns(repo, nil)

		sut := New(logr.Discard())
		sut.impl = mock

		err := sut.Push(
			t.Context(),
			map[*ocispec.Platform]string{nil: "profile.json"},
			"", "user", "secret", nil, &PushOptions{PlainHTTP: true},
		)
		require.NoError(t, err)
		require.EqualValues(t, 1, signer.calls.Load())

		// The bundle and its referrer manifest go to the pushed repository.
		require.Equal(t, 1, mock.RepositoryPushCallCount())
		_, pushedTo, layer, _ := mock.RepositoryPushArgsForCall(0)
		require.Same(t, repo, pushedTo)
		require.Equal(t, bundleMediaType, layer.MediaType)
		requireCredentials(t, pushedTo)

		require.Equal(t, 2, mock.PackManifestCallCount())
		_, pusher, version, artifactType, packOpts := mock.PackManifestArgsForCall(1)
		require.Same(t, repo, pusher)
		require.Equal(t, oras.PackManifestVersion1_1, version)
		require.Equal(t, bundleMediaType, artifactType)
		require.Equal(t, testSubject().Digest, packOpts.Subject.Digest)
		require.Equal(t, []ocispec.Descriptor{*layer}, packOpts.Layers)
		require.Equal(
			t,
			cosignSignPredicateType,
			packOpts.ManifestAnnotations[annotationBundlePredicateType],
		)
	})

	t.Run("pull", func(t *testing.T) {
		t.Parallel()

		repo := &remote.Repository{}

		mock := &artifactfakes.FakeImpl{}
		mock.NewRepositoryReturns(repo, nil)
		mock.ResolveRepositoryReturns(testSubject(), nil)
		mock.ParseReferenceReturns(testRef, nil)
		mock.ReadProfileReturns(&seccompprofileapi.SeccompProfile{}, nil)
		stubProfile(mock, "")

		sut := New(logr.Discard())
		sut.impl = mock

		_, err := sut.Pull(
			t.Context(), "", "user", "secret", nil, &PullOptions{PlainHTTP: true},
		)
		require.NoError(t, err)

		require.Equal(t, 1, mock.SignatureReferrersCallCount())
		_, referrersOf, subject := mock.SignatureReferrersArgsForCall(0)
		require.Same(t, repo, referrersOf)
		require.Equal(t, testSubject().Digest, subject.Digest)
		requireCredentials(t, referrersOf)

		for i := range mock.FetchAllCallCount() {
			_, fetchedFrom, _ := mock.FetchAllArgsForCall(i)
			require.Same(t, repo, fetchedFrom)
		}

		require.Equal(t, 1, mock.VerifyEntityCallCount())
	})
}

func TestPullDefaultSigner(t *testing.T) {
	t.Parallel()

	const officialImage = "registry.k8s.io/security-profiles-operator/base/runc:v1.5.1"

	for _, tc := range []struct {
		name, image      string
		opts             *PullOptions
		identity, issuer string
		// exactIdentity and exactIssuer are the exact values the
		// certificate has to carry, which replace the regexps.
		exactIdentity, exactIssuer string
	}{
		{
			name:     "official repository",
			image:    officialImage,
			identity: OfficialSignerIdentityRegexp,
			issuer:   OfficialSignerOidcIssuerRegexp,
		},
		{
			name:     "staging repository",
			image:    "us-central1-docker.pkg.dev/k8s-staging-images/sp-operator/base/runc:latest",
			opts:     &PullOptions{},
			identity: OfficialSignerIdentityRegexp,
			issuer:   OfficialSignerOidcIssuerRegexp,
		},
		{
			name:     "official repository with the default regexps of spoc and the SPOD",
			image:    officialImage,
			opts:     &PullOptions{AllowedIdentityRegexp: ".*", AllowedOidcIssuerRegexp: ".*"},
			identity: OfficialSignerIdentityRegexp,
			issuer:   OfficialSignerOidcIssuerRegexp,
		},
		{
			name:     "official repository with own identity",
			image:    officialImage,
			opts:     &PullOptions{AllowedIdentityRegexp: "^me$", AllowedOidcIssuerRegexp: ".*"},
			identity: "^me$",
			issuer:   ".*",
		},
		{
			// An empty identity regexp is the default, which accepts every
			// identity.
			name:     "official repository with own issuer",
			image:    officialImage,
			opts:     &PullOptions{AllowedOidcIssuerRegexp: "^https://issuer$"},
			identity: ".*",
			issuer:   "^https://issuer$",
		},
		{
			// An exact issuer alone keeps the official identity.
			name:        "official repository with exact issuer",
			image:       officialImage,
			opts:        &PullOptions{CertOidcIssuer: "https://issuer", AllowedIdentityRegexp: ".*"},
			identity:    OfficialSignerIdentityRegexp,
			exactIssuer: "https://issuer",
		},
		{
			// An exact identity alone keeps the official issuer.
			name:          "official repository with exact identity",
			image:         officialImage,
			opts:          &PullOptions{CertIdentity: "me@example.com"},
			issuer:        OfficialSignerOidcIssuerRegexp,
			exactIdentity: "me@example.com",
		},
		{
			name:  "official repository with exact identity and issuer",
			image: officialImage,
			opts: &PullOptions{
				CertIdentity: "me@example.com", CertOidcIssuer: "https://issuer",
			},
			exactIdentity: "me@example.com",
			exactIssuer:   "https://issuer",
		},
		{
			// An own regexp for the other part is kept as given.
			name:  "official repository with exact issuer and own identity regexp",
			image: officialImage,
			opts: &PullOptions{
				CertOidcIssuer: "https://issuer", AllowedIdentityRegexp: "^me$",
			},
			identity:    "^me$",
			exactIssuer: "https://issuer",
		},
		{
			name:          "other repository with exact identity",
			image:         "registry.example.com/security-profiles-operator/base/runc:v1.5.1",
			opts:          &PullOptions{CertIdentity: "me@example.com"},
			issuer:        ".*",
			exactIdentity: "me@example.com",
		},
		{
			name:     "official repository with any signer",
			image:    officialImage,
			opts:     &PullOptions{AllowedIdentityRegexp: "^.*$", AllowedOidcIssuerRegexp: "^.*$"},
			identity: "^.*$",
			issuer:   "^.*$",
		},
		{
			name:     "other repository with the default regexps",
			image:    "registry.example.com/security-profiles-operator/base/runc:v1.5.1",
			opts:     &PullOptions{AllowedIdentityRegexp: ".*", AllowedOidcIssuerRegexp: ".*"},
			identity: ".*",
			issuer:   ".*",
		},
		{
			name:     "other repository",
			image:    "registry.k8s.io/other/base/runc:v1.5.1",
			identity: ".*",
			issuer:   ".*",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ref, err := name.ParseReference(tc.image)
			require.NoError(t, err)

			mock := &artifactfakes.FakeImpl{}
			mock.NewRepositoryReturns(&remote.Repository{}, nil)
			mock.ResolveRepositoryReturns(testSubject(), nil)
			mock.ParseReferenceReturns(ref, nil)
			mock.ReadProfileReturns(&seccompprofileapi.SeccompProfile{}, nil)
			stubProfile(mock, "")

			sut := New(logr.Discard())
			sut.impl = mock

			_, err = sut.Pull(t.Context(), tc.image, "", "", nil, tc.opts)
			require.NoError(t, err)

			_, _, _, _, identity := mock.VerifyEntityArgsForCall(0)
			require.NotNil(t, identity)
			require.Equal(t, tc.identity, identity.SubjectAlternativeName.Regexp.String())
			require.Equal(t, tc.issuer, identity.Issuer.Regexp.String())
			require.Equal(
				t,
				tc.exactIdentity,
				identity.SubjectAlternativeName.SubjectAlternativeName,
			)
			require.Equal(t, tc.exactIssuer, identity.Issuer.Issuer)
		})
	}

	t.Run("signer", func(t *testing.T) {
		t.Parallel()

		opts := &PullOptions{AllowedIdentityRegexp: ".*", AllowedOidcIssuerRegexp: ".*"}

		identity, issuer := opts.Signer(officialImage)
		require.Equal(t, OfficialSignerIdentityRegexp, identity)
		require.Equal(t, OfficialSignerOidcIssuerRegexp, issuer)

		identity, issuer = opts.Signer("registry.example.com/profile:v1")
		require.Equal(t, ".*", identity)
		require.Equal(t, ".*", issuer)
	})

	t.Run("official signers", func(t *testing.T) {
		t.Parallel()

		require.Regexp(
			t,
			OfficialSignerIdentityRegexp,
			"krel-trust@k8s-releng-prod.iam.gserviceaccount.com",
		)
		require.Regexp(
			t,
			OfficialSignerIdentityRegexp,
			"sp-operator-sa@k8s-staging-images.iam.gserviceaccount.com",
		)
		require.NotRegexp(
			t,
			OfficialSignerIdentityRegexp,
			"sp-operator-sa@k8s-staging-imagesXiam.gserviceaccount.com",
		)
		require.NotRegexp(
			t,
			OfficialSignerIdentityRegexp,
			"evil-sp-operator-sa@k8s-staging-images.iam.gserviceaccount.com",
		)
		require.Regexp(t, OfficialSignerOidcIssuerRegexp, "https://accounts.google.com")
	})
}
