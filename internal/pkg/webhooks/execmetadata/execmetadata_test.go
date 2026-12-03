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

package execmetadata

import (
	"context"
	"encoding/json"
	"testing"

	jsonpatch "github.com/evanphx/json-patch/v5"
	"github.com/go-logr/logr"
	"github.com/stretchr/testify/require"
	gomodulesjsonpatch "gomodules.xyz/jsonpatch/v2"
	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	"sigs.k8s.io/security-profiles-operator/internal/pkg/config"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/webhooks/utils"
)

// getPodAdmRequest returns a pod admission request like the API server sends
// it, with the sub resource separate from the resource.
func getPodAdmRequest(
	t *testing.T, pod *corev1.Pod, subResource string,
) admissionv1.AdmissionRequest {
	t.Helper()

	return admissionv1.AdmissionRequest{
		UID: "test-uid",
		Kind: metav1.GroupVersionKind{
			Version: "v1",
			Kind:    "Pod",
		},
		Resource: metav1.GroupVersionResource{
			Version:  "v1",
			Resource: "pods",
		},
		SubResource: subResource,
		Object: runtime.RawExtension{
			Raw: func() []byte {
				b, err := json.Marshal(pod.DeepCopy())
				require.NoError(t, err)

				return b
			}(),
		},
	}
}

func getPodExecAdmRequest(
	t *testing.T,
	execOpts *corev1.PodExecOptions,
) admissionv1.AdmissionRequest {
	t.Helper()

	return admissionv1.AdmissionRequest{
		UID: "test-uid",
		Kind: metav1.GroupVersionKind{
			Kind: "PodExecOptions",
		},
		Object: runtime.RawExtension{
			Raw: func() []byte {
				b, err := json.Marshal(execOpts.DeepCopy())
				require.NoError(t, err)

				return b
			}(),
		},
	}
}

func TestHandler_Handle(t *testing.T) {
	t.Parallel()

	type fields struct {
		log logr.Logger
	}

	type args struct {
		//nolint:containedctx // Only for unit testing
		in0 context.Context
		req admission.Request
	}

	tests := []struct {
		name   string
		fields fields
		args   args
		want   admission.Response
	}{
		{
			name:   "Basic Test for Node Debugging Pod",
			fields: fields{log: logr.Discard()},
			args: args{t.Context(), admission.Request{
				AdmissionRequest: getPodAdmRequest(t, &corev1.Pod{
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{
							{
								Name: "debugger",
							},
						},
					},
				}, ""),
			}},
			want: admission.Response{
				Patches: []gomodulesjsonpatch.JsonPatchOperation{
					{
						Operation: "add",
						Path:      "/spec/containers/0/env",
						Value: []corev1.EnvVar{
							{Name: "SPO_EXEC_REQUEST_UID", Value: "test-uid"},
						},
					},
				},
				AdmissionResponse: admissionv1.AdmissionResponse{
					Allowed: true,
					Result: &metav1.Status{
						Code:    200,
						Message: "UID added to execmetadata",
					},
					AuditAnnotations: map[string]string{
						config.ExecRequestUIDEnvKey: "test-uid",
					},
				},
			},
		},
		{
			name:   "Basic Test for Pod Debug",
			fields: fields{log: logr.Discard()},
			args: args{t.Context(), admission.Request{
				AdmissionRequest: getPodAdmRequest(t, &corev1.Pod{
					Spec: corev1.PodSpec{
						EphemeralContainers: []corev1.EphemeralContainer{
							{
								EphemeralContainerCommon: corev1.EphemeralContainerCommon{
									Name: "debug-1",
								},
								TargetContainerName: "test",
							},
						},
					},
				}, utils.EphemeralContainersSubResource),
			}},
			want: admission.Response{
				Patches: []gomodulesjsonpatch.JsonPatchOperation{
					{
						Operation: "add",
						Path:      "/spec/ephemeralContainers/0/env",
						Value: []corev1.EnvVar{
							{Name: "SPO_EXEC_REQUEST_UID", Value: "test-uid"},
						},
					},
				},
				AdmissionResponse: admissionv1.AdmissionResponse{
					Allowed: true,
					Result: &metav1.Status{
						Code:    200,
						Message: "UID added to execmetadata",
					},
					AuditAnnotations: map[string]string{
						config.ExecRequestUIDEnvKey: "test-uid",
					},
				},
			},
		},
		{
			name:   "Duplicate Test for Pod Debug",
			fields: fields{log: logr.Discard()},
			args: args{t.Context(), admission.Request{
				AdmissionRequest: getPodAdmRequest(t, &corev1.Pod{
					Spec: corev1.PodSpec{
						EphemeralContainers: []corev1.EphemeralContainer{
							{
								EphemeralContainerCommon: corev1.EphemeralContainerCommon{
									Name: "debug-1",
									Env: []corev1.EnvVar{
										{
											Name:  "SPO_EXEC_REQUEST_UID",
											Value: "overwritethis",
										},
									},
								},
								TargetContainerName: "test",
							},
						},
					},
				}, utils.EphemeralContainersSubResource),
			}},
			want: admission.Response{
				Patches: []gomodulesjsonpatch.JsonPatchOperation{
					{
						Operation: "remove",
						Path:      "/spec/ephemeralContainers/0/env/0",
					},
					{
						Operation: "add",
						Path:      "/spec/ephemeralContainers/0/env/-",
						Value:     corev1.EnvVar{Name: "SPO_EXEC_REQUEST_UID", Value: "test-uid"},
					},
				},
				AdmissionResponse: admissionv1.AdmissionResponse{
					Allowed: true,
					Result: &metav1.Status{
						Code:    200,
						Message: "UID added to execmetadata",
					},
					AuditAnnotations: map[string]string{
						config.ExecRequestUIDEnvKey: "test-uid",
					},
				},
			},
		},
		{
			name:   "Basic Test for PodExec",
			fields: fields{log: logr.Discard()},
			args: args{t.Context(), admission.Request{
				AdmissionRequest: getPodExecAdmRequest(t, &corev1.PodExecOptions{
					Command: []string{"echo", "hello"},
					Stdin:   true,
					Stdout:  true,
					Stderr:  true,
					TTY:     true,
				}),
			}},
			want: admission.Response{
				Patches: []gomodulesjsonpatch.JsonPatchOperation{
					{
						Operation: "add",
						Path:      "/command",
						Value: []string{
							"env",
							"SPO_EXEC_REQUEST_UID=test-uid",
							"echo",
							"hello",
						},
					},
				},
				AdmissionResponse: admissionv1.AdmissionResponse{
					Allowed: true,
					Result: &metav1.Status{
						Code:    200,
						Message: "UID added to execmetadata",
					},
					AuditAnnotations: map[string]string{
						config.ExecRequestUIDEnvKey: "test-uid",
					},
				},
			},
		},
		{
			name:   "Having duplicate env vars Test",
			fields: fields{log: logr.Discard()},
			args: args{t.Context(), admission.Request{
				AdmissionRequest: getPodExecAdmRequest(t, &corev1.PodExecOptions{
					Command: []string{
						"env",
						config.ExecRequestUIDEnvKey + "=overwrite",
						"echo",
						"hello",
					},
					Stdin:  true,
					Stdout: true,
					Stderr: true,
					TTY:    true,
				}),
			}},
			want: admission.Response{
				Patches: []gomodulesjsonpatch.JsonPatchOperation{
					{
						Operation: "add",
						Path:      "/command",
						Value: []string{
							"env",
							"SPO_EXEC_REQUEST_UID=test-uid",
							"echo",
							"hello",
						},
					},
				},
				AdmissionResponse: admissionv1.AdmissionResponse{
					Allowed: true,
					Result: &metav1.Status{
						Code:    200,
						Message: "UID added to execmetadata",
					},
					AuditAnnotations: map[string]string{
						config.ExecRequestUIDEnvKey: "test-uid",
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			p := Handler{
				log: tt.fields.log,
			}
			require.Equal(t, tt.want, p.Handle(tt.args.in0, tt.args.req))
		})
	}
}

// TestHandlerPatchAppliesToContainerWithoutEnv pins down why the patch uses
// "add" and not "replace". Container.Env is omitempty, so a container that
// declares no environment has no /spec/containers/0/env member at all, and RFC
// 6902 makes "replace" on a missing member an error. Asserting the expected
// operation literal alone would not catch a regression here: this test applies
// the produced patch to the original object, which fails outright if the
// operation is wrong.
func TestHandlerPatchAppliesToContainerWithoutEnv(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		resource string
		pod      *corev1.Pod
	}{
		{
			name:     "node debugging pod without env",
			resource: "",
			pod: &corev1.Pod{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "debugger"}},
				},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			req := admission.Request{AdmissionRequest: getPodAdmRequest(t, tc.pod, tc.resource)}

			resp := Handler{log: logr.Discard()}.Handle(t.Context(), req)
			require.True(t, resp.Allowed)
			require.NotEmpty(t, resp.Patches)

			raw, err := json.Marshal(resp.Patches)
			require.NoError(t, err)

			patch, err := jsonpatch.DecodePatch(raw)
			require.NoError(t, err)

			patched, err := patch.Apply(req.Object.Raw)
			require.NoError(t, err, "the produced patch must be applicable to the original object")

			result := &corev1.Pod{}
			require.NoError(t, json.Unmarshal(patched, result))
			require.Len(t, result.Spec.Containers, 1)
			require.Contains(t, result.Spec.Containers[0].Env, corev1.EnvVar{
				Name:  config.ExecRequestUIDEnvKey,
				Value: "test-uid",
			})
		})
	}
}

// The patch only removes the entries of the variable and appends one, so the
// other entries keep the fields which the vendored API does not know.
func TestHandlerPatchKeepsUnknownEnvFields(t *testing.T) {
	t.Parallel()

	raw := []byte(`{"spec":{"containers":[{"name":"debugger","env":[` +
		`{"name":"A","value":"a","futureField":"kept"},` +
		`{"name":"SPO_EXEC_REQUEST_UID","value":"old"},` +
		`{"name":"B","value":"b"},` +
		`{"name":"SPO_EXEC_REQUEST_UID","value":"older"}]}]}}`)

	req := getPodAdmRequest(t, &corev1.Pod{}, "")
	req.Object.Raw = raw

	resp := Handler{
		log: logr.Discard(),
	}.Handle(
		t.Context(),
		admission.Request{AdmissionRequest: req},
	)
	require.True(t, resp.Allowed)

	patchRaw, err := json.Marshal(resp.Patches)
	require.NoError(t, err)

	patch, err := jsonpatch.DecodePatch(patchRaw)
	require.NoError(t, err)

	patched, err := patch.Apply(raw)
	require.NoError(t, err)

	var result struct {
		Spec struct {
			Containers []struct {
				Env []map[string]string `json:"env"`
			} `json:"containers"`
		} `json:"spec"`
	}
	require.NoError(t, json.Unmarshal(patched, &result))
	require.Equal(t, []map[string]string{
		{"name": "A", "value": "a", "futureField": "kept"},
		{"name": "B", "value": "b"},
		{"name": config.ExecRequestUIDEnvKey, "value": "test-uid"},
	}, result.Spec.Containers[0].Env)
}

// Only ephemeral containers which get added by the request must be patched,
// because the env of existing ones cannot be changed anymore.
func TestHandlerPatchesOnlyNewEphemeralContainers(t *testing.T) {
	t.Parallel()

	ephemeral := func(name string) corev1.EphemeralContainer {
		return corev1.EphemeralContainer{
			EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: name},
		}
	}

	oldPod := &corev1.Pod{
		Spec: corev1.PodSpec{
			EphemeralContainers: []corev1.EphemeralContainer{ephemeral("existing")},
		},
	}
	newPod := oldPod.DeepCopy()
	newPod.Spec.EphemeralContainers = append(newPod.Spec.EphemeralContainers, ephemeral("new"))

	req := getPodAdmRequest(t, newPod, utils.EphemeralContainersSubResource)
	req.Operation = admissionv1.Update
	req.OldObject = runtime.RawExtension{Raw: func() []byte {
		b, err := json.Marshal(oldPod)
		require.NoError(t, err)

		return b
	}()}

	resp := Handler{
		log: logr.Discard(),
	}.Handle(
		t.Context(),
		admission.Request{AdmissionRequest: req},
	)
	require.True(t, resp.Allowed)
	require.Len(t, resp.Patches, 1)
	require.Equal(t, "/spec/ephemeralContainers/1/env", resp.Patches[0].Path)
}

func TestHandlerIgnoresOtherSubResources(t *testing.T) {
	t.Parallel()

	resp := Handler{log: logr.Discard()}.Handle(t.Context(), admission.Request{
		AdmissionRequest: getPodAdmRequest(t, &corev1.Pod{
			Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "ctr"}}},
		}, "status"),
	})

	require.True(t, resp.Allowed)
	require.Empty(t, resp.Patches)
	require.Equal(t, "pod exec request unmodified", resp.Result.Message)
	require.Len(t, resp.Warnings, 1)
	require.Contains(t, resp.Warnings[0], "did not add the exec metadata")
}

// Windows containers have no env command, so exec requests for Windows pods
// stay unmodified. A pod which cannot be looked up is treated like a Linux
// pod.
func TestHandlerSkipsWindowsPodExec(t *testing.T) {
	t.Parallel()

	pod := func(name string, os corev1.OSName) *corev1.Pod {
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ns"}}
		if os != "" {
			p.Spec.OS = &corev1.PodOS{Name: os}
		}

		return p
	}

	reader := fake.NewClientBuilder().WithObjects(
		pod("windows", corev1.Windows),
		pod("linux", corev1.Linux),
		pod("unset", ""),
	).Build()

	for _, tc := range []struct {
		pod       string
		unchanged bool
	}{
		{pod: "windows", unchanged: true},
		{pod: "linux"},
		{pod: "unset"},
		{pod: "missing"},
	} {
		t.Run(tc.pod, func(t *testing.T) {
			t.Parallel()

			req := getPodExecAdmRequest(t, &corev1.PodExecOptions{Command: []string{"cmd"}})
			req.Namespace = "ns"
			req.Name = tc.pod

			resp := Handler{log: logr.Discard(), reader: reader}.Handle(
				t.Context(), admission.Request{AdmissionRequest: req},
			)
			require.True(t, resp.Allowed)

			if tc.unchanged {
				require.Empty(t, resp.Patches)
				require.Equal(t, "windows pod exec request unmodified", resp.Result.Message)

				return
			}

			require.Len(t, resp.Patches, 1)
			require.Equal(
				t,
				[]string{"env", config.ExecRequestUIDEnvKey + "=test-uid", "cmd"},
				resp.Patches[0].Value,
			)
		})
	}
}
