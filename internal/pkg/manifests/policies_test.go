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

package manifests

import (
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/google/cel-go/cel"
	"github.com/stretchr/testify/require"
	admissionregv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utiljson "k8s.io/apimachinery/pkg/util/json"
	"k8s.io/apimachinery/pkg/util/version"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/apiserver/pkg/cel/environment"

	apparmorprofileapi "sigs.k8s.io/security-profiles-operator/api/apparmorprofile/v1"
	profilerecordingapi "sigs.k8s.io/security-profiles-operator/api/profilerecording/v1"
	seccompprofileapi "sigs.k8s.io/security-profiles-operator/api/seccompprofile/v1"
	selinuxprofileapi "sigs.k8s.io/security-profiles-operator/api/selinuxprofile/v1"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/util/utiltest"
)

const (
	baseDir     = "../../../deploy/base"
	examplesDir = "../../../examples"

	spodUser         = "system:serviceaccount:security-profiles-operator:spod"
	nodeNameClaim    = "authentication.kubernetes.io/node-name"
	recordingIDLabel = "spo.x-k8s.io/recording-id"
	profileIDLabel   = "spo.x-k8s.io/profile-id"
	nodeNameLabel    = "spo.x-k8s.io/node-name"

	unmergedFinalizer = "spo.x-k8s.io/has-unmerged-profiles"
)

// profileTypes are the Go types of the profile kinds which the
// spo-spod-profiles policy covers.
var profileTypes = map[string]reflect.Type{
	"SeccompProfile":    reflect.TypeFor[seccompprofileapi.SeccompProfile](),
	"AppArmorProfile":   reflect.TypeFor[apparmorprofileapi.AppArmorProfile](),
	"SelinuxProfile":    reflect.TypeFor[selinuxprofileapi.SelinuxProfile](),
	"RawSelinuxProfile": reflect.TypeFor[selinuxprofileapi.RawSelinuxProfile](),
}

// readObjects returns the objects of the YAML documents of the file, with
// integers as int64 like the API server decodes them.
func readObjects(t *testing.T, path string) []map[string]any {
	t.Helper()

	f, err := os.Open(path)
	require.NoError(t, err)

	defer f.Close()

	decoder := utilyaml.NewYAMLOrJSONDecoder(f, 4096)

	var objects []map[string]any

	for {
		var raw json.RawMessage

		err := decoder.Decode(&raw)
		if errors.Is(err, io.EOF) {
			return objects
		}

		require.NoError(t, err, path)

		obj := map[string]any{}
		require.NoError(t, utiljson.Unmarshal(raw, &obj), path)

		if len(obj) > 0 {
			objects = append(objects, obj)
		}
	}
}

// readPolicy returns the ValidatingAdmissionPolicy of the file of deploy/base
// and checks that a binding denies the requests which it rejects.
func readPolicy(t *testing.T, file string) *admissionregv1.ValidatingAdmissionPolicy {
	t.Helper()

	var (
		policy  *admissionregv1.ValidatingAdmissionPolicy
		binding *admissionregv1.ValidatingAdmissionPolicyBinding
	)

	for _, obj := range readObjects(t, filepath.Join(baseDir, file)) {
		switch obj["kind"] {
		case "ValidatingAdmissionPolicy":
			policy = &admissionregv1.ValidatingAdmissionPolicy{}
			require.NoError(t, runtime.DefaultUnstructuredConverter.FromUnstructured(obj, policy))
		case "ValidatingAdmissionPolicyBinding":
			binding = &admissionregv1.ValidatingAdmissionPolicyBinding{}
			require.NoError(t, runtime.DefaultUnstructuredConverter.FromUnstructured(obj, binding))
		}
	}

	require.NotNil(t, policy)
	require.NotNil(t, binding)
	require.Equal(t, policy.Name, binding.Spec.PolicyName)
	// The binding applies the policy wherever it matches, see evaluate.
	require.Nil(t, binding.Spec.MatchResources)
	require.Nil(t, binding.Spec.ParamRef)
	utiltest.RequireOnlyResourceRules(t, policy)
	require.Equal(t,
		[]admissionregv1.ValidationAction{admissionregv1.Deny},
		binding.Spec.ValidationActions,
	)

	return policy
}

// request is an admission request, which evaluate turns into the variables
// of the CEL expressions.
type request struct {
	operation string
	kind      string
	// subresource is the sub resource of the request, like status, which is
	// empty for the main resource.
	subresource string
	namespace   string
	username    string
	// nodes is the node name claim of the service account token.
	nodes     []any
	object    map[string]any
	oldObject map[string]any
}

// newEnv returns the CEL environment of the policies of the oldest supported
// Kubernetes version, which compiles the policies with the libraries of the
// version before.
func newEnv(t *testing.T) *cel.Env {
	t.Helper()

	envSet, err := environment.MustBaseEnvSet(version.MajorMinor(1, 29)).Extend(
		environment.VersionedOptions{
			IntroducedVersion: version.MajorMinor(1, 0),
			EnvOptions: []cel.EnvOption{
				cel.Variable("object", cel.DynType),
				cel.Variable("oldObject", cel.DynType),
				cel.Variable("request", cel.DynType),
				cel.Variable("variables", cel.MapType(cel.StringType, cel.DynType)),
			},
		},
	)
	require.NoError(t, err)

	return envSet.NewExpressionsEnv()
}

// kindResources are the API groups and resources of the kinds of the
// requests, which the resource rules of the policies match.
var kindResources = map[string]struct{ group, resource string }{
	"Job":                       {"batch", "jobs"},
	"ProfileRecording":          {spoGroup, "profilerecordings"},
	"SecurityProfileNodeStatus": {spoGroup, "securityprofilenodestatuses"},
	"SeccompProfile":            {spoGroup, "seccompprofiles"},
	"AppArmorProfile":           {spoGroup, "apparmorprofiles"},
	"SelinuxProfile":            {spoGroup, "selinuxprofiles"},
	"RawSelinuxProfile":         {spoGroup, "rawselinuxprofiles"},
}

const spoGroup = "security-profiles-operator.x-k8s.io"

// matchesRules returns whether one of the resource rules of the policy
// matches the operation on the resource of the request, like the API server
// does before it evaluates the policy.
func matchesRules(
	t *testing.T, policy *admissionregv1.ValidatingAdmissionPolicy, req *request,
) bool {
	t.Helper()

	gr, ok := kindResources[req.kind]
	require.True(t, ok, "unknown kind %q", req.kind)

	return utiltest.MatchesResourceRules(policy, &utiltest.ResourceRequest{
		Operation:   admissionregv1.OperationType(req.operation),
		Group:       gr.group,
		Version:     "v1",
		Resource:    gr.resource,
		Subresource: req.subresource,
	})
}

// evaluate evaluates the policy like the API server does and returns whether
// it admits the request. A request which does not match the resource rules
// or the match conditions of the policy is admitted. The API server evaluates
// the variables lazily, so a variable which fails is left out and only fails
// the expressions which use it.
func evaluate(
	t *testing.T,
	env *cel.Env,
	policy *admissionregv1.ValidatingAdmissionPolicy,
	req *request,
) bool {
	t.Helper()

	if !matchesRules(t, policy, req) {
		return true
	}

	userInfo := map[string]any{"username": req.username}
	if req.nodes != nil {
		userInfo["extra"] = map[string]any{nodeNameClaim: req.nodes}
	}

	reqVar := map[string]any{
		"operation": req.operation,
		"kind":      map[string]any{"kind": req.kind},
		"userInfo":  userInfo,
	}
	if req.subresource != "" {
		reqVar["subResource"] = req.subresource
	}

	if req.namespace != "" {
		reqVar["namespace"] = req.namespace
	}

	var object, oldObject any
	if req.object != nil {
		object = req.object
	}

	if req.oldObject != nil {
		oldObject = req.oldObject
	}

	variables := map[string]any{}
	activation := map[string]any{
		"object":    object,
		"oldObject": oldObject,
		"request":   reqVar,
		"variables": variables,
	}

	eval := func(expression string) (any, error) {
		ast, issues := env.Compile(expression)
		require.NoError(t, issues.Err(), expression)

		prg, err := env.Program(ast)
		require.NoError(t, err, expression)

		out, _, err := prg.Eval(activation)
		if err != nil {
			return nil, err
		}

		return out, nil
	}

	evalBool := func(expression string) bool {
		out, err := eval(expression)
		require.NoError(t, err, expression)

		value, ok := out.(interface{ Value() any }).Value().(bool)
		require.True(t, ok, expression)

		return value
	}

	for _, condition := range policy.Spec.MatchConditions {
		if !evalBool(condition.Expression) {
			return true
		}
	}

	for _, variable := range policy.Spec.Variables {
		if out, err := eval(variable.Expression); err == nil {
			variables[variable.Name] = out
		}
	}

	for _, validation := range policy.Spec.Validations {
		if !evalBool(validation.Expression) {
			return false
		}
	}

	return true
}

// deepCopy returns a deep copy of the JSON value.
func deepCopy(t *testing.T, value map[string]any) map[string]any {
	t.Helper()

	data, err := json.Marshal(value)
	require.NoError(t, err)

	out := map[string]any{}
	require.NoError(t, utiljson.Unmarshal(data, &out))

	return out
}

// applyDefaults applies the defaults of the CRDs to the spec of the profile,
// like the API server does for each object it decodes.
func applyDefaults(kind string, obj map[string]any) {
	spec, ok := obj["spec"].(map[string]any)
	if !ok {
		spec = map[string]any{}
		obj["spec"] = spec
	}

	setDefault := func(m map[string]any, key string, value any) {
		if _, ok := m[key]; !ok {
			m[key] = value
		}
	}

	setDefault(spec, "state", "Enabled")

	switch kind {
	case "AppArmorProfile":
		setDefault(spec, "mode", "Enforce")
	case "SelinuxProfile":
		setDefault(spec, "mode", "Enforcing")
		setDefault(spec, "inherit", []any{map[string]any{"name": "container"}})

		inherit, ok := spec["inherit"].([]any)
		if !ok {
			return
		}

		for _, item := range inherit {
			if ref, ok := item.(map[string]any); ok {
				setDefault(ref, "kind", "System")
			}
		}
	}
}

// roundTrip returns the profile the way a daemon writes it back: decoded into
// its Go type, encoded again and defaulted by the API server.
func roundTrip(t *testing.T, kind string, obj map[string]any) map[string]any {
	t.Helper()

	data, err := json.Marshal(obj)
	require.NoError(t, err)

	typed := reflect.New(profileTypes[kind]).Interface()
	require.NoError(t, json.Unmarshal(data, typed))

	data, err = json.Marshal(typed)
	require.NoError(t, err)

	out := map[string]any{}
	require.NoError(t, utiljson.Unmarshal(data, &out))

	applyDefaults(kind, out)

	return out
}

// profile returns a profile of the kind with the spec and labels.
func profile(kind string, spec, labels map[string]any) map[string]any {
	metadata := map[string]any{"name": "profile"}
	if labels != nil {
		metadata["labels"] = labels
	}

	return map[string]any{
		"apiVersion": "security-profiles-operator.x-k8s.io/v1",
		"kind":       kind,
		"metadata":   metadata,
		"spec":       spec,
	}
}

// fullSpecs set every field of the spec of each kind to a value which is not
// the zero value.
func fullSpecs() map[string]map[string]any {
	return map[string]map[string]any{
		"SeccompProfile": {
			"state":            "Enabled",
			"baseProfileName":  "runc-v1.2.0",
			"defaultAction":    "SCMP_ACT_ERRNO",
			"architectures":    []any{"SCMP_ARCH_X86_64"},
			"listenerPath":     "/var/run/security-profiles-operator/listener.sock",
			"listenerMetadata": "metadata",
			"flags":            []any{"SECCOMP_FILTER_FLAG_LOG"},
			"syscalls": []any{map[string]any{
				"names":    []any{"read"},
				"action":   "SCMP_ACT_ALLOW",
				"errnoRet": int64(1),
				"args": []any{map[string]any{
					"index":    int64(1),
					"value":    int64(2),
					"valueTwo": int64(3),
					"op":       "SCMP_CMP_EQ",
				}},
			}},
		},
		"AppArmorProfile": {
			"state": "Enabled",
			"mode":  "Enforce",
			"abstract": map[string]any{
				"executable": map[string]any{
					"allowedExecutables": []any{"/bin/sh"},
					"allowedLibraries":   []any{"/lib/libc.so.6"},
				},
				"filesystem": map[string]any{
					"readOnlyPaths":  []any{"/etc"},
					"writeOnlyPaths": []any{"/tmp"},
					"readWritePaths": []any{"/var"},
				},
				"network": map[string]any{
					"allowRaw": true,
					"allowAll": true,
					"allowedProtocols": map[string]any{
						"allowTcp": true,
						"allowUdp": true,
					},
				},
				"capability": map[string]any{
					"allowedCapabilities": []any{"net_bind_service"},
				},
				"ptrace": map[string]any{
					"allowedAccess": []any{"read"},
					"peer":          "peer",
				},
				"system": map[string]any{
					"allowUserns":     true,
					"allowMount":      true,
					"allowPivotRoot":  true,
					"allowNetSysctls": true,
				},
				"signal": map[string]any{
					"allowedAccess": []any{"receive"},
					"peer":          "runc",
				},
			},
		},
		"SelinuxProfile": {
			"state":   "Enabled",
			"mode":    "Enforcing",
			"inherit": []any{map[string]any{"kind": "System", "name": "container"}},
			"allow": map[string]any{
				"@self": map[string]any{"tcp_socket": []any{"listen"}},
			},
		},
		"RawSelinuxProfile": {
			"state":  "Enabled",
			"policy": "(allow process self (tcp_socket (listen)))",
		},
	}
}

// specPaths returns the paths of the fields of the Go type, with "[]" for
// the first item of a list. Maps are not descended into.
func specPaths(typ reflect.Type, prefix string) []string {
	var paths []string

	for field := range typ.Fields() {
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")

		fieldType := field.Type
		for fieldType.Kind() == reflect.Pointer {
			fieldType = fieldType.Elem()
		}

		if field.Anonymous && name == "" {
			paths = append(paths, specPaths(fieldType, prefix)...)

			continue
		}

		path := prefix + name

		switch {
		case fieldType.Kind() == reflect.Struct:
			paths = append(paths, specPaths(fieldType, path+".")...)
		case fieldType.Kind() == reflect.Slice && fieldType.Elem().Kind() == reflect.Struct:
			paths = append(paths, specPaths(fieldType.Elem(), path+"[].")...)
		default:
			paths = append(paths, path)
		}
	}

	return paths
}

// fieldParent returns the map holding the field of the path and its key.
func fieldParent(
	t *testing.T,
	spec map[string]any,
	path string,
) (parent map[string]any, key string) {
	t.Helper()

	parent = spec
	segments := strings.Split(path, ".")

	for _, segment := range segments[:len(segments)-1] {
		name, isList := strings.CutSuffix(segment, "[]")

		value, ok := parent[name]
		require.True(t, ok, "%s is not set", path)

		if isList {
			list, ok := value.([]any)
			require.True(t, ok, path)
			require.NotEmpty(t, list, path)

			value = list[0]
		}

		parent, ok = value.(map[string]any)
		require.True(t, ok, path)
	}

	key = segments[len(segments)-1]
	_, ok := parent[key]
	require.True(t, ok, "%s is not set", path)

	return parent, key
}

// changeValue returns another value of the same type.
func changeValue(t *testing.T, value any) any {
	t.Helper()

	switch v := value.(type) {
	case string:
		return v + "x"
	case int64:
		return v + 1
	case bool:
		return !v
	case []any:
		return append(v, "x")
	case map[string]any:
		changed := map[string]any{"x": map[string]any{"file": []any{"read"}}}
		maps.Copy(changed, v)

		return changed
	}

	require.FailNow(t, "unexpected type", "%T", value)

	return nil
}

func TestSpodProfilesPolicySpecs(t *testing.T) {
	t.Parallel()

	env := newEnv(t)
	policy := readPolicy(t, "spod_profile_policy.yaml")
	recorded := map[string]any{
		recordingIDLabel:                   "recording",
		"spo.x-k8s.io/recording-namespace": "default",
	}

	for kind, typ := range profileTypes {
		specField, ok := typ.FieldByName("Spec")
		require.True(t, ok)

		paths := specPaths(specField.Type, "")
		require.NotEmpty(t, paths)

		for _, path := range paths {
			for _, mutation := range []string{"change", "remove"} {
				t.Run(kind+"/"+mutation+"/"+path, func(t *testing.T) {
					t.Parallel()

					spec := fullSpecs()[kind]
					newSpec := deepCopy(t, spec)

					// Each field has to be set in the full spec, so that
					// the policy has to detect a change of it.
					parent, key := fieldParent(t, newSpec, path)
					if mutation == "change" {
						parent[key] = changeValue(t, parent[key])
					} else {
						delete(parent, key)
					}

					update := func(labels map[string]any) *request {
						return &request{
							operation: "UPDATE",
							kind:      kind,
							username:  spodUser,
							object:    profile(kind, newSpec, labels),
							oldObject: profile(kind, spec, labels),
						}
					}

					require.False(t, evaluate(t, env, policy, update(nil)),
						"the spec of a profile which was not recorded got changed")

					require.Equal(t, kind != "RawSelinuxProfile",
						evaluate(t, env, policy, update(recorded)),
						"the spec of a recorded profile got changed")
				})
			}
		}
	}
}

func TestSpodProfilesPolicyRoundTrip(t *testing.T) {
	t.Parallel()

	env := newEnv(t)
	policy := readPolicy(t, "spod_profile_policy.yaml")

	// Fields which are set to their zero values, which the daemons drop when
	// writing a profile back.
	profiles := []map[string]any{
		profile("SeccompProfile", map[string]any{
			"baseProfileName":  "",
			"defaultAction":    "SCMP_ACT_ERRNO",
			"architectures":    []any{},
			"listenerPath":     "",
			"listenerMetadata": "",
			"flags":            []any{},
			"syscalls": []any{
				map[string]any{
					"names":    []any{"read"},
					"action":   "SCMP_ACT_ALLOW",
					"errnoRet": int64(0),
					"args": []any{map[string]any{
						"index":    int64(0),
						"value":    int64(0),
						"valueTwo": int64(0),
						"op":       "SCMP_CMP_EQ",
					}},
				},
				map[string]any{"names": []any{}, "action": "SCMP_ACT_LOG", "args": []any{}},
			},
		}, nil),
		profile("AppArmorProfile", map[string]any{}, nil),
		profile("AppArmorProfile", map[string]any{
			"abstract": map[string]any{
				"executable": map[string]any{
					"allowedExecutables": []any{},
					"allowedLibraries":   []any{},
				},
				"filesystem": map[string]any{},
				"network": map[string]any{
					"allowRaw":         false,
					"allowAll":         false,
					"allowedProtocols": map[string]any{"allowTcp": false},
				},
				"capability": map[string]any{"allowedCapabilities": []any{}},
				"ptrace":     map[string]any{"allowedAccess": []any{}, "peer": ""},
				"signal":     map[string]any{"allowedAccess": []any{}, "peer": ""},
				"system":     map[string]any{"allowUserns": false},
			},
		}, nil),
		profile(
			"SelinuxProfile",
			map[string]any{"inherit": []any{}, "allow": map[string]any{}},
			nil,
		),
		profile("SelinuxProfile", map[string]any{
			"allow": map[string]any{"@self": map[string]any{"tcp_socket": []any{}}},
		}, nil),
	}

	// The daemons add their finalizer and the label of the node status to
	// the profile they read.
	check := func(stored map[string]any) {
		kind, ok := stored["kind"].(string)
		require.True(t, ok)
		require.Contains(t, profileTypes, kind)

		applyDefaults(kind, stored)

		written := roundTrip(t, kind, stored)
		metadata, ok := written["metadata"].(map[string]any)
		require.True(t, ok)

		metadata["finalizers"] = []any{"node-deleted"}
		metadata["labels"] = map[string]any{profileIDLabel: kind + "-profile"}

		require.True(t, evaluate(t, env, policy, &request{
			operation: "UPDATE",
			kind:      kind,
			username:  spodUser,
			object:    written,
			oldObject: stored,
		}), "%s %v", kind, stored["metadata"])
	}

	for _, stored := range profiles {
		check(stored)
	}

	for _, file := range []string{
		"apparmorprofile.yaml",
		"apparmorprofile-buildkit-rootless.yaml",
		"baseprofile-crun.yaml",
		"baseprofile-runc.yaml",
		"rawselinuxprofile.yaml",
		"seccompprofile.yaml",
		"selinuxprofile.yaml",
	} {
		for _, stored := range readObjects(t, filepath.Join(examplesDir, file)) {
			check(stored)
		}
	}
}

func TestSpodProfilesPolicyMetadata(t *testing.T) {
	t.Parallel()

	env := newEnv(t)
	policy := readPolicy(t, "spod_profile_policy.yaml")
	spec := func() map[string]any {
		return fullSpecs()["SeccompProfile"]
	}
	recorded := func() map[string]any {
		return map[string]any{
			recordingIDLabel:                   "recording",
			"spo.x-k8s.io/recording-namespace": "default",
		}
	}
	withMetadata := func(obj map[string]any, key string, value any) map[string]any {
		metadata, ok := obj["metadata"].(map[string]any)
		require.True(t, ok)

		metadata[key] = value

		return obj
	}

	for _, tc := range []struct {
		name     string
		req      *request
		admitted bool
	}{
		{
			name: "create recorded profile",
			req: &request{
				operation: "CREATE",
				kind:      "SeccompProfile",
				object:    profile("SeccompProfile", spec(), recorded()),
			},
			admitted: true,
		},
		{
			name: "create recorded raw SELinux profile",
			req: &request{
				operation: "CREATE",
				kind:      "RawSelinuxProfile",
				object:    profile("RawSelinuxProfile", fullSpecs()["RawSelinuxProfile"], recorded()),
			},
			admitted: false,
		},
		{
			name: "create profile which was not recorded",
			req: &request{
				operation: "CREATE",
				kind:      "SeccompProfile",
				object:    profile("SeccompProfile", spec(), nil),
			},
			admitted: false,
		},
		{
			name: "create profile without recording ID",
			req: &request{
				operation: "CREATE",
				kind:      "SeccompProfile",
				object: profile("SeccompProfile", spec(),
					map[string]any{"spo.x-k8s.io/recording-namespace": "default"}),
			},
			admitted: false,
		},
		{
			name: "create profile without recording namespace",
			req: &request{
				operation: "CREATE",
				kind:      "SeccompProfile",
				object:    profile("SeccompProfile", spec(), map[string]any{recordingIDLabel: "recording"}),
			},
			admitted: false,
		},
		{
			name: "add finalizer and annotation",
			req: &request{
				operation: "UPDATE",
				kind:      "SeccompProfile",
				object: withMetadata(
					withMetadata(profile("SeccompProfile", spec(), nil), "finalizers", []any{"node-deleted"}),
					"annotations", map[string]any{"syscalls": "[]"},
				),
				oldObject: profile("SeccompProfile", spec(), nil),
			},
			admitted: true,
		},
		{
			name: "add profile ID label",
			req: &request{
				operation: "UPDATE",
				kind:      "AppArmorProfile",
				object: profile("AppArmorProfile", fullSpecs()["AppArmorProfile"],
					map[string]any{"team": "a", profileIDLabel: "id"}),
				oldObject: profile("AppArmorProfile", fullSpecs()["AppArmorProfile"],
					map[string]any{"team": "a"}),
			},
			admitted: true,
		},
		{
			name: "add partial label",
			req: &request{
				operation: "UPDATE",
				kind:      "SeccompProfile",
				object: profile("SeccompProfile", spec(),
					map[string]any{"spo.x-k8s.io/partial": "true"}),
				oldObject: profile("SeccompProfile", spec(), nil),
			},
			admitted: false,
		},
		{
			name: "remove label",
			req: &request{
				operation: "UPDATE",
				kind:      "SeccompProfile",
				object:    profile("SeccompProfile", spec(), map[string]any{}),
				oldObject: profile("SeccompProfile", spec(), map[string]any{"team": "a"}),
			},
			admitted: false,
		},
		{
			name: "change label",
			req: &request{
				operation: "UPDATE",
				kind:      "SeccompProfile",
				object:    profile("SeccompProfile", spec(), map[string]any{"team": "b"}),
				oldObject: profile("SeccompProfile", spec(), map[string]any{"team": "a"}),
			},
			admitted: false,
		},
		{
			name: "add recording ID label",
			req: &request{
				operation: "UPDATE",
				kind:      "SeccompProfile",
				object:    profile("SeccompProfile", spec(), recorded()),
				oldObject: profile("SeccompProfile", spec(), nil),
			},
			admitted: false,
		},
		{
			name: "remove recording ID label",
			req: &request{
				operation: "UPDATE",
				kind:      "SeccompProfile",
				object: profile("SeccompProfile", spec(),
					map[string]any{"spo.x-k8s.io/recording-namespace": "default"}),
				oldObject: profile("SeccompProfile", spec(), recorded()),
			},
			admitted: false,
		},
		{
			name: "change recording ID label",
			req: &request{
				operation: "UPDATE",
				kind:      "SeccompProfile",
				object: profile("SeccompProfile", spec(), map[string]any{
					recordingIDLabel:                   "other",
					"spo.x-k8s.io/recording-namespace": "default",
				}),
				oldObject: profile("SeccompProfile", spec(), recorded()),
			},
			admitted: false,
		},
		{
			name: "add labels to recorded profile",
			req: &request{
				operation: "UPDATE",
				kind:      "SeccompProfile",
				object: profile("SeccompProfile", spec(), map[string]any{
					recordingIDLabel:                   "recording",
					"spo.x-k8s.io/recording-namespace": "default",
					"spo.x-k8s.io/container-id":        "container",
					"spo.x-k8s.io/partial":             "true",
				}),
				oldObject: profile("SeccompProfile", spec(), map[string]any{recordingIDLabel: "recording"}),
			},
			admitted: true,
		},
		{
			name: "add owner reference",
			req: &request{
				operation: "UPDATE",
				kind:      "SeccompProfile",
				object: withMetadata(profile("SeccompProfile", spec(), nil), "ownerReferences", []any{
					map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "name": "gone", "uid": "uid"},
				}),
				oldObject: profile("SeccompProfile", spec(), nil),
			},
			admitted: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.req.username = spodUser
			require.Equal(t, tc.admitted, evaluate(t, env, policy, tc.req))
		})
	}
}

func TestSpodProfilesPolicyUsers(t *testing.T) {
	t.Parallel()

	env := newEnv(t)
	policy := readPolicy(t, "spod_profile_policy.yaml")
	weakened := fullSpecs()["SeccompProfile"]
	weakened["defaultAction"] = "SCMP_ACT_ALLOW"

	for username, admitted := range map[string]bool{
		spodUser:                           false,
		"system:serviceaccount:other:spod": false,
		"system:serviceaccount:security-profiles-operator:security-profiles-operator": true,
		"system:serviceaccount:security-profiles-operator:spod-other":                 true,
		"spod":       true,
		"kube:admin": true,
	} {
		t.Run(username, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, admitted, evaluate(t, env, policy, &request{
				operation: "UPDATE",
				kind:      "SeccompProfile",
				username:  username,
				object:    profile("SeccompProfile", weakened, nil),
				oldObject: profile("SeccompProfile", fullSpecs()["SeccompProfile"], nil),
			}))
		})
	}
}

func TestSpodJobsPolicy(t *testing.T) {
	t.Parallel()

	env := newEnv(t)
	policy := readPolicy(t, "spod_job_policy.yaml")
	job := map[string]any{
		"apiVersion": "batch/v1",
		"kind":       "Job",
		"metadata":   map[string]any{"name": "reload", "namespace": "security-profiles-operator"},
		"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
			"serviceAccountName": "spod",
			"nodeName":           "node-a",
			"containers": []any{map[string]any{
				"name":  "reload",
				"image": "image",
				"env":   []any{map[string]any{"name": "NODE_NAME", "value": "node-a"}},
			}},
			"volumes": []any{map[string]any{
				"name":     "etc-selinux",
				"hostPath": map[string]any{"path": "/etc/selinux", "type": "Directory"},
			}},
		}}},
	}

	// podSpec returns the pod spec of the job.
	podSpec := func(t *testing.T, job map[string]any) map[string]any {
		t.Helper()

		spec, ok := job["spec"].(map[string]any)
		require.True(t, ok)
		template, ok := spec["template"].(map[string]any)
		require.True(t, ok)
		podSpec, ok := template["spec"].(map[string]any)
		require.True(t, ok)

		return podSpec
	}

	// container returns the container of the pod spec.
	container := func(t *testing.T, podSpec map[string]any) map[string]any {
		t.Helper()

		containers, ok := podSpec["containers"].([]any)
		require.True(t, ok)
		c, ok := containers[0].(map[string]any)
		require.True(t, ok)

		return c
	}

	hostPath := func(path, pathType string) map[string]any {
		volume := map[string]any{"path": path}
		if pathType != "" {
			volume["type"] = pathType
		}

		return map[string]any{"name": "host", "hostPath": volume}
	}

	for _, tc := range []struct {
		name      string
		operation string
		username  string
		// nodes is the node name claim, node-a unless noClaim is set.
		nodes    []any
		noClaim  bool
		mutate   func(t *testing.T, podSpec map[string]any)
		admitted bool
	}{
		{name: "node of the requesting pod", admitted: true},
		{name: "update on the node of the requesting pod", operation: "UPDATE", admitted: true},
		{name: "other node", nodes: []any{"node-b"}},
		{name: "update on other node", operation: "UPDATE", nodes: []any{"node-b"}},
		{name: "no node claim", noClaim: true},
		{name: "empty node claim", nodes: []any{}},
		{
			name: "no node name",
			mutate: func(_ *testing.T, podSpec map[string]any) {
				delete(podSpec, "nodeName")
			},
		},
		{
			name:     "other user",
			username: "system:serviceaccount:security-profiles-operator:other",
			nodes:    []any{"node-b"},
			admitted: true,
		},
		{
			name:     "spod of other namespace",
			username: "system:serviceaccount:other:spod",
			nodes:    []any{"node-b"},
			admitted: true,
		},
		{
			name: "other service account",
			mutate: func(_ *testing.T, podSpec map[string]any) {
				podSpec["serviceAccountName"] = "default"
			},
		},
		{
			name: "default service account",
			mutate: func(_ *testing.T, podSpec map[string]any) {
				delete(podSpec, "serviceAccountName")
			},
		},
		{
			name: "host network",
			mutate: func(_ *testing.T, podSpec map[string]any) {
				podSpec["hostNetwork"] = true
			},
		},
		{
			name: "host PID",
			mutate: func(_ *testing.T, podSpec map[string]any) {
				podSpec["hostPID"] = true
			},
		},
		{
			name: "host IPC",
			mutate: func(_ *testing.T, podSpec map[string]any) {
				podSpec["hostIPC"] = true
			},
		},
		{
			name: "host namespaces disabled",
			mutate: func(_ *testing.T, podSpec map[string]any) {
				podSpec["hostNetwork"] = false
				podSpec["hostPID"] = false
				podSpec["hostIPC"] = false
			},
			admitted: true,
		},
		{
			name: "second container",
			mutate: func(t *testing.T, podSpec map[string]any) {
				t.Helper()

				podSpec["containers"] = []any{
					container(t, podSpec), map[string]any{"name": "other", "image": "image"},
				}
			},
		},
		{
			name: "init container",
			mutate: func(_ *testing.T, podSpec map[string]any) {
				podSpec["initContainers"] = []any{map[string]any{"name": "init", "image": "image"}}
			},
		},
		{
			name: "env from secret",
			mutate: func(t *testing.T, podSpec map[string]any) {
				t.Helper()

				container(t, podSpec)["envFrom"] = []any{
					map[string]any{"secretRef": map[string]any{"name": "secret"}},
				}
			},
		},
		{
			name: "env value from secret",
			mutate: func(t *testing.T, podSpec map[string]any) {
				t.Helper()

				container(t, podSpec)["env"] = []any{map[string]any{
					"name": "TOKEN",
					"valueFrom": map[string]any{"secretKeyRef": map[string]any{
						"name": "secret", "key": "token",
					}},
				}}
			},
		},
		{
			name: "other host path",
			mutate: func(_ *testing.T, podSpec map[string]any) {
				podSpec["volumes"] = []any{hostPath("/etc", "Directory")}
			},
		},
		{
			name: "SELinux host path without type",
			mutate: func(_ *testing.T, podSpec map[string]any) {
				podSpec["volumes"] = []any{hostPath("/etc/selinux", "")}
			},
		},
		{
			name: "SELinux host path of other type",
			mutate: func(_ *testing.T, podSpec map[string]any) {
				podSpec["volumes"] = []any{hostPath("/sys/fs/selinux", "DirectoryOrCreate")}
			},
		},
		{
			name: "volume which is no host path",
			mutate: func(_ *testing.T, podSpec map[string]any) {
				podSpec["volumes"] = []any{map[string]any{
					"name": "secret", "secret": map[string]any{"secretName": "secret"},
				}}
			},
		},
		{
			name: "no volumes",
			mutate: func(_ *testing.T, podSpec map[string]any) {
				delete(podSpec, "volumes")
			},
			admitted: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			object := deepCopy(t, job)
			if tc.mutate != nil {
				tc.mutate(t, podSpec(t, object))
			}

			req := &request{
				operation: "CREATE",
				kind:      "Job",
				namespace: "security-profiles-operator",
				username:  spodUser,
				nodes:     []any{"node-a"},
				object:    object,
			}
			if tc.operation != "" {
				req.operation = tc.operation
				req.oldObject = job
			}

			if tc.username != "" {
				req.username = tc.username
			}

			if tc.nodes != nil || tc.noClaim {
				req.nodes = tc.nodes
			}

			require.Equal(t, tc.admitted, evaluate(t, env, policy, req))
		})
	}
}

// recording returns a ProfileRecording with the spec and finalizers.
func recording(spec map[string]any, finalizers ...any) map[string]any {
	metadata := map[string]any{"name": "recording", "namespace": "default"}
	if len(finalizers) > 0 {
		metadata["finalizers"] = finalizers
	}

	return map[string]any{
		"apiVersion": "security-profiles-operator.x-k8s.io/v1",
		"kind":       "ProfileRecording",
		"metadata":   metadata,
		"spec":       spec,
	}
}

// fullRecordingSpec sets every field of the spec of a ProfileRecording to a
// value which is neither the zero value nor the default.
func fullRecordingSpec() map[string]any {
	return map[string]any{
		"kind":          "SeccompProfile",
		"recorder":      "Bpf",
		"mergeStrategy": "Containers",
		"podSelector": map[string]any{
			"matchLabels": map[string]any{"app": "a"},
			"matchExpressions": []any{map[string]any{
				"key": "tier", "operator": "In", "values": []any{"web"},
			}},
		},
		"containers":                   []any{"nginx"},
		"disableProfileAfterRecording": true,
	}
}

// recordingRoundTrip returns the recording the way a daemon writes it back:
// decoded into its Go type, encoded again and defaulted by the API server.
func recordingRoundTrip(t *testing.T, obj map[string]any) map[string]any {
	t.Helper()

	data, err := json.Marshal(obj)
	require.NoError(t, err)

	typed := &profilerecordingapi.ProfileRecording{}
	require.NoError(t, json.Unmarshal(data, typed))

	data, err = json.Marshal(typed)
	require.NoError(t, err)

	out := map[string]any{}
	require.NoError(t, utiljson.Unmarshal(data, &out))

	applyRecordingDefaults(out)

	return out
}

// applyRecordingDefaults applies the defaults of the CRD to the spec of the
// recording, like the API server does for each object it decodes.
func applyRecordingDefaults(obj map[string]any) {
	spec, ok := obj["spec"].(map[string]any)
	if !ok {
		return
	}

	for key, value := range map[string]any{
		"mergeStrategy":                "None",
		"disableProfileAfterRecording": false,
	} {
		if _, ok := spec[key]; !ok {
			spec[key] = value
		}
	}
}

func TestSpodRecordingsPolicySpecs(t *testing.T) {
	t.Parallel()

	env := newEnv(t)
	policy := readPolicy(t, "spod_recording_policy.yaml")

	paths := specPaths(reflect.TypeFor[profilerecordingapi.ProfileRecordingSpec](), "")
	require.NotEmpty(t, paths)

	for _, path := range paths {
		for _, mutation := range []string{"change", "remove"} {
			t.Run(mutation+"/"+path, func(t *testing.T) {
				t.Parallel()

				spec := fullRecordingSpec()
				newSpec := deepCopy(t, spec)

				// Each field has to be set in the full spec, so that the
				// policy has to detect a change of it.
				parent, key := fieldParent(t, newSpec, path)
				if mutation == "change" {
					parent[key] = changeValue(t, parent[key])
				} else {
					delete(parent, key)
				}

				require.False(t, evaluate(t, env, policy, &request{
					operation: "UPDATE",
					kind:      "ProfileRecording",
					username:  spodUser,
					object:    recording(newSpec, unmergedFinalizer),
					oldObject: recording(spec),
				}))
			})
		}
	}
}

func TestSpodRecordingsPolicyRoundTrip(t *testing.T) {
	t.Parallel()

	env := newEnv(t)
	policy := readPolicy(t, "spod_recording_policy.yaml")

	files, err := filepath.Glob(filepath.Join(examplesDir, "profilerecording-*.yaml"))
	require.NoError(t, err)
	require.NotEmpty(t, files)

	recordings := make([]map[string]any, 0, len(files)+2)

	// Fields which are set to their zero values, which the daemons drop when
	// writing a recording back.
	recordings = append(recordings,
		recording(map[string]any{
			"kind":     "SeccompProfile",
			"recorder": "Logs",
			"podSelector": map[string]any{
				"matchLabels":      map[string]any{},
				"matchExpressions": []any{},
			},
			"containers": []any{},
		}),
		recording(map[string]any{
			"kind":     "SeccompProfile",
			"recorder": "Bpf",
			"podSelector": map[string]any{"matchExpressions": []any{map[string]any{
				"key": "tier", "operator": "Exists", "values": []any{},
			}}},
			"disableProfileAfterRecording": false,
		}),
	)

	for _, file := range files {
		recordings = append(recordings, readObjects(t, file)...)
	}

	// The daemons add the finalizer to the recording they read.
	for _, stored := range recordings {
		applyRecordingDefaults(stored)

		written := recordingRoundTrip(t, stored)
		metadata, ok := written["metadata"].(map[string]any)
		require.True(t, ok)

		metadata["finalizers"] = []any{unmergedFinalizer}

		require.True(t, evaluate(t, env, policy, &request{
			operation: "UPDATE",
			kind:      "ProfileRecording",
			username:  spodUser,
			object:    written,
			oldObject: stored,
		}), "%v", stored)
	}
}

func TestSpodRecordingsPolicyMetadata(t *testing.T) {
	t.Parallel()

	env := newEnv(t)
	policy := readPolicy(t, "spod_recording_policy.yaml")
	withMetadata := func(obj map[string]any, key string, value any) map[string]any {
		metadata, ok := obj["metadata"].(map[string]any)
		require.True(t, ok)

		metadata[key] = value

		return obj
	}

	for _, tc := range []struct {
		name     string
		req      *request
		admitted bool
	}{
		{
			name: "add finalizer",
			req: &request{
				operation: "UPDATE",
				object:    recording(fullRecordingSpec(), "other", unmergedFinalizer),
				oldObject: recording(fullRecordingSpec(), "other"),
			},
			admitted: true,
		},
		{
			name: "keep finalizer",
			req: &request{
				operation: "UPDATE",
				object:    recording(fullRecordingSpec(), unmergedFinalizer),
				oldObject: recording(fullRecordingSpec(), unmergedFinalizer),
			},
			admitted: true,
		},
		{
			name: "create",
			req: &request{
				operation: "CREATE",
				object:    recording(fullRecordingSpec()),
			},
			admitted: false,
		},
		{
			name: "remove finalizer",
			req: &request{
				operation: "UPDATE",
				object:    recording(fullRecordingSpec()),
				oldObject: recording(fullRecordingSpec(), unmergedFinalizer),
			},
			admitted: false,
		},
		{
			name: "remove other finalizer",
			req: &request{
				operation: "UPDATE",
				object:    recording(fullRecordingSpec(), unmergedFinalizer),
				oldObject: recording(fullRecordingSpec(), "other"),
			},
			admitted: false,
		},
		{
			name: "add other finalizer",
			req: &request{
				operation: "UPDATE",
				object:    recording(fullRecordingSpec(), "other"),
				oldObject: recording(fullRecordingSpec()),
			},
			admitted: false,
		},
		{
			name: "add label",
			req: &request{
				operation: "UPDATE",
				object: withMetadata(recording(fullRecordingSpec(), unmergedFinalizer),
					"labels", map[string]any{"team": "a"}),
				oldObject: recording(fullRecordingSpec()),
			},
			admitted: false,
		},
		{
			name: "add annotation",
			req: &request{
				operation: "UPDATE",
				object: withMetadata(recording(fullRecordingSpec(), unmergedFinalizer),
					"annotations", map[string]any{"note": "a"}),
				oldObject: recording(fullRecordingSpec()),
			},
			admitted: false,
		},
		{
			name: "add owner reference",
			req: &request{
				operation: "UPDATE",
				object: withMetadata(recording(fullRecordingSpec()), "ownerReferences", []any{
					map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "name": "gone", "uid": "uid"},
				}),
				oldObject: recording(fullRecordingSpec()),
			},
			admitted: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.req.kind = "ProfileRecording"
			tc.req.username = spodUser
			require.Equal(t, tc.admitted, evaluate(t, env, policy, tc.req))
		})
	}
}

func TestSpodRecordingsPolicyUsers(t *testing.T) {
	t.Parallel()

	env := newEnv(t)
	policy := readPolicy(t, "spod_recording_policy.yaml")
	widened := fullRecordingSpec()
	widened["podSelector"] = map[string]any{}

	for username, admitted := range map[string]bool{
		spodUser:                           false,
		"system:serviceaccount:other:spod": false,
		"system:serviceaccount:security-profiles-operator:security-profiles-operator": true,
		"kube:admin": true,
	} {
		t.Run(username, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, admitted, evaluate(t, env, policy, &request{
				operation: "UPDATE",
				kind:      "ProfileRecording",
				username:  username,
				object:    recording(widened),
				oldObject: recording(fullRecordingSpec()),
			}))
		})
	}
}

// nodeStatus returns a SecurityProfileNodeStatus of the node with the value
// of the node name label, which is left out if it is empty.
func nodeStatus(node, label string) map[string]any {
	labels := map[string]any{
		profileIDLabel:               "SeccompProfile-profile",
		"spo.x-k8s.io/profile-state": "Installed",
		"spo.x-k8s.io/profile-kind":  "SeccompProfile",
	}
	if label != "" {
		labels[nodeNameLabel] = label
	}

	return map[string]any{
		"apiVersion": "security-profiles-operator.x-k8s.io/v1",
		"kind":       "SecurityProfileNodeStatus",
		"metadata": map[string]any{
			"name":   "seccompprofile-profile-" + node,
			"labels": labels,
		},
		"spec":   map[string]any{"nodeName": node},
		"status": map[string]any{"status": "Installed"},
	}
}

// legacyNodeStatus returns a SecurityProfileNodeStatus written before the
// node name moved into the spec, with the value of the node name label, which
// is left out if it is empty.
func legacyNodeStatus(name, label string) map[string]any {
	status := nodeStatus("", label)
	status["spec"] = map[string]any{}

	metadata, ok := status["metadata"].(map[string]any)
	if ok {
		metadata["name"] = name
	}

	return status
}

// withName returns the node status with the name.
func withName(status map[string]any, name string) map[string]any {
	if metadata, ok := status["metadata"].(map[string]any); ok {
		metadata["name"] = name
	}

	return status
}

func TestSpodNodeStatusesPolicy(t *testing.T) {
	t.Parallel()

	env := newEnv(t)
	policy := readPolicy(t, "spod_node_status_policy.yaml")
	longNode := strings.Repeat("n", 70)

	for _, tc := range []struct {
		name     string
		req      *request
		admitted bool
	}{
		{
			name: "create own",
			req: &request{
				operation: "CREATE",
				object:    nodeStatus("node-a", "node-a"),
			},
			admitted: true,
		},
		{
			name: "create own with long node name",
			req: &request{
				operation: "CREATE",
				nodes:     []any{longNode},
				object: withName(nodeStatus(longNode, "hashed"),
					"seccompprofile-"+strings.Repeat("0", 48)),
			},
			admitted: true,
		},
		{
			name: "create with the name of the status of other node",
			req: &request{
				operation: "CREATE",
				object:    withName(nodeStatus("node-a", "node-a"), "seccompprofile-profile-node-b"),
			},
			admitted: false,
		},
		{
			name: "delete labeled legacy status of other node",
			req: &request{
				operation: "DELETE",
				nodes:     []any{"b"},
				oldObject: legacyNodeStatus("p-a-b", "a-b"),
			},
			admitted: false,
		},
		{
			name: "delete own labeled legacy status",
			req: &request{
				operation: "DELETE",
				nodes:     []any{"b"},
				oldObject: legacyNodeStatus("p-b", "b"),
			},
			admitted: true,
		},
		{
			name: "repair labeled legacy status of other node",
			req: &request{
				operation: "UPDATE",
				nodes:     []any{"b"},
				object:    withName(nodeStatus("b", "a-b"), "p-a-b"),
				oldObject: legacyNodeStatus("p-a-b", "a-b"),
			},
			admitted: false,
		},
		{
			name: "create other",
			req: &request{
				operation: "CREATE",
				object:    nodeStatus("node-b", "node-b"),
			},
			admitted: false,
		},
		{
			name: "create own labeled as other",
			req: &request{
				operation: "CREATE",
				object:    nodeStatus("node-a", "node-b"),
			},
			admitted: false,
		},
		{
			name: "create own without node label",
			req: &request{
				operation: "CREATE",
				object:    nodeStatus("node-a", ""),
			},
			admitted: false,
		},
		{
			name: "update own",
			req: &request{
				operation: "UPDATE",
				object:    nodeStatus("node-a", "node-a"),
				oldObject: nodeStatus("node-a", "node-a"),
			},
			admitted: true,
		},
		{
			name: "update other",
			req: &request{
				operation: "UPDATE",
				object:    nodeStatus("node-b", "node-b"),
				oldObject: nodeStatus("node-b", "node-b"),
			},
			admitted: false,
		},
		{
			name: "change node label",
			req: &request{
				operation: "UPDATE",
				object:    nodeStatus("node-a", "node-b"),
				oldObject: nodeStatus("node-a", "node-a"),
			},
			admitted: false,
		},
		{
			name: "delete own",
			req: &request{
				operation: "DELETE",
				oldObject: nodeStatus("node-a", "node-a"),
			},
			admitted: true,
		},
		{
			name: "delete other",
			req: &request{
				operation: "DELETE",
				oldObject: nodeStatus("node-b", "node-b"),
			},
			admitted: false,
		},
		{
			name: "delete own legacy status",
			req: &request{
				operation: "DELETE",
				oldObject: legacyNodeStatus("profile-node-a", ""),
			},
			admitted: true,
		},
		{
			name: "delete legacy status of other node",
			req: &request{
				operation: "DELETE",
				oldObject: legacyNodeStatus("profile-node-b", ""),
			},
			admitted: false,
		},
		{
			name: "delete own status without node name by label",
			req: &request{
				operation: "DELETE",
				oldObject: legacyNodeStatus("seccompprofile-profile-hashed", "node-a"),
			},
			admitted: true,
		},
		{
			name: "repair own status without node name and label",
			req: &request{
				operation: "UPDATE",
				object:    nodeStatus("node-a", "node-a"),
				oldObject: legacyNodeStatus("seccompprofile-profile-node-a", ""),
			},
			admitted: true,
		},
		{
			name: "repair own status without node name",
			req: &request{
				operation: "UPDATE",
				object:    nodeStatus("node-a", "node-a"),
				oldObject: legacyNodeStatus("seccompprofile-profile-node-a", "node-a"),
			},
			admitted: true,
		},
		{
			name: "repair status of other node",
			req: &request{
				operation: "UPDATE",
				object:    nodeStatus("node-b", "node-b"),
				oldObject: legacyNodeStatus("seccompprofile-profile-node-b", ""),
			},
			admitted: false,
		},
		{
			name: "take over status of other node",
			req: &request{
				operation: "UPDATE",
				object:    nodeStatus("node-a", "node-a"),
				oldObject: legacyNodeStatus("seccompprofile-profile-node-b", "node-b"),
			},
			admitted: false,
		},
		{
			name: "repair own status with label of other node",
			req: &request{
				operation: "UPDATE",
				object:    nodeStatus("node-a", "node-b"),
				oldObject: legacyNodeStatus("seccompprofile-profile-node-a", ""),
			},
			admitted: false,
		},
		{
			name: "add label of other node to own status without node name",
			req: &request{
				operation: "UPDATE",
				object:    legacyNodeStatus("seccompprofile-profile-node-a", "node-b"),
				oldObject: legacyNodeStatus("seccompprofile-profile-node-a", ""),
			},
			admitted: false,
		},
		{
			name: "update status without node name of other node",
			req: &request{
				operation: "UPDATE",
				object:    legacyNodeStatus("seccompprofile-profile-node-b", "node-b"),
				oldObject: legacyNodeStatus("seccompprofile-profile-node-b", "node-b"),
			},
			admitted: false,
		},
		{
			name: "remove node label",
			req: &request{
				operation: "UPDATE",
				object:    nodeStatus("node-a", ""),
				oldObject: nodeStatus("node-a", "node-a"),
			},
			admitted: false,
		},
		{
			name: "delete other without node claim",
			req: &request{
				operation: "DELETE",
				nodes:     []any{},
				oldObject: nodeStatus("node-b", "node-b"),
			},
			admitted: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.req.kind = "SecurityProfileNodeStatus"
			tc.req.username = spodUser

			if tc.req.nodes == nil {
				tc.req.nodes = []any{"node-a"}
			}

			require.Equal(t, tc.admitted, evaluate(t, env, policy, tc.req))

			// The daemons write the state through the status sub resource,
			// which has to be restricted the same way.
			if tc.req.operation == "UPDATE" {
				status := *tc.req
				status.subresource = "status"

				require.Equal(t, tc.admitted, evaluate(t, env, policy, &status), "status")
			}
		})
	}
}

func TestSpodNodeStatusesPolicyUsers(t *testing.T) {
	t.Parallel()

	env := newEnv(t)
	policy := readPolicy(t, "spod_node_status_policy.yaml")

	for username, admitted := range map[string]bool{
		spodUser:                           false,
		"system:serviceaccount:other:spod": false,
		"system:serviceaccount:security-profiles-operator:security-profiles-operator": true,
		"kube:admin": true,
	} {
		t.Run(username, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, admitted, evaluate(t, env, policy, &request{
				operation: "DELETE",
				kind:      "SecurityProfileNodeStatus",
				username:  username,
				nodes:     []any{"node-a"},
				oldObject: nodeStatus("node-b", "node-b"),
			}))
		})
	}
}
