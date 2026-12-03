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

package e2e_test

// The helpers of the environment variables of the suite build without the e2e
// build tag, so that their unit tests run without a cluster: go test ./test.

import (
	"fmt"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

// parseEnvBool parses the value of a boolean environment variable, which
// defaults to def when empty. Any other value which is no boolean is an
// error, so that a typo like "yes" does not silently turn test cases off.
func parseEnvBool(name, value string, def bool) (bool, error) {
	if value == "" {
		return def, nil
	}

	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return false, fmt.Errorf("%s=%q is no boolean: %w", name, value, err)
	}

	return parsed, nil
}

// envBool is parseEnvBool, which fails the test on an error.
func envBool(t *testing.T, name, value string, def bool) bool {
	t.Helper()

	parsed, err := parseEnvBool(name, value, def)
	if err != nil {
		t.Fatal(err)
	}

	return parsed
}

func TestParseEnvBool(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		value   string
		def     bool
		want    bool
		wantErr bool
	}{
		{value: "", def: true, want: true},
		{value: "", def: false, want: false},
		{value: "true", def: false, want: true},
		{value: "false", def: true, want: false},
		{value: "1", def: false, want: true},
		{value: "0", def: true, want: false},
		{value: "yes", def: true, wantErr: true},
		{value: "on", def: false, wantErr: true},
		{value: " true", def: false, wantErr: true},
	} {
		got, err := parseEnvBool("E2E_TEST", tc.value, tc.def)
		if tc.wantErr {
			require.ErrorContains(t, err, "E2E_TEST", tc.value)

			continue
		}

		require.NoError(t, err, tc.value)
		require.Equal(t, tc.want, got, tc.value)
	}
}
