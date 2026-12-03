//go:build linux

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

package hugetlb

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseSize(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		meminfo string
		want    int
		wantErr bool
	}{
		{meminfo: "MemTotal:       16000000 kB\nHugepagesize:       2048 kB\n", want: 2 << 20},
		{meminfo: "Hugepagesize:     524288 kB\n", want: 512 << 20},
		{meminfo: "MemTotal:       16000000 kB\n", wantErr: true},
		{meminfo: "Hugepagesize:       2048 MB\n", wantErr: true},
		{meminfo: "Hugepagesize:          0 kB\n", wantErr: true},
	} {
		got, err := parseSize([]byte(tc.meminfo))
		if tc.wantErr {
			require.Error(t, err, tc.meminfo)

			continue
		}

		require.NoError(t, err, tc.meminfo)
		require.Equal(t, tc.want, got, tc.meminfo)
	}
}
