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
	"errors"
	"fmt"
	"math"
	"os"
	"testing"
	"time"

	"github.com/jellydator/ttlcache/v3"
	"github.com/stretchr/testify/require"
)

func TestExtractContainerID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		cgroupLine string
		want       string
	}{
		{
			"Should extract CRI-O ID",
			"4:net_cls,net_prio:/kubepods/besteffort/pod26ba375c-2266-4ecc-bf2d-b626db8762af/" +
				"crio-af208fd68bf39a07a439ed0c9b6609b9ae63ecd8a5f1a2af3e0db48b945b320a",
			"af208fd68bf39a07a439ed0c9b6609b9ae63ecd8a5f1a2af3e0db48b945b320a",
		},
		{
			"Should extract containerd/Docker ID",
			"12:cpu,cpuacct:/kubepods/burstable/poda201f46d-151a-4701-8f24-314bea77df79/" +
				"b469ca5b54e01e7724b7a990f01d54f571dd7669b87851a87bd8b849c438c580",
			"b469ca5b54e01e7724b7a990f01d54f571dd7669b87851a87bd8b849c438c580",
		},
		{
			"Should return empty when not found",
			"0::/system.slice/crio.service",
			"",
		},
		{
			"Should extract CRI-O ID ending with .scope",
			"0::/system.slice/crio-5819a498721cf8bb7e334809c9e48aa310bfc98801eb8017034ad17fb0749920.scope",
			"5819a498721cf8bb7e334809c9e48aa310bfc98801eb8017034ad17fb0749920",
		},
		{
			"Should not extract the ID of the conmon scope",
			"0::/system.slice/crio-conmon-5819a498721cf8bb7e334809c9e48aa310bfc98801eb8017034ad17fb0749920.scope",
			"",
		},
		{
			"Should extract the last ID",
			"0::/docker/b469ca5b54e01e7724b7a990f01d54f571dd7669b87851a87bd8b849c438c580/" +
				"crio-af208fd68bf39a07a439ed0c9b6609b9ae63ecd8a5f1a2af3e0db48b945b320a.scope",
			"af208fd68bf39a07a439ed0c9b6609b9ae63ecd8a5f1a2af3e0db48b945b320a",
		},
		{
			"Should extract the container running conmon",
			"0::/docker/b469ca5b54e01e7724b7a990f01d54f571dd7669b87851a87bd8b849c438c580/" +
				"crio-conmon-af208fd68bf39a07a439ed0c9b6609b9ae63ecd8a5f1a2af3e0db48b945b320a.scope",
			"b469ca5b54e01e7724b7a990f01d54f571dd7669b87851a87bd8b849c438c580",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tt.want, ContainerIDFromCgroup(tt.cgroupLine))
		})
	}
}

func TestGetProcessStartTimeTicks(t *testing.T) {
	t.Parallel()

	filler := "S 1 1234 1234 0 -1 4194560 1234 0 0 0 10 20 30 40 20 0 1 0"

	tests := []struct {
		name        string
		pid         int
		mockContent string
		mockErr     error
		want        uint64
		wantErr     bool
	}{
		{
			name:        "Standard valid output",
			pid:         1234,
			mockContent: fmt.Sprintf("1234 (bash) %s 88888 1234", filler),
			want:        88888,
			wantErr:     false,
		},
		{
			name:        "Edge-case: comm field with spaces",
			pid:         1234,
			mockContent: fmt.Sprintf("1234 (my cool daemon) %s 99999 1234", filler),
			want:        99999,
			wantErr:     false,
		},
		{
			name:        "Edge-case: nested and trailing parentheses",
			pid:         1234,
			mockContent: fmt.Sprintf("1234 (my (cool) daemon()) %s 11111 1234", filler),
			want:        11111,
			wantErr:     false,
		},
		{
			name:    "Error path: missing /proc/<pid>/stat file",
			pid:     9999,
			mockErr: os.ErrNotExist,
			wantErr: true,
		},
		{
			name:        "Error path: truncated stat output",
			pid:         1234,
			mockContent: "1234 (bash S 1 1234",
			wantErr:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			mockFileReader := func(pid int) ([]byte, error) {
				if tt.mockErr != nil {
					return nil, tt.mockErr
				}

				return []byte(tt.mockContent), nil
			}

			got, err := getProcessStartTimeTicks(tt.pid, mockFileReader)

			if tt.wantErr {
				require.Error(t, err, "expected an error but got none")
			} else {
				require.NoError(t, err, "expected no error but got one")
				require.Equal(t, tt.want, got, "start time ticks did not match")
			}
		})
	}
}

func TestProcessStartTime(t *testing.T) {
	t.Parallel()

	reader := func(pid int) ([]byte, error) {
		return fmt.Appendf(nil, "%d (bash) %s 12345 1234", pid, testStatFiller), nil
	}

	started, err := processStartTime(1234, reader)
	require.NoError(t, err)
	require.Equal(t, 123450*time.Millisecond, started)

	_, err = processStartTime(1234, func(int) ([]byte, error) {
		return nil, os.ErrNotExist
	})
	require.ErrorIs(t, err, os.ErrNotExist)

	_, err = processStartTime(1234, func(pid int) ([]byte, error) {
		return fmt.Appendf(nil, "%d (bash) %s nan 1234", pid, testStatFiller), nil
	})
	require.Error(t, err)
}

const (
	testContainerID1 = "af208fd68bf39a07a439ed0c9b6609b9ae63ecd8a5f1a2af3e0db48b945b320a"
	testContainerID2 = "b469ca5b54e01e7724b7a990f01d54f571dd7669b87851a87bd8b849c438c580"
	testStatFiller   = "S 1 1234 1234 0 -1 4194560 1234 0 0 0 10 20 30 40 20 0 1 0"
)

func TestContainerIDForPID_CacheKeyWithStartTime(t *testing.T) {
	t.Parallel()

	cache := ttlcache.New[string, string]()

	statReader := func(pid int) ([]byte, error) {
		return fmt.Appendf(nil, "%d (bash) %s 100 1234", pid, testStatFiller), nil
	}
	cgroupReader := func(_ int) ([]byte, error) {
		return fmt.Appendf(nil, "0::/kubepods/pod123/crio-%s\n", testContainerID1), nil
	}

	id1, _, err := containerIDAndStartTimeForPID(cache, 1234, statReader, cgroupReader)
	require.NoError(t, err)
	require.Equal(t, testContainerID1, id1)

	// Same PID but different start time (recycled PID) should produce a cache miss
	// and return the new container's ID.
	statReader2 := func(pid int) ([]byte, error) {
		return fmt.Appendf(nil, "%d (python3) %s 200 1234", pid, testStatFiller), nil
	}
	cgroupReader2 := func(_ int) ([]byte, error) {
		return fmt.Appendf(nil, "0::/kubepods/pod456/crio-%s\n", testContainerID2), nil
	}

	id2, _, err := containerIDAndStartTimeForPID(cache, 1234, statReader2, cgroupReader2)
	require.NoError(t, err)
	require.Equal(t, testContainerID2, id2)
	require.NotEqual(t, id1, id2)
}

// TestContainerIDAndStartTimeForPID asserts that the start time comes from
// the same read of the stat file as the container lookup.
func TestContainerIDAndStartTimeForPID(t *testing.T) {
	t.Parallel()

	cache := ttlcache.New[string, string]()

	statReads := 0
	statReader := func(pid int) ([]byte, error) {
		statReads++

		return fmt.Appendf(nil, "%d (bash) %s 250 1234", pid, testStatFiller), nil
	}
	cgroupReader := func(_ int) ([]byte, error) {
		return fmt.Appendf(nil, "0::/kubepods/pod123/crio-%s\n", testContainerID1), nil
	}

	id, started, err := containerIDAndStartTimeForPID(cache, 1234, statReader, cgroupReader)
	require.NoError(t, err)
	require.Equal(t, testContainerID1, id)
	require.Equal(t, 2500*time.Millisecond, started)
	require.Equal(t, 1, statReads)

	// A process outside of a container comes with its start time as well,
	// which tells whether it reused the PID of another process.
	noContainer := func(_ int) ([]byte, error) { return []byte("0::/user.slice\n"), nil }

	id, started, err = containerIDAndStartTimeForPID(
		ttlcache.New[string, string](), 1234, statReader, noContainer,
	)
	require.ErrorIs(t, err, ErrContainerIDNotFound)
	require.Empty(t, id)
	require.Equal(t, 2500*time.Millisecond, started)
}

func TestContainerIDForPID_CacheHit(t *testing.T) {
	t.Parallel()

	cache := ttlcache.New[string, string]()

	cgroupCalls := 0
	statReader := func(pid int) ([]byte, error) {
		return fmt.Appendf(nil, "%d (bash) %s 100 1234", pid, testStatFiller), nil
	}
	cgroupReader := func(pid int) ([]byte, error) {
		cgroupCalls++

		return fmt.Appendf(nil, "0::/kubepods/pod123/crio-%s\n", testContainerID1), nil
	}

	id1, _, err := containerIDAndStartTimeForPID(cache, 1234, statReader, cgroupReader)
	require.NoError(t, err)
	require.Equal(t, testContainerID1, id1)
	require.Equal(t, 1, cgroupCalls)

	// Second call with the same PID and start time should hit the cache
	// and skip the cgroup read entirely.
	id2, _, err := containerIDAndStartTimeForPID(cache, 1234, statReader, cgroupReader)
	require.NoError(t, err)
	require.Equal(t, id1, id2)
	require.Equal(t, 1, cgroupCalls)
}

// A process outside of any container is remembered for a short time only, so
// that its cgroup is not read for each of its audit lines.
func TestContainerIDForPID_CachesProcessWithoutContainer(t *testing.T) {
	t.Parallel()

	cache := ttlcache.New[string, string]()

	cgroupCalls := 0
	statReader := func(pid int) ([]byte, error) {
		return fmt.Appendf(nil, "%d (bash) %s 100 1234", pid, testStatFiller), nil
	}
	cgroupReader := func(int) ([]byte, error) {
		cgroupCalls++

		return []byte("0::/system.slice/sshd.service\n"), nil
	}

	for range 2 {
		_, _, err := containerIDAndStartTimeForPID(cache, 1234, statReader, cgroupReader)
		require.ErrorIs(t, err, ErrContainerIDNotFound)
	}

	require.Equal(t, 1, cgroupCalls)

	item := cache.Get("1234_100", ttlcache.WithDisableTouchOnHit[string, string]())
	require.NotNil(t, item)
	require.Empty(t, item.Value())
	require.Equal(t, noContainerTimeout, item.TTL())

	// Lookups do not extend the time it is remembered.
	expiresAt := item.ExpiresAt()

	_, _, lookupErr := containerIDAndStartTimeForPID(cache, 1234, statReader, cgroupReader)
	require.ErrorIs(t, lookupErr, ErrContainerIDNotFound)
	require.Equal(t, expiresAt, item.ExpiresAt())
	require.Equal(t, 1, cgroupCalls)

	// A failed read is not remembered.
	errRead := errors.New("read")
	failingReader := func(int) ([]byte, error) {
		cgroupCalls++

		return nil, errRead
	}

	for range 2 {
		_, _, err := containerIDAndStartTimeForPID(cache, 1, statReader, failingReader)
		require.ErrorIs(t, err, errRead)
	}

	require.Equal(t, 3, cgroupCalls)
}

func TestParseProcessStat(t *testing.T) {
	t.Parallel()

	parent, startTime, err := ParseProcessStat(
		"123 (a (b) c) S 45 123 123 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 6789 0 0",
	)
	require.NoError(t, err)
	require.Equal(t, 45, parent)
	require.Equal(t, uint64(6789), startTime)

	for _, stat := range []string{
		"", "123 (x)", "123 (x) S 45",
		"123 (x) S y 1 1 0 -1 0 1 0 0 0 0 0 0 0 20 0 1 0 6789",
		"123 (x) S 45 1 1 0 -1 0 1 0 0 0 0 0 0 0 20 0 1 0 -1",
	} {
		_, _, err := ParseProcessStat(stat)
		require.Error(t, err, stat)
	}
}

func TestParseProcessStartTime(t *testing.T) {
	t.Parallel()

	started, err := parseProcessStartTime(1, 250)
	require.NoError(t, err)
	require.Equal(t, 250*ProcessStartTimeTick, started)

	_, err = parseProcessStartTime(1, math.MaxUint64)
	require.ErrorContains(t, err, "out of range")
}
