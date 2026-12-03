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
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"math"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jellydator/ttlcache/v3"
)

var (
	// ContainerIDRegex is the regular expression for determining the 64 digit
	// container ID.
	ContainerIDRegex = regexp.MustCompile(`[0-9a-f]{64}`)

	// cgroupContainerIDRegex matches the container IDs in a cgroup path, with
	// the prefix of the scope of conmon, the monitor of CRI-O for the
	// container, which runs next to it.
	cgroupContainerIDRegex = regexp.MustCompile(`(crio-conmon-)?([0-9a-f]{64})`)

	// ErrProcessNotFound is the error returned if the files of a process
	// could not be read from /proc, like by ContainerIDForPID and the
	// process lookups of the enricher.
	ErrProcessNotFound = errors.New("process not found")

	// ErrContainerIDNotFound is the error returned by ContainerIDForPID if the
	// cgroup does not contain any container ID.
	ErrContainerIDNotFound = errors.New("unable to find container ID in cgroup path")

	// errContainerIDSearchFailed is the error returned with a reason by
	// ContainerIDForPID if it fails to parse the container ID from the logs.
	errContainerIDSearchFailed = errors.New("failed looking for container ID")
)

// clockTicks is the unit of the times in /proc/<pid>/stat. The kernel reports
// them in USER_HZ, which is 100 on every architecture Linux runs on.
const clockTicks = 100

// ProcessStartTimeTick is the resolution of ProcessStartTime.
const ProcessStartTimeTick = time.Second / clockTicks

// noContainerTimeout is how long ContainerIDForPID remembers that a process
// runs outside of any container. Host processes can log many audit lines,
// which would otherwise read their cgroup file for each of them. It is short
// and not extended by lookups, since a process joins the cgroup of its
// container while it gets started.
const noContainerTimeout = 5 * time.Second

// procFileReader reads a /proc/<pid>/<file> for a given PID, allowing
// dependency injection in tests.
type procFileReader func(pid int) ([]byte, error)

// ProcessStartTime returns when the process with the provided PID started,
// relative to the boot of the system like CLOCK_BOOTTIME.
func ProcessStartTime(pid int) (time.Duration, error) {
	return processStartTime(pid, func(pid int) ([]byte, error) {
		return os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	})
}

func processStartTime(pid int, reader procFileReader) (time.Duration, error) {
	raw, err := getProcessStartTimeTicks(pid, reader)
	if err != nil {
		return 0, err
	}

	return parseProcessStartTime(pid, raw)
}

// parseProcessStartTime converts the start time of a process in clock ticks,
// as /proc/<pid>/stat tells it, to the time since boot.
func parseProcessStartTime(pid int, raw string) (time.Duration, error) {
	ticks, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse start time of pid %d: %w", pid, err)
	}

	if ticks < 0 || ticks > math.MaxInt64/int64(ProcessStartTimeTick) {
		return 0, fmt.Errorf("start time of pid %d out of range: %d", pid, ticks)
	}

	return time.Duration(ticks) * ProcessStartTimeTick, nil
}

// ContainerIDForPID tries to find the 64 digit container ID for the provided
// PID by using its cgroup. It supports caching via the cache argument, which
// also remembers a process without a container for a short time, as an empty
// value.
func ContainerIDForPID(cache *ttlcache.Cache[string, string], pid int) (string, error) {
	containerID, _, err := ContainerIDAndStartTimeForPID(cache, pid)

	return containerID, err
}

// ContainerIDAndStartTimeForPID is ContainerIDForPID which also returns when
// the process started, like ProcessStartTime. The start time is the one the
// container got looked up for, read only once. It is returned along with
// ErrContainerIDNotFound as well, which tells whether the process outside of
// any container is the one the caller looks for.
func ContainerIDAndStartTimeForPID(
	cache *ttlcache.Cache[string, string], pid int,
) (containerID string, started time.Duration, err error) {
	readFile := func(pid int) ([]byte, error) {
		return os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	}
	readCgroup := func(pid int) ([]byte, error) {
		return os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	}

	return containerIDAndStartTimeForPID(cache, pid, readFile, readCgroup)
}

func containerIDAndStartTimeForPID(
	cache *ttlcache.Cache[string, string],
	pid int,
	statReader, cgroupReader procFileReader,
) (containerID string, started time.Duration, err error) {
	startTime, err := getProcessStartTimeTicks(pid, statReader)
	if err != nil {
		return "", 0, fmt.Errorf("reading proc start time: %w", err)
	}

	started, err = parseProcessStartTime(pid, startTime)
	if err != nil {
		return "", 0, err
	}

	containerID, err = containerIDForStartTime(cache, pid, startTime, cgroupReader)
	if errors.Is(err, ErrContainerIDNotFound) {
		return "", started, err
	}

	if err != nil {
		return "", 0, err
	}

	return containerID, started, nil
}

// containerIDForStartTime looks the container of the process with the PID and
// the start time in clock ticks up.
func containerIDForStartTime(
	cache *ttlcache.Cache[string, string],
	pid int,
	startTime string,
	cgroupReader procFileReader,
) (string, error) {
	// Combine the pid with the process start time as a cache key to avoid "fork-bomb"
	// attack which reuses a PID for a different container within the cache TTL.
	cacheKey := strconv.Itoa(pid) + "_" + startTime

	// A process without a container is not touched by its lookups, so that
	// it gets looked up again noContainerTimeout after it got remembered,
	// even if it keeps logging.
	if item := cache.Get(cacheKey, ttlcache.WithDisableTouchOnHit[string, string]()); item != nil {
		if item.Value() == "" {
			return "", ErrContainerIDNotFound
		}

		cache.Touch(cacheKey)

		return item.Value(), nil
	}

	cgroupData, err := cgroupReader(pid)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrProcessNotFound, err)
	}

	scanner := bufio.NewScanner(bytes.NewReader(cgroupData))
	for scanner.Scan() {
		text := scanner.Text()

		if containerID := ContainerIDFromCgroup(text); containerID != "" {
			cache.Set(cacheKey, containerID, ttlcache.DefaultTTL)

			return containerID, nil
		}
	}

	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("%w: %w", errContainerIDSearchFailed, err)
	}

	cache.Set(cacheKey, "", noContainerTimeout)

	return "", ErrContainerIDNotFound
}

// ContainerIDFromCgroup returns the container ID of a process in the cgroup
// path, or an empty string if it runs outside of a container. It is the last
// one in the path, to support "docker in docker" use cases. The ID in the
// scope of conmon does not count, conmon is no process of the container.
func ContainerIDFromCgroup(path string) string {
	for _, match := range slices.Backward(cgroupContainerIDRegex.FindAllStringSubmatch(path, -1)) {
		if match[1] == "" {
			return match[2]
		}
	}

	return ""
}

// getProcessStartTimeTicks returns the start time of a process in clock
// ticks since boot, as /proc/<pid>/stat tells it.
func getProcessStartTimeTicks(pid int, reader procFileReader) (string, error) {
	stat, err := reader(pid)
	if err != nil {
		return "", fmt.Errorf("reading proc start time for %d pid: %w", pid, err)
	}

	_, startTime, err := ParseProcessStat(string(stat))
	if err != nil {
		return "", fmt.Errorf("invalid proc stat format for pid %d: %w", pid, err)
	}

	return strconv.FormatUint(startTime, 10), nil
}

// ParseProcessStat returns the parent process ID and the start time in clock
// ticks since boot of a /proc/<pid>/stat. The command name in parentheses
// may contain spaces and parentheses itself, so the fields are counted after
// the last ")": state ppid ... starttime, the 22nd field of the file.
func ParseProcessStat(stat string) (parentPID int, startTime uint64, err error) {
	_, after, found := strings.CutLast(stat, ")")
	if !found {
		return 0, 0, fmt.Errorf("invalid process stat %q", stat)
	}

	const ppidField, startTimeField = 1, 19

	fields := strings.Fields(after)
	if len(fields) <= startTimeField {
		return 0, 0, fmt.Errorf("invalid process stat %q", stat)
	}

	parentPID, err = strconv.Atoi(fields[ppidField])
	if err != nil {
		return 0, 0, fmt.Errorf("parse parent process ID: %w", err)
	}

	startTime, err = strconv.ParseUint(fields[startTimeField], 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("parse start time: %w", err)
	}

	return parentPID, startTime, nil
}
