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

package bpfrecorder

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestContainerProfilesKeepsEveryProfileOfAContainer is the reason this is not a
// bijection. A pod selected by both a seccomp and an AppArmor ProfileRecording
// carries one annotation per kind, so findProfileForContainerID inserts twice
// under the same container ID. Evicting the first profile would make the
// reverse lookup fail for it, and the recorder resolves the data to collect
// from through exactly that lookup, so the profile would silently never be
// collected.
func TestContainerProfilesKeepsEveryProfileOfAContainer(t *testing.T) {
	t.Parallel()

	sut := newContainerProfiles()
	sut.Insert("container-1", "seccomp-profile")
	sut.Insert("container-1", "apparmor-profile")

	for _, profile := range []string{"seccomp-profile", "apparmor-profile"} {
		assert.Equal(t, []string{"container-1"}, sut.Containers(profile),
			"profile %s must resolve back to its container", profile)
	}

	assert.Equal(t, []string{"seccomp-profile", "apparmor-profile"}, sut.getAll("container-1"))
	assert.Equal(t, 1, sut.Size(), "both profiles belong to one container")
}

// TestContainerProfilesKeepsRestartedContainers asserts that a restarted
// container, which gets a new ID but carries the same annotation, adds to the
// profile instead of replacing what the first run recorded.
func TestContainerProfilesKeepsRestartedContainers(t *testing.T) {
	t.Parallel()

	sut := newContainerProfiles()
	sut.Insert("first-run", "profile")
	sut.Insert("second-run", "profile")
	sut.Insert("second-run", "profile")

	assert.Equal(t, []string{"first-run", "second-run"}, sut.Containers("profile"))

	sut.Delete("first-run")
	assert.Equal(t, []string{"second-run"}, sut.Containers("profile"))
}

func TestContainerProfiles(t *testing.T) {
	t.Parallel()

	t.Run("get returns the first profile", func(t *testing.T) {
		t.Parallel()

		sut := newContainerProfiles()
		sut.Insert("container-1", "first")
		sut.Insert("container-1", "second")

		profile, ok := sut.Get("container-1")
		require.True(t, ok)
		assert.Equal(t, "first", profile)
	})

	t.Run("unknown lookups report missing", func(t *testing.T) {
		t.Parallel()

		sut := newContainerProfiles()

		_, ok := sut.Get("nope")
		assert.False(t, ok)

		assert.Empty(t, sut.Containers("nope"))
		assert.Empty(t, sut.getAll("nope"))
	})

	t.Run("delete forgets the container and its profiles", func(t *testing.T) {
		t.Parallel()

		sut := newContainerProfiles()
		sut.Insert("container-1", "seccomp")
		sut.Insert("container-1", "apparmor")
		sut.Insert("container-2", "other")

		sut.Delete("container-1")

		assert.Empty(t, sut.Containers("seccomp"))
		assert.Empty(t, sut.Containers("apparmor"))
		assert.Equal(t, []string{"container-2"}, sut.Containers("other"))
		assert.Equal(t, 1, sut.Size())
	})

	t.Run("clear forgets everything", func(t *testing.T) {
		t.Parallel()

		sut := newContainerProfiles()
		sut.Insert("container-1", "seccomp")
		sut.Insert("container-2", "apparmor")

		sut.Clear()

		assert.Equal(t, 0, sut.Size())
		assert.Empty(t, sut.Containers("seccomp"))
	})
}

func TestContainerProfilesSeccompProfile(t *testing.T) {
	t.Parallel()

	sut := newContainerProfiles()

	_, ok := sut.SeccompProfile("container-1")
	assert.False(t, ok)

	sut.InsertAt("container-1", "apparmor", 1)
	_, ok = sut.SeccompProfile("container-1")
	assert.False(t, ok, "an AppArmor profile is no seccomp profile")

	sut.InsertSeccompAt("container-1", "seccomp", 1)
	sut.InsertSeccompAt("container-2", "seccomp", 1)

	got, ok := sut.SeccompProfile("container-1")
	require.True(t, ok)
	assert.Equal(t, "seccomp", got)

	first, ok := sut.Get("container-1")
	require.True(t, ok)
	assert.Equal(t, "apparmor", first)

	sut.DeleteAt("container-1", 1)
	got, ok = sut.SeccompProfile("container-2")
	require.True(t, ok, "the profile is still recorded for another container")
	assert.Equal(t, "seccomp", got)

	sut.DeleteProfile("seccomp")
	assert.Empty(t, sut.seccomp)

	sut.InsertSeccompAt("container-3", "other", 1)
	sut.DeleteAt("container-3", 1)
	assert.Empty(t, sut.seccomp, "the last container of a profile takes its kind along")

	sut.InsertSeccompAt("container-4", "other", 1)
	sut.Clear()
	assert.Empty(t, sut.seccomp)
}

func TestContainerProfilesDeleteProfile(t *testing.T) {
	t.Parallel()

	sut := newContainerProfiles()
	sut.Insert("container-1", "seccomp-profile")
	sut.Insert("container-1", "apparmor-profile")
	sut.Insert("container-2", "seccomp-profile")

	// Collecting one kind must leave the other one resolvable.
	containerIDs, unused := sut.DeleteProfile("seccomp-profile")
	assert.Equal(t, []string{"container-1", "container-2"}, containerIDs)
	assert.Equal(t, []string{"container-2"}, unused)
	assert.Empty(t, sut.Containers("seccomp-profile"))
	assert.Equal(t, []string{"container-1"}, sut.Containers("apparmor-profile"))

	containerIDs, unused = sut.DeleteProfile("apparmor-profile")
	assert.Equal(t, []string{"container-1"}, containerIDs)
	assert.Equal(t, []string{"container-1"}, unused)
	assert.Zero(t, sut.Size())

	containerIDs, unused = sut.DeleteProfile("unknown")
	assert.Empty(t, containerIDs)
	assert.Empty(t, unused)
}

// getAll returns every profile recorded for containerID.
func (c *containerProfiles) getAll(containerID string) []string {
	c.l.RLock()
	defer c.l.RUnlock()

	return slices.Clone(c.byContainer[containerID])
}

// Insert records that profile is being recorded for containerID.
func (c *containerProfiles) Insert(containerID, profile string) {
	c.InsertAt(containerID, profile, 0)
}

// Delete forgets a container and drops it from every profile recorded for it.
func (c *containerProfiles) Delete(containerID string) {
	c.l.Lock()
	defer c.l.Unlock()

	c.delete(containerID)
}
