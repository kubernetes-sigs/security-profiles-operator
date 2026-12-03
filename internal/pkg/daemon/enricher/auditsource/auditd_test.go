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

package auditsource

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/require"

	"sigs.k8s.io/security-profiles-operator/internal/pkg/daemon/enricher/types"
)

//nolint:lll // no need to wrap
const auditdTestLine = `type=SECCOMP msg=audit(1613596317.899:6461): auid=4294967295 uid=0 gid=0 ses=4294967295 pid=2039886 comm="ls" exe="/bin/ls" sig=0 arch=c000003e syscall=3 compat=0 ip=0x7f62dce3d4c7 code=0x7ffc0000`

// waitClosed asserts that log gets closed.
func waitClosed(t *testing.T, log <-chan *types.AuditLine) {
	t.Helper()

	for {
		select {
		case _, ok := <-log:
			if !ok {
				return
			}
		case <-time.After(time.Minute):
			t.Fatal("log not closed")
		}
	}
}

func TestAuditdSourceStartTail(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "audit.log")
	require.NoError(t, os.WriteFile(path, []byte("old line\n"), 0o600))

	sut := NewAuditdSource(logr.Discard())
	sut.paths = []string{path}

	require.NoError(t, sut.TailErr(), "no error before the tail started")

	log, err := sut.StartTail()
	require.NoError(t, err)

	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	require.NoError(t, err)

	t.Cleanup(func() { file.Close() })

	// Only the audit lines written from now on are forwarded.
	_, err = file.WriteString("not an audit line\n" + auditdTestLine + "\n")
	require.NoError(t, err)

	select {
	case line := <-log:
		require.Equal(t, types.AuditTypeSeccomp, line.AuditType)
		require.Equal(t, 2039886, line.ProcessID)
		require.Equal(t, "/bin/ls", line.Executable)
	case <-time.After(time.Minute):
		t.Fatal("no audit line received")
	}

	require.NoError(t, sut.TailErr())

	sut.Stop()
	sut.Stop()

	waitClosed(t, log)
}

// TestAuditdSourceStopReleasesForward asserts that the goroutine forwarding
// the lines does not wait forever for a consumer which is gone.
func TestAuditdSourceStopReleasesForward(t *testing.T) {
	t.Parallel()

	sut := NewAuditdSource(logr.Discard())

	// Both channels are unbuffered, so the forwarding has received the line
	// once the send returns, and blocks on sending its parsed line.
	lines := make(chan string)
	log := make(chan *types.AuditLine)
	done := make(chan struct{})

	go func() {
		defer close(done)

		sut.forward(log, lines, nil)
	}()

	select {
	case lines <- auditdTestLine:
	case <-time.After(time.Minute):
		t.Fatal("the forwarding did not receive the line")
	}

	// Nobody reads the line.
	sut.Stop()

	select {
	case <-done:
	case <-time.After(time.Minute):
		t.Fatal("forwarding the lines did not stop")
	}

	_, open := <-log
	require.False(t, open)
}

// TestAuditdSourceForwardEndsWithLines asserts that the log ends once the
// tail ended.
func TestAuditdSourceForwardEndsWithLines(t *testing.T) {
	t.Parallel()

	sut := NewAuditdSource(logr.Discard())

	lines := make(chan string)
	log := make(chan *types.AuditLine, 1)

	close(lines)
	sut.forward(log, nil, lines)

	_, open := <-log
	require.False(t, open)
}

// TestAuditdSourceFollowsAuditLogOnceItAppears asserts that the records of
// the audit log get forwarded once auditd starts and creates it, while syslog
// keeps getting followed.
func TestAuditdSourceFollowsAuditLogOnceItAppears(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	syslog := filepath.Join(dir, "syslog")
	auditLog := filepath.Join(dir, "audit.log")

	require.NoError(t, os.WriteFile(syslog, nil, 0o600))

	sut := NewAuditdSource(logr.Discard())
	sut.paths = []string{syslog, auditLog}

	log, err := sut.StartTail()
	require.NoError(t, err)

	t.Cleanup(sut.Stop)

	receive := func() *types.AuditLine {
		t.Helper()

		select {
		case line := <-log:
			return line
		case <-time.After(time.Minute):
			t.Fatal("no audit line received")

			return nil
		}
	}

	appendLine := func(path, line string) {
		t.Helper()

		file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		require.NoError(t, err)

		_, err = file.WriteString(line + "\n")
		require.NoError(t, err)
		require.NoError(t, file.Close())
	}

	appendLine(syslog, auditdTestLine)
	require.Equal(t, "1613596317.899:6461", receive().TimestampID)

	// The audit log gets read from its start once it appears.
	appendLine(auditLog, strings.Replace(auditdTestLine, ":6461", ":6462", 1))
	require.Equal(t, "1613596317.899:6462", receive().TimestampID)

	appendLine(syslog, strings.Replace(auditdTestLine, ":6461", ":6463", 1))
	require.Equal(t, "1613596317.899:6463", receive().TimestampID)

	require.NoError(t, sut.TailErr())
}
