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

package common

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	spodapi "sigs.k8s.io/security-profiles-operator/api/spod/v1"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/config"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/util"
)

// StaleTempFileAge is the age after which a temporary file of an atomic write
// is considered left behind by a daemon which died while writing it.
const StaleTempFileAge = time.Minute

// RemoveStaleTempFiles removes the temporary files which interrupted atomic
// writes left behind in dir. Failures are only logged, the files are hidden
// and do not keep anything from working.
func RemoveStaleTempFiles(log logr.Logger, dir string) {
	removed, err := util.RemoveStaleTempFiles(dir, StaleTempFileAge)
	LogStaleTempFiles(log, dir, removed, err)
}

// LogStaleTempFiles logs what util.RemoveStaleTempFiles removed from dir, and
// its failure.
func LogStaleTempFiles(log logr.Logger, dir string, removed []string, err error) {
	for _, name := range removed {
		log.Info("Removed stale temporary file", "path", name)
	}

	if err != nil {
		log.Error(err, "Cannot remove stale temporary files", "dir", dir)
	}
}

// RemoveStaleTempFilesOnStart removes the stale temporary files of dir like
// RemoveStaleTempFiles, see SweepStaleTempFilesOnStart.
func RemoveStaleTempFilesOnStart(log logr.Logger, dir string) {
	SweepStaleTempFilesOnStart(func() { RemoveStaleTempFiles(log, dir) })
}

// SweepStaleTempFilesOnStart runs sweep, which removes stale temporary files,
// and once more after StaleTempFileAge: a daemon which crashed right before
// this one started leaves files which are too young for the first pass.
func SweepStaleTempFilesOnStart(sweep func()) {
	sweep()

	time.AfterFunc(StaleTempFileAge, sweep)
}

// GetSPODName returns the name of the SPOD instance we're currently running
// on.
func GetSPODName() string {
	if name := os.Getenv(config.SPOdNameEnvKey); name != "" {
		return name
	}

	return config.SPOdName
}

// GetSPOD returns the SPOD instance we're currently running on, which lives in
// the operator namespace.
func GetSPOD(
	ctx context.Context,
	cli client.Client,
	namespace string,
) (*spodapi.SecurityProfilesOperatorDaemon, error) {
	spod := &spodapi.SecurityProfilesOperatorDaemon{}
	if err := cli.Get(ctx, types.NamespacedName{
		Name:      GetSPODName(),
		Namespace: namespace,
	}, spod); err != nil {
		return nil, err
	}

	return spod, nil
}

// LogFilePath returns either the path to the audit logs or falls back to
// syslog if the audit log path does not exist.
func LogFilePath() string {
	return LogFilePaths()[0]
}

// LogFilePaths returns the paths of the logs which carry the audit records:
// the audit log if it exists, and syslog and the audit log otherwise. The
// kernel logs the audit records to syslog while auditd does not run, and
// sends them to auditd once it does. A long running reader follows both, so
// that it keeps getting the records if auditd starts after it: a log which
// does not exist yet gets read from its start once it appears, see
// tailer.Tailer. The records the kernel queued while auditd did not run may
// end up in both logs then, and get read twice.
func LogFilePaths() []string {
	return logFilePaths(config.AuditLogPath, config.SyslogLogPath)
}

func logFilePaths(auditLogPath, syslogPath string) []string {
	// A path which cannot be inspected may exist, the tailer reports why it
	// cannot read it then.
	if _, err := os.Stat(auditLogPath); !errors.Is(err, os.ErrNotExist) {
		return []string{auditLogPath}
	}

	return []string{syslogPath, auditLogPath}
}

func AuditTimeToIso(timestampAuditID string) (string, error) {
	t, err := AuditTime(timestampAuditID)
	if err != nil {
		return "", err
	}

	return t.In(time.UTC).Format("2006-01-02T15:04:05.000Z"), nil
}

// AuditTime returns the time of an audit record from its timestamp ID, like
// 1746611740.574:325.
func AuditTime(timestampAuditID string) (time.Time, error) {
	timestampStr, _, _ := strings.Cut(timestampAuditID, ":")
	secondsStr, fractionStr, hasFraction := strings.Cut(timestampStr, ".")

	seconds, err := strconv.ParseInt(secondsStr, 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid timestamp audit ID: %s", timestampStr)
	}

	// The kernel writes the milliseconds as three digits, keep them.
	var millis int64

	if hasFraction {
		fraction := (fractionStr + "000")[:3]

		millis, err = strconv.ParseInt(fraction, 10, 64)
		if err != nil || millis < 0 {
			return time.Time{}, fmt.Errorf("invalid timestamp audit ID: %s", timestampStr)
		}
	}

	return time.Unix(seconds, millis*int64(time.Millisecond)), nil
}
