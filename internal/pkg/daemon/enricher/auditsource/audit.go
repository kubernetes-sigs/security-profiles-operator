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
	"encoding/hex"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/go-logr/logr"

	"sigs.k8s.io/security-profiles-operator/internal/pkg/config"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/daemon/common"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/daemon/enricher/tailer"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/daemon/enricher/types"
)

type AuditdSource struct {
	logger logr.Logger
	// paths are the files to follow, at most two, see common.LogFilePaths
	// if there are none.
	paths []string
	files []*tailer.Tailer
	// done is closed by Stop, so that the forwarding goroutine does not wait
	// for a consumer which is gone.
	done     chan struct{}
	stopOnce sync.Once
}

func NewAuditdSource(logger logr.Logger) *AuditdSource {
	return &AuditdSource{
		logger: logger,
		done:   make(chan struct{}),
	}
}

func (a *AuditdSource) StartTail() (log chan *types.AuditLine, err error) {
	filePaths := a.paths
	if len(filePaths) == 0 {
		// Use auditd logs as main source or syslog as fallback.
		filePaths = common.LogFilePaths()
	}

	lines := make([]<-chan string, 2)

	for i, filePath := range filePaths[:min(len(filePaths), len(lines))] {
		// If the file does not exist, then the tailer waits for it to appear.
		file, err := tailer.Follow(filePath, tailer.Config{})
		if err != nil {
			a.Stop()

			return nil, err
		}

		a.logger.Info("Reading from file", "path", filePath)

		a.files = append(a.files, file)
		lines[i] = file.Lines()
	}

	log = make(chan *types.AuditLine, 32)

	go a.forward(log, lines[0], lines[1])

	return log, nil
}

// forward sends the audit lines of the log lines to log until any of the
// lines end or the source is stopped. A nil channel of lines never receives.
func (a *AuditdSource) forward(log chan<- *types.AuditLine, lines, moreLines <-chan string) {
	defer close(log)

	for {
		var (
			line string
			ok   bool
		)

		select {
		case line, ok = <-lines:
		case line, ok = <-moreLines:
		case <-a.done:
			return
		}

		if !ok {
			return
		}

		a.logger.V(config.VerboseLevel).Info("Got line", "line", line)

		auditLine, err := ExtractAuditLine(line)
		if err != nil {
			a.logger.V(config.VerboseLevel).Info("Not an audit line")

			continue
		}

		select {
		case log <- auditLine:
		case <-a.done:
			return
		}
	}
}

func (a *AuditdSource) TailErr() error {
	errs := make([]error, 0, len(a.files))
	for _, file := range a.files {
		errs = append(errs, file.Err())
	}

	return errors.Join(errs...)
}

func (a *AuditdSource) Stop() {
	a.stopOnce.Do(func() {
		close(a.done)
	})

	for _, file := range a.files {
		file.Stop()
	}
}

// type IDs are defined at https://elixir.bootlin.com/linux/latest/source/include/uapi/linux/audit.h
var (
	// auditHeaderRegex matches the record type and the timestamp of an audit
	// record at the start of a line, as written by auditd and by the kernel:
	//
	//	type=SECCOMP msg=audit(...): ...
	//	node=host type=SECCOMP msg=audit(...): ...
	//	audit: type=1326 audit(...): ...
	//	[  270.853767] audit: type=1326 audit(...): ...
	//
	// The kernel log lines are also matched in syslog, but only with the
	// kernel tag and the traditional or the RFC 3339 timestamp, as written by
	// rsyslog and syslog-ng, from the kernel log or forwarded by journald:
	//
	//	Jul  8 10:31:23 host kernel: [  270.853767] audit: type=1326 audit(...): ...
	//	2025-07-08T10:31:23.123456+00:00 host kernel: audit: type=1326 audit(...): ...
	//
	// Every process which can log to syslog could otherwise forge records,
	// with the PID of another process. A process logging with the kernel tag
	// is still mistaken for the kernel, the syslog file does not tell them
	// apart.
	auditHeaderRegex = regexp.MustCompile(
		`^(?:node=\S+ |` +
			`(?:(?:[A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+) \S+ kernel: )?` +
			`(?:\[ *\d+\.\d+\] )?(?:audit: )?)` +
			`type=(\w+)\s+(?:msg=)?audit\(([\d.:]+)\):?`,
	)

	selinuxPermsRegex = regexp.MustCompile(`\{\s*(.*?)\s*\}`)
)

// auditPrefilter is a cheap substring every supported audit line contains. It
// avoids parsing lines that cannot match.
const auditPrefilter = "audit("

// auditdEnrichmentSeparator separates the fields auditd interprets and appends
// to a record from the fields the kernel logged.
const auditdEnrichmentSeparator = '\x1d'

// untrustedFields are logged by the kernel with audit_log_untrustedstring:
// quoted if they are plain, and hex encoded without quotes if they contain a
// space, a quote or a control character.
var untrustedFields = map[string]bool{
	"comm":    true,
	"exe":     true,
	"name":    true,
	"path":    true,
	"profile": true,
	"target":  true,
	"peer":    true,
}

// auditField is a single key=value pair of an audit record.
type auditField struct {
	key string
	// value is unquoted and decoded, and valid UTF-8.
	value string
	// raw is the value as it was logged.
	raw string
}

// auditFields are the key=value pairs of an audit record in the logged order.
type auditFields []auditField

func (f auditFields) get(key string) (string, bool) {
	for i := range f {
		if f[i].key == key {
			return f[i].value, true
		}
	}

	return "", false
}

// getFollowed is get for a field which another field follows. A record which
// got truncated, like by the limit of printk on the length of a kernel log
// line, may end within the value of its last field, which is not complete
// then: syscall=257 cut to syscall=25 still parses.
func (f auditFields) getFollowed(key string) (string, bool) {
	for i := range f {
		if f[i].key == key {
			return f[i].value, i < len(f)-1
		}
	}

	return "", false
}

// parseAuditFields tokenizes the key=value pairs of an audit record. Tokens
// without a `=` are skipped.
func parseAuditFields(record string) auditFields {
	var fields auditFields

	for i := 0; i < len(record); {
		// Skip separators.
		if record[i] == ' ' {
			i++

			continue
		}

		start := i
		for i < len(record) && record[i] != ' ' && record[i] != '=' {
			i++
		}

		if i >= len(record) || record[i] != '=' {
			// A token without a value, like "avc:" or "denied".
			continue
		}

		key := record[start:i]
		i++ // skip '='

		var raw, value string

		if i < len(record) && record[i] == '"' {
			closing := strings.IndexByte(record[i+1:], '"')
			if closing < 0 {
				raw, value = record[i:], record[i+1:]
			} else {
				raw, value = record[i:i+closing+2], record[i+1:i+1+closing]
			}

			i += len(raw)
		} else {
			valueStart := i
			for i < len(record) && record[i] != ' ' {
				i++
			}

			raw = record[valueStart:i]
			value = raw

			if untrustedFields[key] {
				value = decodeUntrusted(raw)
			}
		}

		fields = append(fields, auditField{key: key, value: validUTF8(value), raw: raw})
	}

	return fields
}

// decodeUntrusted decodes a hex encoded untrusted string. Values which are
// not valid hex are returned as they are. The result is valid UTF-8, see
// validUTF8.
func decodeUntrusted(raw string) string {
	if raw == "" || raw == "(null)" || len(raw)%2 != 0 {
		return validUTF8(raw)
	}

	decoded, err := hex.DecodeString(raw)
	if err != nil {
		return validUTF8(raw)
	}

	return validUTF8(string(decoded))
}

// validUTF8 replaces the invalid UTF-8 sequences of s, like the ones of a hex
// encoded file name. The values end up in protobuf strings, which have to be
// valid UTF-8: marshalling a request with an invalid one fails.
func validUTF8(s string) string {
	return strings.ToValidUTF8(s, string(utf8.RuneError))
}

// ErrUnsupportedLine is returned by ExtractAuditLine for a line which is no
// supported audit record. It carries no details, since most lines of the log
// are no audit records and the callers skip them.
var ErrUnsupportedLine = errors.New("unsupported log line")

// ExtractAuditLine extracts an auditline from logLine. It returns
// ErrUnsupportedLine for a line which is no supported audit record. The fields
// of a record are only parsed for the supported record types.
func ExtractAuditLine(logLine string) (*types.AuditLine, error) {
	if !strings.Contains(logLine, auditPrefilter) {
		return nil, ErrUnsupportedLine
	}

	record := logLine
	if i := strings.IndexByte(record, auditdEnrichmentSeparator); i >= 0 {
		record = record[:i]
	}

	header := auditHeaderRegex.FindStringSubmatchIndex(record)
	if header == nil {
		return nil, ErrUnsupportedLine
	}

	var extract func(body string, fields auditFields) *types.AuditLine

	switch record[header[2]:header[3]] {
	case "SECCOMP", "1326":
		extract = func(_ string, fields auditFields) *types.AuditLine {
			return extractSeccompLine(fields)
		}
	case "AVC", "1400", "APPARMOR", "APPARMOR_DENIED", "APPARMOR_ALLOWED",
		"APPARMOR_AUDIT", "1503", "1502", "1501":
		extract = extractAvcLine
	default:
		return nil, ErrUnsupportedLine
	}

	body := record[header[1]:]

	line := extract(body, parseAuditFields(body))
	if line == nil {
		return nil, ErrUnsupportedLine
	}

	line.TimestampID = record[header[4]:header[5]]

	return line, nil
}

// extractAvcLine extracts an AppArmor or SELinux record. AppArmor records
// share the AVC type with SELinux.
func extractAvcLine(body string, fields auditFields) *types.AuditLine {
	if _, ok := fields.get("apparmor"); ok {
		return extractApparmorLine(fields)
	}

	return extractSelinuxLine(body, fields)
}

// selinuxDenied returns whether the text of an AVC record before its
// permissions, like "avc:  denied  ", says the permissions were denied. The
// kernel also logs "granted" for the permissions of auditallow rules, which
// were not denied and must not end up in a recorded profile.
func selinuxDenied(prefix string) bool {
	return slices.Contains(strings.Fields(prefix), "denied")
}

func extractSeccompLine(fields auditFields) *types.AuditLine {
	pid, okPid := fields.get("pid")
	// The kernel logs compat, ip and code after the syscall.
	syscall, okSyscall := fields.getFollowed("syscall")

	if !okPid || !okSyscall {
		return nil
	}

	syscallID, err := strconv.ParseInt(syscall, 10, 32)
	if err != nil {
		return nil
	}

	exe, _ := fields.get("exe")
	arch, _ := fields.get("arch")

	line := types.AuditLine{
		AuditType:    types.AuditTypeSeccomp,
		Executable:   exe,
		SystemCallID: int32(syscallID),
		Arch:         arch,
		Uid:          extractID(fields, "uid"),
		Gid:          extractID(fields, "gid"),
	}

	if !extractProcessID(&line, pid) {
		return nil
	}

	return &line
}

// extractID returns the numeric ID field, or nil if the record does not carry
// a valid one.
func extractID(fields auditFields, key string) *uint32 {
	value, ok := fields.get(key)
	if !ok {
		return nil
	}

	id, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return nil
	}

	result := uint32(id)

	return &result
}

// extractProcessID sets the process ID of line and reports whether it is a
// valid one.
func extractProcessID(line *types.AuditLine, capturedProcessID string) bool {
	// A PID is positive and fits into a pid_t, which rejects values like
	// pid=-1 or pid=+1.
	pid, err := strconv.ParseUint(capturedProcessID, 10, 31)
	if err != nil || pid == 0 {
		return false
	}

	line.ProcessID = int(pid)

	return true
}

func extractSelinuxLine(body string, fields auditFields) *types.AuditLine {
	perms := selinuxPermsRegex.FindStringSubmatchIndex(body)
	// The match and its submatch, two indexes each.
	if len(perms) != 4 || !selinuxDenied(body[:perms[0]]) {
		return nil
	}

	permList := body[perms[2]:perms[3]]
	pid, okPid := fields.get("pid")
	scontext, okScontext := fields.get("scontext")
	tcontext, okTcontext := fields.get("tcontext")
	tclass, okTclass := fields.get("tclass")

	if !okPid || !okScontext || !okTcontext || !okTclass {
		return nil
	}

	line := types.AuditLine{
		AuditType: types.AuditTypeSelinux,
		Perm:      validUTF8(permList),
		Scontext:  scontext,
		Tcontext:  tcontext,
		Tclass:    tclass,
	}

	if !extractProcessID(&line, pid) {
		return nil
	}

	return &line
}

// apparmorKnownFields are stored in dedicated fields of the audit line, every
// other field goes into its extra info.
var apparmorKnownFields = map[string]bool{
	"apparmor":  true,
	"operation": true,
	"profile":   true,
	"name":      true,
	"pid":       true,
	"comm":      true,
}

// extractApparmorLine extracts file, capability and network records alike:
// only the latter carry no name, they log capname or the socket family
// instead, which end up in the extra info.
func extractApparmorLine(fields auditFields) *types.AuditLine {
	apparmor, _ := fields.get("apparmor")
	operation, okOperation := fields.get("operation")
	pid, okPid := fields.get("pid")

	if !okOperation || !okPid {
		return nil
	}

	profile, _ := fields.get("profile")
	name, _ := fields.get("name")
	comm, _ := fields.get("comm")

	line := types.AuditLine{
		AuditType:  types.AuditTypeApparmor,
		Apparmor:   apparmor,
		Operation:  operation,
		Profile:    profile,
		Name:       name,
		Executable: comm,
	}

	if !extractProcessID(&line, pid) {
		return nil
	}

	// Only the fields logged after the process are extra info, the ones
	// before describe the record itself.
	extra := []string{}
	afterComm := false

	for _, field := range fields {
		if field.key == "comm" {
			afterComm = true

			continue
		}

		if !afterComm || apparmorKnownFields[field.key] {
			continue
		}

		extra = append(extra, field.key+"="+strings.ReplaceAll(field.raw, "\"", "'"))
	}

	line.ExtraInfo = validUTF8(strings.Join(extra, " "))

	return &line
}
