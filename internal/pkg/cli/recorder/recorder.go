//go:build linux && !no_bpf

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

package recorder

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	libseccomp "github.com/seccomp/libseccomp-golang"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/client"

	apparmorprofileapi "sigs.k8s.io/security-profiles-operator/api/apparmorprofile/v1"
	seccompprofileapi "sigs.k8s.io/security-profiles-operator/api/seccompprofile/v1"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/cli"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/cli/command"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/daemon/apparmorprofile/crd2armor"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/daemon/bpfrecorder"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/manager/recordingmerger"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/util"
)

const (
	waitForPidExitTimeout = 10 * time.Second
	WaitForSigIntMessage  = "Waiting for CTRL+C / SIGINT..."
)

// Recorder is the main structure of this package.
type Recorder struct {
	impl
	options     *Options
	bpfRecorder *bpfrecorder.BpfRecorder
	// programPath is the absolute path of the recorded program, resolved
	// once for an AppArmor recording, so that the raw profile attaches to
	// the program the recording got filtered by.
	programPath string
	// nameWarned is set once an invalid name of the recorded profiles got
	// reported, see profileName.
	nameWarned bool
}

// New returns a new Recorder instance.
func New(options *Options) *Recorder {
	return &Recorder{
		impl:    &defaultImpl{},
		options: options,
	}
}

// ErrBPFLSMDisabled is returned when recording an AppArmor profile on a
// kernel without the BPF LSM, which the AppArmor recording hooks need.
var ErrBPFLSMDisabled = errors.New(
	"BPF LSM is not enabled for this kernel, add bpf to the lsm= kernel parameter " +
		"to record AppArmor profiles",
)

// Run the Recorder.
func (r *Recorder) Run() error {
	recordAppArmor := ((r.options.typ == TypeApparmor) ||
		(r.options.typ == TypeRawAppArmor) ||
		(r.options.typ == TypeAll))
	recordSeccomp := ((r.options.typ == TypeSeccomp) ||
		(r.options.typ == TypeRawSeccomp) ||
		(r.options.typ == TypeAll))

	// https://github.com/kubernetes-sigs/security-profiles-operator/issues/2384
	// Explicitly check for BPF LSM support as the recorder fails silently
	// to support seccomp-only use cases.
	if recordAppArmor && !r.BPFLSMEnabled() {
		return ErrBPFLSMDisabled
	}

	commandName := r.options.commandOptions.Command()

	r.bpfRecorder = bpfrecorder.New(
		commandName,
		cli.Logger(),
		recordSeccomp,
		recordAppArmor,
	)

	// The command name filters the processes by their comm, while the
	// AppArmor recorder compares the program with the absolute paths of the
	// files it maps.
	if recordAppArmor {
		programPath, err := cli.ExecutablePath(commandName)
		if err != nil {
			return fmt.Errorf("get program path: %w", err)
		}

		r.programPath = programPath
		r.bpfRecorder.AppArmor.SetProgramPath(programPath)
	}

	if err := r.LoadBpfRecorder(r.bpfRecorder); err != nil {
		return fmt.Errorf("load: %w", err)
	}

	// Runs after the recording got stopped below.
	defer r.bpfRecorder.Close()

	// The recorder goes on without the AppArmor hooks if they cannot be
	// attached, but they were asked for here.
	if recordAppArmor {
		if err := r.bpfRecorder.AppArmor.Unavailable(); err != nil {
			return fmt.Errorf("load: %w", err)
		}
	}

	if err := r.StartBpfRecording(r.bpfRecorder); err != nil {
		return fmt.Errorf("record: %w", err)
	}
	defer func(r *Recorder, recorder *bpfrecorder.BpfRecorder) {
		err := r.StopBpfRecording(recorder)
		if err != nil {
			log.Println(fmt.Errorf("stop BPF recording: %w", err))
		}
	}(r, r.bpfRecorder)

	mntns, err := r.recordCommand()
	if err != nil {
		return err
	}

	// Build the profile before creating the file, so that a failure leaves
	// no empty file behind.
	profile := &bytes.Buffer{}

	if recordAppArmor {
		if err := r.processAppArmor(profile, mntns); err != nil {
			return fmt.Errorf("build apparmor profile: %w", err)
		}
	}

	if recordSeccomp {
		if err := r.processSeccomp(profile, mntns); err != nil {
			return fmt.Errorf("build seccomp profile: %w", err)
		}
	}

	return r.writeProfile(profile.Bytes())
}

// recordCommand runs the command until it exits and returns its mount
// namespace, which the recorded data is filtered by. Without starting the
// command, it waits for a signal and returns zero, which records every mount
// namespace.
func (r *Recorder) recordCommand() (mntns uint32, err error) {
	if r.options.noProcStart {
		// command execution is managed externally,
		// so we play dumb and just wait for SIGINT.
		ch := make(chan os.Signal, 1)
		r.Notify(ch, cli.TerminationSignals...)
		log.Print(WaitForSigIntMessage)
		<-ch

		// A further signal while the profile gets built ends spoc, like
		// for the other commands, unless it is the same signal delivered
		// twice.
		go cli.IgnoreDuplicateSignals(ch, func() { r.StopNotify(ch) })

		return 0, nil
	}

	// The command shares the mount namespace of spoc. It is looked up before
	// the command starts, so that a failure does not leave it running.
	spocPid := os.Getpid()

	//nolint:gosec // PIDs are positive and below the kernel pid_max of 2^22
	mntns, err = r.FindProcMountNamespace(r.bpfRecorder, uint32(spocPid))
	if err != nil {
		return 0, fmt.Errorf("finding mntns of spoc PID %d: %w", spocPid, err)
	}

	cmd := command.New(r.options.commandOptions)

	pid, err := r.CommandRun(cmd)
	if err != nil {
		return 0, fmt.Errorf("run command: %w", err)
	}

	if err := r.CommandWait(cmd); err != nil {
		log.Printf("Command did not exit successfully: %v", err)
	}

	log.Println("Waiting for events processor to catch up...")

	ctx, cancel := context.WithTimeout(context.Background(), waitForPidExitTimeout)
	defer cancel()

	if err := r.WaitForPidExit(r.bpfRecorder, ctx, pid); err != nil {
		log.Printf("Did not register exit signal for pid %d: %v", pid, err)
	}

	return mntns, nil
}

// writeProfile writes the profile to the output file.
func (r *Recorder) writeProfile(profile []byte) error {
	file, err := r.Create(r.outFile())
	if err != nil {
		return fmt.Errorf("create file: %w", err)
	}

	if _, err := file.Write(profile); err != nil {
		if closeErr := file.Close(); closeErr != nil {
			log.Printf("Unable to close %s: %v", r.outFile(), closeErr)
		}

		return fmt.Errorf("write file: %w", err)
	}

	if err := file.Close(); err != nil {
		return fmt.Errorf("close file: %w", err)
	}

	log.Printf("Wrote profile to: %s", r.outFile())

	return nil
}

// outFile returns the file to write the profile to. The default file gets the
// extension of the raw types, a file the user asked for stays as it is.
func (r *Recorder) outFile() string {
	outFile := r.options.outputFile
	if !r.options.outputFileSet {
		if r.options.typ == TypeRawSeccomp {
			outFile = strings.TrimSuffix(outFile, ".yaml") + ".json"
		}

		if r.options.typ == TypeRawAppArmor {
			outFile = strings.TrimSuffix(outFile, ".yaml") + ".apparmor"
		}
	}

	return outFile
}

func (r *Recorder) processSeccomp(writer io.Writer, mntns uint32) error {
	log.Printf("Processing recorded data")

	// A set of all observed syscalls.
	// We may iterate over multiple mount namespaces if mntns is 0, so we need to remove duplicates
	syscallsMap := map[string]bool{}
	foundMntns := false

	it := r.SyscallsIterator(r.bpfRecorder)
	for r.IteratorNext(it) {
		// spoc records per mount namespace, so the keys are mount namespaces.
		currentMntns := binary.LittleEndian.Uint64(r.IteratorKey(it))
		if mntns != 0 && currentMntns != uint64(mntns) {
			continue
		}

		foundMntns = true

		log.Printf("Found process mntns %d in bpf map", currentMntns)

		syscallsValue, err := r.SyscallsGetValue(r.bpfRecorder, currentMntns)
		if err != nil {
			return fmt.Errorf("get syscalls from bpf map: %w", err)
		}

		for id, found := range syscallsValue {
			if found != 0 {
				// A libseccomp older than the kernel cannot name every
				// syscall, which must not lose the whole recording.
				name, err := r.GetName(libseccomp.ScmpSyscall(id))
				if err != nil {
					log.Printf("WARNING: Skipping syscall ID %d: get syscall name: %v", id, err)

					continue
				}

				syscallsMap[name] = true
			}
		}
	}

	if !foundMntns {
		// Without a mount namespace, every recorded one is taken, see
		// --no-proc-start.
		if mntns == 0 {
			return fmt.Errorf(
				"%w: %s", errNothingRecorded, filepath.Base(r.options.commandOptions.Command()),
			)
		}

		return fmt.Errorf("find mntns %d in bpf data map", mntns)
	}

	syscalls := slices.Sorted(maps.Keys(syscallsMap))

	log.Printf("Got syscalls: %s", strings.Join(syscalls, ", "))

	if err := r.buildProfile(writer, syscalls); err != nil {
		return fmt.Errorf("build profile: %w", err)
	}

	return nil
}

// generateAppArmorProfile returns the profile recorded for the mount
// namespace. It reports false if nothing was recorded for it.
func (r *Recorder) generateAppArmorProfile(
	mntns uint64,
) (apparmorprofileapi.AppArmorAbstract, bool) {
	processed, found := r.AppArmorProcessed(r.bpfRecorder, []uint64{mntns})
	if processed.Incomplete {
		log.Printf("WARNING: some recorded file accesses got dropped or truncated, " +
			"the profile may be incomplete")
	}

	return crd2armor.AbstractFromRecording(&crd2armor.RecordedAccess{
		AllowedExecutables: processed.FileProcessed.AllowedExecutables,
		AllowedLibraries:   processed.FileProcessed.AllowedLibraries,
		ReadOnlyPaths:      processed.FileProcessed.ReadOnlyPaths,
		WriteOnlyPaths:     processed.FileProcessed.WriteOnlyPaths,
		ReadWritePaths:     processed.FileProcessed.ReadWritePaths,
		UseRaw:             processed.Socket.UseRaw,
		UseTCP:             processed.Socket.UseTCP,
		UseUDP:             processed.Socket.UseUDP,
		Capabilities:       processed.Capabilities,
	}), found
}

// errNothingRecorded is returned if no process of the recorded program got
// recorded, like with --no-proc-start before it ran.
var errNothingRecorded = errors.New("no process recorded for")

func (r *Recorder) processAppArmor(writer io.Writer, mntns uint32) error {
	var spec apparmorprofileapi.AppArmorProfileSpec

	if mntns > 0 {
		// Like for seccomp, an empty profile would hide that nothing got
		// recorded.
		abstract, found := r.generateAppArmorProfile(uint64(mntns))
		if !found {
			return fmt.Errorf("find mntns %d in apparmor data", mntns)
		}

		spec = apparmorprofileapi.AppArmorProfileSpec{
			Abstract: abstract,
		}
	} else {
		// Special case of CLI recording with --no-proc-start: We span all mount namespaces.
		mountNamespaces := r.bpfRecorder.AppArmor.GetKnownKeys()
		if len(mountNamespaces) == 0 {
			return fmt.Errorf(
				"%w: %s", errNothingRecorded, filepath.Base(r.options.commandOptions.Command()),
			)
		}

		parts := make([]client.Object, 0, len(mountNamespaces))

		for _, mntns := range mountNamespaces {
			abstract, _ := r.generateAppArmorProfile(mntns)
			profile := apparmorprofileapi.AppArmorProfile{
				Spec: apparmorprofileapi.AppArmorProfileSpec{Abstract: abstract},
			}
			parts = append(parts, &profile)
		}

		profile, err := recordingmerger.MergeProfiles(parts)
		if err != nil {
			return fmt.Errorf("merge profiles: %w", err)
		}

		prof, ok := profile.(*apparmorprofileapi.AppArmorProfile)
		if !ok {
			return fmt.Errorf("unexpected non-apparmor profile: %+v", prof)
		}

		spec = prof.Spec
	}

	if r.options.typ == TypeRawAppArmor {
		return r.buildAppArmorProfileRaw(writer, &spec)
	}

	return r.buildAppArmorProfileCRD(writer, &spec)
}

func (r *Recorder) buildProfile(writer io.Writer, names []string) error {
	arch, err := r.goArchToSeccompArch(runtime.GOARCH)
	if err != nil {
		return fmt.Errorf("get seccomp arch: %w", err)
	}

	if len(r.options.baseSyscalls) > 0 {
		diff := []string{}

		for _, syscall := range r.options.baseSyscalls {
			if !slices.Contains(names, syscall) {
				names = append(names, syscall)
				diff = append(diff, syscall)
			}
		}

		if len(diff) > 0 {
			log.Printf("Adding base syscalls: %s", strings.Join(diff, ", "))
		}
	}

	slices.Sort(names)

	spec := seccompprofileapi.SeccompProfileSpec{
		DefaultAction: seccompprofileapi.ActErrno,
		Architectures: []seccompprofileapi.Arch{arch},
		Syscalls: []seccompprofileapi.Syscall{{
			Action: seccompprofileapi.ActAllow,
			Names:  names,
		}},
	}

	if r.options.typ == TypeRawSeccomp {
		return r.buildProfileRaw(writer, &spec)
	}

	return r.buildProfileCRD(writer, &spec)
}

func (r *Recorder) buildProfileRaw(
	writer io.Writer,
	spec *seccompprofileapi.SeccompProfileSpec,
) error {
	data, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal JSON profile: %w", err)
	}

	if _, err := writer.Write(data); err != nil {
		return fmt.Errorf("write JSON file: %w", err)
	}

	return nil
}

// profileName returns the name of the recorded profile CRDs, the name of the
// recorded command. A name which Kubernetes does not accept, like one with an
// underscore or capital letters, gets reported once: it has to be changed
// before the profile can be applied. It is kept, an AppArmor profile gets
// installed for the executable of its name without a further one.
func (r *Recorder) profileName() string {
	name := filepath.Base(r.options.commandOptions.Command())

	if errs := validation.IsDNS1123Subdomain(name); len(errs) > 0 && !r.nameWarned {
		r.nameWarned = true

		log.Printf(
			"WARNING: the profile name %q is no valid Kubernetes object name, "+
				"change it before applying the profile: %s",
			name, strings.Join(errs, ", "),
		)
	}

	return name
}

func (r *Recorder) buildProfileCRD(
	writer io.Writer,
	spec *seccompprofileapi.SeccompProfileSpec,
) error {
	profile := &seccompprofileapi.SeccompProfile{
		TypeMeta: metav1.TypeMeta{
			Kind:       "SeccompProfile",
			APIVersion: seccompprofileapi.GroupVersion.String(),
		},
		ObjectMeta: metav1.ObjectMeta{
			Name: r.profileName(),
		},
		Spec: *spec,
	}

	if err := r.PrintObj(profile, writer); err != nil {
		return fmt.Errorf("print YAML: %w", err)
	}

	return nil
}

func (r *Recorder) buildAppArmorProfileCRD(
	writer io.Writer,
	spec *apparmorprofileapi.AppArmorProfileSpec,
) error {
	profile := &apparmorprofileapi.AppArmorProfile{
		TypeMeta: metav1.TypeMeta{
			Kind:       "AppArmorProfile",
			APIVersion: apparmorprofileapi.GroupVersion.String(),
		},
		ObjectMeta: metav1.ObjectMeta{
			Name: r.profileName(),
		},
		Spec: *spec,
	}

	if err := r.PrintObj(profile, writer); err != nil {
		return fmt.Errorf("print YAML: %w", err)
	}

	if r.options.typ == TypeAll {
		if _, err := writer.Write([]byte("\n---\n")); err != nil {
			return fmt.Errorf("write combined profile: %w", err)
		}
	}

	return nil
}

func (r *Recorder) buildAppArmorProfileRaw(
	writer io.Writer,
	spec *apparmorprofileapi.AppArmorProfileSpec,
) error {
	programName := r.programPath
	if programName == "" {
		var err error

		programName, err = cli.ExecutablePath(r.options.commandOptions.Command())
		if err != nil {
			return fmt.Errorf("get program name: %w", err)
		}
	}

	abstract := spec.Abstract

	raw, err := crd2armor.GenerateProfile(programName, spec.Mode, &abstract)
	if err != nil {
		return fmt.Errorf("build raw apparmor profile: %w", err)
	}

	if _, err := writer.Write([]byte(raw)); err != nil {
		return fmt.Errorf("write AppArmor file: %w", err)
	}

	return nil
}

func (r *Recorder) goArchToSeccompArch(goarch string) (seccompprofileapi.Arch, error) {
	seccompArch, err := util.GoArchToSeccompArch(goarch)
	if err != nil {
		return "", fmt.Errorf("convert golang to seccomp arch: %w", err)
	}

	return seccompArch, nil
}
