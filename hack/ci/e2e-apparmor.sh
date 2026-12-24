#!/usr/bin/env bash
# Copyright The Kubernetes Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

set -euo pipefail

PODNAME=test-pod
RECORDING_NAME="test-recording"
APPARMOR_RECORDING_FILE="examples/profilerecording-apparmor-bpf.yaml"
APPARMOR_PROFILE_NAME="test-recording-$PODNAME"
APPARMOR_REFERENCE_PROFILE_FILE="hack/ci/apparmorprofile-sleep"
APPARMOR_PROFILE_FILE_COMPLAIN_MODE="hack/ci/apparmorprofile-sleep-complain-mode.yaml"
BPF_RECORDER_PROFILE="bpfrecorder-apparmor"
# The seccomp BPF recording of hack/ci/e2e-seccomp.sh gets by with 3s, this
# leaves the recorder some more time to resolve the container.
SLEEP_INTERVAL_RECORDING="10"     # 10s sleep interval during recording.
SLEEP_INTERVAL_VERIFICATION="300" # 5min to make sure that the enforcement check finds a running  PID.
RUNTIMES=(runc crun)
# Default location for CRI-O specific runtime binaries
export PATH="/usr/libexec/crio:$PATH"

create_pod() {
  local pod_name="$1"
  local pod_file="$2"
  local sleep_interval="$3"
  local runtime="$4"
  local apparmor_profile="${5-}"
  cat <<EOT >"$pod_file"
---
apiVersion: v1
kind: Pod
metadata:
  name: $pod_name
  labels:
    app: alpine
spec:
  runtimeClassName: $runtime
  restartPolicy: Never
  # sleep runs as PID 1, which ignores SIGTERM, so every delete would wait for
  # the default grace period of 30s.
  terminationGracePeriodSeconds: 1
  containers:
  - name: $pod_name
    image: $ALPINE_IMAGE
    command: ["sleep", "$sleep_interval"]
EOT

  if [[ -n "$apparmor_profile" ]]; then
    cat <<EOT >>"$pod_file"
    securityContext:
      appArmorProfile:
        type: Localhost
        localhostProfile: $apparmor_profile
EOT
  fi
  cat "$pod_file"
  k apply -f "$pod_file"
}

# pod_has_status succeeds if the pod shows the status.
pod_has_status() {
  grep -q "$2" < <(k get pods "$1")
}

wait_for_pod_status() {
  local pod_name="$1"
  local status="$2"
  echo "Waiting for pod status: $status"

  if ! wait_until 10 5 pod_has_status "$pod_name" "$status"; then
    return 1
  fi

  echo "Pod reached status: $status "
}

check_profile_mode() {
  local command="$1"
  local apparmor_profile="$2"
  local apparmor_profile_mode="$3"
  local pid mode
  # A single PID, the profile applies to every process of the container.
  pid="$(pidof -s "$command")"
  mode="$(cat "/proc/$pid/attr/current")"
  local reference="$apparmor_profile ($apparmor_profile_mode)"
  if [[ "$reference" != "$mode" ]]; then
    echo "Apparmor profile $apparmor_profile not in $apparmor_profile_mode mode: $mode"
    exit 1
  fi
  echo "Apparmor profile mode: $mode"
}

# Prints the AppArmor denials of the bpf-recorder since
# BPF_RECORDER_LOG_SINCE, in seconds since the epoch. With "profile", the ones
# of its own profile, with "peer", the ones of other profiles with the recorder
# as the peer, like the ptrace reads which the profile of a recorded container
# denies, and both without an argument. They are in the audit log if auditd
# runs, and in the kernel log otherwise. The journal keeps the kernel log since
# AppArmor got enabled, unlike the ring buffer of dmesg which may have wrapped.
bpf_recorder_denials() {
  local field="${1:-(profile|peer)}" since="${BPF_RECORDER_LOG_SINCE:-0}" kernel_log
  # Read on its own, so that the check fails instead of passing on an empty
  # log. The audit log is optional, it only exists if auditd runs.
  if ! kernel_log="$(sudo journalctl -k -o cat --no-pager --since "@$since")"; then
    echo "Unable to read the kernel log" >&2
    return 1
  fi
  {
    printf '%s\n' "$kernel_log"
    # The timestamp of an audit record is the one in audit(<seconds>.<ms>:<id>).
    sudo cat /var/log/audit/audit.log 2>/dev/null |
      awk -v since="$since" 'match($0, /audit\([0-9]+/) && substr($0, RSTART + 6, RLENGTH - 6) + 0 >= since' || true
  } | grep -E "apparmor=\"DENIED\".* $field=\"$BPF_RECORDER_PROFILE\"" || true
}

# Checks that the bpf-recorder runs confined by its own profile, and that the
# profile denied nothing the recorder did. Only enforcing the profile tests it,
# a missing rule shows up as a denial.
check_bpf_recorder_profile() {
  local pid mode denials
  # The newest one, the recorder of a replaced SPOD pod may still terminate.
  pid="$(pgrep -n -f 'security-profiles-operator bpf-recorder$' || true)"
  if [[ -z "$pid" ]]; then
    echo "No bpf-recorder process found"
    exit 1
  fi
  mode="$(cat "/proc/$pid/attr/current")"
  if [[ "$mode" != "$BPF_RECORDER_PROFILE (enforce)" ]]; then
    echo "bpf-recorder not confined by $BPF_RECORDER_PROFILE: $mode"
    exit 1
  fi
  echo "bpf-recorder profile mode: $mode"

  # The recorder accepts that a recorded container denies it reading its mount
  # namespace, see verifyProcess, so these are only printed.
  denials="$(bpf_recorder_denials peer)"
  if [[ -n "$denials" ]]; then
    echo "AppArmor profiles with the bpf-recorder as peer denied:"
    echo "$denials"
  fi

  denials="$(bpf_recorder_denials profile)"
  if [[ -n "$denials" ]]; then
    echo "AppArmor denied the bpf-recorder:"
    echo "$denials"
    exit 1
  fi
}

# Records and checks if the profile is properly installed by default in enforce mode.
check_apparmor_profile_recording() {
  echo "--------------------------------------------------------------------"
  echo "Checking apparmor profile recording and installation in enforce mode"
  echo "--------------------------------------------------------------------"

  echo "Enable Apparmor profile"
  BPF_RECORDER_LOG_SINCE="$(date +%s)"
  local generation
  generation=$(k get ds spod -o jsonpath='{.metadata.generation}')
  k patch spod spod --type=merge -p '{"spec":{"enableAppArmor":true}}'
  wait_for_spod "$generation"

  ensure_runtime_classes

  for runtime in "${RUNTIMES[@]}"; do
    echo "--------------------------"
    echo "Recording apparmor profile"
    echo "--------------------------"

    echo "Creating profile recording $RECORDING_NAME"
    k apply -f "$APPARMOR_RECORDING_FILE"

    echo "Creating pod $PODNAME and start recording its apparmor profile"
    pod_file="${TMP_DIR}/${PODNAME}.yml"
    create_pod "$PODNAME" "$pod_file" "$SLEEP_INTERVAL_RECORDING" "$runtime"
    # The pod completes once it slept for SLEEP_INTERVAL_RECORDING, the
    # timeout leaves room for pulling the image and starting the pod.
    if ! k wait --for=jsonpath='{.status.phase}'=Succeeded --timeout=180s "pod/$PODNAME"; then
      k describe pod "$PODNAME"
      exit 1
    fi
    echo "Deleting pod $PODNAME"
    k delete -f "$pod_file"

    echo "Deleting profile recording $RECORDING_NAME"
    k delete -f "$APPARMOR_RECORDING_FILE"

    wait_for apparmorprofile "$APPARMOR_PROFILE_NAME"

    k get apparmorprofile -o yaml "$APPARMOR_PROFILE_NAME" \
      >"$APPARMOR_REFERENCE_PROFILE_FILE-$runtime.yaml"

    yq -i '
      del(.metadata.creationTimestamp,
          .metadata.finalizers,
          .metadata.generation,
          .metadata.resourceVersion,
          .metadata.uid,
          .status)
      ' "$APPARMOR_REFERENCE_PROFILE_FILE-$runtime.yaml"

    echo "------------------------------------"
    echo "$APPARMOR_REFERENCE_PROFILE_FILE-$runtime.yaml"
    echo "------------------------------------"
    cat "$APPARMOR_REFERENCE_PROFILE_FILE-$runtime.yaml"
    echo "------------------------------------"

    echo "Creating pod $PODNAME with recorded profile in security context"
    sec_pod_file="${TMP_DIR}/${PODNAME}-apparmor.yml"
    create_pod "$PODNAME" "$sec_pod_file" "$SLEEP_INTERVAL_VERIFICATION" "$runtime" "$APPARMOR_PROFILE_NAME"
    if ! wait_for_pod_status "$PODNAME" "Running"; then
      k describe pod "$PODNAME"
      exit 1
    fi

    echo "Checking apparmor profile enforcement on container"
    check_profile_mode "sleep" "$APPARMOR_PROFILE_NAME" "enforce"

    echo "Deleting pod $PODNAME"
    k delete -f "$sec_pod_file"

    echo "Deleting apparmor profile $APPARMOR_PROFILE_NAME"
    k delete apparmorprofile "$APPARMOR_PROFILE_NAME"

    check_bpf_recorder_profile
  done

  print_spo_logs
  git diff --exit-code -- "$APPARMOR_REFERENCE_PROFILE_FILE"-*.yaml
}

# Install a profile in complain mode, and checks if the pod properly starts
# even though all access is denied.
check_apparmor_complain_mode() {
  echo "-------------------------------------------------------"
  echo "Checking apparmor profile installation in complain mode"
  echo "-------------------------------------------------------"

  echo "Enable Apparmor profile"
  k patch spod spod --type=merge -p '{"spec":{"enableAppArmor":true}}'
  wait_for_spod

  echo "---------------------------"
  echo "Installing apparmor profile"
  echo "---------------------------"

  echo "Install apparmor profile in complain mode $APPARMOR_PROFILE_FILE_COMPLAIN_MODE"
  k apply -f "$APPARMOR_PROFILE_FILE_COMPLAIN_MODE"
  wait_for apparmorprofile "$APPARMOR_PROFILE_NAME"

  echo "--------------------------"
  echo "Verifying apparmor profile"
  echo "--------------------------"

  echo "Creating pod $PODNAME with apparmor profile in complain mode in security context"
  runtime="crun"
  sec_pod_file="${TMP_DIR}/${PODNAME}-apparmor.yml"
  create_pod "$PODNAME" "$sec_pod_file" "$SLEEP_INTERVAL_VERIFICATION" "$runtime" "$APPARMOR_PROFILE_NAME"
  wait_for_pod_status "$PODNAME" "Running"

  echo "Checking apparmor profile is in complain mode on container"
  check_profile_mode "sleep" "$APPARMOR_PROFILE_NAME" "complain"

  echo "Deleting pod $PODNAME"
  k delete -f "$sec_pod_file"

  echo "Deleting apparmor profile $APPARMOR_PROFILE_NAME"
  k delete apparmorprofile "$APPARMOR_PROFILE_NAME"
}

# profile_unloaded succeeds if the kernel has no profile of the name and mode,
# like "test (enforce)".
profile_unloaded() {
  ! sudo grep -qx "$1" /sys/kernel/security/apparmor/profiles
}

# Installs the AppArmorProfile of the file, and checks that the kernel loaded
# it in enforce mode and unloaded it on deletion. A rule or the ABI which the
# parser of the node rejects keeps the profile from getting installed.
check_apparmor_profile_loaded() {
  local name="$1"
  local file="$2"

  echo "Enable Apparmor profile"
  k patch spod spod --type=merge -p '{"spec":{"enableAppArmor":true}}'
  wait_for_spod

  echo "Installing $file"
  k apply -f "$file"
  if ! k wait --for=jsonpath='{.status.status}'=Installed --timeout=120s "apparmorprofile/$name"; then
    k get apparmorprofile "$name" -o yaml
    print_spo_logs
    exit 1
  fi

  if profile_unloaded "$name (enforce)"; then
    echo "The kernel did not load $name in enforce mode:"
    sudo grep "$name" /sys/kernel/security/apparmor/profiles || true
    exit 1
  fi
  echo "The kernel loaded $name in enforce mode"

  echo "Deleting apparmor profile $name"
  k delete apparmorprofile "$name"
  if ! wait_until 12 5 profile_unloaded "$name (enforce)"; then
    echo "The kernel still has $name loaded"
    exit 1
  fi
}

# Installs a profile with the rules of spec.abstract.system, spec.abstract.signal
# and spec.abstract.network.allowAll which the parsers of AppArmor 3.0 know,
# unlike allowUserns, which needs the AppArmor 4.0 ABI. This is the only check
# of these rules on nodes without it, like the Debian 12 VM.
check_apparmor_system_rules() {
  local name="test-system-rules"
  local file="${TMP_DIR}/${name}.yaml"

  echo "-------------------------------------------------------"
  echo "Checking installation of a profile with the system rules"
  echo "-------------------------------------------------------"

  cat <<EOT >"$file"
---
apiVersion: security-profiles-operator.x-k8s.io/v1
kind: AppArmorProfile
metadata:
  name: $name
spec:
  mode: Enforce
  abstract:
    network:
      allowAll: true
    signal:
      allowedAccess:
        - receive
      peer: runc
    system:
      allowMount: true
      allowPivotRoot: true
      allowNetSysctls: true
EOT

  check_apparmor_profile_loaded "$name" "$file"
}

# Installs the example profile for rootless BuildKit, which uses allowUserns
# and with it the AppArmor 4.0 ABI.
check_apparmor_buildkit_rootless() {
  local name="buildkit-rootless"
  local file="examples/apparmorprofile-buildkit-rootless.yaml"

  # The parser of older distributions, like Debian 12, does not have the ABI.
  if [[ ! -e /etc/apparmor.d/abi/4.0 ]]; then
    echo "Skipping the rootless BuildKit profile, the node has no AppArmor ABI 4.0"
    return 0
  fi

  echo "----------------------------------------------------------"
  echo "Checking installation of the rootless BuildKit apparmor profile"
  echo "----------------------------------------------------------"

  check_apparmor_profile_loaded "$name" "$file"
}

# Collects what is needed to debug a failure, because unlike the Go e2e
# suite this script writes no diagnostics by itself.
cleanup() {
  local rc=$?
  rm -rf "$TMP_DIR"
  if [[ $rc -eq 0 ]]; then
    return
  fi

  local dir="${E2E_ARTIFACTS_DIR:-build/e2e-artifacts}/e2e-apparmor"
  mkdir -p "$dir"
  k get spod spod -o yaml >"$dir/spod.yaml" 2>&1 || true
  k get ds spod -o yaml >"$dir/spod-daemonset.yaml" 2>&1 || true
  k get pods -o wide >"$dir/pods.txt" 2>&1 || true
  k get events --sort-by=.lastTimestamp >"$dir/events.txt" 2>&1 || true
  k logs deploy/security-profiles-operator --all-containers >"$dir/operator.log" 2>&1 || true
  k logs ds/spod --all-containers >"$dir/spod.log" 2>&1 || true
  # A denial which broke the recording fails a wait before the check.
  echo "AppArmor denials of the bpf-recorder:"
  bpf_recorder_denials | tee "$dir/bpf-recorder-denials.txt" || true
  echo "SPOD status:"
  k get spod spod -o jsonpath='{.status}' || true
}

# The pod manifests of all test runs.
TMP_DIR=$(mktemp -d)
trap cleanup EXIT

# shellcheck source=hack/ci/install-spo.sh
. "$(dirname "$0")/install-spo.sh"
# shellcheck source=hack/ci/install-yq.sh
. "$(dirname "$0")/install-yq.sh"

install_yq
install_operator

check_apparmor_profile_recording
check_apparmor_complain_mode
check_apparmor_system_rules
check_apparmor_buildkit_rootless
