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

# Boots the Vagrant VM of the Vagrantfile in the working directory and
# provisions it, see the vagrant-up-* targets of the Makefile.
#
# An existing VM, like the one of an earlier local run, only gets booted, like
# vagrant up does: its provisioning ran already, and running it again fails.
#
# The boot and the provisioning get a time limit each, VAGRANT_BOOT_TIMEOUT
# and VAGRANT_PROVISION_TIMEOUT, since VirtualBox does hang while starting a
# VM or mounting its shared folder, and a `vagrant up` which never returns
# burns the whole CI job. A boot which fails or hangs, and a provisioning
# which hangs, are failures of the runner or of a remote service, which
# another attempt on the same runner did not fix. In GitHub Actions they get
# annotated with the title "CI infrastructure", so that the
# rerun-infra-failures workflow reruns the job on another runner. A failed
# provisioning gets retried once from a clean VM, because a half provisioned
# VM cannot be provisioned again, and a temporarily unavailable package mirror
# is the usual cause.
#
# Usage: hack/ci/vagrant-up.sh

set -euo pipefail

BOOT_TIMEOUT=${VAGRANT_BOOT_TIMEOUT:-8m}
PROVISION_TIMEOUT=${VAGRANT_PROVISION_TIMEOUT:-15m}

# GNU coreutils' timeout is called gtimeout on macOS. Where neither exists,
# the commands run without a time limit.
TIMEOUT=$(command -v timeout || command -v gtimeout || true)

# limit DURATION COMMAND... runs COMMAND with a time limit, after which it gets
# terminated and a minute later killed.
limit() {
  local duration=$1
  shift
  if [[ -n "$TIMEOUT" ]]; then
    "$TIMEOUT" -k 1m "$duration" "$@"
  else
    "$@"
  fi
}

# timed_out EXIT_CODE succeeds if the exit code is the one of timeout for a
# command it had to terminate (124) or kill (128 + 9).
timed_out() {
  [[ $1 -eq 124 || $1 -eq 137 ]]
}

# infra_error MESSAGE reports a failure of the CI infrastructure.
infra_error() {
  if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
    echo "::error title=CI infrastructure::$1"
  else
    echo "$1" >&2
  fi
}

# fail EXIT_CODE exits with the exit code. A VM which this run created gets
# destroyed first, so that the next local run creates and provisions it again
# instead of only booting it, see created. The runners of GitHub Actions get
# thrown away anyway, where a hung VirtualBox would only make it take longer.
fail() {
  if [[ "$created" == true && "${GITHUB_ACTIONS:-}" != true ]]; then
    limit 5m vagrant destroy -f || true
  fi
  exit "$1"
}

boot() {
  local rc=0
  limit "$BOOT_TIMEOUT" vagrant up --no-provision || rc=$?
  if ((rc == 0)); then
    return 0
  fi
  if timed_out "$rc"; then
    infra_error "Booting the VM did not finish within $BOOT_TIMEOUT"
  else
    infra_error "Booting the VM failed with exit code $rc"
  fi
  fail "$rc"
}

# provision sets PROVISION_RC to the exit code of the provisioning, a hang
# exits.
provision() {
  PROVISION_RC=0
  limit "$PROVISION_TIMEOUT" vagrant provision || PROVISION_RC=$?
  if timed_out "$PROVISION_RC"; then
    infra_error "Provisioning the VM did not finish within $PROVISION_TIMEOUT"
    fail "$PROVISION_RC"
  fi
}

# An invalid Vagrantfile is no failure of the CI infrastructure.
vagrant validate

# Read first, so that a failing vagrant status fails the script instead of
# skipping the provisioning.
status=$(vagrant status --machine-readable)
created=false
if grep -q ',state,not_created$' <<<"$status"; then
  created=true
fi

boot
if [[ "$created" != true ]]; then
  exit 0
fi

provision
if ((PROVISION_RC != 0)); then
  echo "Provisioning the VM failed with exit code $PROVISION_RC, retrying from a clean VM" >&2
  limit 5m vagrant destroy -f || true
  boot
  provision
fi
if ((PROVISION_RC != 0)); then
  fail "$PROVISION_RC"
fi
