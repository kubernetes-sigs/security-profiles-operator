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

# Downloads the VirtualBox box of hack/ci/Vagrantfile-fedora, checks its
# pinned SHA256 and adds it to vagrant, see make vagrant-up-fedora. A download
# by vagrant itself which breaks off, as it does with dl.fedoraproject.org,
# starts over from the beginning, while curl resumes it. A failed download
# gets annotated in GitHub Actions like the boot of the VM, see
# hack/ci/vagrant-up.sh.
#
# Usage: hack/ci/add-fedora-box.sh

set -euo pipefail

VAGRANTFILE=hack/ci/Vagrantfile-fedora

# setting NAME prints the string value of a setting of the Vagrantfile.
setting() {
  sed -n "s/^ *$1 = \"\([^\"]*\)\"$/\1/p" "$VAGRANTFILE"
}

BOX=$(setting config.vm.box)
URL=$(setting virtualbox_box_url)
SHA256=$(setting virtualbox_box_sha256)
if [[ -z "$BOX" || -z "$URL" || -z "$SHA256" ]]; then
  echo "Unable to find the box, its URL or its SHA256 in $VAGRANTFILE" >&2
  exit 1
fi

# Read first, so that grep -q cannot fail vagrant with SIGPIPE under pipefail.
boxes=$(vagrant box list --machine-readable)
if grep -q ",box-name,$BOX$" <<<"$boxes"; then
  echo "Box $BOX is already there"
  exit 0
fi

FILE=$(mktemp --suffix .box)
trap 'rm -f "$FILE"' EXIT

# The download takes a minute or two. A transfer slower than 100 KiB/s for a
# minute counts as stalled and gets resumed by the next attempt, and all of
# them together get DOWNLOAD_TIMEOUT, since the step of the e2e-vm action has
# no time limit of its own.
DOWNLOAD_TIMEOUT=900
deadline=$((SECONDS + DOWNLOAD_TIMEOUT))
downloaded=false
for attempt in 1 2 3 4 5; do
  remaining=$((deadline - SECONDS))
  if ((remaining <= 0)); then
    break
  fi
  # -C - resumes the download of the earlier attempt. curl's own --retry
  # would start a stalled download over from the beginning, with the whole
  # --max-time again.
  code=000
  if code=$(curl -fL --connect-timeout 30 \
    --speed-limit 102400 --speed-time 60 --max-time "$remaining" \
    -w '%{http_code}' -C - -o "$FILE" "$URL"); then
    downloaded=true
    break
  fi
  # A client error, like a box which moved to the archive, is a mistake of
  # the Vagrantfile, which neither another attempt nor a rerun fixes. A
  # timeout, too many requests and a resumed download which is complete
  # already are none.
  case "$code" in
  408 | 416 | 429) ;;
  4*)
    echo "Downloading the box $URL failed with HTTP status $code" >&2
    exit 1
    ;;
  esac
  echo "Download attempt $attempt of $URL failed" >&2
  sleep 10
done

if [[ "$downloaded" != true ]]; then
  message="Downloading the box $URL failed or did not finish within ${DOWNLOAD_TIMEOUT}s"
  if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
    echo "::error title=CI infrastructure::$message"
  else
    echo "$message" >&2
  fi
  exit 1
fi

echo "$SHA256  $FILE" | sha256sum -c -
vagrant box add --name "$BOX" "$FILE"
