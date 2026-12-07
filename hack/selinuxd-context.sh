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

# Prepares the build context of the Fedora selinuxd image in the empty or
# missing directory DIR, from the pinned selinuxd commit, and prints the path
# of its Dockerfile. hack/ci/build-selinuxd-fedora.sh builds the image of the
# Fedora e2e VM from it, selinuxd publishes the images the deployments pin
# itself.
#
# The semodule of an older Fedora release than the one of the e2e VM can fail
# to build its policy ("Re-declaration of role system_r"). The image is
# therefore built on the Fedora release of the e2e VM, which is taken from
# hack/ci/Vagrantfile-fedora, without the base image digest of the selinuxd
# Dockerfile, and with the Go release of this project, also while the pinned
# selinuxd commit names other releases.

set -euo pipefail

# hack/update-selinuxd.sh bumps the commit, see dependencies.yaml.
SELINUXD_COMMIT=ac41e0e41a856a59821fb66116247e2b2a9c5e95

DIR=${1:?usage: $0 DIR}

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

mkdir -p "$DIR"
if [[ -n "$(ls -A "$DIR")" ]]; then
  echo "$DIR is not empty" >&2
  exit 1
fi

# GitHub serves the commits of forks through the repository too, so the commit
# has to be one of the selinuxd main branch, whose history gets fetched without
# the file contents, which the checkout fetches for the commit only.
git -C "$DIR" init -q
git -C "$DIR" remote add origin https://github.com/containers/selinuxd
git -C "$DIR" fetch -q --filter=blob:none origin main
if ! git -C "$DIR" merge-base --is-ancestor "$SELINUXD_COMMIT" FETCH_HEAD 2>/dev/null; then
  echo "$SELINUXD_COMMIT is no commit of the selinuxd main branch" >&2
  exit 1
fi
git -C "$DIR" checkout -q "$SELINUXD_COMMIT"

DOCKERFILE="$DIR/images/fedora/Dockerfile"

FEDORA_VERSION=$(sed -n 's|.*config.vm.box = "fedora/\([0-9]*\)-.*|\1|p' \
  "$ROOT/hack/ci/Vagrantfile-fedora")
if [[ -z "$FEDORA_VERSION" ]]; then
  echo "Unable to find the Fedora release in hack/ci/Vagrantfile-fedora" >&2
  exit 1
fi
GO_VERSION=$("$ROOT/hack/go-version.sh")

# selinuxd pins its base image by digest, which would keep its release
# whatever the tag says, so the digest goes with the switch.
sed -i \
  -e "s|fedora-minimal:[0-9]*\(@sha256:[a-f0-9]*\)\?|fedora-minimal:$FEDORA_VERSION|" \
  -e "s|^ARG GO_VERSION=.*|ARG GO_VERSION=go$GO_VERSION|" \
  "$DOCKERFILE"

# The sed does not fail if a changed Dockerfile of selinuxd names its base
# image or its Go release differently, the image would silently keep the old
# ones. Every stage has to be based on the release, without a digest.
FROM_LINES=$(grep -iE '^FROM .*fedora-minimal' "$DOCKERFILE" || true)
if [[ -z "$FROM_LINES" ]]; then
  echo "No fedora-minimal base image found in the selinuxd Dockerfile" >&2
  exit 1
fi
while read -r line; do
  if [[ ! "$line" =~ fedora-minimal:$FEDORA_VERSION([[:space:]]|$) ]]; then
    echo "Unable to switch the selinuxd image to Fedora $FEDORA_VERSION: $line" >&2
    exit 1
  fi
done <<<"$FROM_LINES"
if ! grep -qxF "ARG GO_VERSION=go$GO_VERSION" "$DOCKERFILE"; then
  echo "Unable to switch the selinuxd image to Go $GO_VERSION" >&2
  exit 1
fi

echo "$DOCKERFILE"
