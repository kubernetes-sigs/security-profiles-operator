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

# Pins the selinuxd images to the current digest of their latest tag. They run
# privileged on every node that enables SELinux, so a moved tag must not change
# what runs without a reviewed change here. selinuxd publishes them with its
# build_image.yaml workflow, so a new digest is only pinned with a signature of
# that workflow on main. Updates the kustomize deployment, the Helm values and
# dependencies.yaml, run `make deployments bundle` afterwards to regenerate the
# manifests. It also pins the selinuxd commit which hack/selinuxd-context.sh
# prepares the image of the Fedora e2e VM from to the head of the selinuxd main
# branch. With --check it only reports moved tags and a newer commit and fails
# when there are any, which the monthly selinuxd job of the dependencies
# workflow does, selinuxd rebuilds the images weekly. A tag that selinuxd stops
# publishing never moves and passes the check, which therefore prints when the
# pinned images were built. The weekly selinuxd-scan job of the same workflow
# scans the pinned images for vulnerabilities with a fix. With --verify it only
# checks that the pinned digests agree and exist with the signature of
# selinuxd, which the selinuxd-pins workflow does for pull requests.

set -euo pipefail

# shellcheck source=hack/lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

REPO=quay.io/security-profiles-operator
IMAGES=(selinuxd selinuxd-el8 selinuxd-el9 selinuxd-el10 selinuxd-fedora)
DEPLOYMENT=deploy/kustomize-deployment/manager_deployment.yaml
VALUES=deploy/helm/values.yaml
DEPENDENCIES=dependencies.yaml
SELINUXD_GIT=https://github.com/containers/selinuxd
SELINUXD_BUILD=hack/selinuxd-context.sh
SIGNER_IDENTITY=https://github.com/containers/selinuxd/.github/workflows/build_image.yaml@refs/heads/main
SIGNER_OIDC_ISSUER=https://token.actions.githubusercontent.com

CHECK=false
VERIFY=false
case "${1:-}" in
--check) CHECK=true ;;
--verify) VERIFY=true ;;
"") ;;
*)
  echo "Usage: $0 [--check|--verify]" >&2
  exit 1
  ;;
esac

# Prints the output of cosign only when the verification fails.
verify_signature() {
  local output
  if ! output=$("$(cosign_bin)" verify \
    --certificate-identity "$SIGNER_IDENTITY" \
    --certificate-oidc-issuer "$SIGNER_OIDC_ISSUER" \
    "$1" 2>&1); then
    echo "$output" >&2
    echo "Unable to verify the signature of selinuxd for $1" >&2
    return 1
  fi
}

cd "$(git rev-parse --show-toplevel)"

moved=0
for image in "${IMAGES[@]}"; do
  current=$(sed -n "s;^ *value: $REPO/$image@\(sha256:[a-f0-9]\{64\}\)$;\1;p" "$DEPLOYMENT")
  if [[ -z "$current" ]]; then
    echo "No pinned digest of $REPO/$image in $DEPLOYMENT" >&2
    exit 1
  fi

  if [[ "$VERIFY" == "true" ]]; then
    if ! grep -qF "digest: $current  # $REPO/$image:latest" "$VALUES" ||
      ! grep -qxF "    version: $current" < <(grep -A1 -x "  - name: $image-digest" "$DEPENDENCIES"); then
      echo "$VALUES or $DEPENDENCIES doesn't pin $REPO/$image@$current of $DEPLOYMENT" >&2
      exit 1
    fi
    verify_signature "$REPO/$image@$current"
    echo "$REPO/$image@$current exists with the signature of selinuxd"
    continue
  fi

  latest=$("$(crane_bin)" digest "$REPO/$image:latest")
  if [[ "$latest" == "$current" ]]; then
    created=$("$(crane_bin)" config "$REPO/$image@$current" | "$(jq_bin)" -r .created)
    echo "$REPO/$image is up to date at $current, built $created"
    continue
  fi

  echo "$REPO/$image:latest moved from $current to $latest"
  moved=1
  if [[ "$CHECK" == "true" ]]; then
    continue
  fi

  verify_signature "$REPO/$image@$latest"
  # The EL8 image is also the one of the selinuxd repository, so the digest
  # only gets replaced in the pins of this image.
  sed_i "s;\(value: $REPO/$image@\)$current$;\1$latest;" "$DEPLOYMENT"
  sed_i "s;$current\(  # $REPO/$image:latest\)$;$latest\1;" "$VALUES"
  sed_i "/^  - name: $image-digest$/{n;s;version: $current$;version: $latest;;}" "$DEPENDENCIES"
  if ! grep -qxF "              value: $REPO/$image@$latest" "$DEPLOYMENT" ||
    ! grep -qF "digest: $latest  # $REPO/$image:latest" "$VALUES" ||
    ! grep -qxF "    version: $latest" < <(grep -A1 -x "  - name: $image-digest" "$DEPENDENCIES"); then
    echo "Unable to pin $REPO/$image@$latest" >&2
    exit 1
  fi
done

# The e2e jobs build the selinuxd image of the Fedora VM from the pinned
# commit, so they check that it exists.
if [[ "$VERIFY" == "true" ]]; then
  exit 0
fi

current=$(sed -n 's;^SELINUXD_COMMIT=\([a-f0-9]\{40\}\)$;\1;p' "$SELINUXD_BUILD")
if [[ -z "$current" ]]; then
  echo "No pinned selinuxd commit in $SELINUXD_BUILD" >&2
  exit 1
fi
latest=$(git ls-remote "$SELINUXD_GIT" refs/heads/main | cut -f1)
if [[ ! "$latest" =~ ^[a-f0-9]{40}$ ]]; then
  echo "Unable to get the head of the main branch of $SELINUXD_GIT" >&2
  exit 1
fi
if [[ "$latest" == "$current" ]]; then
  echo "The selinuxd commit of $SELINUXD_BUILD is up to date at $current"
else
  echo "The main branch of $SELINUXD_GIT moved from $current to $latest"
  moved=1
  if [[ "$CHECK" != "true" ]]; then
    sed_i "s;$current;$latest;g" "$SELINUXD_BUILD" "$DEPENDENCIES"
  fi
fi

if [[ "$CHECK" == "true" && "$moved" -ne 0 ]]; then
  echo "Run hack/update-selinuxd.sh and make deployments bundle to pin the new digests and the new commit" >&2
  exit 1
fi
