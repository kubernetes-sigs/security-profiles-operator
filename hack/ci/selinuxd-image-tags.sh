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

# Moves the latest tag of the selinuxd images REPOS, a space separated list of
# repositories, to DIGEST, which the build job of the selinuxd-image workflow
# pushed to each of them for the checked out commit and its sign job signed,
# see its tags job. The runs of main run one after the other, but a rerun of
# an earlier run comes later, so a tag only moves while it points to images of
# the checked out commit or of an earlier one, as their
# org.opencontainers.image.revision annotation tells. That needs the history
# of main in the checkout.

set -euo pipefail

: "${REPOS:?}" "${DIGEST:?}"
HEAD=$(git rev-parse HEAD)

for repo in $REPOS; do
    if ! raw=$(docker buildx imagetools inspect --raw "$repo:latest" 2>&1); then
        if [[ "$raw" != *"not found"* ]]; then
            echo "Unable to inspect $repo:latest: $raw" >&2
            exit 1
        fi
        echo "$repo:latest does not exist yet"
    else
        revision=$(jq -r '.annotations["org.opencontainers.image.revision"] // empty' <<<"$raw")
        if [[ -n "$revision" && "$revision" != "$HEAD" ]] &&
            ! git merge-base --is-ancestor "$revision" "$HEAD" 2>/dev/null; then
            echo "Not moving $repo:latest, it points to images of $revision, which is no earlier commit than $HEAD"
            continue
        fi
    fi

    # The source is the manifest list of the digest, which gets copied as is.
    docker buildx imagetools create --tag "$repo:latest" "$repo@$DIGEST"
    digest="$(docker buildx imagetools inspect "$repo:latest" --format '{{json .Manifest.Digest}}' | tr -d '"')"
    if [[ "$digest" != "$DIGEST" ]]; then
        echo "$repo:latest points to $digest instead of $DIGEST" >&2
        exit 1
    fi
    echo "Moved $repo:latest to $DIGEST"
done
