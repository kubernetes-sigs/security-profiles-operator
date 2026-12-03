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

# shellcheck source=hack/lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

# The CI builds need libelf 0.193 or newer, which this script started with
# when the libelf-dev of the distributions broke them. Remove it once both the
# Debian release of the golang image of the Prow jobs and the Ubuntu release
# of the GitHub runners ship that version: Debian trixie (golang:1.27) has
# 0.192, Ubuntu 24.04 has 0.190.
apt-get install -y \
    bzip2 \
    m4 \
    zlib1g-dev

VERSION=0.197
# The checksum of elfutils-$VERSION.tar.bz2, bump together with VERSION.
SHA256=1fdf525f22dcf796d99a99ba3ea00a1f7b1ae5421bc62e8443a708920b99b904

DIR="elfutils-$VERSION"
ARCHIVE="$DIR.tar.bz2"
trap 'rm -rf -- "$DIR" "$ARCHIVE"' EXIT

download_verified "https://sourceware.org/elfutils/ftp/$VERSION/$ARCHIVE" "$SHA256" "$ARCHIVE"
tar xfj "$ARCHIVE"

# Only libelf is needed, the other elfutils components are not built. Their
# architecture backends do not build everywhere, for example aarch64_initreg.c
# of 0.196 on arm64 Ubuntu 24.04.
pushd "$DIR"
./configure --prefix=/usr --disable-debuginfod --disable-libdebuginfod
make -C lib -j8
make -C libelf install -j8
make -C config install
popd
