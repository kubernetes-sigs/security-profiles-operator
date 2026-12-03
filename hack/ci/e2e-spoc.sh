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

# The AppArmor recording test of huge pages needs a huge page, which neither
# the runners nor the VMs reserve by default.
if [[ $(</proc/sys/vm/nr_hugepages) -lt 1 ]]; then
  sudo sysctl -qw vm.nr_hugepages=1
fi
if [[ $(</proc/sys/vm/nr_hugepages) -lt 1 ]]; then
  echo "Could not reserve a huge page" >&2
  exit 1
fi
export E2E_SPOC_REQUIRE_HUGE_PAGES=true

make test-spoc-e2e
