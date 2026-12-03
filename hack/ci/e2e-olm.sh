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

set -euox pipefail

# shellcheck source=hack/ci/lib.sh
. "$(dirname "$0")/lib.sh"

OLM_VERSION=v0.46.0

REPO=localhost:5000
IMG=${REPO}/security-profiles-operator:${GITHUB_SHA}
BUNDLE_IMG=${REPO}/security-profiles-operator-bundle:v${GITHUB_SHA}
CATALOG_IMG=${REPO}/security-profiles-operator-catalog:v${GITHUB_SHA}

function create_sp() {
  ns=$1

  kubectl create -n "$ns" -f - <<EOF
apiVersion: security-profiles-operator.x-k8s.io/v1
kind: SeccompProfile
metadata:
  name: log-all
spec:
  defaultAction: "SCMP_ACT_LOG"
EOF
}

function build_and_push_spo() {
  make image IMAGE="${IMG}"
  podman push --tls-verify=false "${IMG}"
}

function build_and_push_packages() {
  OPERATOR_MANIFEST=deploy/operator-ci.yaml

  # Create a manifest with local image
  cp deploy/operator.yaml "${OPERATOR_MANIFEST}"
  sed -i "s#image: us-central1-docker.pkg.dev/k8s-staging-images/sp-operator/security-profiles-operator.*\$#image: ${IMG}#" "${OPERATOR_MANIFEST}"
  grep "${IMG}" "${OPERATOR_MANIFEST}" || exit 1

  # create bundle, bundle image, push bundle using our manifest created earlier
  make bundle BUNDLE_OPERATOR_MANIFEST="${OPERATOR_MANIFEST}"
  # GH CI workers have pretty limited CPU and won't be able to run SPO, OLM and cert-manager at the same time
  sed -i '/cpu\:/d' bundle/manifests/security-profiles-operator.clusterserviceversion.yaml
  make bundle-build BUNDLE_IMG="${BUNDLE_IMG}"
  podman push --tls-verify=false "${BUNDLE_IMG}"

  # create catalog image, push catalog
  make catalog-build OPM_EXTRA_ARGS=" --use-http" BUNDLE_IMGS="${BUNDLE_IMG}" CATALOG_IMG="${CATALOG_IMG}"
  podman push --tls-verify=false "${CATALOG_IMG}"
}

function deploy_deps() {
  # we need OLM
  operator-sdk olm install --version ${OLM_VERSION} --timeout 6m

  # The operator needs cert-manager, the bundle does not depend on it.
  install_cert_manager

  # All installation methods run off the same catalog
  sed -i "s#us-central1-docker.pkg.dev/k8s-staging-images/sp-operator/security-profiles-operator-catalog:latest#${CATALOG_IMG}#g" examples/olm/install-resources.yaml
  # Without the replacement, the tests would install the published catalog
  # and still pass, for example after the release scripts changed the image.
  grep -F "image: ${CATALOG_IMG}" examples/olm/install-resources.yaml || exit 1

}

function deploy_spo_in_custom_ns() {
  ns=$1
  manifests=examples/olm/custom-install-resources.yaml

  cat <<EOF >"$manifests"
---
apiVersion: v1
kind: Namespace
metadata:
  name: $ns
  labels:
    pod-security.kubernetes.io/enforce: privileged
---
apiVersion: operators.coreos.com/v1alpha1
kind: CatalogSource
metadata:
  name: security-profiles-operator
  # namespace: openshift-marketplace on OCP
  namespace: olm
spec:
  sourceType: grpc
  image: $CATALOG_IMG
---
apiVersion: operators.coreos.com/v1alpha1
kind: Subscription
metadata:
  name: security-profiles-operator-sub
  namespace: $ns
spec:
  channel: stable
  name: security-profiles-operator
  source: security-profiles-operator
  sourceNamespace: olm
---
apiVersion: operators.coreos.com/v1
kind: OperatorGroup
metadata:
  name: security-profiles-operator
  namespace: $ns
EOF

  echo "Installing manifest for custom ns installation.."
  cat "$manifests"

  kubectl create -f "$manifests"
}

function deploy_spo_with_variable() {
  variable=$1
  manifests=examples/olm/$variable-install-resources.yaml

  cat <<EOF >"$manifests"
---
apiVersion: v1
kind: Namespace
metadata:
  name: security-profiles-operator
  labels:
    pod-security.kubernetes.io/enforce: privileged
---
apiVersion: operators.coreos.com/v1alpha1
kind: CatalogSource
metadata:
  name: security-profiles-operator
  namespace: olm
spec:
  sourceType: grpc
  image: $CATALOG_IMG
---
apiVersion: operators.coreos.com/v1alpha1
kind: Subscription
metadata:
  name: security-profiles-operator-sub
  namespace: security-profiles-operator
spec:
  config:
    env:
    - name: $variable
      value: "true"
  channel: stable
  name: security-profiles-operator
  source: security-profiles-operator
  sourceNamespace: olm
---
apiVersion: operators.coreos.com/v1
kind: OperatorGroup
metadata:
  name: security-profiles-operator
  namespace: security-profiles-operator
EOF

  echo "Installing manifest with $variable enabled"
  cat "$manifests"

  kubectl create -f "$manifests"
}

function deploy_spo() {
  installation_method=$1
  manifests=examples/olm/$installation_method-install-resources.yaml

  cp examples/olm/install-resources.yaml "$manifests"

  case $installation_method in
  all) ;;
  own)
    echo "spec:
  targetNamespaces:
  - security-profiles-operator" >>"$manifests"
    ;;
  single)
    echo "spec:
  targetNamespaces:
  - spo-sp-ns" >>"$manifests"
    ;;
  multi)
    echo "spec:
  targetNamespaces:
  - sp-test-1
  - sp-test-2" >>"$manifests"
    ;;
  esac

  # let's roll..
  kubectl create -f "$manifests"
}

# target_namespaces prints the namespaces the operator watches with the
# installation method, besides its own one.
function target_namespaces() {
  case $1 in
  all) echo default ;;
  own) echo security-profiles-operator ;;
  single) echo spo-sp-ns ;;
  multi) echo sp-test-1 sp-test-2 ;;
  esac
}

# create_target_namespaces creates the target namespaces of the installation
# methods which do not create them themselves.
function create_target_namespaces() {
  case $1 in
  single | multi)
    for ns in $(target_namespaces "$1"); do
      kubectl create namespace "$ns" || return 1
    done
    ;;
  esac
}

# delete_target_namespaces deletes what create_target_namespaces created.
function delete_target_namespaces() {
  case $1 in
  single | multi)
    for ns in $(target_namespaces "$1"); do
      kubectl delete namespace "$ns" --ignore-not-found
    done
    ;;
  esac
}

function try_until_ok() {
  # Disable the trace output temporarily, and restore it as the caller had it.
  local xtrace=false
  if [[ $- == *x* ]]; then
    xtrace=true
  fi
  { set +x; } 2>/dev/null

  local cmd="$1"
  shift # Remove the command from the argument list

  # retry until it succeeds or until time is up
  local end_time=$(($(date +%s) + 180))
  while (($(date +%s) < end_time)); do
    local cmd_start_time
    cmd_start_time=$(date +%s)
    if "$cmd" "$@" 1>/dev/null 2>/dev/null; then
      break
    fi
    if (($(date +%s) == cmd_start_time)); then
      sleep 1
    fi
  done

  if $xtrace; then
    set -x
  fi
  # run one final time with all output enabled
  "$cmd" "$@"
}

function kubectl_wait() {
  # kubectl wait for non-existent resource seems to exit with error, which is causing random test failures.
  # see https://github.com/kubernetes/kubernetes/issues/83242
  try_until_ok kubectl wait --timeout 1s "$@"
}

# installed_csv prints the CSV the subscription installed, and fails while it
# has none.
# shellcheck disable=SC2329 # called through try_until_ok
function installed_csv() {
  local csv
  csv=$(kubectl -n"$1" get sub security-profiles-operator-sub -ojsonpath='{.status.installedCSV}') || return 1
  [[ -n "$csv" ]] || return 1
  echo "$csv"
}

# check_spo_is_running returns non-zero when the operator is not running. Its
# callers call it with ||, which turns off set -e inside it, so every step
# returns on failure explicitly.
function check_spo_is_running() {
  ns=$1

  # Useful in case the CatalogSource is fubar. We retry several times
  # because on transient errors (which are for some reason common even
  # if the catalog is local) the pod gets restarted
  for _ in $(seq 1 5); do
    install_rv=0
    kubectl_wait -nolm --for=condition=ready pods -lolm.catalogSource=security-profiles-operator || install_rv=$?
    if [ $install_rv -ne 0 ]; then
      catalog_pod=$(kubectl -nolm get pods --no-headers -lolm.catalogSource=security-profiles-operator | awk '{print $1}')
      catalog_logs=$(kubectl -nolm logs "$catalog_pod" 2>/dev/null)
      echo "$catalog_logs"
      kubectl -nolm describe pods -lolm.catalogSource=security-profiles-operator
    else
      break
    fi
  done
  if [ "$install_rv" -ne 0 ]; then
    echo "The catalog source is not ready"
    return 1
  fi

  # wait a bit for CSV to appear
  CSV=$(try_until_ok installed_csv "$ns") || return 1

  # wait for the CSV to be actually installed
  kubectl_wait -n"$ns" --for=jsonpath='{.status.phase}'=Succeeded csv "$CSV" || return 1

  # wait for the operator to be ready
  kubectl_wait -n"$ns" --for=condition=ready pod -lname=security-profiles-operator || return 1

  # wait for webhook deploy to be created
  kubectl_wait -n"$ns" --for=condition=ready pod -lname=security-profiles-operator-webhook || return 1

  # wait for spod pod to be created
  kubectl_wait -n"$ns" --for=condition=ready pod -lname=spod || return 1

  return 0
}

# shellcheck disable=SC2329 # called through try_until_ok
function assert_spo_csv_copied_to() {
  ns=$1
  from=$2

  [[ $(kubectl get csv -lolm.copiedFrom="$from" -n"$ns" -oname) ]] || return 1
}

# smoke_test_in_namespaces checks that the operator installs a profile in each
# of the namespaces.
function smoke_test_in_namespaces() {
  for ns in "$@"; do
    create_sp "$ns"
    kubectl_wait -n"$ns" --for=condition=ready sp log-all || return 1
    kubectl -n"$ns" delete sp --all
  done

  return 0
}

function smoke_test_all() {
  smoke_test_in_namespaces default
}

# shellcheck disable=SC2329 # called through smoke_test
function smoke_test_own() {
  smoke_test_in_namespaces security-profiles-operator
}

# smoke_test_targeted checks that OLM copied the CSV to the target namespaces
# of the installation method and that the operator serves them.
# shellcheck disable=SC2329 # called through the smoke tests of the methods
function smoke_test_targeted() {
  installation_method=$1

  # shellcheck disable=SC2046 # the namespaces get split on purpose
  set -- $(target_namespaces "$installation_method")
  for ns in "$@"; do
    try_until_ok assert_spo_csv_copied_to "$ns" security-profiles-operator || return 1
  done

  smoke_test_in_namespaces "$@"
}

# shellcheck disable=SC2329 # called through smoke_test
function smoke_test_single() {
  smoke_test_targeted single
}

# shellcheck disable=SC2329 # called through smoke_test
function smoke_test_multi() {
  smoke_test_targeted multi
}

function smoke_test() {
  local installation_method=$1
  local test_rv=1 # be pessimistic

  "smoke_test_$installation_method"
  test_rv=$?
  echo "Smoke test for $installation_method returned $test_rv"

  return $test_rv
}

function teardown_spo() {
  installation_method=$1
  manifests=examples/olm/$installation_method-install-resources.yaml

  # profiles might have finalizers
  kubectl delete sp --all --all-namespaces

  kubectl delete -f "$manifests"
}

# shellcheck disable=SC2329 # called through try_until_ok
function spod_has_property() {
  kubectl -nsecurity-profiles-operator get ds spod -oyaml | grep "$1"
}

# check_spod_property waits until the spod daemon set has the property, the
# operator may not have rolled it out yet.
function check_spod_property() {
  try_until_ok spod_has_property "$1"
}

# The actual script begins here
build_and_push_spo
build_and_push_packages

deploy_deps

rv=0
for method in all own single multi; do
  echo "Testing SPO deployment in $method namespace(s)"

  create_target_namespaces "$method" || rv=1
  deploy_spo "$method" || rv=1
  check_spo_is_running security-profiles-operator || rv=1
  smoke_test "$method" || rv=1

  teardown_spo "$method"
  delete_target_namespaces "$method"

  if [ $rv -gt 0 ]; then
    echo "SPO deployment in $method namespace(s) failed"
    exit $rv
  fi
done

# deployment into the custom namespace is a bit special
echo "Testing SPO deployment in custom namespace(s)"
deploy_spo_in_custom_ns spo-lives-here || exit 1
check_spo_is_running spo-lives-here || exit 1
kubectl get csv -A --show-labels
smoke_test_all || exit 1

# This is actually part of the next test, but saves us one deployment..
echo "Checking that there's no profilerecording by default"
kubectl -nspo-lives-here get ds spod -oyaml | grep with-recording=false || exit 1

teardown_spo custom

# Test that deploying with ENABLE_BPF/ENABLE_LOG_ENRICHER enables the profilerecorder
echo "Testing SPO deployment with ENABLE_LOG_ENRICHER"
deploy_spo_with_variable ENABLE_LOG_ENRICHER || exit 1
check_spo_is_running security-profiles-operator || exit 1
check_spod_property with-recording=true || exit 1
teardown_spo ENABLE_LOG_ENRICHER

echo "Testing SPO deployment with ENABLE_BPF_RECORDER"
deploy_spo_with_variable ENABLE_BPF_RECORDER || exit 1
check_spo_is_running security-profiles-operator || exit 1
check_spod_property with-recording=true || exit 1
teardown_spo ENABLE_BPF_RECORDER

exit 0
