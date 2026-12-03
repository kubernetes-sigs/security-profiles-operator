# Security model

This security model aims to clarify the project's current security position against industry
recommendations and general security best practices. The information provided here should make
it easier for security teams from highly regulated sectors to assess and use SPO for their workloads.

The SPO project strives to maintain the [least privilege principle], by trying to run with
the bare minimum privileges for the least amount of time possible. This approach decreases
the attack surface and the window of opportunity in which it can be abused.

Note that this is an on-going effort, and may change over time as new features are developed.

<!-- toc -->
- [Host isolation (pod security and security context)](#host-isolation-pod-security-and-security-context)
  - [Initialization](#initialization)
  - [Running mode](#running-mode)
    - [Host paths](#host-paths)
    - [Metrics](#metrics)
  - [Profile generation mode (auto-generating security profiles)](#profile-generation-mode-auto-generating-security-profiles)
- [Control plane RBAC](#control-plane-rbac)
  - [security-profiles-operator](#security-profiles-operator)
  - [spod](#spod)
  - [spo-webhook](#spo-webhook)
- [Admission webhooks](#admission-webhooks)
- [OCI artifact signature verification](#oci-artifact-signature-verification)
<!-- /toc -->

## Host isolation (pod security and security context)

Details the security requirements to run SPO from a host isolation perspective.

### Initialization

Seccomp leverages the `non-root-enabler` init container to setup an initial symlink as `root`, so
the daemon can then operate as a non-root user.

The init container drops all capabilities except:

- `CHOWN`
- `FOWNER`
- `DAC_OVERRIDE`

The init container does not mount the host root filesystem. It only mounts:

- `/var/lib/security-profiles-operator` (created if missing), the operator root which holds the
  profiles and is handed over to the non-root user.
- The `seccomp` directory of the kubelet root directory, by default `/var/lib/kubelet` or the
  value of the `KUBELET_DIR` environment variable of the operator, below `/host` (created if
  missing). It creates the `operator` symlink pointing to the operator root there, and copies
  the profiles of the operator itself, like `security-profiles-operator.json`, into it. The rest
  of the kubelet root directory, which holds the secret volumes of all pods, is not mounted.

Nodes can configure a custom kubelet root directory through the
`kubelet.kubernetes.io/directory-location` label. The DaemonSet uses the same pod template on
every node, so the operator mounts each distinct kubelet directory found in these labels into
the init container on all nodes. Kubernetes creates such a directory on nodes where it does not
exist yet, while the init container only writes into the kubelet directory of its own node.
Kubelets can set this label on their own node object, so the operator only accepts directories
whose last path component is `kubelet`, which keeps a single node from getting arbitrary host
directories mounted on all nodes.

When AppArmor is enabled, the profiles are installed through the host mount namespace, which
requires a privileged init container and `HostPID` instead of a host path mount of
`/etc/apparmor.d`. The daemon then runs privileged as well. Both the daemon and the
`non-root-enabler` then run as root (UID and GID 0) with a writable root filesystem and
privilege escalation allowed.

The pod does not mount the service account token automatically. Only the containers which talk
to the API server (the `non-root-enabler`, the daemon, the enrichers and the bpf recorder) get
a projected token.

### Running mode

The running permissions for the three core technologies supported:

|                                  | Seccomp     | SELinux     | AppArmor    |
|----------------------------------|:-----------:|:-----------:|:-----------:|
|               Requires root user | No          | Yes         | Yes         |
|                 Requires HostPID | No          | No          | Yes         |
|  Requires "privileged container" | No          | Yes (1)     | Yes (4)     |
|     Requires SSH Access to nodes | No          | No          | No          |
| Access to host's mount namespace | No          | No          | Yes (5)     |
|                 AppArmor Profile | `default`   | `default`   | `spo-apparmor` |
|                     SELinux type | `spc_t`     | `spc_t` (2) | `spc_t`     |
|                  Seccomp Profile | `security-profiles-operator.json` (3) | same (3) | none (4) |

1. The `selinux-shared-policies-copier` init container runs privileged to reload the kernel
   policy with `semodule -R`. The long running `selinuxd` container is not privileged, adds the
   `CHOWN`, `FOWNER`, `FSETID` and `DAC_OVERRIDE` capabilities to the runtime defaults, and runs
   with the type of (2) like the other containers. Its own `selinuxd.process` type, defined in
   `selinuxd.cil`, only applies while AppArmor is enabled. To reload the policy after a SELinux
   profile changed, the daemon creates a Job in the operator namespace, pinned to its node: a
   privileged pod with the `spc_t` type, which runs `semodule -R` in the `selinuxd` image as the
   `spod` service account without a service account token and tolerates every taint. When a
   deleted profile left its module in the store, because its policy file got lost with the pod,
   the Job removes that module with `semodule -r` first. SELinux
   only needs host path mounts, see [host paths](#host-paths), not the host mount namespace.
2. The type of every container and init container, including `selinuxd`, can be changed through
   `spec.selinux.typeTag` of the SPOD, for example to `unconfined_t` on Flatcar Linux.
   It is ignored while AppArmor is enabled, the containers then keep the types of the base
   manifest.
3. The daemon container runs with the Localhost seccomp profile `security-profiles-operator.json`,
   which the operator ships in the `security-profiles-operator-profile` ConfigMap and the
   `non-root-enabler` copies into the `seccomp` directory of the kubelet. The other containers,
   like `selinuxd` and the `non-root-enabler`, get the `RuntimeDefault` default of the pod. The
   container runtime applies no seccomp profile to the privileged
   `selinux-shared-policies-copier` and the privileged SELinux policy reload Job.
4. With AppArmor enabled the daemon and the `non-root-enabler` run privileged, see
   [Initialization](#initialization), so the container runtime does not apply a seccomp profile,
   and CRI-O no AppArmor profile either.
5. The daemon enters the host mount namespace through `HostPID` to install, remove and check
   the AppArmor profiles of the node, and the `non-root-enabler` to install the AppArmor
   profiles of the daemon and the bpf recorder.

The operator and webhook deployments run as non-root with a read-only root filesystem, all
capabilities dropped, privilege escalation disabled and the `RuntimeDefault` seccomp profile.
On OpenShift they are pinned to the `restricted-v2` SCC through the
`openshift.io/required-scc` annotation. Only the pods of the `spod` service account (the `spod`
DaemonSet and the SELinux policy reload Job) use the `privileged` SCC.

#### Host paths

Throughout their operation they require read and write permissions into host paths:

- `/var/lib/security-profiles-operator` (seccomp profiles, linked from the kubelet `seccomp`
  directory)
- `/etc/selinux`, `/var/lib/selinux` and `/sys/fs/selinux` (only when SELinux is enabled, also
  mounted by the SELinux policy reload Job)
- `/etc/apparmor.d` (only when AppArmor is enabled, through the host mount namespace)

Host paths of optional features are only mounted when the feature is enabled, and read-only
unless noted otherwise:

- `/var/log/audit` and the whole `/var/log` directory of the host, for the syslog fallback, for
  the JSON enricher and for the log enricher with the default `auditd` source. `/var/log` also
  holds the logs of all pods of the node, below `/var/log/pods` and `/var/log/containers`, which
  these containers can therefore read.
- `/sys/kernel/debug` and `/sys/kernel/tracing` for the JSON enricher.
- `/sys/kernel/debug`, `/sys/kernel/security`, `/sys/kernel/tracing` and `/sys/fs/cgroup` for
  the bpf recorder.

A custom `spec.hostProcVolumePath` gets mounted read-only over `/proc` for the log enricher, the
JSON enricher and the bpf recorder. The optional log volume of the JSON enricher, configured
through the `json-enricher-log-volume-source.json` key of the operator ConfigMap, is mounted
writable, also when its source is a host path.

#### Metrics

The metrics endpoints of the operator, the webhook and the daemon are served via TLS and
require a client which is authenticated and authorized through a `TokenReview` and a
`SubjectAccessReview`, for example with the `spo-metrics-client` ClusterRole. The operator and
the webhook serve them on port 8443. Only the daemon endpoint can be opened up through
`spec.enableInsecureMetricsAccess` of the SPOD.

The `spo-metrics-client` ClusterRole only allows reading the metrics paths. It is bound to the
dedicated `spo-metrics-client` ServiceAccount of the operator namespace, which does not mount
its token into pods. The `spo-metrics-client-token` Secret holds a long lived token of that
ServiceAccount for the `ServiceMonitor` of the operator. Pods running with the `default`
ServiceAccount of the operator namespace have no access to the metrics. The OpenShift downstream
manifests bind the ClusterRole to the `prometheus-k8s` ServiceAccount of the
`openshift-monitoring` namespace as well. The `kubectl` manifests and the OLM bundle, but not the
Helm chart, let that ServiceAccount discover the endpoints through the `spo-prometheus-k8s` Role,
which only allows reading the pods, services, endpoints and endpoint slices of the operator
namespace. OpenShift and other clusters install the same `kubectl` manifest, so the
`spo-prometheus-k8s` RoleBinding ships to every cluster. On clusters without OpenShift
monitoring, it grants this read access to whoever creates the `openshift-monitoring` namespace
and its `prometheus-k8s` ServiceAccount, which needs the permission to create namespaces.
Delete the RoleBinding there if that is a concern.

### Profile generation mode (auto-generating security profiles)

Profile generation features are optional and are not intended to be executed at production environments.
Ideally such features would be used as part of your software development lifecycle, so you can detect and
respond to change in profiles, which can _later_ be enforced once deployed in production.

During the execution in profile generation mode, the observed applications may run less restricted than it
would otherwise, to allow for their operations to be observed and recorded. Keep this in mind when using it
against workloads you may not trust.

Each recorder and enricher runs in a container of its own:

|                                  | Log enricher | JSON enricher | BPF recorder |
|----------------------------------|:------------:|:-------------:|:------------:|
|               Requires root user | Yes          | Yes           | Yes          |
|                 Requires HostPID | Yes          | Yes           | Yes          |
|  Requires "privileged container" | No (1)       | No (2)        | No (3)       |
|     Requires SSH Access to nodes | No           | No            | No           |
|                 AppArmor Profile | unconfined (4) | unconfined (4) | `bpfrecorder-apparmor` (5) |
|                     SELinux type | `spc_t`      | `spc_t`       | `spc_t`      |
|                  Seccomp Profile | `RuntimeDefault` | `RuntimeDefault` | `bpf-recorder.json` |

1. The log enricher drops all capabilities except `SYS_PTRACE` and `DAC_READ_SEARCH`, which
   it needs to resolve the processes of other containers through `/proc`, and `CHOWN`, which it
   needs to hand its GRPC socket over to the non-root daemon. With the `Bpf` log source it adds `BPF`,
   `PERFMON` and `SYS_RESOURCE`, and does not mount the host log directories. With AppArmor enabled
   it also keeps `SYS_ADMIN`, which Debian and Ubuntu kernels require for attaching its kprobe on the
   AppArmor audit function by default.
2. The JSON enricher drops all capabilities except `SYS_PTRACE`, `SYS_RESOURCE`, `BPF`,
   `PERFMON` and `DAC_READ_SEARCH`.
3. The bpf recorder drops all capabilities except `BPF`, `PERFMON`, `SYS_RESOURCE`,
   `SYS_PTRACE`, `DAC_READ_SEARCH` and `CHOWN`. With AppArmor enabled it also keeps
   `SYS_ADMIN`, which Debian kernels require for attaching the tracepoints by default.
4. The runtime default AppArmor profile denies reading `/proc` of the host processes, which
   the enrichers need, so they run unconfined.
5. Only with AppArmor enabled, unconfined otherwise, for the same reason as (4).

`HostPID` is set for the whole `spod` pod while a recorder or enricher is enabled, to map the
processes to their containers.

Although none of these containers is privileged, root together with `HostPID`, `SYS_PTRACE`
and `DAC_READ_SEARCH` and the `spc_t` SELinux type lets them read any file of the node
through `/proc/<pid>/root` of a host process, including the files and secret volumes of other
pods, and the environment of every process on the node. Assess them like a privileged
container with read-only access to the node.

The log based recording applies the `operator/log-enricher-trace.json` seccomp profile, which
logs instead of blocking syscalls, and the permissive `selinuxrecording.process` SELinux type to
the recorded containers. Both are installed on every node, and the restricted pod security
standard accepts any Localhost profile. The operator therefore manages the
`spo-recording-profiles` ValidatingAdmissionPolicy, which rejects pods referencing them outside
the namespaces selected by the recording webhook (by default the ones labeled with
`spo.x-k8s.io/enable-recording`). Namespace labels are usually managed by cluster admins, so
tenants cannot grant this to themselves. On clusters without the ValidatingAdmissionPolicy API
the policy is skipped.

The recording annotations of a pod are only accepted if the deployed recording webhook applies
to the pod and its namespace and a `ProfileRecording` of the namespace selects the pod, as the
pod author controls the annotations of the other pods. Profiles recorded into a profile which
already exists, but was not recorded by the same `ProfileRecording`, are dropped. That keeps
recordings from overwriting profiles which were written by an admin or recorded by another
namespace. The `ProfileConflict` condition of the recording names such profiles. Profiles
recorded before 1.0 lack the `spo.x-k8s.io/recording-namespace` label which tells the namespace
of their recording. At startup the operator sets it where only one existing `ProfileRecording`
with their recording name can have recorded them. The others are still written by a recording
with that name, which then sets the label, but the operator does not merge into them while
recordings with that name exist in several namespaces. Set the label on such profiles to keep
other namespaces from recording into them.

## Control plane RBAC

The project's RBAC requirements are managed in an automated manner based on `+kubebuilder:rbac:`
tags. To map what code requires which permissions,
[search this repo](https://github.com/kubernetes-sigs/security-profiles-operator/search?q=%22%2Bkubebuilder%3Arbac%3A%22&type=code)
for it. For the complete and up to date rules, refer to the generated
[role.yaml](../deploy/base/role.yaml).

At control plane level the [least privilege principle] should also be observed.
A high-level summary of the permissions besides the operator's own API, with the API groups
other than the core group. `hack/verify-security-model.sh` checks that each section names all
API groups of its role.

### security-profiles-operator

- Cluster wide: events (`events.k8s.io`, and core events for the leader election), nodes and
  pods (read), namespaces (read, for whether the recording webhook selects the namespace of a
  `ProfileRecording` and the binding webhook the one of a pod), tokenreviews
  (`authentication.k8s.io`) and subjectaccessreviews (`authorization.k8s.io`) for the metrics,
  OpenShift clusteroperators and apiservers (`config.openshift.io`, read).
- Mutating and validating webhook configurations (`admissionregistration.k8s.io`): create, and
  read and patch only for `spo-mutating-webhook-configuration` and
  `spo-validating-webhook-configuration`.
- ValidatingAdmissionPolicies and their bindings (`admissionregistration.k8s.io`): create, and
  read and update only for `spo-recording-profiles` and the four `spo-spod-*` policies below.
- Operator namespace only: the SPOD, daemonsets and deployments (`apps`), the
  PodDisruptionBudget of the webhook (`policy`), services, servicemonitors
  (`monitoring.coreos.com`, create and patch only), cert-manager issuers and certificates
  (`cert-manager.io`), the `security-profiles-operator-profile` ConfigMap (read), leases
  (`coordination.k8s.io`), and the `restricted-v2` SCC (`security.openshift.io`). Only the
  webhook deployment gets updated, the other operands are created and merge patched. The SPOD
  is created and merge patched, to record the allow lists the operator enforced, and its status
  is only updated.
- Own API: delete on seccomp profiles, to remove the ones which the allow lists of the SPOD
  reject once for the cluster, see
  [Restrict the allowed syscalls](configuration.md#restrict-the-allowed-syscalls-in-seccomp-profiles),
  and on SELinux and AppArmor profiles, to remove the partial profiles of a recording once they
  are merged. Create on the seccomp, SELinux and AppArmor profiles which the operator ships or
  merges from recordings, but not on raw SELinux profiles. The only `*/finalizers` subresource is
  the one of the SPOD, which owns the operands, limited to update, which the owner references
  of the operands need to block its deletion. Delete on node statuses, to remove the ones of
  nodes which are gone, since their daemons cannot remove them any more.

### spod

- Cluster wide: events (`events.k8s.io`), get on nodes, pods (read), get on namespaces and on the
  `spo-mutating-webhook-configuration` (`admissionregistration.k8s.io`) to check that the
  recording webhook applies to a recorded pod and its namespace, tokenreviews
  (`authentication.k8s.io`) and subjectaccessreviews (`authorization.k8s.io`) for the metrics,
  OpenShift apiservers and clusteroperators (`config.openshift.io`, read), for the TLS profile
  of the metrics endpoint.
- Operator namespace only: the SPOD (read), jobs (`batch`) to reload SELinux
  policies, get on secrets and configmaps for the public keys and the Sigstore trusted roots of
  the [signature verification](#oci-artifact-signature-verification) of OCI base profiles, and the
  `privileged` SCC (`security.openshift.io`). The SPOD names these secrets and
  configmaps, so the role cannot be limited to them and allows reading all secrets and
  configmaps of the operator namespace, like the `spo-metrics-client-token` Secret and the
  TLS certificates of the webhook and the metrics endpoints. Do not store other secrets in the
  operator namespace.
- Own API: no delete on seccomp profiles, the daemons reject profiles which the allow lists do
  not allow instead of deleting them. The daemons patch the finalizers and labels of the
  profiles and the annotations of seccomp profiles, but do not write the profile status,
  which the operator aggregates from the node statuses. Create is limited to the seccomp,
  SELinux and AppArmor profiles which the profile recorder records, raw SELinux profiles cannot
  be created. The `*/finalizers` subresources are limited to get, update and patch, without
  delete.

RBAC cannot restrict what a write changes, and every daemon uses the same service account, so
the root user of a single node could otherwise change the profiles of all nodes. Four
ValidatingAdmissionPolicies limit the writes of the `spod` service account:

- `spo-spod-profiles`: profiles may only be created with the labels of a recording. The spec
  may only change for profiles with the `spo.x-k8s.io/recording-id` label, which may not be
  added, changed or removed, and never for raw SELinux profiles. Other profiles may only get
  the `spo.x-k8s.io/profile-id` label of the node statuses, and the owner references may not
  change. Finalizers and annotations are not restricted. A compromised node can therefore
  still change recorded profiles, which are cluster scoped. Removing the
  `spo.x-k8s.io/recording-id` label from a recorded profile once its recording is done keeps
  the daemons from changing it. The policy does not check that the labels name an existing
  recording, so a compromised node can also create a profile under any name which is not
  taken yet, for example one which a profile binding or a pod refers to before the profile
  exists. The daemons of all nodes install it, and the pods using it run with it.
- `spo-spod-jobs`: jobs have the shape of the SELinux policy reload Job: they run as `spod` on
  the node of the requesting daemon, use no host namespaces, run a single container without
  environment variables from secrets or configmaps, and only mount the SELinux host paths. The
  policy does not check the image, the command or the privileges of the container, so a
  compromised node can run any privileged container on its own node this way, but not on
  other nodes or as another service account. The node is taken from the node name which
  Kubernetes adds to projected service account tokens through the
  `ServiceAccountTokenPodNodeInfo` feature, which the Kubernetes versions the operator supports
  enable by default. Without it the jobs are denied, so SELinux policies cannot be reloaded.
- `spo-spod-recordings`: profile recordings may not be created, and updates may only add the
  `spo.x-k8s.io/has-unmerged-profiles` finalizer, which keeps a recording until its partial
  profiles are merged. Otherwise a compromised node could change the pod selector of a
  recording, so that the recording webhook applies the logging seccomp profile and the
  permissive SELinux type to the pods of the other nodes.
- `spo-spod-node-statuses`: node statuses may only be created, updated and deleted for the
  node of the requesting daemon, taken from the same node name claim, and the
  `spo.x-k8s.io/node-name` label has to name that node and may not change once it is set. The
  name of a new node status has to end with the name of its node, unless it is hashed to fit
  into a DNS label, so that a node cannot take the name of the status of another node. Node
  statuses written by old releases without the node name in their spec are attributed to a
  node by that label, or by their name, which ends with the node name, if they have no label,
  so that the daemons can repair or remove them. Without the claim no write can be attributed
  to a node, and denying them would keep the daemons from installing profiles, so the writes
  are not restricted then.

The operator namespace is not known to the policies of the manifests, so they apply to the
service accounts named `spod` of all namespaces. The OLM bundle cannot ship
ValidatingAdmissionPolicies, so the operator creates the policies and their bindings if they are
missing, which only apply to the `spod` service account of the operator namespace, and updates the
ones it created when a new release changes them. It marks the ones it created with the
`spo.x-k8s.io/admission-policy-hash` annotation and leaves the policies and bindings without it
alone, like the ones of the kustomize and Helm manifests. To customize a policy, replace it with
an own copy without that annotation. A deleted policy or binding is created again, so a policy
cannot be turned off by deleting it, only by replacing it, for example with a binding whose
`validationActions` are `["Audit"]`. The operator does not watch these policies, it checks them
again every ten minutes. Like the `spo-recording-profiles` policy, they stay when the operator
gets uninstalled.

### spo-webhook

- Cluster wide: events (`events.k8s.io`), tokenreviews (`authentication.k8s.io`) and
  subjectaccessreviews (`authorization.k8s.io`) for the metrics, OpenShift apiservers and
  clusteroperators (`config.openshift.io`, read), and get on pods. The binding and recording
  webhooks take the pods they mutate and the validating webhook the raw SELinux profiles from
  the admission requests, so the webhook has no list or watch on pods and no access to raw
  SELinux profiles. Only the exec metadata webhook gets single pods: an exec request carries
  the `PodExecOptions`, not the pod, so it reads the target pod to skip Windows pods.
- Operator namespace only: the `restricted-v2` SCC (`security.openshift.io`), and get on the
  SPOD, which the binding webhook reads from the API server to tell whether it
  enables the kind of a profile which is missing or has no status.
  Every replica serves requests, so the webhook runs without leader election and needs no
  leases.
- Own API: read on the profiles, bindings and recordings, which the webhooks match pods
  against, no writes. The profile statuses, which the binding webhook checks, are read from
  the profiles.

## Admission webhooks

The binding and recording webhooks and the `binding-image.spo.io` and
`rawselinuxprofile-validation.spo.io` validating webhooks use the `Fail` failure policy with a
10 second timeout. The binding and recording webhooks only apply to namespaces with the
`spo.x-k8s.io/enable-binding` or `spo.x-k8s.io/enable-recording` label. The binding webhook
never applies to the operator namespace, and also binds ephemeral containers, which get added
to running pods for example by `kubectl debug`. Bindings to profiles which do not exist are
skipped. A profile without status is not installed yet, so pods bound to it are rejected,
unless its kind is disabled in the SPOD, in which case the binding is skipped with an event.
Pods bound to a partial profile of a recording are rejected as well, because the daemons never
install partial profiles, like pods bound to a profile which is being deleted and which no pod
uses, because the daemons remove it from the nodes. The bindings only apply on pod creation,
so the `binding-image.spo.io` validating webhook, which selects the same namespaces and pods,
rejects image changes of running pods while an image binding matches the old or the new image.
A match condition limits it to the updates which change an image. The recording webhook only
gets the pod updates which add, remove or change a recording annotation, so that other updates,
like the ones of the garbage collector, do not depend on it.

`spec.webhook.options` of the SPOD can replace the `failurePolicy`, the `namespaceSelector` and
the `objectSelector` of the mutating webhooks, and the options of `binding.spo.io` apply to
`binding-image.spo.io` as well. The failure policy `Ignore` gives up the fail closed guarantee:
while the webhook is unavailable, pods get admitted without their bound profiles or without
being recorded. An `objectSelector` of the binding webhook exempts the pods it does not select
from the bindings. The operator reports both for the binding webhook with a warning event on
the SPOD. A custom `namespaceSelector` of the binding webhook keeps excluding the operator
namespace. With `RESTRICT_TO_NAMESPACE` or `WATCH_NAMESPACE`, the operator limits the
`binding.spo.io`, `binding-image.spo.io` and `recording.spo.io` webhooks to the watched
namespaces, also with a custom `namespaceSelector`.

The exec metadata webhooks use the `Ignore` failure policy. By default, `execmetadata.spo.io`
excludes the `kube-system`, `kube-public`, `kube-node-lease` and operator namespaces. Other
system namespaces, like the `openshift-*` ones, can be excluded through `spec.webhook.options`
of the SPOD. A custom `namespaceSelector` replaces the default one, so it has to exclude these
namespaces itself. `nodedebuggingpod.spo.io` applies to the pods of all namespaces which carry
the `app.kubernetes.io/managed-by: kubectl-debug` label of `kubectl debug node`. On OpenShift
it applies to the pods with the `debug.openshift.io/managed-by: oc-debug` label of
`oc debug node` instead.

The validating webhook and the daemons check the CIL policy of raw SELinux profiles, which
the daemons place into a block named after the profile. The parentheses have to be balanced
outside of comments and strings, so that the policy cannot leave its block, statements which
change the global policy, like `typepermissive`, are rejected, and `blockinherit` may only
name the container templates. The check cannot tell which global types, attributes and blocks
the statements refer to: allow rules for global types like `container_t`, `typeattributeset`
and `in` statements can still affect other workloads. Only cluster admins should be able to
write raw SELinux profiles.

## OCI artifact signature verification

Base profiles can be distributed as OCI artifacts and are signature verified on
pull. Sigstore bundles attached through the OCI referrers API are verified if
present, and legacy cosign signature tags if none of the bundles is valid or
there are none. Verification is controlled through the SPOD:

```yaml
spec:
  security:
    disableOciArtifactSignatureVerification: false
    allowedIdentityRegexp: ".*"
    allowedOidcIssuerRegexp: ".*"
```

The shipped defaults for `allowedIdentityRegexp` and `allowedOidcIssuerRegexp`
match any value. Official base profiles are then verified against the official
signers, but for any other base profile a signature is accepted regardless of
who produced it, which only proves that the artifact was signed by somebody. An
attacker able to publish to the referenced registry can sign with their own
Fulcio identity and pass verification.

Pin the signer of private base profiles with `signatureVerification`, which
leaves the official base profiles on their official signers, for example:

```yaml
spec:
  security:
    signatureVerification:
      allowedIdentity: https://github.com/my-org/my-profiles/.github/workflows/sign.yml@refs/heads/main
      allowedOidcIssuer: https://token.actions.githubusercontent.com
```

Constraining `allowedIdentityRegexp` and `allowedOidcIssuerRegexp` instead
applies to the official base profiles too, so the regexps then also have to
match the official signers. The regexps are not anchored, a regexp without
`^` and `$` accepts any identity or issuer which contains a match.

The operator logs a warning when it recognises an unconstrained signer pattern,
such as the shipped default, so an unintentionally permissive configuration is
visible in the daemon logs. That detection is best effort: an arbitrary regexp
which happens to accept everything cannot be recognised as such.

The daemon gets the Sigstore trusted root from the public Sigstore TUF
repository like `spoc`, unless `trustedRootConfigMapRef` of the signature
verification settings provides one, see
[signature verification of OCI base profiles](profiles.md#verify-the-signatures-of-oci-base-profiles).

[least privilege principle]: https://en.wikipedia.org/wiki/Principle_of_least_privilege
