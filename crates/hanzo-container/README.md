# `hanzo-container`

Native microVM container runtime for Kubernetes and containerd (`RuntimeClass: hanzo-vm`), built directly on `hanzoai/vm` (`vm-core`, `vm-proto`, `vm-measure`, `vm-store`).

## Overview

`hanzo-container` brings `hanzoai/vm`'s native hypervisor backends (`vm-linux` KVM on Linux x86_64 and arm64, `vm-darwin` Virtualization.framework on macOS, `vm-windows` WHPX on Windows x86_64) behind native binary ZAP (`hanzo-vm`) with full HIP-1146 compliance and native features beyond Kata Containers:

- **OCI Bundle & HIP-1146 Policy Translator (`oci.rs`)**: Parses OCI `config.json` / `spec.json`, classifies rootfs / `virtio-fs` PVC shares / `tmpfs` / guest virtual mounts, rejects host runtime sockets and HIP-1146 §R4.3/§R5 forbidden paths, strips untrusted/Kata override annotations (`io.katacontainers.*`), enforces guest seccomp (`Seccomp != 0`), and translates directly into `vm::VmConfigBuilder`.
- **CNI Network Namespace & TAP Wiring (`netns.rs`)**: Validates isolated CNI netns paths, rejects `hostNetwork` (`/proc/1/ns/net` or omitted network namespace), derives `IFNAMSIZ`-safe TAP names (`hztap-<8hex>`) and locally-administered MAC addresses, and tracks clean teardown.
- **Pod Sandbox & Multi-Container Lifecycle (`runtime.rs`)**: CRI Pod Sandbox state machine with `vm-measure` SHA-384 measured boot verification, exclusive guest CID on Linux, multi-container exec over native ZAP `zap+vsock://`, signal forwarding, PTY resizing, pause/resume, and native `vm-store` AES-256-GCM sealed checkpoint/restore + local memory snapshot restore.
- **Native ZAP Task RPC & CLI (`protocol.rs`, `main.rs`)**: Full 18-method Task service (`State`, `Create`, `Start`, `Delete`, `Pids`, `Pause`, `Resume`, `Checkpoint`, `Kill`, `Exec`, `ResizePty`, `CloseIO`, `Update`, `Wait`, `Stats`, `Connect`, `Shutdown`, plus native `Restore`) over strict native ZAP binary framing (`zap-v1` over `zap+unix://` and `zap+vsock://`), plus `capabilities`, `validate`, and `benchmark` subcommands.

## Native ZAP Transport (`zap-v1` / `zap+unix://` / `zap+vsock://`)

`hanzo-container` standardizes all runtime and control-plane IPC strictly on **native ZAP binary framing ONLY** (matching `hanzoai/zap`, `HIP-0300`, and `HIP-1146`):

- **Capabilities contract**: `protocol = "zap-v1"`, `transport = "zap+unix"`, `guest_transport = "zap+vsock"`.
- **16-byte binary header**: `magic = *b"ZAP\x01"` (`4 B`) + `flags: u16 BE` + `opcode: u16 BE` (`1..=18` mapped to `State..Shutdown + Restore`) + `request_id: u32 BE` + `payload_len: u32 BE`.
- **Deterministic payload envelope**: length-prefixed `wire_protocol` (`"zap-v1"`), `transport` (`"zap+unix"` or `"zap+vsock"`), and canonical body bytes (`4 MiB` max).
- **Strict validation**: Non-ZAP frames, unknown opcodes, mismatched transports, or header/body opcode mismatches are rejected cleanly.

## Native Runtime Installation (`hanzo-vm`)

Install `hanzo-container` and expose the `hanzo-vm` runtime entrypoint (strictly native binary ZAP; zero ttrpc/protobuf):

```bash
cargo build --profile runtime --locked -p hanzo-container
install -m 0755 target/runtime/hanzo-container /usr/local/bin/hanzo-container
ln -sf /usr/local/bin/hanzo-container /usr/local/bin/hanzo-vm-runtime
```

Example containerd (`config.toml.tmpl`) + Kubernetes `RuntimeClass`:

```toml
[runtimes.hanzo-vm]
  runtime_type = "hanzo-vm"
  privileged_without_host_devices = true
  pod_annotations = []
```

```yaml
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: hanzo-vm
handler: hanzo-vm
```

## Commands

```bash
# Inspect HIP-1146 capabilities & host backend
hanzo-container capabilities

# Validate an OCI bundle against HIP-1146 policy
hanzo-container validate /path/to/bundle

# Run built-in runtime pipeline micro-benchmarks
hanzo-container benchmark --iterations 25

# Head-to-head bake-off vs hanzo-kvm (HIP-1146 §R9 gate)
python3 scripts/benchmark-hanzo-container-vs-kvm.py --hanzo-container-bin target/runtime/hanzo-container
```

### Optional Linux workload accounting

For an outer Hanzo VM running K3s with the native Unix ZAP CRI, set
`HANZO_CONTAINER_POD_CGROUPS=1` on the guest's **hanzo-container serve**
process before it creates sandboxes. An existing external daemon is reused by
K3s, so changing the kubelet environment alone may have no effect. This mode
is mutually exclusive with `HANZO_CONTAINER_CGROUP_ROOT` below.

The Linux namespace backend uses the UID and cgroupfs parent supplied in
RunPodSandbox. It requires a root-owned kubelet cgroup beneath
`/sys/fs/cgroup/kubepods` (direct, burstable or besteffort), matching the UID.
It enables memory accounting for children of that pod if necessary. It never
sets requests, quotas or limits. The pod's existing inherited limits become
effective for new workloads, so verify their headroom before enabling this
on a canary. Missing or mismatched parents fail sandbox creation. No running
process is migrated. Recreate workloads through normal guarded rollouts.

Compare measured container counters at `/metrics/resource` with
`memory.current - inactive_file` (floor zero) and `cpu.stat` usage_usec
in the matching guest leaf. Verify increasing CPU counters and nonempty
pod samples in the Metrics API across two scrapes before enabling scaling.
To disable, remove the variable for subsequent daemon launches.

For the Linux namespace backend, set the daemon environment variable
`HANZO_CONTAINER_CGROUP_ROOT` to a dedicated, canonical directory below
`/sys/fs/cgroup` with cgroup v2 memory accounting already delegated to children.
Use a trusted subtree inaccessible to workloads. The daemon must be able to
create child directories and migrate its own children into them. Keep the
daemon and its workloads under the intended resource limits. This option
requires CRI workload IDs and does not enforce limits or configure controllers.
Leave it unset to preserve existing placement.

Main processes enter a new exclusive `ctr-<24 hex digits>` leaf before exec.
ExecSync joins the same leaf. Invalid delegation, ID collisions and migration
errors fail startup. A final reap attempts to remove the empty leaf. Populated
leaves or leftovers after a crash require operator inspection. The runtime
never adopts, recursively deletes, or kills processes in a stale group.

A runtime holds a lock on `<socket>.owner` while it lives and records each Linux
workload under `<socket>.tasks/`. The next runtime on that socket kills what a
dead one left, confirms it has exited, and only then serves; it adopts nothing.
It refuses to start if a process survives 30 s of SIGKILL.

Rollout: an empty claim from an older runtime is refused. A guest reboot removes
it; do not delete it by hand while that runtime's workloads run.

K3s on the same guest needs the same PID and cgroup views and local ZAP Unix
transport. It can read memory.current, memory.stat and cpu.stat directly.
Working set subtracts inactive file cache, saturating at zero. Remote transports
and sandbox pause handles cannot provide these local counters.

To exercise the ignored test, run the following in a fresh isolated test
delegation as described above. The optional probe is built in the K3s tree
with `go test -c -o /path/to/probe ./pkg/agent/hanzovm` and passed by absolute
path in `HANZO_TEST_K3S_PROBE`.

```sh
cargo test -p hanzo-container --lib delegated_workload -- --ignored --nocapture
```
