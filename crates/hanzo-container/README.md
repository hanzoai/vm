# `hanzo-container`

Native microVM container runtime for Kubernetes and containerd (`RuntimeClass: kvm`), built directly on `hanzoai/vm` (`vm-core`, `vm-proto`, `vm-measure`, `vm-store`).

## Overview

`hanzo-container` brings `hanzoai/vm`'s hypervisor backends (`vm-linux` KVM on Linux arm64, `vm-ch` Cloud Hypervisor on Linux x86_64, `vm-darwin` Virtualization.framework on macOS) directly behind containerd Runtime v2 (`runtime_type = "io.containerd.kvm.v2"`) with full HIP-1146 compliance and native features beyond Kata Containers:

- **OCI Bundle & HIP-1146 Policy Translator (`oci.rs`)**: Parses OCI `config.json` / `spec.json`, classifies rootfs / `virtio-fs` PVC shares / `tmpfs` / guest virtual mounts, rejects host runtime sockets and HIP-1146 §R4.3/§R5 forbidden paths, strips untrusted/Kata override annotations (`io.katacontainers.*`), enforces guest seccomp (`Seccomp != 0`), and translates directly into `vm::VmConfigBuilder`.
- **CNI Network Namespace & TAP Wiring (`netns.rs`)**: Validates isolated CNI netns paths, rejects `hostNetwork` (`/proc/1/ns/net` or omitted network namespace), derives `IFNAMSIZ`-safe TAP names (`hztap-<8hex>`) and locally-administered MAC addresses, and tracks clean teardown.
- **Pod Sandbox & Multi-Container Lifecycle (`runtime.rs`)**: CRI Pod Sandbox state machine with `vm-measure` SHA-384 measured boot verification, exclusive guest CID on Linux arm64, multi-container exec over native ZAP `zap+vsock://`, signal forwarding, PTY resizing, pause/resume, and native `vm-store` AES-256-GCM sealed checkpoint/restore + local memory snapshot restore.
- **Native ZAP Task RPC & CLI (`protocol.rs`, `main.rs`)**: Full 18-method Task service (`State`, `Create`, `Start`, `Delete`, `Pids`, `Pause`, `Resume`, `Checkpoint`, `Kill`, `Exec`, `ResizePty`, `CloseIO`, `Update`, `Wait`, `Stats`, `Connect`, `Shutdown`, plus native `Restore`) over strict native ZAP binary framing (`zap-v1` over `zap+unix://` and `zap+vsock://`), plus `capabilities`, `validate`, and `benchmark` subcommands.

## Native ZAP Transport (`zap-v1` / `zap+unix://` / `zap+vsock://`)

`hanzo-container` standardizes all runtime and control-plane IPC strictly on **native ZAP binary framing ONLY** (matching `hanzoai/zap`, `HIP-0300`, and `HIP-1146`):

- **Capabilities contract**: `protocol = "zap-v1"`, `transport = "zap+unix"`, `guest_transport = "zap+vsock"`.
- **16-byte binary header**: `magic = *b"ZAP\x01"` (`4 B`) + `flags: u16 BE` + `opcode: u16 BE` (`1..=18` mapped to `State..Shutdown + Restore`) + `request_id: u32 BE` + `payload_len: u32 BE`.
- **Deterministic payload envelope**: length-prefixed `wire_protocol` (`"zap-v1"`), `transport` (`"zap+unix"` or `"zap+vsock"`), and canonical body bytes (`4 MiB` max).
- **Strict validation**: Non-ZAP frames, unknown opcodes, mismatched transports, or header/body opcode mismatches are rejected cleanly.

## containerd Discovery Symlink (`io.containerd.kvm.v2`)

containerd discovers Runtime v2 binaries by translating `runtime_type = "io.containerd.kvm.v2"` into the fixed executable name `containerd-shim-kvm-v2`. Install `hanzo-container` and create the discovery symlink:

```bash
install -m 0755 target/release/hanzo-container /usr/local/bin/hanzo-container
ln -sf /usr/local/bin/hanzo-container /usr/local/bin/containerd-shim-kvm-v2
```

Example containerd (`config.toml.tmpl`) + Kubernetes `RuntimeClass`:

```toml
[plugins."io.containerd.grpc.v1.cri".containerd.runtimes.kvm]
  runtime_type = "io.containerd.kvm.v2"
  privileged_without_host_devices = true
  pod_annotations = []
```

```yaml
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: kvm
handler: kvm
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
python3 scripts/benchmark-hanzo-container-vs-kvm.py --hanzo-container-bin target/release/hanzo-container
```
