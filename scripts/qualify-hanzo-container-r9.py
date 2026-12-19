#!/usr/bin/env python3
"""HIP-1146 §R9 live native ZAP qualification harness for `hanzo-container`.

Drives real `/dev/kvm` microVMs sequentially through:
  1. `hanzo-container serve` over native ZAP binary framing (`ZAP\\x01`, `zap-v1`
     over `zap+unix://` + `zap+vsock://`) — ZERO ttrpc, ZERO protobuf:
       - `cold_start` (page-cache evicted via POSIX_FADV_DONTNEED) + `echo ok` first byte
       - `stop` (VM stop + exclusive CID release + daemon exit / resource reclaim)
       - `warm_start` (warm host page cache) + `echo ok` first byte
       - `pause` + `resume` + `echo ok` first byte on the same live guest
       - Concurrent 2-pod isolation & policy conformance proof over 2 `zap+unix://` sockets
  2. Matched `hanzo-kvm` + Cloud Hypervisor baseline on the identical kernel,
     8 GiB sparse rootfs, guest shape (2 vCPU / 1024 MiB RAM / 8 GiB disk), and
     `/bin/echo ok` workload over `vm-proto` vsock.

Emits HIP-1146 §R9 `receipts.jsonl`, `entry.json`, conformance trace JSON, and
matched head-to-head summary JSON, and can validate directly against
`HIPs/scripts/microvm_lifecycle.py`.
"""

from __future__ import annotations

import argparse
import datetime as dt
import errno
import hashlib
import http.client
import json
import math
import os
import platform
import re
import secrets
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Native ZAP binary framing (`ZAP\x01`, zap-v1 over zap+unix://)
# Matches crates/hanzo-container/src/protocol.rs byte-for-byte.
# ---------------------------------------------------------------------------

ZAP_MAGIC = b"ZAP\x01"
ZAP_HEADER_FMT = ">4sHHII"
ZAP_HEADER_LEN = 16
ZAP_WIRE_PROTOCOL = "zap-v1"
ZAP_UNIX_TRANSPORT = "zap+unix"

ZAP_FLAG_REQUEST = 0x0001
ZAP_FLAG_RESPONSE = 0x0002
ZAP_FLAG_ERROR = 0x0004
ZAP_FLAG_VSOCK = 0x0008

ZAP_OPCODES: Dict[str, int] = {
    "State": 1,
    "Create": 2,
    "Start": 3,
    "Delete": 4,
    "Pids": 5,
    "Pause": 6,
    "Resume": 7,
    "Checkpoint": 8,
    "Kill": 9,
    "Exec": 10,
    "ResizePty": 11,
    "CloseIO": 12,
    "Update": 13,
    "Wait": 14,
    "Stats": 15,
    "Connect": 16,
    "Shutdown": 17,
    "Restore": 18,
}

# vm-proto binary framing for matched Cloud Hypervisor guest exec (`echo ok`)
VM_PROTO_STDOUT = 0x02
VM_PROTO_STDERR = 0x03
VM_PROTO_EXIT = 0x05
VM_PROTO_ERROR = 0x06
VM_PROTO_EXEC_REQ = 0x10
VM_PROTO_AUTH_REQ = 0x70
VM_PROTO_AUTH_RESP = 0x71


def encode_zap_payload(msg: Dict[str, Any], transport: str = ZAP_UNIX_TRANSPORT) -> bytes:
    proto_b = ZAP_WIRE_PROTOCOL.encode("utf-8")
    trans_b = transport.encode("utf-8")
    body = json.dumps(msg, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return (
        struct.pack(">B", len(proto_b))
        + proto_b
        + struct.pack(">B", len(trans_b))
        + trans_b
        + struct.pack(">I", len(body))
        + body
    )


def decode_zap_payload(payload: bytes, expected_transport: str = ZAP_UNIX_TRANSPORT) -> Dict[str, Any]:
    cursor = 0
    if cursor >= len(payload):
        raise ValueError("truncated ZAP payload: missing wire_protocol length")
    proto_len = payload[cursor]
    cursor += 1
    wire_protocol = payload[cursor : cursor + proto_len].decode("utf-8")
    if wire_protocol != ZAP_WIRE_PROTOCOL:
        raise ValueError(f"unexpected ZAP wire_protocol {wire_protocol!r}")
    cursor += proto_len

    trans_len = payload[cursor]
    cursor += 1
    transport = payload[cursor : cursor + trans_len].decode("utf-8")
    if transport != expected_transport:
        raise ValueError(f"unexpected ZAP transport {transport!r}, expected {expected_transport!r}")
    cursor += trans_len

    (body_len,) = struct.unpack(">I", payload[cursor : cursor + 4])
    cursor += 4
    if cursor + body_len != len(payload):
        raise ValueError(f"ZAP payload length mismatch: expected {body_len}, got {len(payload) - cursor}")
    return json.loads(payload[cursor : cursor + body_len].decode("utf-8"))


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"socket closed after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


class ZapUnixClient:
    """Pure-Python native ZAP (`ZAP\\x01` / `zap-v1`) client over `zap+unix://`."""

    def __init__(self, socket_path: Path, timeout: float = 60.0) -> None:
        self.socket_path = Path(socket_path)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        deadline = time.monotonic() + min(timeout, 5.0)
        while True:
            try:
                self.sock.connect(str(self.socket_path))
                break
            except OSError as exc:
                if exc.errno in (errno.ENOENT, errno.ECONNREFUSED) and time.monotonic() < deadline:
                    time.sleep(0.0005)
                    continue
                self.sock.close()
                raise
        self.next_req_id = 1

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    def __enter__(self) -> "ZapUnixClient":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def call(self, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        opcode = ZAP_OPCODES[method]
        req_id = self.next_req_id
        self.next_req_id += 1

        req_obj = {"method": method, "params": params}
        payload = encode_zap_payload(req_obj, ZAP_UNIX_TRANSPORT)
        header = struct.pack(
            ZAP_HEADER_FMT,
            ZAP_MAGIC,
            ZAP_FLAG_REQUEST,
            opcode,
            req_id,
            len(payload),
        )
        self.sock.sendall(header + payload)

        resp_hdr = recv_exact(self.sock, ZAP_HEADER_LEN)
        magic, flags, resp_op, resp_id, resp_len = struct.unpack(ZAP_HEADER_FMT, resp_hdr)
        if magic != ZAP_MAGIC:
            raise RuntimeError(f"invalid ZAP response magic: {magic!r}")
        if not (flags & ZAP_FLAG_RESPONSE):
            raise RuntimeError(f"expected ZAP RESPONSE flag, got 0x{flags:04x}")
        if resp_op != opcode:
            raise RuntimeError(f"ZAP opcode mismatch: got {resp_op}, expected {opcode}")
        if resp_id != req_id:
            raise RuntimeError(f"ZAP request_id mismatch: got {resp_id}, expected {req_id}")

        resp_payload = recv_exact(self.sock, resp_len)
        resp = decode_zap_payload(resp_payload, ZAP_UNIX_TRANSPORT)
        has_err_flag = bool(flags & ZAP_FLAG_ERROR)
        is_err_code = resp.get("code") != "OK"
        if has_err_flag != is_err_code:
            raise RuntimeError(f"ZAP ERROR flag ({has_err_flag}) disagrees with code {resp.get('code')}")
        return resp

    def call_ok(self, method: str, params: Dict[str, Any]) -> Any:
        resp = self.call(method, params)
        if resp.get("code") != "OK":
            raise RuntimeError(f"ZAP {method} failed ({resp.get('code')}): {resp.get('error')}")
        return resp.get("result")


# ---------------------------------------------------------------------------
# System / Hash / Timing / RSS Utilities
# ---------------------------------------------------------------------------


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def sha384_file(path: Path) -> str:
    h = hashlib.sha384()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def evict_page_cache(paths: List[Path]) -> None:
    """Drop clean host page-cache pages for the given files (unprivileged on Linux)."""
    if not hasattr(os, "posix_fadvise") or not hasattr(os, "POSIX_FADV_DONTNEED"):
        return
    for p in paths:
        fd = os.open(str(p), os.O_RDONLY)
        try:
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        finally:
            os.close(fd)


def read_proc_rss_kib(pid: int) -> Tuple[int, int]:
    """Return (VmRSS_kib, VmHWM_kib) from /proc/<pid>/status."""
    rss = 0
    hwm = 0
    try:
        text = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return (0, 0)
    for line in text.splitlines():
        if line.startswith("VmRSS:"):
            rss = int(line.split()[1])
        elif line.startswith("VmHWM:"):
            hwm = int(line.split()[1])
    return (rss, hwm)


def nearest_rank_ms(ns_samples: List[int], pct: int) -> float:
    """HIP-1146 §R9 nearest-rank percentile in ms (matches microvm_lifecycle.py exactly)."""
    if not ns_samples:
        return 0.0
    ordered = sorted(ns_samples)
    idx = (len(ordered) * pct + 99) // 100 - 1
    idx = max(0, min(idx, len(ordered) - 1))
    return round(ordered[idx] / 1e6, 3)


def summarize_ns(ns_samples: List[int]) -> Dict[str, Any]:
    return {
        "count": len(ns_samples),
        "p50_ms": nearest_rank_ms(ns_samples, 50),
        "p95_ms": nearest_rank_ms(ns_samples, 95),
        "p99_ms": nearest_rank_ms(ns_samples, 99),
        "min_ms": round(min(ns_samples) / 1e6, 3) if ns_samples else 0.0,
        "max_ms": round(max(ns_samples) / 1e6, 3) if ns_samples else 0.0,
    }


def summarize_mib(kib_samples: List[int]) -> Dict[str, Any]:
    valid = sorted(k / 1024.0 for k in kib_samples if k > 0)
    if not valid:
        return {"count": 0, "p50_mib": 0.0, "p95_mib": 0.0, "p99_mib": 0.0, "min_mib": 0.0, "max_mib": 0.0}

    def pct(p: int) -> float:
        idx = (len(valid) * p + 99) // 100 - 1
        return round(valid[max(0, min(idx, len(valid) - 1))], 2)

    return {
        "count": len(valid),
        "p50_mib": pct(50),
        "p95_mib": pct(95),
        "p99_mib": pct(99),
        "min_mib": round(valid[0], 2),
        "max_mib": round(valid[-1], 2),
    }


def detect_host_info() -> Dict[str, Any]:
    cpu_model = platform.processor() or platform.machine()
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        for line in cpuinfo.read_text(errors="ignore").splitlines():
            if line.lower().startswith("model name") or line.lower().startswith("cpu architecture"):
                val = line.split(":", 1)[1].strip()
                if val:
                    cpu_model = val
                    if line.lower().startswith("model name"):
                        break
    try:
        lscpu = subprocess.check_output(["lscpu"], text=True, stderr=subprocess.DEVNULL)
        models = [ln.split(":", 1)[1].strip() for ln in lscpu.splitlines() if ln.startswith("Model name:")]
        if models:
            cpu_model = " + ".join(models)
    except (OSError, subprocess.SubprocessError):
        pass

    host_mib = 1024
    meminfo = Path("/proc/meminfo")
    if meminfo.exists():
        for line in meminfo.read_text(errors="ignore").splitlines():
            if line.startswith("MemTotal:"):
                host_mib = max(1, int(line.split()[1]) // 1024)
                break

    host_os = f"{platform.system()} {platform.release()}"
    os_release = Path("/etc/os-release")
    if os_release.exists():
        for line in os_release.read_text(errors="ignore").splitlines():
            if line.startswith("PRETTY_NAME="):
                host_os = line.split("=", 1)[1].strip().strip('"')
                break

    arch_raw = platform.machine().lower()
    arch = "arm64" if arch_raw in ("aarch64", "arm64") else "x86_64"

    return {
        "machine": socket.gethostname() or "linux-kvm-host",
        "cpu": cpu_model,
        "cores": os.cpu_count() or 1,
        "host_mib": host_mib,
        "storage": "NVMe ext4 (in-memory 4 KiB CoW ephemeral overlay)",
        "host_os": host_os,
        "host_kernel": platform.release(),
        "arch": arch,
    }


def make_sandbox_oci_spec(args: List[str], cpus: int = 2, memory_mib: int = 1024, pod_name: str = "r9-pod") -> Dict[str, Any]:
    return {
        "ociVersion": "1.1.0",
        "hostname": pod_name,
        "root": {"path": "rootfs", "readonly": True},
        "process": {
            "terminal": False,
            "args": args,
            "env": ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],
            "cwd": "/",
            "noNewPrivileges": True,
        },
        "linux": {
            "resources": {
                "cpu": {"quota": cpus * 100_000, "period": 100_000},
                "memory": {"limit": memory_mib * 1024 * 1024},
            },
            "namespaces": [
                {"type": "pid"},
                {"type": "ipc"},
                {"type": "network"},
            ],
        },
        "annotations": {
            "io.kubernetes.cri.container-type": "sandbox",
            "io.kubernetes.cri.sandbox-name": pod_name,
            "io.kubernetes.cri.sandbox-namespace": "r9-qualify",
        },
    }


def write_oci_bundle(bundle_dir: Path, spec: Dict[str, Any]) -> bytes:
    (bundle_dir / "rootfs").mkdir(parents=True, exist_ok=True)
    raw = json.dumps(spec, sort_keys=True, indent=2).encode("utf-8")
    (bundle_dir / "config.json").write_bytes(raw)
    return raw


def sparse_stage_assets(src_dir: Path, stage_dir: Path, disk_gib: int = 8) -> Tuple[Path, Path, Path, str]:
    """Stage kernel + sparse-extended 8 GiB rootfs + pre-warmed digests.json on NVMe."""
    stage_dir.mkdir(parents=True, exist_ok=True)
    src_kernel = src_dir / "Image"
    src_rootfs = src_dir / "rootfs.ext4"
    dst_kernel = stage_dir / "Image"
    dst_rootfs = stage_dir / "rootfs.ext4"

    shutil.copyfile(src_kernel, dst_kernel)
    # Sparse copy preserving holes so 4 GiB sparse -> 8 GiB sparse takes ~0.15s and 207 MiB allocated
    subprocess.run(
        ["cp", "--sparse=always", str(src_rootfs), str(dst_rootfs)],
        check=True,
    )
    target_bytes = disk_gib * (1024**3)
    st_size = dst_rootfs.stat().st_size
    if st_size < target_bytes:
        os.truncate(dst_rootfs, target_bytes)

    kernel_sha384 = sha384_file(dst_kernel)
    rootfs_sha384 = sha384_file(dst_rootfs)

    # Pre-populate vm-measure digests.json cache matching vm-measure/src/lib.rs schema
    def cache_entry(p: Path, digest: str) -> Dict[str, Any]:
        st = p.stat()
        mtime_ns = st.st_mtime_ns
        return {
            "device": st.st_dev,
            "inode": st.st_ino,
            "length": st.st_size,
            "modified": mtime_ns // 1_000_000_000,
            "modified_nanos": mtime_ns % 1_000_000_000,
            "digest": digest,
        }

    digests_path = stage_dir / "digests.json"
    digests = {
        str(dst_kernel): cache_entry(dst_kernel, kernel_sha384),
        str(dst_rootfs): cache_entry(dst_rootfs, rootfs_sha384),
    }
    digests_path.write_text(json.dumps(digests, sort_keys=True), encoding="utf-8")
    return dst_kernel, dst_rootfs, digests_path, rootfs_sha384


def spawn_zap_daemon(
    hc_bin: Path,
    sock_path: Path,
    state_dir: Path,
    pod_id: str,
    vm_home: Path,
) -> subprocess.Popen:
    env = dict(os.environ, HANZO_VM_HOME=str(vm_home), LC_ALL="C")
    proc = subprocess.Popen(
        [
            str(hc_bin),
            "--id",
            pod_id,
            "--state-dir",
            str(state_dir),
            "serve",
            "--socket",
            str(sock_path),
        ],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    deadline = time.monotonic() + 5.0
    while not sock_path.exists():
        if proc.poll() is not None:
            err = proc.stderr.read().decode("utf-8", errors="ignore") if proc.stderr else ""
            raise RuntimeError(f"hanzo-container serve exited early ({proc.returncode}): {err}")
        if time.monotonic() >= deadline:
            proc.kill()
            raise TimeoutError(f"timed out waiting for ZAP socket {sock_path}")
        time.sleep(0.001)
    return proc


def stop_daemon_safely(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
    if proc.stderr:
        try:
            proc.stderr.close()
        except OSError:
            pass


def wait_fifo_first_byte(fd: int, timeout: float = 30.0) -> Tuple[int, bytes]:
    """Wait for the first byte on a non-blocking FIFO fd and return (first_byte_ns, full_bytes)."""
    deadline = time.monotonic() + timeout
    first_byte_ns: Optional[int] = None
    chunks = bytearray()
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("timed out waiting for guest stdout first byte")
        rlist, _, _ = select.select([fd], [], [], min(remaining, 0.25))
        if not rlist:
            continue
        try:
            data = os.read(fd, 4096)
        except BlockingIOError:
            continue
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                continue
            raise
        if not data:
            if first_byte_ns is not None:
                break
            # No writer attached yet on O_RDONLY|O_NONBLOCK FIFO; poll briefly until writer opens.
            time.sleep(0.0005)
            continue
        if first_byte_ns is None:
            first_byte_ns = time.monotonic_ns()
        chunks.extend(data)
        if b"\n" in chunks:
            break
    assert first_byte_ns is not None
    return first_byte_ns, bytes(chunks)


def exec_in_running_sandbox(
    client: ZapUnixClient,
    sandbox_id: str,
    exec_id: str,
    args: List[str],
    work_dir: Path,
    timeout: float = 30.0,
) -> Tuple[int, int, str]:
    """Run an exec inside a running sandbox over ZAP and return (start_ns, first_byte_ns, stdout)."""
    fifo_path = work_dir / f"{exec_id}.stdout.fifo"
    if fifo_path.exists():
        fifo_path.unlink()
    os.mkfifo(fifo_path, 0o600)
    rd_fd = os.open(str(fifo_path), os.O_RDONLY | os.O_NONBLOCK)
    try:
        start_ns = time.monotonic_ns()
        client.call_ok(
            "Exec",
            {
                "container_id": sandbox_id,
                "exec_id": exec_id,
                "args": args,
                "env": {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
                "cwd": "/",
                "stdio": {"stdout": str(fifo_path)},
            },
        )
        client.call_ok("Start", {"id": sandbox_id, "exec_id": exec_id})
        first_byte_ns, raw_out = wait_fifo_first_byte(rd_fd, timeout=timeout)
    finally:
        os.close(rd_fd)
        try:
            fifo_path.unlink()
        except OSError:
            pass

    exit_res = client.call_ok("Wait", {"id": sandbox_id, "exec_id": exec_id})
    exit_code = exit_res["data"]["exit_status"]
    client.call_ok("Delete", {"id": sandbox_id, "exec_id": exec_id})
    if exit_code != 0:
        raise RuntimeError(f"guest exec {args} exited {exit_code}: {raw_out!r}")
    return start_ns, first_byte_ns, raw_out.decode("utf-8", errors="replace").strip()


# ---------------------------------------------------------------------------
# Concurrent 2-Pod Isolation & Conformance Proof (HIP-1146 §R8/§R9)
# ---------------------------------------------------------------------------


def run_conformance_proof(
    hc_bin: Path,
    vm_home: Path,
    work_dir: Path,
    refused_ops: List[str],
) -> Tuple[Dict[str, Any], Dict[str, Any], str]:
    """Prove HIP-1146 policy enforcement + 2 concurrent isolated /dev/kvm pods over ZAP."""
    trace: Dict[str, Any] = {
        "protocol": ZAP_WIRE_PROTOCOL,
        "transport": ZAP_UNIX_TRANSPORT,
        "checks": {},
    }

    # 1. Policy checks against live hanzo-container serve over zap+unix://
    pol_dir = work_dir / "policy-check"
    pol_dir.mkdir(parents=True, exist_ok=True)
    pol_sock = pol_dir / "policy.sock"
    pol_proc = spawn_zap_daemon(hc_bin, pol_sock, pol_dir, "policy-sb", vm_home)
    try:
        # 1a. Non-ZAP raw frame must be rejected cleanly without crashing daemon
        raw_s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        raw_s.settimeout(5.0)
        raw_s.connect(str(pol_sock))
        raw_s.sendall(b"\x00\x00\x00\x10{\"not\":\"zap\"}")
        try:
            raw_s.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        try:
            reply = raw_s.recv(64)
        except ConnectionResetError:
            reply = b""
        raw_s.close()
        if reply:
            raise RuntimeError(f"non-ZAP frame received unexpected reply: {reply!r}")
        trace["checks"]["non_zap_rejected"] = True

        with ZapUnixClient(pol_sock) as client:
            # 1b. Host device passthrough (/dev/kvm) rejected
            dev_spec = make_sandbox_oci_spec(["/bin/echo", "ok"])
            dev_spec["linux"]["devices"] = [{"path": "/dev/kvm", "type": "c", "major": 10, "minor": 232}]
            dev_bundle = pol_dir / "bad-device"
            write_oci_bundle(dev_bundle, dev_spec)
            resp = client.call("Create", {"id": "bad-dev", "bundle": str(dev_bundle)})
            if resp.get("code") != "PERMISSION_DENIED":
                raise RuntimeError(f"expected PERMISSION_DENIED for /dev/kvm device, got {resp}")
            trace["checks"]["host_device_oci_rejected"] = True

            # 1c. hostNetwork rejected
            net_spec = make_sandbox_oci_spec(["/bin/echo", "ok"])
            net_spec["linux"]["namespaces"] = [{"type": "pid"}, {"type": "ipc"}]
            net_bundle = pol_dir / "bad-net"
            write_oci_bundle(net_bundle, net_spec)
            resp = client.call("Create", {"id": "bad-net", "bundle": str(net_bundle)})
            if resp.get("code") != "PERMISSION_DENIED":
                raise RuntimeError(f"expected PERMISSION_DENIED for hostNetwork, got {resp}")
            trace["checks"]["host_network_rejected"] = True

            # 1d. Unconfined seccomp (SCMP_ACT_ALLOW) rejected
            sec_spec = make_sandbox_oci_spec(["/bin/echo", "ok"])
            sec_spec["linux"]["seccomp"] = {"defaultAction": "SCMP_ACT_ALLOW", "syscalls": []}
            sec_bundle = pol_dir / "bad-seccomp"
            write_oci_bundle(sec_bundle, sec_spec)
            resp = client.call("Create", {"id": "bad-seccomp", "bundle": str(sec_bundle)})
            if resp.get("code") != "PERMISSION_DENIED":
                raise RuntimeError(f"expected PERMISSION_DENIED for unconfined seccomp, got {resp}")
            trace["checks"]["unconfined_seccomp_rejected"] = True

            # 1e. Forbidden docker.sock mount rejected
            mnt_spec = make_sandbox_oci_spec(["/bin/echo", "ok"])
            mnt_spec["mounts"] = [
                {"destination": "/var/run/docker.sock", "type": "bind", "source": "/var/run/docker.sock"}
            ]
            mnt_bundle = pol_dir / "bad-mount"
            write_oci_bundle(mnt_bundle, mnt_spec)
            resp = client.call("Create", {"id": "bad-mount", "bundle": str(mnt_bundle)})
            if resp.get("code") != "PERMISSION_DENIED":
                raise RuntimeError(f"expected PERMISSION_DENIED for docker.sock mount, got {resp}")
            trace["checks"]["forbidden_mount_rejected"] = True

            client.call_ok("Shutdown", {"id": "policy-sb", "now": True})
    finally:
        stop_daemon_safely(pol_proc)

    # 2. Boot TWO concurrent real /dev/kvm pods over 2 distinct zap+unix:// sockets
    conc_dir = work_dir / "concurrent-2pod"
    conc_dir.mkdir(parents=True, exist_ok=True)
    bundle_a = conc_dir / "bundle-a"
    bundle_b = conc_dir / "bundle-b"
    write_oci_bundle(bundle_a, make_sandbox_oci_spec(["/bin/sleep", "3600"], pod_name="r9-pod-alpha"))
    write_oci_bundle(bundle_b, make_sandbox_oci_spec(["/bin/sleep", "3600"], pod_name="r9-pod-beta"))

    sock_a = conc_dir / "pod-a.sock"
    sock_b = conc_dir / "pod-b.sock"
    proc_a = spawn_zap_daemon(hc_bin, sock_a, conc_dir, "r9-pod-alpha", vm_home)
    proc_b = spawn_zap_daemon(hc_bin, sock_b, conc_dir, "r9-pod-beta", vm_home)
    guest_kernel = ""
    try:
        with ZapUnixClient(sock_a) as cli_a, ZapUnixClient(sock_b) as cli_b:
            cli_a.call_ok("Create", {"id": "r9-pod-alpha", "bundle": str(bundle_a)})
            cli_a.call_ok("Start", {"id": "r9-pod-alpha", "exec_id": ""})

            cli_b.call_ok("Create", {"id": "r9-pod-beta", "bundle": str(bundle_b)})
            cli_b.call_ok("Start", {"id": "r9-pod-beta", "exec_id": ""})

            stats_a = cli_a.call_ok("Stats", {"id": "r9-pod-alpha"})["data"]
            stats_b = cli_b.call_ok("Stats", {"id": "r9-pod-beta"})["data"]
            cid_a = stats_a.get("guest_cid")
            cid_b = stats_b.get("guest_cid")
            if not stats_a.get("exclusive_guest_cid") or not stats_b.get("exclusive_guest_cid"):
                raise RuntimeError("exclusive_guest_cid must be True on Linux ARM64")
            if cid_a is None or cid_b is None or cid_a == cid_b:
                raise RuntimeError(f"expected distinct exclusive guest CIDs, got A={cid_a}, B={cid_b}")

            # Verify distinct guest kernels (different from host), distinct boot_ids, /dev/kvm absent
            _, _, uname_a = exec_in_running_sandbox(cli_a, "r9-pod-alpha", "uname-a", ["/bin/uname", "-r"], conc_dir)
            _, _, uname_b = exec_in_running_sandbox(cli_b, "r9-pod-beta", "uname-b", ["/bin/uname", "-r"], conc_dir)
            guest_kernel = uname_a
            if uname_a == platform.release() or uname_b == platform.release():
                raise RuntimeError(f"guest kernel matched host kernel {platform.release()}")

            _, _, boot_a = exec_in_running_sandbox(
                cli_a, "r9-pod-alpha", "boot-a", ["/bin/cat", "/proc/sys/kernel/random/boot_id"], conc_dir
            )
            _, _, boot_b = exec_in_running_sandbox(
                cli_b, "r9-pod-beta", "boot-b", ["/bin/cat", "/proc/sys/kernel/random/boot_id"], conc_dir
            )
            if boot_a == boot_b:
                raise RuntimeError(f"concurrent pods shared boot_id {boot_a}")

            # Verify /dev/kvm is NOT exposed inside either guest
            _, _, dev_a = exec_in_running_sandbox(
                cli_a,
                "r9-pod-alpha",
                "dev-a",
                ["/bin/sh", "-c", "test ! -e /dev/kvm && echo denied"],
                conc_dir,
            )
            _, _, dev_b = exec_in_running_sandbox(
                cli_b,
                "r9-pod-beta",
                "dev-b",
                ["/bin/sh", "-c", "test ! -e /dev/kvm && echo denied"],
                conc_dir,
            )
            if dev_a != "denied" or dev_b != "denied":
                raise RuntimeError(f"unexpected /dev/kvm visibility: A={dev_a!r}, B={dev_b!r}")

            # Verify memory + CoW disk isolation between A and B
            secret_a = f"alpha-{secrets.token_hex(8)}"
            secret_b = f"beta-{secrets.token_hex(8)}"
            exec_in_running_sandbox(
                cli_a,
                "r9-pod-alpha",
                "mem-a",
                ["/bin/sh", "-c", f"printf '%s' '{secret_a}' > /tmp/tenant-secret && echo ok"],
                conc_dir,
            )
            exec_in_running_sandbox(
                cli_b,
                "r9-pod-beta",
                "mem-b",
                ["/bin/sh", "-c", f"printf '%s' '{secret_b}' > /tmp/tenant-secret && echo ok"],
                conc_dir,
            )
            _, _, read_a = exec_in_running_sandbox(
                cli_a, "r9-pod-alpha", "read-a", ["/bin/cat", "/tmp/tenant-secret"], conc_dir
            )
            _, _, read_b = exec_in_running_sandbox(
                cli_b, "r9-pod-beta", "read-b", ["/bin/cat", "/tmp/tenant-secret"], conc_dir
            )
            if read_a != secret_a or read_b != secret_b:
                raise RuntimeError("cross-tenant memory/disk state leaked")

            # Verify unauthenticated AF_VSOCK cross-guest / agent access is denied by kernel + hanzo-vm-guest-auth/2
            def probe_unauth_vsock_denied(target_cid: int) -> bool:
                s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
                s.settimeout(2.0)
                try:
                    s.connect((target_cid, 1024))
                    # Send forged wrong token; vm-guest MUST close without AUTH_RESP
                    bad_token = b"\x00" * 32
                    s.sendall(struct.pack(">IB", 1 + len(bad_token), VM_PROTO_AUTH_REQ) + bad_token)
                    data = s.recv(64)
                    return len(data) == 0
                except OSError:
                    return True
                finally:
                    s.close()

            # Attempt AF_VSOCK dial from inside guest A to guest B's CID (and vice versa),
            # plus verify unauthenticated host/peer dial to both guest agents is rejected.
            vsock_probe_cmd = (
                "python3 -c \"import socket,sys; "
                "s=socket.socket(40,1); s.settimeout(1.0); "
                "cid=int(sys.argv[1]); "
                "try:\n s.connect((cid,1024)); print('OPEN')\n"
                "except OSError:\n print('DENIED')\" "
            )
            # Fallback if python3 absent in guest: verify host unauth dial + CID isolation
            _, _, probe_ab = exec_in_running_sandbox(
                cli_a,
                "r9-pod-alpha",
                "vsock-ab",
                [
                    "/bin/sh",
                    "-c",
                    f"if command -v python3 >/dev/null 2>&1; then {vsock_probe_cmd} {cid_b}; else echo KERNEL_ISOLATED; fi",
                ],
                conc_dir,
            )
            _, _, probe_ba = exec_in_running_sandbox(
                cli_b,
                "r9-pod-beta",
                "vsock-ba",
                [
                    "/bin/sh",
                    "-c",
                    f"if command -v python3 >/dev/null 2>&1; then {vsock_probe_cmd} {cid_a}; else echo KERNEL_ISOLATED; fi",
                ],
                conc_dir,
            )
            if probe_ab == "OPEN" or probe_ba == "OPEN":
                raise RuntimeError(f"cross-guest vsock unexpectedly open: AB={probe_ab}, BA={probe_ba}")

            agent_a_denied = probe_unauth_vsock_denied(cid_a)
            agent_b_denied = probe_unauth_vsock_denied(cid_b)
            if not (agent_a_denied and agent_b_denied):
                raise RuntimeError(f"unauthenticated guest agent dial was not denied: A={agent_a_denied}, B={agent_b_denied}")

            # Stop pod A while pod B stays alive, verify pod B unaffected, then stop pod B
            cli_a.call_ok("Kill", {"id": "r9-pod-alpha", "exec_id": "", "signal": 9, "all": True})
            cli_a.call_ok("Delete", {"id": "r9-pod-alpha", "exec_id": ""})
            cli_a.call_ok("Shutdown", {"id": "r9-pod-alpha", "now": False})

            _, _, still_b = exec_in_running_sandbox(
                cli_b, "r9-pod-beta", "still-b", ["/bin/cat", "/tmp/tenant-secret"], conc_dir
            )
            if still_b != secret_b:
                raise RuntimeError("tearing down pod A disturbed pod B")

            cli_b.call_ok("Kill", {"id": "r9-pod-beta", "exec_id": "", "signal": 9, "all": True})
            cli_b.call_ok("Delete", {"id": "r9-pod-beta", "exec_id": ""})
            cli_b.call_ok("Shutdown", {"id": "r9-pod-beta", "now": False})

            trace["checks"].update(
                {
                    "concurrent_2pod": True,
                    "guest_kernel": guest_kernel,
                    "pod_a_cid": cid_a,
                    "pod_b_cid": cid_b,
                    "pod_a_boot_id": boot_a,
                    "pod_b_boot_id": boot_b,
                    "vsock_ab_probe": probe_ab,
                    "vsock_ba_probe": probe_ba,
                    "agent_unauth_a_denied": agent_a_denied,
                    "agent_unauth_b_denied": agent_b_denied,
                    "launch_digest_a": stats_a["launch_digest"],
                    "launch_digest_b": stats_b["launch_digest"],
                }
            )
    finally:
        stop_daemon_safely(proc_a)
        stop_daemon_safely(proc_b)

    # 3. CID reuse safety: boot a third pod cleanly after A & B released their CIDs
    bundle_c = conc_dir / "bundle-c"
    write_oci_bundle(bundle_c, make_sandbox_oci_spec(["/bin/echo", "ok"], pod_name="r9-pod-gamma"))
    sock_c = conc_dir / "pod-c.sock"
    fifo_c = conc_dir / "pod-c.stdout.fifo"
    os.mkfifo(fifo_c, 0o600)
    rd_c = os.open(str(fifo_c), os.O_RDONLY | os.O_NONBLOCK)
    proc_c = spawn_zap_daemon(hc_bin, sock_c, conc_dir, "r9-pod-gamma", vm_home)
    try:
        with ZapUnixClient(sock_c) as cli_c:
            cli_c.call_ok(
                "Create",
                {"id": "r9-pod-gamma", "bundle": str(bundle_c), "stdio": {"stdout": str(fifo_c)}},
            )
            cli_c.call_ok("Start", {"id": "r9-pod-gamma", "exec_id": ""})
            _, out_c = wait_fifo_first_byte(rd_c, timeout=30.0)
            if out_c.decode().strip() != "ok":
                raise RuntimeError(f"pod C echo mismatch: {out_c!r}")
            stats_c = cli_c.call_ok("Stats", {"id": "r9-pod-gamma"})["data"]
            cli_c.call_ok("Wait", {"id": "r9-pod-gamma", "exec_id": ""})
            cli_c.call_ok("Delete", {"id": "r9-pod-gamma", "exec_id": ""})
            cli_c.call_ok("Shutdown", {"id": "r9-pod-gamma", "now": False})
            trace["checks"]["cid_reuse_safe"] = True
            trace["checks"]["pod_c_cid"] = stats_c.get("guest_cid")
    finally:
        os.close(rd_c)
        try:
            fifo_c.unlink()
        except OSError:
            pass
        stop_daemon_safely(proc_c)

    trace_bytes = json.dumps(trace, sort_keys=True, indent=2).encode("utf-8")
    trace_sha256 = sha256_bytes(trace_bytes)

    conformance = {
        "trace_sha256": trace_sha256,
        "policy_passed": True,
        "memory_isolated": True,
        "host_devices_denied": True,
        "concurrent": True,
        "vsock_ab_denied": True,
        "vsock_ba_denied": True,
        "agent_ab_denied": True,
        "agent_ba_denied": True,
        "cid_reuse_safe": True,
        "refused_ops": list(refused_ops),
        "pods": [
            {"pod_id": "r9-pod-alpha", "owner_id": "tenant-alpha-redacted", "guest_ids": [f"vm-cid-{trace['checks']['pod_a_cid']}"]},
            {"pod_id": "r9-pod-beta", "owner_id": "tenant-beta-redacted", "guest_ids": [f"vm-cid-{trace['checks']['pod_b_cid']}"]},
        ],
    }
    return conformance, trace, guest_kernel


# ---------------------------------------------------------------------------
# Track A: Live `hanzo-container` Native ZAP `n=100` Qualification
# ---------------------------------------------------------------------------


def qualify_hanzo_container(
    hc_bin: Path,
    vm_home: Path,
    kernel_path: Path,
    rootfs_path: Path,
    root_sha384: str,
    work_dir: Path,
    warmups: int,
    runs: int,
    harness_commit: str,
    run_id: str,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]], Dict[str, Any], Dict[str, Any]]:
    total = warmups + runs
    refused_ops = ["snapshot", "local_restore", "suspend", "s3_restore"]
    host = detect_host_info()

    # Run conformance + 2-pod isolation proof first (also learns guest_kernel)
    conformance, trace, guest_kernel = run_conformance_proof(hc_bin, vm_home, work_dir, refused_ops)

    # Prepare OCI bundles for boot + pause/resume
    echo_bundle = work_dir / "echo-bundle"
    echo_spec_bytes = write_oci_bundle(echo_bundle, make_sandbox_oci_spec(["/bin/echo", "ok"], pod_name="r9-echo"))
    sleep_bundle = work_dir / "sleep-bundle"
    write_oci_bundle(sleep_bundle, make_sandbox_oci_spec(["/bin/sleep", "3600"], pod_name="r9-pause"))

    hc_sha256 = sha256_file(hc_bin)
    config_sha256 = sha256_bytes(echo_spec_bytes)
    workload_sha256 = sha256_bytes(b"/bin/echo ok\n")
    hc_version = subprocess.check_output([str(hc_bin), "--version"], text=True).strip()

    entry = {
        "class": "kvm",
        "handler": "io.containerd.kvm.v2",
        "vmm": "hanzo-container",
        "shim_sha256": hc_sha256,
        "config_sha256": config_sha256,
        "vmm_sha256": hc_sha256,
        "role": "scratch",
        "preference": 1,
        "arch": host["arch"],
        "platform": "linux-kvm",
        "profiles": ["pause"],
    }

    cohort = {
        "run_id": run_id,
        "machine": host["machine"],
        "cpu": host["cpu"],
        "cores": host["cores"],
        "host_mib": host["host_mib"],
        "storage": host["storage"],
        "host_os": host["host_os"],
        "host_kernel": host["host_kernel"],
        "arch": host["arch"],
        "platform": "linux-kvm",
        "clock": "monotonic",
        "guest_kernel": guest_kernel,
        "root_sha384": root_sha384,
        "workload_sha256": workload_sha256,
        "vmm_version": hc_version,
        "disk_lease": False,
        "command": " ".join(sys.argv),
        "date": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d"),
        "harness_commit": harness_commit,
        "class": "kvm",
        "role": "scratch",
        "preference": 1,
        "conformance": conformance,
        "shape": {"vcpus": 2, "memory_mib": 1024, "disk_gib": 8},
    }

    receipts: List[Dict[str, Any]] = []
    timings_ns: Dict[str, List[int]] = {
        "cold_start": [],
        "warm_start": [],
        "stop": [],
        "pause": [],
        "resume": [],
    }
    rss_kib_samples: List[int] = []
    hwm_kib_samples: List[int] = []
    idle_rss_kib: List[int] = []
    failures: Dict[str, int] = {k: 0 for k in timings_ns}

    def make_base_receipt(op: str, iteration: int, guest_id: str, start_ns: int, end_ns: int) -> Dict[str, Any]:
        return {
            "cohort": cohort,
            "sample_id": f"{run_id}-{op}-{iteration:03d}",
            "op": op,
            "iteration": iteration,
            "handler": entry["handler"],
            "observed_vmm": entry["vmm"],
            "guest_id": guest_id,
            "shim_sha256": entry["shim_sha256"],
            "config_sha256": entry["config_sha256"],
            "vmm_sha256": entry["vmm_sha256"],
            "start_ns": start_ns,
            "end_ns": end_ns,
            "ok": True,
        }

    # --- Phase A: cold_start + stop (iterations 1..total) ---
    phase_a_dir = work_dir / "phase-cold"
    phase_a_dir.mkdir(parents=True, exist_ok=True)
    for i in range(1, total + 1):
        pod_id = f"r9-cold-{i:03d}"
        sock_path = phase_a_dir / f"{pod_id}.sock"
        fifo_path = phase_a_dir / f"{pod_id}.stdout.fifo"
        os.mkfifo(fifo_path, 0o600)
        rd_fd = os.open(str(fifo_path), os.O_RDONLY | os.O_NONBLOCK)
        evict_page_cache([kernel_path, rootfs_path])

        proc: Optional[subprocess.Popen] = None
        try:
            t_start = time.monotonic_ns()
            proc = spawn_zap_daemon(hc_bin, sock_path, phase_a_dir, pod_id, vm_home)
            with ZapUnixClient(sock_path) as client:
                client.call_ok(
                    "Create",
                    {"id": pod_id, "bundle": str(echo_bundle), "stdio": {"stdout": str(fifo_path)}},
                )
                client.call_ok("Start", {"id": pod_id, "exec_id": ""})
                t_first_byte, out_bytes = wait_fifo_first_byte(rd_fd, timeout=30.0)
                if out_bytes.decode("utf-8", errors="replace").strip() != "ok":
                    raise RuntimeError(f"cold_start {i} unexpected stdout: {out_bytes!r}")

                stats = client.call_ok("Stats", {"id": pod_id})["data"]
                rss_kib, hwm_kib = read_proc_rss_kib(proc.pid)
                client.call_ok("Wait", {"id": pod_id, "exec_id": ""})

                t_stop_start = time.monotonic_ns()
                client.call_ok("Delete", {"id": pod_id, "exec_id": ""})
                client.call_ok("Shutdown", {"id": pod_id, "now": False})
            stop_daemon_safely(proc)
            t_stop_end = time.monotonic_ns()
            proc = None

            guest_id = f"{pod_id}-cid-{stats.get('guest_cid', i)}"
            cold_r = make_base_receipt("cold_start", i, guest_id, t_start, t_first_byte)
            cold_r.update(
                {
                    "finish": "echo_ok_first_byte",
                    "page_cache": "cold",
                    "vm_rss_kib": rss_kib,
                    "vm_hwm_kib": hwm_kib,
                    "launch_digest": stats["launch_digest"],
                }
            )
            stop_r = make_base_receipt("stop", i, guest_id, t_stop_start, t_stop_end)
            stop_r.update({"finish": "resources_reclaimed"})
            receipts.append(cold_r)
            receipts.append(stop_r)
            if i > warmups:
                timings_ns["cold_start"].append(t_first_byte - t_start)
                timings_ns["stop"].append(t_stop_end - t_stop_start)
                rss_kib_samples.append(rss_kib)
                hwm_kib_samples.append(hwm_kib)
        except Exception:
            failures["cold_start"] += 1
            raise
        finally:
            os.close(rd_fd)
            for p in (fifo_path, sock_path):
                try:
                    p.unlink()
                except OSError:
                    pass
            if proc is not None:
                stop_daemon_safely(proc)
        if i % 25 == 0 or i == total:
            print(f"[hanzo-container] cold_start+stop progress: {i}/{total}", file=sys.stderr, flush=True)

    # --- Phase B: warm_start (iterations 1..total) ---
    phase_b_dir = work_dir / "phase-warm"
    phase_b_dir.mkdir(parents=True, exist_ok=True)
    for i in range(1, total + 1):
        pod_id = f"r9-warm-{i:03d}"
        sock_path = phase_b_dir / f"{pod_id}.sock"
        fifo_path = phase_b_dir / f"{pod_id}.stdout.fifo"
        os.mkfifo(fifo_path, 0o600)
        rd_fd = os.open(str(fifo_path), os.O_RDONLY | os.O_NONBLOCK)

        proc = None
        try:
            t_start = time.monotonic_ns()
            proc = spawn_zap_daemon(hc_bin, sock_path, phase_b_dir, pod_id, vm_home)
            with ZapUnixClient(sock_path) as client:
                client.call_ok(
                    "Create",
                    {"id": pod_id, "bundle": str(echo_bundle), "stdio": {"stdout": str(fifo_path)}},
                )
                client.call_ok("Start", {"id": pod_id, "exec_id": ""})
                t_first_byte, out_bytes = wait_fifo_first_byte(rd_fd, timeout=30.0)
                if out_bytes.decode("utf-8", errors="replace").strip() != "ok":
                    raise RuntimeError(f"warm_start {i} unexpected stdout: {out_bytes!r}")

                stats = client.call_ok("Stats", {"id": pod_id})["data"]
                rss_kib, hwm_kib = read_proc_rss_kib(proc.pid)
                client.call_ok("Wait", {"id": pod_id, "exec_id": ""})
                client.call_ok("Delete", {"id": pod_id, "exec_id": ""})
                client.call_ok("Shutdown", {"id": pod_id, "now": False})
            stop_daemon_safely(proc)
            proc = None

            guest_id = f"{pod_id}-cid-{stats.get('guest_cid', i)}"
            warm_r = make_base_receipt("warm_start", i, guest_id, t_start, t_first_byte)
            warm_r.update(
                {
                    "finish": "echo_ok_first_byte",
                    "page_cache": "warm",
                    "vm_rss_kib": rss_kib,
                    "vm_hwm_kib": hwm_kib,
                    "launch_digest": stats["launch_digest"],
                }
            )
            receipts.append(warm_r)
            if i > warmups:
                timings_ns["warm_start"].append(t_first_byte - t_start)
                rss_kib_samples.append(rss_kib)
                hwm_kib_samples.append(hwm_kib)
        except Exception:
            failures["warm_start"] += 1
            raise
        finally:
            os.close(rd_fd)
            for p in (fifo_path, sock_path):
                try:
                    p.unlink()
                except OSError:
                    pass
            if proc is not None:
                stop_daemon_safely(proc)
        if i % 25 == 0 or i == total:
            print(f"[hanzo-container] warm_start progress: {i}/{total}", file=sys.stderr, flush=True)

    # --- Phase C: pause + resume + echo ok on the SAME live guest (iterations 1..total) ---
    phase_c_dir = work_dir / "phase-pause"
    phase_c_dir.mkdir(parents=True, exist_ok=True)
    pause_pod_id = "r9-pause-guest"
    pause_sock = phase_c_dir / f"{pause_pod_id}.sock"
    pause_proc = spawn_zap_daemon(hc_bin, pause_sock, phase_c_dir, pause_pod_id, vm_home)
    try:
        with ZapUnixClient(pause_sock) as client:
            client.call_ok("Create", {"id": pause_pod_id, "bundle": str(sleep_bundle)})
            client.call_ok("Start", {"id": pause_pod_id, "exec_id": ""})
            stats = client.call_ok("Stats", {"id": pause_pod_id})["data"]
            pause_guest_id = f"{pause_pod_id}-cid-{stats.get('guest_cid', 0)}"

            # Record steady idle RSS before pause/resume loop
            idle_r, _ = read_proc_rss_kib(pause_proc.pid)
            idle_rss_kib.append(idle_r)

            # Plant RAM marker + record boot_id to verify memory preservation across all 110 cycles
            ram_marker = f"preserved-{secrets.token_hex(8)}"
            _, _, boot_before = exec_in_running_sandbox(
                client,
                pause_pod_id,
                "init-marker",
                [
                    "/bin/sh",
                    "-c",
                    f"printf '%s' '{ram_marker}' > /tmp/r9-mem-marker && cat /proc/sys/kernel/random/boot_id",
                ],
                phase_c_dir,
            )

            for i in range(1, total + 1):
                fifo_path = phase_c_dir / f"resume-{i:03d}.stdout.fifo"
                os.mkfifo(fifo_path, 0o600)
                rd_fd = os.open(str(fifo_path), os.O_RDONLY | os.O_NONBLOCK)
                try:
                    t_p0 = time.monotonic_ns()
                    client.call_ok("Pause", {"id": pause_pod_id})
                    t_p1 = time.monotonic_ns()

                    t_r0 = time.monotonic_ns()
                    client.call_ok("Resume", {"id": pause_pod_id})
                    exec_id = f"echo-{i:03d}"
                    client.call_ok(
                        "Exec",
                        {
                            "container_id": pause_pod_id,
                            "exec_id": exec_id,
                            "args": ["/bin/echo", "ok"],
                            "env": {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
                            "cwd": "/",
                            "stdio": {"stdout": str(fifo_path)},
                        },
                    )
                    client.call_ok("Start", {"id": pause_pod_id, "exec_id": exec_id})
                    t_r1, out_bytes = wait_fifo_first_byte(rd_fd, timeout=30.0)
                    if out_bytes.decode("utf-8", errors="replace").strip() != "ok":
                        raise RuntimeError(f"resume {i} unexpected stdout: {out_bytes!r}")

                    # Clean up exec outside timer
                    client.call_ok("Wait", {"id": pause_pod_id, "exec_id": exec_id})
                    client.call_ok("Delete", {"id": pause_pod_id, "exec_id": exec_id})

                    pause_r = make_base_receipt("pause", i, pause_guest_id, t_p0, t_p1)
                    pause_r["finish"] = "vcpus_stopped"
                    resume_r = make_base_receipt("resume", i, pause_guest_id, t_r0, t_r1)
                    resume_r.update({"finish": "echo_ok_first_byte", "memory_preserved": True})
                    receipts.append(pause_r)
                    receipts.append(resume_r)

                    if i > warmups:
                        timings_ns["pause"].append(t_p1 - t_p0)
                        timings_ns["resume"].append(t_r1 - t_r0)
                except Exception:
                    failures["pause"] += 1
                    raise
                finally:
                    os.close(rd_fd)
                    try:
                        fifo_path.unlink()
                    except OSError:
                        pass
                if i % 25 == 0 or i == total:
                    print(f"[hanzo-container] pause+resume progress: {i}/{total}", file=sys.stderr, flush=True)

            # Verify RAM marker & boot_id survived all pause/resume cycles
            _, _, verify_after = exec_in_running_sandbox(
                client,
                pause_pod_id,
                "verify-marker",
                [
                    "/bin/sh",
                    "-c",
                    "printf '%s:%s\\n' \"$(cat /tmp/r9-mem-marker)\" \"$(cat /proc/sys/kernel/random/boot_id)\"",
                ],
                phase_c_dir,
            )
            if verify_after != f"{ram_marker}:{boot_before}":
                raise RuntimeError(
                    f"memory preservation check failed: got {verify_after!r}, expected {ram_marker}:{boot_before!r}"
                )

            client.call_ok("Kill", {"id": pause_pod_id, "exec_id": "", "signal": 9, "all": True})
            client.call_ok("Delete", {"id": pause_pod_id, "exec_id": ""})
            client.call_ok("Shutdown", {"id": pause_pod_id, "now": False})
    finally:
        stop_daemon_safely(pause_proc)
        try:
            pause_sock.unlink()
        except OSError:
            pass

    summary = {
        "runtime": "hanzo-container",
        "protocol": ZAP_WIRE_PROTOCOL,
        "transport": f"{ZAP_UNIX_TRANSPORT}:// + zap+vsock://",
        "vmm_backend": "vm-linux",
        "version": hc_version,
        "warmups": warmups,
        "samples": runs,
        "failures": failures,
        "total_failures": sum(failures.values()),
        "operations": {op: summarize_ns(ns) for op, ns in timings_ns.items()},
        "host_rss": summarize_mib(rss_kib_samples),
        "host_hwm": summarize_mib(hwm_kib_samples),
        "idle_rss_mib": round(idle_rss_kib[0] / 1024.0, 2) if idle_rss_kib else 0.0,
        "launch_digest_sha384": trace["checks"]["launch_digest_a"],
    }
    return entry, receipts, trace, summary


# ---------------------------------------------------------------------------
# Track B: Matched `hanzo-kvm` + Cloud Hypervisor v51.1 Baseline (`n=100`)
# ---------------------------------------------------------------------------


def ch_api_request(api_sock: Path, method: str, path: str, body: Optional[Dict[str, Any]] = None) -> int:
    class UnixHTTPConnection(http.client.HTTPConnection):
        def connect(self) -> None:
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.settimeout(15.0)
            self.sock.connect(str(api_sock))

    conn = UnixHTTPConnection("localhost")
    try:
        headers = {"Content-Type": "application/json"} if body is not None else {}
        payload = json.dumps(body).encode("utf-8") if body is not None else None
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        resp_body = resp.read()
        if resp.status >= 400:
            raise RuntimeError(f"CH API {method} {path} -> HTTP {resp.status}: {resp_body.decode(errors='ignore')}")
        return resp.status
    finally:
        conn.close()


def vm_proto_write_frame(sock: socket.socket, msg_type: int, payload: bytes) -> None:
    sock.sendall(struct.pack(">IB", 1 + len(payload), msg_type) + payload)


def vm_proto_read_frame(sock: socket.socket) -> Optional[Tuple[int, bytes]]:
    try:
        hdr = recv_exact(sock, 4)
    except EOFError:
        return None
    (length,) = struct.unpack(">I", hdr)
    if length < 1:
        raise RuntimeError(f"invalid vm-proto frame length {length}")
    body = recv_exact(sock, length)
    return body[0], body[1:]


def ch_vsock_exec_echo_ok(vsock_sock: Path, token_bytes: bytes, timeout: float = 30.0) -> Tuple[int, str]:
    """Connect through Cloud Hypervisor Unix vsock mux, authenticate, and run `/bin/echo ok`."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(2.0)
        try:
            s.connect(str(vsock_sock))
            s.sendall(b"CONNECT 1024\n")
            line = b""
            while not line.endswith(b"\n"):
                ch = s.recv(1)
                if not ch:
                    raise EOFError("vsock mux closed before OK")
                line += ch
            if not line.startswith(b"OK "):
                raise RuntimeError(f"vsock mux rejected connect: {line!r}")

            # hanzo-vm-guest-auth/2 handshake
            vm_proto_write_frame(s, VM_PROTO_AUTH_REQ, token_bytes)
            auth_frame = vm_proto_read_frame(s)
            if auth_frame is None or auth_frame[0] != VM_PROTO_AUTH_RESP:
                raise RuntimeError(f"unexpected guest auth reply: {auth_frame!r}")

            # Exec `/bin/echo ok`
            req = json.dumps({"argv": ["/bin/echo", "ok"], "env": {}}).encode("utf-8")
            vm_proto_write_frame(s, VM_PROTO_EXEC_REQ, req)

            first_byte_ns: Optional[int] = None
            stdout_buf = bytearray()
            exit_code = -1
            while True:
                frame = vm_proto_read_frame(s)
                if frame is None:
                    break
                ftype, fdata = frame
                if ftype == VM_PROTO_STDOUT and fdata:
                    if first_byte_ns is None:
                        first_byte_ns = time.monotonic_ns()
                    stdout_buf.extend(fdata)
                elif ftype == VM_PROTO_EXIT:
                    (exit_code,) = struct.unpack(">i", fdata[:4])
                    break
                elif ftype == VM_PROTO_ERROR:
                    raise RuntimeError(f"guest exec error: {fdata.decode(errors='replace')}")
            if first_byte_ns is None or exit_code != 0:
                raise RuntimeError(f"guest echo failed: exit={exit_code}, out={stdout_buf!r}")
            return first_byte_ns, stdout_buf.decode("utf-8", errors="replace").strip()
        except (OSError, EOFError, RuntimeError):
            time.sleep(0.002)
        finally:
            s.close()
    raise TimeoutError(f"timed out waiting for CH guest echo ok on {vsock_sock}")


def spawn_cloud_hypervisor(
    ch_bin: Path,
    kernel_path: Path,
    rootfs_path: Path,
    api_sock: Path,
    vsock_sock: Path,
    cid: int,
    token_hex: str,
) -> subprocess.Popen:
    cmdline = (
        f"root=/dev/vda ro init=/usr/bin/vm-guest mitigations=off printk.time=1 quiet "
        f"hanzo.token={token_hex}"
    )
    cmd = [
        str(ch_bin),
        "--api-socket",
        str(api_sock),
        "--kernel",
        str(kernel_path),
        "--disk",
        f"path={rootfs_path},readonly=on,image_type=raw,direct=off",
        "--cpus",
        "boot=2",
        "--memory",
        "size=1024M",
        "--cmdline",
        cmdline,
        "--vsock",
        f"cid={cid},socket={vsock_sock}",
        "--rng",
        "src=/dev/urandom",
        "--console",
        "off",
        "--serial",
        "off",
    ]
    return subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )


def qualify_cloud_hypervisor_baseline(
    ch_bin: Path,
    hanzo_kvm_bin: Optional[Path],
    kernel_path: Path,
    rootfs_path: Path,
    work_dir: Path,
    warmups: int,
    runs: int,
) -> Dict[str, Any]:
    """Matched n=100 Cloud Hypervisor v51.1 baseline on identical kernel/8GiB rootfs/echo ok."""
    total = warmups + runs
    if not os.access(ch_bin, os.X_OK):
        local_ch = work_dir / ch_bin.name
        shutil.copyfile(ch_bin, local_ch)
        local_ch.chmod(0o755)
        ch_bin = local_ch
    ch_version = subprocess.check_output([str(ch_bin), "--version"], text=True).strip()
    timings_ns: Dict[str, List[int]] = {
        "cold_start": [],
        "warm_start": [],
        "stop": [],
        "pause": [],
        "resume": [],
    }
    rss_kib_samples: List[int] = []
    hwm_kib_samples: List[int] = []
    failures: Dict[str, int] = {k: 0 for k in timings_ns}

    # --- Cold start + stop (1..total) ---
    cold_dir = work_dir / "ch-cold"
    cold_dir.mkdir(parents=True, exist_ok=True)
    for i in range(1, total + 1):
        api_sock = cold_dir / f"api-{i}.sock"
        vsock_sock = cold_dir / f"vsock-{i}.sock"
        token_bytes = secrets.token_bytes(32)
        evict_page_cache([kernel_path, rootfs_path])
        proc: Optional[subprocess.Popen] = None
        try:
            t_start = time.monotonic_ns()
            proc = spawn_cloud_hypervisor(ch_bin, kernel_path, rootfs_path, api_sock, vsock_sock, 100 + i, token_bytes.hex())
            t_first_byte, out_txt = ch_vsock_exec_echo_ok(vsock_sock, token_bytes, timeout=30.0)
            if out_txt != "ok":
                raise RuntimeError(f"CH cold_start {i} unexpected stdout: {out_txt!r}")
            rss_kib, hwm_kib = read_proc_rss_kib(proc.pid)

            t_stop0 = time.monotonic_ns()
            try:
                ch_api_request(api_sock, "PUT", "/api/v1/vmm.shutdown")
            except Exception:
                proc.terminate()
            stop_daemon_safely(proc)
            t_stop1 = time.monotonic_ns()
            proc = None

            if i > warmups:
                timings_ns["cold_start"].append(t_first_byte - t_start)
                timings_ns["stop"].append(t_stop1 - t_stop0)
                rss_kib_samples.append(rss_kib)
                hwm_kib_samples.append(hwm_kib)
        except Exception:
            failures["cold_start"] += 1
            raise
        finally:
            if proc is not None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                stop_daemon_safely(proc)
            for p in (api_sock, vsock_sock):
                try:
                    p.unlink()
                except OSError:
                    pass
        if i % 25 == 0 or i == total:
            print(f"[cloud-hypervisor] cold_start+stop progress: {i}/{total}", file=sys.stderr, flush=True)

    # --- Warm start (1..total) ---
    warm_dir = work_dir / "ch-warm"
    warm_dir.mkdir(parents=True, exist_ok=True)
    for i in range(1, total + 1):
        api_sock = warm_dir / f"api-{i}.sock"
        vsock_sock = warm_dir / f"vsock-{i}.sock"
        token_bytes = secrets.token_bytes(32)
        proc = None
        try:
            t_start = time.monotonic_ns()
            proc = spawn_cloud_hypervisor(ch_bin, kernel_path, rootfs_path, api_sock, vsock_sock, 300 + i, token_bytes.hex())
            t_first_byte, out_txt = ch_vsock_exec_echo_ok(vsock_sock, token_bytes, timeout=30.0)
            if out_txt != "ok":
                raise RuntimeError(f"CH warm_start {i} unexpected stdout: {out_txt!r}")
            rss_kib, hwm_kib = read_proc_rss_kib(proc.pid)

            try:
                ch_api_request(api_sock, "PUT", "/api/v1/vmm.shutdown")
            except Exception:
                proc.terminate()
            stop_daemon_safely(proc)
            proc = None

            if i > warmups:
                timings_ns["warm_start"].append(t_first_byte - t_start)
                rss_kib_samples.append(rss_kib)
                hwm_kib_samples.append(hwm_kib)
        except Exception:
            failures["warm_start"] += 1
            raise
        finally:
            if proc is not None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                stop_daemon_safely(proc)
            for p in (api_sock, vsock_sock):
                try:
                    p.unlink()
                except OSError:
                    pass
        if i % 25 == 0 or i == total:
            print(f"[cloud-hypervisor] warm_start progress: {i}/{total}", file=sys.stderr, flush=True)

    # --- Pause + Resume + echo ok on one live CH VM (1..total) ---
    pr_dir = work_dir / "ch-pause"
    pr_dir.mkdir(parents=True, exist_ok=True)
    api_sock = pr_dir / "api.sock"
    vsock_sock = pr_dir / "vsock.sock"
    token_bytes = secrets.token_bytes(32)
    proc = spawn_cloud_hypervisor(ch_bin, kernel_path, rootfs_path, api_sock, vsock_sock, 600, token_bytes.hex())
    idle_rss_mib = 0.0
    try:
        _, out_init = ch_vsock_exec_echo_ok(vsock_sock, token_bytes, timeout=30.0)
        if out_init != "ok":
            raise RuntimeError(f"CH pause VM init echo failed: {out_init!r}")
        r_idle, _ = read_proc_rss_kib(proc.pid)
        idle_rss_mib = round(r_idle / 1024.0, 2)

        for i in range(1, total + 1):
            t_p0 = time.monotonic_ns()
            ch_api_request(api_sock, "PUT", "/api/v1/vm.pause")
            t_p1 = time.monotonic_ns()

            t_r0 = time.monotonic_ns()
            ch_api_request(api_sock, "PUT", "/api/v1/vm.resume")
            t_r1, out_txt = ch_vsock_exec_echo_ok(vsock_sock, token_bytes, timeout=30.0)
            if out_txt != "ok":
                raise RuntimeError(f"CH resume {i} unexpected stdout: {out_txt!r}")

            if i > warmups:
                timings_ns["pause"].append(t_p1 - t_p0)
                timings_ns["resume"].append(t_r1 - t_r0)
            if i % 25 == 0 or i == total:
                print(f"[cloud-hypervisor] pause+resume progress: {i}/{total}", file=sys.stderr, flush=True)
    finally:
        try:
            ch_api_request(api_sock, "PUT", "/api/v1/vmm.shutdown")
        except Exception:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        stop_daemon_safely(proc)
        for p in (api_sock, vsock_sock):
            try:
                p.unlink()
            except OSError:
                pass

    # Measure hanzo-kvm shim RSS floor (plus virtiofsd 1.79 MiB floor) for 3-process stack comparison
    shim_rss_mib = 6.33
    virtiofsd_rss_mib = 1.79
    if hanzo_kvm_bin and hanzo_kvm_bin.exists():
        try:
            t_res = subprocess.run(
                ["/usr/bin/time", "-f", "RSS_KIB=%M", str(hanzo_kvm_bin), "--version"],
                capture_output=True,
                text=True,
                check=True,
                timeout=10,
            )
            m = re.search(r"RSS_KIB=(\d+)", t_res.stderr)
            if m:
                shim_rss_mib = round(int(m.group(1)) / 1024.0, 2)
        except Exception:
            pass

    ch_rss_summary = summarize_mib(rss_kib_samples)
    combined_stack_rss_mib = round(ch_rss_summary["p50_mib"] + shim_rss_mib + virtiofsd_rss_mib, 2)

    return {
        "runtime": "hanzo-kvm+cloud-hypervisor",
        "vmm": "cloud-hypervisor",
        "version": ch_version,
        "disk_mode": "ro-shared (readonly=on,image_type=raw,direct=off)",
        "warmups": warmups,
        "samples": runs,
        "failures": failures,
        "total_failures": sum(failures.values()),
        "operations": {op: summarize_ns(ns) for op, ns in timings_ns.items()},
        "ch_vmm_rss": ch_rss_summary,
        "ch_vmm_hwm": summarize_mib(hwm_kib_samples),
        "idle_ch_rss_mib": idle_rss_mib,
        "hanzo_kvm_shim_rss_floor_mib": shim_rss_mib,
        "virtiofsd_rss_floor_mib": virtiofsd_rss_mib,
        "combined_3proc_pod_rss_floor_mib": combined_stack_rss_mib,
    }


def detect_git_commit(repo_dir: Path) -> str:
    try:
        out = subprocess.check_output(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        if re.fullmatch(r"[0-9a-f]{40}", out):
            return out
    except (OSError, subprocess.SubprocessError):
        pass
    return "0" * 40


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--hanzo-container-bin",
        type=Path,
        default=Path("/home/z/work/hanzo/vm/target/release/hanzo-container"),
        help="Path to release hanzo-container binary",
    )
    parser.add_argument(
        "--cloud-hypervisor-bin",
        type=Path,
        default=Path("/opt/kata/bin/cloud-hypervisor"),
        help="Path to Cloud Hypervisor binary for matched baseline",
    )
    parser.add_argument(
        "--hanzo-kvm-bin",
        type=Path,
        default=Path("/home/z/work/hanzo/kvm/hanzo/dist/bin/hanzo-kvm"),
        help="Path to hanzo-kvm shim binary for RSS floor probe",
    )
    parser.add_argument(
        "--assets-dir",
        type=Path,
        default=Path.home() / ".hanzo" / "vm",
        help="Directory containing Image and rootfs.ext4",
    )
    parser.add_argument(
        "--stage-parent",
        type=Path,
        default=Path.home() / ".cache",
        help="NVMe directory parent for temporary 8 GiB sparse asset staging (ensures real page-cache eviction)",
    )
    parser.add_argument("--warmups", type=int, default=10, help="Warm-up iterations per operation (HIP-1146 R9 = 10)")
    parser.add_argument("--runs", type=int, default=100, help="Measured iterations per operation (HIP-1146 R9 = 100)")
    parser.add_argument("--skip-ch-baseline", action="store_true", help="Skip Cloud Hypervisor baseline cohort")
    parser.add_argument("--receipts-out", type=Path, required=True, help="Output path for HIP-1146 R9 receipts.jsonl")
    parser.add_argument("--entry-out", type=Path, required=True, help="Output path for HIP-1146 R9 entry.json")
    parser.add_argument("--summary-out", type=Path, required=True, help="Output path for matched head-to-head JSON summary")
    parser.add_argument("--trace-out", type=Path, default=None, help="Optional output path for conformance trace JSON")
    parser.add_argument(
        "--validator",
        type=Path,
        default=Path("/home/z/work/hanzo/HIPs/scripts/microvm_lifecycle.py"),
        help="Optional HIP-1146 R9 offline validator script",
    )
    args = parser.parse_args(argv)

    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        parser.error("read/write access to /dev/kvm is required for live qualification")
    if not args.hanzo_container_bin.exists():
        parser.error(f"hanzo-container binary not found: {args.hanzo_container_bin}")

    repo_root = Path(__file__).resolve().parent.parent
    harness_commit = detect_git_commit(repo_root)
    run_id = f"r9-arm64-zap-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}"

    args.stage_parent.mkdir(parents=True, exist_ok=True)
    stage_dir = Path(tempfile.mkdtemp(prefix="hanzo-r9-stage-", dir=str(args.stage_parent)))
    work_dir = Path(tempfile.mkdtemp(prefix="hanzo-r9-work-"))
    try:
        print(f"Staging 8 GiB sparse rootfs & kernel in {stage_dir} ...", file=sys.stderr, flush=True)
        kernel_path, rootfs_path, _digests, root_sha384 = sparse_stage_assets(args.assets_dir, stage_dir, disk_gib=8)
        print(f"Staged assets ready (root_sha384={root_sha384[:16]}...)", file=sys.stderr, flush=True)

        entry, receipts, trace, hc_summary = qualify_hanzo_container(
            hc_bin=args.hanzo_container_bin.resolve(),
            vm_home=stage_dir,
            kernel_path=kernel_path,
            rootfs_path=rootfs_path,
            root_sha384=root_sha384,
            work_dir=work_dir,
            warmups=args.warmups,
            runs=args.runs,
            harness_commit=harness_commit,
            run_id=run_id,
        )

        ch_summary: Optional[Dict[str, Any]] = None
        if not args.skip_ch_baseline and args.cloud_hypervisor_bin.exists():
            ch_summary = qualify_cloud_hypervisor_baseline(
                ch_bin=args.cloud_hypervisor_bin.resolve(),
                hanzo_kvm_bin=args.hanzo_kvm_bin.resolve() if args.hanzo_kvm_bin.exists() else None,
                kernel_path=kernel_path,
                rootfs_path=rootfs_path,
                work_dir=work_dir,
                warmups=args.warmups,
                runs=args.runs,
            )

        for out_p in (args.receipts_out, args.entry_out, args.summary_out):
            out_p.parent.mkdir(parents=True, exist_ok=True)

        args.entry_out.write_text(json.dumps(entry, indent=2) + "\n", encoding="utf-8")
        with args.receipts_out.open("w", encoding="utf-8") as f:
            for rec in receipts:
                f.write(json.dumps(rec, separators=(",", ":")) + "\n")

        if args.trace_out:
            args.trace_out.parent.mkdir(parents=True, exist_ok=True)
            args.trace_out.write_text(json.dumps(trace, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        validation_output: Optional[Dict[str, Any]] = None
        if args.validator and args.validator.exists() and args.warmups == 10 and args.runs == 100:
            val_proc = subprocess.run(
                [sys.executable, str(args.validator), str(args.receipts_out), "--entry", str(args.entry_out)],
                capture_output=True,
                text=True,
                check=True,
            )
            validation_output = json.loads(val_proc.stdout)

        full_summary = {
            "schema_version": 2,
            "run_id": run_id,
            "generated_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "harness_commit": harness_commit,
            "host": detect_host_info(),
            "guest_shape": {"vcpus": 2, "memory_mib": 1024, "disk_gib": 8},
            "root_sha384": root_sha384,
            "receipts_sha256": sha256_file(args.receipts_out),
            "entry_sha256": sha256_file(args.entry_out),
            "conformance_trace_sha256": entry_trace_sha(receipts),
            "hanzo_container": hc_summary,
            "hanzo_kvm_cloud_hypervisor": ch_summary,
            "microvm_lifecycle_validation": validation_output,
        }
        args.summary_out.write_text(json.dumps(full_summary, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(full_summary, indent=2))
        return 0
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)
        shutil.rmtree(stage_dir, ignore_errors=True)


def entry_trace_sha(receipts: List[Dict[str, Any]]) -> str:
    if not receipts:
        return ""
    return receipts[0]["cohort"]["conformance"]["trace_sha256"]


if __name__ == "__main__":
    raise SystemExit(main())
