#!/usr/bin/env python3
"""Repeatable microVM latency and RSS benchmark harness for hanzo-vm.

Measures and clearly separates:
  - cold: fresh cold-boot from the base rootfs image
  - disk_checkpoint_reboot: fresh cold-boot from a saved --from disk checkpoint
  - in_place_pause_resume: live VM pause -> resume -> exec over --stdio JSON-RPC
  - memory_snapshot_restore: cold memory+device snapshot restore via --restore
    (Linux x86_64 Cloud Hypervisor; explicitly marked unavailable elsewhere)
"""

import argparse
import csv
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid


READY_TRACE = re.compile(r"^hanzo-vm-trace:\s+(\d+\.\d+)ms guest vsock ready$", re.M)
CMD_DONE_TRACE = re.compile(r"^hanzo-vm-trace:\s+(\d+\.\d+)ms command done$", re.M)
STOPPED_TRACE = re.compile(r"^hanzo-vm-trace:\s+(\d+\.\d+)ms vm stopped$", re.M)


def positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def non_negative_int(value: str) -> int:
    number = int(value)
    if number < 0:
        raise argparse.ArgumentTypeError("must be at least 0")
    return number


def percentile(values: list[float], pct: float) -> float:
    """Compute nearest-rank / linear-interpolated percentile on sorted values."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return float(ordered[low])
    weight = rank - low
    return float(ordered[low] * (1.0 - weight) + ordered[high] * weight)


def summarize(samples: list[dict]) -> dict:
    ready = [s["guest_ready_ms"] for s in samples]
    cmd_done = [s["command_done_ms"] for s in samples if s["command_done_ms"] is not None]
    reclaim = [s["stop_reclaim_ms"] for s in samples if s["stop_reclaim_ms"] is not None]
    wall = [s["wall_ms"] for s in samples]
    rss = [float(s["peak_child_rss_bytes"]) for s in samples if s["peak_child_rss_bytes"] > 0]

    def stats(xs: list[float]) -> dict | None:
        if not xs:
            return None
        return {
            "p50": round(percentile(xs, 50), 2),
            "p95": round(percentile(xs, 95), 2),
            "p99": round(percentile(xs, 99), 2),
            "min": round(min(xs), 2),
            "max": round(max(xs), 2),
        }

    return {
        "count": len(samples),
        "guest_ready_ms": stats(ready),
        "command_done_ms": stats(cmd_done),
        "stop_reclaim_ms": stats(reclaim),
        "wall_ms": stats(wall),
        "peak_child_rss_bytes": stats(rss),
    }


def run_checked(command: list[str], timeout: int, env: dict[str, str]) -> subprocess.CompletedProcess:
    with subprocess.Popen(
        command,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    ) as process:
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.communicate()
            raise
        result = subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
    if result.returncode:
        details = (result.stderr or result.stdout).strip()
        raise RuntimeError(f"{command[0]} exited {result.returncode}: {details}")
    return result


def parse_timed_run(stdout: str, stderr: str, expected: str, system: str) -> dict:
    if system == "Darwin":
        rss_pattern = r"^\s*(\d+)\s+maximum resident set size\s*$"
        rss_scale = 1
    else:
        rss_pattern = r"^hanzo-vm-bench-rss: (\d+)$"
        rss_scale = 1024

    if stdout.strip() != expected:
        raise RuntimeError(
            f"guest marker mismatch: expected {expected!r}, got {stdout.strip()!r}"
        )
    ready = READY_TRACE.search(stderr)
    rss = re.search(rss_pattern, stderr, re.M)
    if not ready or not rss or int(rss[1]) <= 0:
        raise RuntimeError(f"missing guest readiness trace or peak RSS in stderr:\n{stderr}")

    cmd_done = CMD_DONE_TRACE.search(stderr)
    stopped = STOPPED_TRACE.search(stderr)
    cmd_done_ms = float(cmd_done[1]) if cmd_done else None
    stop_reclaim_ms = (
        round(float(stopped[1]) - float(cmd_done[1]), 2)
        if (stopped and cmd_done)
        else None
    )
    return {
        "guest_ready_ms": float(ready[1]),
        "command_done_ms": cmd_done_ms,
        "stop_reclaim_ms": stop_reclaim_ms,
        "peak_child_rss_bytes": int(rss[1]) * rss_scale,
    }


def measure_boot(
    command: list[str], expected: str, timeout: int, env: dict[str, str], system: str
) -> dict:
    if system == "Darwin":
        timer = ["/usr/bin/time", "-l"]
    else:
        timer = ["/usr/bin/time", "-f", "hanzo-vm-bench-rss: %M"]
    t0 = time.perf_counter()
    result = run_checked([*timer, *command], timeout, env)
    wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    sample = parse_timed_run(result.stdout, result.stderr, expected, system)
    sample["wall_ms"] = wall_ms
    return sample


def _rpc_call(proc: subprocess.Popen, req_id: int, method: str, params: dict | None = None) -> dict:
    payload = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        payload["params"] = params
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write(json.dumps(payload) + "\n")
    proc.stdin.flush()
    while True:
        line = proc.stdout.readline()
        if not line:
            stderr = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"stdio VM exited before responding to {method}: {stderr.strip()}")
        msg = json.loads(line)
        if msg.get("id") == req_id:
            if "error" in msg:
                raise RuntimeError(f"stdio RPC {method} failed: {msg['error']}")
            return msg.get("result", {})


def _wait_stdio_ready(proc: subprocess.Popen, timeout: int) -> None:
    assert proc.stdout is not None
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        line = proc.stdout.readline()
        if not line:
            stderr = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"stdio VM exited before ready: {stderr.strip()}")
        msg = json.loads(line)
        if msg.get("method") == "ready":
            return
    raise TimeoutError("timed out waiting for stdio VM ready notification")


def benchmark_pause_resume(
    binary: str, vm_args: list[str], warmups: int, runs: int, timeout: int, env: dict[str, str]
) -> tuple[list[dict], int]:
    """Measure in-place vCPU pause + resume + guest exec on one live VM."""
    cmd = [binary, "run", "--stdio", *vm_args]
    proc = subprocess.Popen(
        cmd,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    rows: list[dict] = []
    failed = 0
    try:
        _wait_stdio_ready(proc, timeout)
        req_id = 1
        for iteration in range(-warmups + 1, runs + 1):
            t0 = time.perf_counter()
            try:
                _rpc_call(proc, req_id, "pause")
                req_id += 1
                _rpc_call(proc, req_id, "resume")
                req_id += 1
                res = _rpc_call(proc, req_id, "exec", {"argv": ["/bin/echo", "ok"]})
                req_id += 1
                if res.get("exit_code") != 0 or res.get("stdout", "").strip() != "ok":
                    raise RuntimeError(f"unexpected exec output after resume: {res}")
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                if iteration >= 1:
                    rows.append(
                        {
                            "iteration": iteration,
                            "mode": "in_place_pause_resume",
                            "guest_ready_ms": elapsed_ms,
                            "command_done_ms": elapsed_ms,
                            "stop_reclaim_ms": None,
                            "wall_ms": elapsed_ms,
                            "peak_child_rss_bytes": 0,
                        }
                    )
            except Exception as err:
                failed += 1
                print(f"in_place_pause_resume iteration {iteration} failed: {err}", file=sys.stderr)
                raise
    finally:
        if proc.stdin:
            try:
                proc.stdin.close()
            except OSError:
                pass
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
    return rows, failed


def capture_memory_snapshot(
    binary: str,
    vm_args: list[str],
    persist_disk: str,
    snap_dir: Path,
    marker_path: str,
    marker_value: str,
    timeout: int,
    env: dict[str, str],
) -> None:
    """Boot a persistent-disk VM over --stdio, write a RAM+disk marker, and take a live snapshot."""
    cmd = [binary, "run", "--stdio", "--persist", persist_disk, *vm_args]
    proc = subprocess.Popen(
        cmd,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        _wait_stdio_ready(proc, timeout)
        res = _rpc_call(
            proc,
            1,
            "exec",
            {
                "argv": [
                    "/bin/sh",
                    "-c",
                    'printf "%s" "$1" > "$2" && sync',
                    "sh",
                    marker_value,
                    marker_path,
                ]
            },
        )
        if res.get("exit_code") != 0:
            raise RuntimeError(f"snapshot marker write failed: {res}")
        _rpc_call(proc, 2, "snapshot", {"dir": str(snap_dir)})
    finally:
        if proc.stdin:
            try:
                proc.stdin.close()
            except OSError:
                pass
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()


def data_dir() -> Path:
    custom = os.environ.get("HANZO_VM_HOME")
    if custom:
        return Path(custom)
    return Path.home() / ".hanzo" / "vm"


def supports_memory_restore(system: str, machine: str) -> bool:
    return system == "Linux" and machine in ("x86_64", "amd64")


def benchmark(args, binary: str, system: str, machine: str, scratch: Path) -> tuple[list[dict], dict]:
    config = scratch / "vm.json"
    config.write_text("{}\n")
    tag = uuid.uuid4().hex[:12]
    checkpoint = f"boot-bench-{tag}"
    marker = f"/.{checkpoint}"
    env = dict(os.environ, HANZO_VM_BOOT_TRACE="1", LC_ALL="C")
    vm_args = [
        "--config",
        str(config),
        "--cpus",
        str(args.cpus),
        "--memory",
        str(args.memory),
        "--disk-size",
        str(args.disk_size),
    ]
    create_cmd = [
        binary,
        "checkpoint",
        "create",
        checkpoint,
        *vm_args,
        "--",
        "/bin/sh",
        "-c",
        'printf "%s" "$1" > "$2"',
        "sh",
        checkpoint,
        marker,
    ]
    delete_cmd = [binary, "checkpoint", "delete", checkpoint]
    workload = [
        *vm_args,
        "--",
        "/bin/sh",
        "-c",
        'if [ -e "$1" ]; then cat "$1"; fi',
        "sh",
        marker,
    ]

    modes: dict[str, tuple[list[str], str]] = {
        "cold": ([binary, "run", *workload], ""),
        "disk_checkpoint_reboot": ([binary, "run", "--from", checkpoint, *workload], checkpoint),
    }

    want_mem_restore = (
        args.memory_restore == "always"
        or (args.memory_restore == "auto" and supports_memory_restore(system, machine))
    )
    snap_dir = scratch / "memory-snapshot"
    persist_disk = f"bench-snap-{tag}"
    mem_marker = f"/tmp/snap-{tag}"
    capabilities: dict[str, str] = {
        "cold": "supported",
        "disk_checkpoint_reboot": "supported",
        "in_place_pause_resume": "supported" if args.pause_resume_runs > 0 else "skipped",
        "memory_snapshot_restore": "supported" if want_mem_restore else "unavailable",
    }

    rows: list[dict] = []
    failed_counts: dict[str, int] = {k: 0 for k in capabilities}
    completed = False

    try:
        run_checked(create_cmd, args.timeout, env)

        if want_mem_restore:
            try:
                capture_memory_snapshot(
                    binary,
                    vm_args,
                    persist_disk,
                    snap_dir,
                    mem_marker,
                    checkpoint,
                    args.timeout,
                    env,
                )
                modes["memory_snapshot_restore"] = (
                    [
                        binary,
                        "run",
                        "--restore",
                        str(snap_dir),
                        "--",
                        "/bin/cat",
                        mem_marker,
                    ],
                    checkpoint,
                )
            except Exception as err:
                if args.memory_restore == "always":
                    raise
                capabilities["memory_snapshot_restore"] = f"unavailable ({err})"
                print(
                    f"memory_snapshot_restore unavailable: {err}",
                    file=sys.stderr,
                )

        mode_names = list(modes.keys())
        total_iters = args.warmups + args.runs
        for step in range(total_iters):
            order = mode_names if step % 2 == 0 else list(reversed(mode_names))
            is_timed = step >= args.warmups
            iteration = step - args.warmups + 1
            for mode in order:
                command, expected = modes[mode]
                try:
                    sample = measure_boot(command, expected, args.timeout, env, system)
                except Exception as err:
                    failed_counts[mode] = failed_counts.get(mode, 0) + 1
                    print(
                        f"{mode} step {step + 1}/{total_iters} failed: {err}",
                        file=sys.stderr,
                    )
                    if not args.allow_failures:
                        raise
                    continue
                if is_timed:
                    sample["iteration"] = iteration
                    sample["mode"] = mode
                    rows.append(sample)

        if args.pause_resume_runs > 0:
            pr_rows, pr_failed = benchmark_pause_resume(
                binary,
                vm_args,
                min(args.warmups, 5),
                args.pause_resume_runs,
                args.timeout,
                env,
            )
            rows.extend(pr_rows)
            failed_counts["in_place_pause_resume"] = pr_failed

        completed = True
    finally:
        try:
            run_checked(delete_cmd, args.timeout, env)
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
            if completed:
                raise
            print(f"Checkpoint cleanup: {error}", file=sys.stderr)
        persist_path = data_dir() / "disks" / f"{persist_disk}.ext4"
        if persist_path.exists():
            try:
                persist_path.unlink()
            except OSError:
                pass

    return rows, {"capabilities": capabilities, "failed_runs": failed_counts}


def host_metadata(binary: str, version: str, args) -> dict:
    cpu_model = platform.processor() or platform.machine()
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        for line in cpuinfo.read_text(errors="ignore").splitlines():
            if line.lower().startswith("model name"):
                cpu_model = line.split(":", 1)[1].strip()
                break
    return {
        "binary": binary,
        "version": version,
        "os": platform.system(),
        "kernel": platform.release(),
        "arch": platform.machine(),
        "cpu_count_host": os.cpu_count(),
        "cpu_model": cpu_model,
        "vm_cpus": args.cpus,
        "vm_memory_mib": args.memory,
        "vm_disk_mib": args.disk_size,
        "warmups": args.warmups,
        "runs": args.runs,
        "pause_resume_runs": args.pause_resume_runs,
        "command": " ".join(sys.argv),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default="hanzo-vm", help="path or executable name")
    parser.add_argument("--warmups", type=non_negative_int, default=2, help="warmup iterations per mode")
    parser.add_argument("--runs", type=positive_int, default=10, help="timed samples per boot mode")
    parser.add_argument(
        "--pause-resume-runs",
        type=non_negative_int,
        default=0,
        help="timed in-place pause+resume+exec iterations over --stdio (0 to skip)",
    )
    parser.add_argument(
        "--memory-restore",
        choices=("auto", "always", "never"),
        default="auto",
        help="measure cold memory+device snapshot restore via --restore",
    )
    parser.add_argument("--cpus", type=positive_int, default=2)
    parser.add_argument("--memory", type=positive_int, default=1024, help="guest memory in MiB")
    parser.add_argument("--disk-size", type=positive_int, default=4096, help="guest disk in MiB")
    parser.add_argument("--timeout", type=positive_int, default=180, help="seconds per command")
    parser.add_argument(
        "--allow-failures",
        action="store_true",
        help="record failed runs and continue instead of aborting",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="optional path to write structured summary JSON",
    )
    args = parser.parse_args()

    binary = shutil.which(args.binary)
    if not binary:
        parser.error(f"executable not found: {args.binary}")
    system = platform.system()
    machine = platform.machine()
    if system == "Linux" and not os.access("/dev/kvm", os.R_OK | os.W_OK):
        parser.error("Linux requires read/write access to /dev/kvm")
    if system not in ("Darwin", "Linux") or (system == "Darwin" and machine != "arm64"):
        parser.error("use Linux with KVM or Apple Silicon macOS")
    if not os.access("/usr/bin/time", os.X_OK):
        parser.error("install /usr/bin/time (GNU time on Linux)")

    try:
        version = run_checked([binary, "--version"], args.timeout, os.environ).stdout.strip()
        meta = host_metadata(binary, version, args)
        print(
            f"{version} on {system} {platform.release()} {machine}; "
            f"{args.cpus} CPUs, {args.memory} MiB RAM, {args.disk_size} MiB disk "
            f"(warmups={args.warmups}, runs={args.runs})",
            file=sys.stderr,
        )
        with tempfile.TemporaryDirectory(prefix="hanzo-vm-bench-") as directory:
            rows, status = benchmark(args, binary, system, machine, Path(directory))
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"benchmark failed: {error}\n")

    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(
        (
            "iteration",
            "mode",
            "guest_ready_ms",
            "command_done_ms",
            "stop_reclaim_ms",
            "wall_ms",
            "peak_child_rss_bytes",
        )
    )
    for row in rows:
        writer.writerow(
            (
                row["iteration"],
                row["mode"],
                f"{row['guest_ready_ms']:.2f}",
                "" if row["command_done_ms"] is None else f"{row['command_done_ms']:.2f}",
                "" if row["stop_reclaim_ms"] is None else f"{row['stop_reclaim_ms']:.2f}",
                f"{row['wall_ms']:.2f}",
                row["peak_child_rss_bytes"],
            )
        )

    summaries = {}
    for mode in ("cold", "disk_checkpoint_reboot", "memory_snapshot_restore", "in_place_pause_resume"):
        cap = status["capabilities"].get(mode, "unavailable")
        samples = [r for r in rows if r["mode"] == mode]
        failed = status["failed_runs"].get(mode, 0)
        if not samples:
            summaries[mode] = {"capability": cap, "failed": failed}
            print(f"{mode}: {cap} (failed={failed})", file=sys.stderr)
            continue
        s = summarize(samples)
        s["capability"] = cap
        s["failed"] = failed
        summaries[mode] = s
        ready = s["guest_ready_ms"]
        wall = s["wall_ms"]
        reclaim = s["stop_reclaim_ms"]
        rss = s["peak_child_rss_bytes"]
        reclaim_str = (
            f"reclaim p50={reclaim['p50']:.1f}ms p95={reclaim['p95']:.1f}ms"
            if reclaim
            else "reclaim=n/a"
        )
        rss_str = (
            f"peak RSS p50={rss['p50'] / 2**20:.1f}MiB p95={rss['p95'] / 2**20:.1f}MiB"
            if rss
            else "peak RSS=n/a"
        )
        print(
            f"{mode} (n={s['count']}, failed={failed}): "
            f"ready p50={ready['p50']:.1f}ms p95={ready['p95']:.1f}ms p99={ready['p99']:.1f}ms | "
            f"wall p50={wall['p50']:.1f}ms p95={wall['p95']:.1f}ms | {reclaim_str} | {rss_str}",
            file=sys.stderr,
        )

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps({"metadata": meta, "summary": summaries}, indent=2) + "\n"
        )


if __name__ == "__main__":
    main()
