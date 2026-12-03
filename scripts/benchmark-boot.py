#!/usr/bin/env python3
"""Compare guest readiness and peak child RSS for base and checkpoint boots."""

import argparse
import csv
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import uuid


READY_TRACE = re.compile(r"^hanzo-vm-trace:\s+(\d+\.\d+)ms guest vsock ready$", re.M)


def positive_int(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def run_checked(command, timeout, env):
    with subprocess.Popen(
        command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True, start_new_session=True,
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


def measure(command, expected, timeout, env, system):
    if system == "Darwin":
        timer = ["/usr/bin/time", "-l"]
        rss_pattern = r"^\s*(\d+)\s+maximum resident set size\s*$"
        rss_scale = 1
    else:
        timer = ["/usr/bin/time", "-f", "hanzo-vm-bench-rss: %M"]
        rss_pattern = r"^hanzo-vm-bench-rss: (\d+)$"
        rss_scale = 1024
    result = run_checked([*timer, *command], timeout, env)
    ready = READY_TRACE.search(result.stderr)
    rss = re.search(rss_pattern, result.stderr, re.M)
    if result.stdout.strip() != expected:
        raise RuntimeError("guest marker did not match the expected disk state")
    if not ready or not rss or int(rss[1]) <= 0:
        raise RuntimeError("missing guest readiness trace or peak RSS from time")
    return float(ready[1]), int(rss[1]) * rss_scale


def benchmark(args, binary, system, scratch):
    config = scratch / "vm.json"
    config.write_text("{}\n")
    checkpoint = f"boot-bench-{uuid.uuid4().hex}"
    # The guest mounts /tmp as tmpfs, so write to the checkpointed root disk.
    marker = f"/.{checkpoint}"
    env = dict(os.environ, HANZO_VM_BOOT_TRACE="1", LC_ALL="C")
    vm_args = ["--config", str(config), "--cpus", str(args.cpus),
               "--memory", str(args.memory), "--disk-size", str(args.disk_size)]
    create = [binary, "checkpoint", "create", checkpoint, *vm_args, "--",
              "/bin/sh", "-c", 'printf "%s" "$1" > "$2"', "sh", checkpoint, marker]
    delete = [binary, "checkpoint", "delete", checkpoint]
    workload = [*vm_args, "--", "/bin/sh", "-c",
                'if [ -e "$1" ]; then cat "$1"; fi', "sh", marker]
    modes = {
        "cold": ([binary, "run", *workload], ""),
        "restore": ([binary, "run", "--from", checkpoint, *workload], checkpoint),
    }

    rows = []
    completed = False
    try:
        run_checked(create, args.timeout, env)
        # Warm the image and both boot paths, then alternate which path runs first.
        for iteration in range(args.runs + 1):
            order = modes if iteration % 2 == 0 else reversed(modes)
            for mode in order:
                command, expected = modes[mode]
                ready, rss = measure(command, expected, args.timeout, env, system)
                if iteration:
                    rows.append((iteration, mode, ready, rss))
        completed = True
    finally:
        try:
            run_checked(delete, args.timeout, env)
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
            if completed:
                raise
            print(f"Checkpoint cleanup: {error}", file=sys.stderr)
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default="hanzo-vm", help="path or executable name")
    parser.add_argument("--runs", type=positive_int, default=10, help="samples per boot mode")
    parser.add_argument("--cpus", type=positive_int, default=2)
    parser.add_argument("--memory", type=positive_int, default=1024, help="guest memory in MiB")
    parser.add_argument("--disk-size", type=positive_int, default=4096, help="guest disk in MiB")
    parser.add_argument("--timeout", type=positive_int, default=180, help="seconds per command")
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
        print(f"{version} on {system} {platform.release()} {machine}; "
              f"{args.cpus} CPUs, {args.memory} MiB RAM, {args.disk_size} MiB disk",
              file=sys.stderr)
        with tempfile.TemporaryDirectory(prefix="hanzo-vm-bench-") as directory:
            rows = benchmark(args, binary, system, Path(directory))
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"benchmark failed: {error}\n")

    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(("iteration", "mode", "guest_ready_ms", "peak_child_rss_bytes"))
    writer.writerows(rows)
    for mode in ("cold", "restore"):
        samples = [(ready, rss) for _, name, ready, rss in rows if name == mode]
        print(f"{mode}: median ready {statistics.median(row[0] for row in samples):.1f} ms, "
              f"median peak RSS {statistics.median(row[1] for row in samples) / 2**20:.1f} MiB",
              file=sys.stderr)


if __name__ == "__main__":
    main()
