#!/usr/bin/env python3
"""Run on a dedicated ARM64 Linux worker with pre-staged guest assets."""
import argparse
import json
import os
import platform
import secrets
import signal
import subprocess
import tempfile
import uuid
from contextlib import contextmanager
from pathlib import Path


def deadline(_signal, _frame):
    raise TimeoutError("waiting for hanzo-vm")


def receive(process, ready=False, request_id=None):
    signal.alarm(60)
    try:
        for line in process.stdout:
            msg = json.loads(line)
            if "error" in msg:
                raise RuntimeError("VM protocol error")
            if ready and msg.get("method") == "ready":
                return
            if not ready and msg.get("id") == request_id:
                result = msg["result"]
                if result["exit_code"] != 0:
                    raise RuntimeError("guest check failed")
                return result["stdout"].strip()
        raise RuntimeError("guest exited before replying")
    finally:
        signal.alarm(0)


@contextmanager
def guest(command, root, name, search_path=os.defpath):
    home = root / name
    home.mkdir()
    env = {"PATH": search_path, "HOME": str(home), "HANZO_VM_HOME": str(home)}
    with subprocess.Popen(command, cwd=home, env=env, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, text=True) as child:
        try:
            receive(child, ready=True)
            count = 0

            def execute(*argv):
                nonlocal count
                count += 1
                msg = {"jsonrpc": "2.0", "id": count, "method": "exec",
                       "params": {"argv": argv}}
                print(json.dumps(msg), file=child.stdin, flush=True)
                return receive(child, request_id=count)

            yield execute
        finally:
            try:
                child.stdin.close()
                status = child.wait(timeout=15)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
            if status != 0:
                raise RuntimeError(f"guest {name} failed to stop cleanly")
    if (home / "instances" / str(child.pid)).exists():
        raise RuntimeError("instance directory remained after guest exit")


def exercise(command, root):
    path = "/tmp/hanzo-test-" + secrets.token_hex(16)
    boot_id = "/proc/sys/kernel/random/boot_id"
    a, b = secrets.token_hex(16), secrets.token_hex(16)

    def mark(run, value):
        run("sh", "-ec", 'test ! -e "$1" && echo "$2" > "$1"', "check", path, value)
        return uuid.UUID(run("cat", boot_id))

    def verify(run, expected_id, expected_value):
        if uuid.UUID(run("cat", boot_id)) != expected_id or run("cat", path) != expected_value:
            raise RuntimeError("guest identity or private marker changed")

    with guest(command, root, "first") as first:
        first_id = mark(first, a)
        with guest(command, root, "second") as second:
            second_id = mark(second, b)
            if first_id == second_id:
                raise RuntimeError("guest boot IDs are identical")
            verify(first, first_id, a)
            verify(second, second_id, b)
        verify(first, first_id, a)


def require_capability(binary, parser):
    try:
        output = subprocess.check_output([binary, "capabilities"], timeout=10,
                                         stderr=subprocess.DEVNULL)
        capabilities = json.loads(output)
    except (OSError, subprocess.SubprocessError, ValueError):
        capabilities = None
    if not isinstance(capabilities, dict) or not all(
            capabilities.get(name) is True for name in ("exclusive_guest_cid", "guest_auth")):
        parser.error("the companion must report exclusive_guest_cid and guest_auth")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("kernel", type=Path)
    parser.add_argument("rootfs", type=Path)
    args = parser.parse_args()
    if platform.system() != "Linux" or platform.machine() not in ("aarch64", "arm64"):
        parser.error("requires a dedicated Linux ARM64 worker")
    binary, kernel, rootfs = (p.resolve(strict=True) for p in
                              (args.binary, args.kernel, args.rootfs))
    require_capability(binary, parser)
    for dev in ("/dev/kvm", "/dev/vhost-vsock"):
        if not os.access(dev, os.R_OK | os.W_OK):
            parser.error(f"requires read/write access to {dev}")
    signal.signal(signal.SIGALRM, deadline)
    signal.signal(signal.SIGTERM, exit_on_signal)
    with tempfile.TemporaryDirectory(prefix="hanzo-isolation-") as tmp:
        exercise([binary, "run", "--stdio", "--cpus", "1", "--memory", "512",
                  "--kernel", kernel, "--rootfs", rootfs], Path(tmp))
    print(json.dumps({"independent_guests": True, "clean_exit": True}))


def exit_on_signal(_signal, _frame):
    raise SystemExit(143)


if __name__ == "__main__":
    main()
