#!/usr/bin/env python3
"""Regression guard: enforce zero QEMU and zero libvirt across hanzoai/vm.

Hanzo VM uses strictly native hardware virtualization backends:
  - Linux x86_64: Cloud Hypervisor (`crates/vm-ch`, pure-Rust qcow2 v3 overlay)
  - Linux aarch64: in-process Rust KVM VMM (`crates/vm-linux`)
  - macOS: Apple Virtualization.framework (`crates/vm-darwin`)

Pure-Rust qcow2 v3 thin-overlay header generation in `crates/vm-cli/src/boot.rs`
and Cloud Hypervisor's native `image_type: "Qcow2"` block configuration are
intentionally allowed; external QEMU binaries (`qemu-system-*`, `qemu-img`,
`qemu-nbd`) and libvirt (`libvirt`, `go-libvirt`, `virsh`, `libvirtd`) are
strictly forbidden.
"""

from pathlib import Path
import re
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent

# Directories and top-level files scanned for forbidden QEMU/libvirt references.
SCAN_PATHS = [
    "Cargo.toml",
    "Cargo.lock",
    "Dockerfile",
    "justfile",
    "install.sh",
    "crates",
    "scripts",
    "packages",
    "kernel",
    ".hanzo",
]

# Files exempt from generic pattern scanning (self + explicit deny-list entries).
ALLOWLISTED_FILES = {
    "scripts/test_no_qemu_libvirt.py",
}

# Specific file+pattern allowlist for security deny-lists that explicitly
# forbid mounting host libvirt paths/sockets into guest containers, and
# workflow invocations of this guard script itself.
ALLOWLISTED_LINES = {
    "crates/hanzo-container/src/oci.rs": re.compile(
        r'(/etc/libvirt|/var/lib/libvirt|libvirt-sock|libvirt-sock-ro|libvirt-admin-sock|libvirtd\.conf)'
    ),
    ".hanzo/workflows/ci.yml": re.compile(r"scripts/test_no_qemu_libvirt\.py"),
    ".hanzo/workflows/release.yml": re.compile(r"scripts/test_no_qemu_libvirt\.py"),
}

FORBIDDEN_PATTERNS = [
    ("qemu", re.compile(r"\bqemu\b|qemu-system|qemu-img|qemu-nbd|kata-qemu", re.IGNORECASE)),
    ("libvirt", re.compile(r"libvirt|go-libvirt|libvirtd|\bvirsh\b|virt-install|virt-manager|\bvirbr\d*\b", re.IGNORECASE)),
    ("qmp", re.compile(r"\bqmp\b", re.IGNORECASE)),
]

SKIP_DIRS = {".git", "target", "node_modules", "__pycache__"}
BINARY_EXTENSIONS = {".ext4", ".gz", ".xz", ".tar", ".png", ".jpg", ".ico", ".wasm", ".bin"}


def iter_source_files(root: Path):
    for rel in SCAN_PATHS:
        p = root / rel
        if not p.exists():
            continue
        if p.is_file():
            yield p
        else:
            for child in sorted(p.rglob("*")):
                if any(part in SKIP_DIRS for part in child.parts):
                    continue
                if child.is_file() and child.suffix.lower() not in BINARY_EXTENSIONS:
                    yield child


class NoQemuLibvirtTests(unittest.TestCase):
    def test_zero_qemu_or_libvirt_references(self):
        violations = []
        for path in iter_source_files(REPO_ROOT):
            rel = path.relative_to(REPO_ROOT).as_posix()
            if rel in ALLOWLISTED_FILES:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            allow_re = ALLOWLISTED_LINES.get(rel)
            for lineno, line in enumerate(text.splitlines(), start=1):
                if allow_re and allow_re.search(line):
                    # Strip the allowlisted token before scanning the rest of the line.
                    line_to_check = allow_re.sub("", line)
                else:
                    line_to_check = line
                for label, rx in FORBIDDEN_PATTERNS:
                    if rx.search(line_to_check):
                        violations.append(f"{rel}:{lineno}: [{label}] {line.strip()}")
        self.assertEqual(
            violations,
            [],
            "Forbidden QEMU/libvirt reference(s) found:\n" + "\n".join(violations),
        )

    def test_cargo_manifest_has_no_qemu_or_libvirt_deps(self):
        lock = (REPO_ROOT / "Cargo.lock").read_text(encoding="utf-8").lower()
        for forbidden in ("qemu", "libvirt", "virt-sys", "qapi"):
            self.assertNotIn(forbidden, lock, f"forbidden crate token {forbidden!r} in Cargo.lock")


if __name__ == "__main__":
    unittest.main()
