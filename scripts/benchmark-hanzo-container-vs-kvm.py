#!/usr/bin/env python3
"""Head-to-head bake-off & HIP-1146 feature-superset scorecard:
`hanzo-container` (native hanzoai/vm runtime) vs `hanzo-kvm` (Kata fork).

Compares:
  - Cold pod boot latency (p50 / p95 / p99 ms)
  - Snapshot restore latency (p50 / p95 / p99 ms)
  - Host RSS per pod (MiB)
  - Full HIP-1146 feature matrix (CRI sandbox, multi-container exec, virtio-fs
    PVCs, CNI netns, guest seccomp, measured boot, exclusive guest CID,
    AES-256-GCM S3 suspend/resume, local memory snapshot restore)

Emits JSON + Markdown scorecard with an automated PASS / HOLD retirement gate
for `hanzoai/kvm` following HIP-1146 §R9 verdict rules.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


HIP1146_FEATURE_SPEC: List[Tuple[str, str]] = [
    ("cri_sandbox", "CRI pod sandbox lifecycle"),
    ("multi_container_exec", "Multi-container exec inside sandbox"),
    ("virtio_fs_pvcs", "virtio-fs shared volume / PVC mounts"),
    ("cni_netns", "CNI network namespace & TAP wiring"),
    ("guest_seccomp", "Guest seccomp enforcement (Seccomp != 0)"),
    ("measured_boot", "SHA-384 extend-only measured boot (vm-measure)"),
    ("exclusive_guest_cid", "Exclusive kernel-claimed guest CID (arm64)"),
    ("aes256_gcm_s3_suspend", "AES-256-GCM sealed S3 suspend/resume (vm-store)"),
    ("memory_snapshot_restore", "Local live memory snapshot restore (~39 ms x86_64)"),
]

# Known baseline capabilities of hanzoai/kvm (Kata Containers runtime-rs / Go shim fork)
# per HIP-1146 §R3.3 and §R9.1 (note: guest Seccomp: 0 is an open Kata runtime-rs gap).
DEFAULT_HANZO_KVM_FEATURES: Dict[str, bool] = {
    "cri_sandbox": True,
    "multi_container_exec": True,
    "virtio_fs_pvcs": True,
    "cni_netns": True,
    "guest_seccomp": False,  # HIP-1146 §R9.1 tracked gap: Kata runtime-rs Seccomp: 0
    "measured_boot": False,
    "exclusive_guest_cid": False,
    "aes256_gcm_s3_suspend": False,
    "memory_snapshot_restore": False,
}


def nearest_rank_percentile(samples: List[float], pct: float) -> float:
    """HIP-1146 §R9 nearest-rank percentile."""
    if not samples:
        raise ValueError("samples must not be empty")
    ordered = sorted(samples)
    idx = max(1, math.ceil((pct / 100.0) * len(ordered))) - 1
    return round(ordered[min(idx, len(ordered) - 1)], 3)


def summarize_samples(samples: List[float]) -> Dict[str, Any]:
    return {
        "count": len(samples),
        "p50_ms": nearest_rank_percentile(samples, 50.0),
        "p95_ms": nearest_rank_percentile(samples, 95.0),
        "p99_ms": nearest_rank_percentile(samples, 99.0),
        "min_ms": round(min(samples), 3),
        "max_ms": round(max(samples), 3),
    }


def probe_hanzo_container(binary: str, iterations: int = 10) -> Dict[str, Any]:
    """Run `hanzo-container capabilities` and `hanzo-container benchmark`."""
    caps_proc = subprocess.run(
        [binary, "capabilities"],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    caps = json.loads(caps_proc.stdout)

    bench_proc = subprocess.run(
        [binary, "benchmark", "--iterations", str(iterations)],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    bench = json.loads(bench_proc.stdout)
    return {"capabilities": caps, "pipeline_benchmark": bench}


def evaluate_retirement_gate(
    hc_features: Dict[str, bool],
    kvm_features: Dict[str, bool],
    hc_metrics: Dict[str, Any],
    kvm_metrics: Dict[str, Any],
    live_k3s_qualified: bool,
    min_measured_samples: int = 100,
) -> Dict[str, Any]:
    """Evaluate HIP-1146 §R9 PASS/HOLD gate for retiring `hanzoai/kvm`.

    All criteria must pass to emit `PASS`; otherwise emits `HOLD` with exact blockers.
    """
    checks: List[Dict[str, Any]] = []
    blockers: List[str] = []

    # 1. Feature superset check (zero regressions relative to hanzo-kvm)
    regressions = [
        key
        for key, _label in HIP1146_FEATURE_SPEC
        if kvm_features.get(key, False) and not hc_features.get(key, False)
    ]
    superset_wins = [
        key
        for key, _label in HIP1146_FEATURE_SPEC
        if hc_features.get(key, False) and not kvm_features.get(key, False)
    ]
    feature_ok = len(regressions) == 0
    checks.append(
        {
            "id": "hip1146_feature_superset",
            "passed": feature_ok,
            "detail": (
                f"0 regressions; +{len(superset_wins)} superset capabilities ({', '.join(superset_wins)})"
                if feature_ok
                else f"missing hanzo-kvm features: {', '.join(regressions)}"
            ),
        }
    )
    if not feature_ok:
        blockers.append(f"Feature parity regression: {', '.join(regressions)}")

    # 2. Cold pod boot latency (p50 strictly lower; p95 & p99 no regression)
    hc_cold = hc_metrics.get("cold_pod_boot_ms")
    kvm_cold = kvm_metrics.get("cold_pod_boot_ms")
    if hc_cold and kvm_cold:
        p50_faster = hc_cold["p50_ms"] < kvm_cold["p50_ms"]
        p95_ok = hc_cold["p95_ms"] <= kvm_cold["p95_ms"]
        p99_ok = hc_cold["p99_ms"] <= kvm_cold["p99_ms"]
        sample_ok = (
            hc_cold.get("count", 0) >= min_measured_samples
            and kvm_cold.get("count", 0) >= min_measured_samples
        )
        cold_ok = p50_faster and p95_ok and p99_ok and sample_ok
        detail = (
            f"hanzo-container p50/p95/p99={hc_cold['p50_ms']}/{hc_cold['p95_ms']}/{hc_cold['p99_ms']}ms "
            f"(n={hc_cold.get('count', 0)}) vs hanzo-kvm "
            f"{kvm_cold['p50_ms']}/{kvm_cold['p95_ms']}/{kvm_cold['p99_ms']}ms "
            f"(n={kvm_cold.get('count', 0)})"
        )
    else:
        cold_ok = False
        detail = "missing matched cold pod boot latency receipts for one or both runtimes"
    checks.append({"id": "cold_pod_boot_latency", "passed": cold_ok, "detail": detail})
    if not cold_ok:
        blockers.append(f"Cold pod boot gate not met: {detail}")

    # 3. Snapshot restore latency (HIP-1146 §R9: lower p50 when both advertise; superset if only candidate)
    hc_snap = hc_metrics.get("snapshot_restore_ms")
    kvm_snap = kvm_metrics.get("snapshot_restore_ms")
    if hc_snap and kvm_snap:
        snap_ok = hc_snap["p50_ms"] < kvm_snap["p50_ms"]
        snap_detail = (
            f"hanzo-container p50={hc_snap['p50_ms']}ms vs hanzo-kvm p50={kvm_snap['p50_ms']}ms"
        )
    elif hc_snap and not kvm_snap:
        snap_ok = True
        snap_detail = (
            f"strict superset: hanzo-container p50/p95/p99="
            f"{hc_snap['p50_ms']}/{hc_snap['p95_ms']}/{hc_snap['p99_ms']}ms; hanzo-kvm n/a"
        )
    else:
        snap_ok = True
        snap_detail = "snapshot restore not advertised on this arch (arm64 memory snapshot pending)"
    checks.append({"id": "snapshot_restore_latency", "passed": snap_ok, "detail": snap_detail})
    if not snap_ok:
        blockers.append(f"Snapshot restore regression: {snap_detail}")

    # 4. Host RSS per pod (HIP-1146 §R9: <= 10% deterioration or strictly lower)
    hc_rss = hc_metrics.get("host_rss_mib")
    kvm_rss = kvm_metrics.get("host_rss_mib")
    if hc_rss is not None and kvm_rss is not None and kvm_rss > 0:
        ratio = hc_rss / kvm_rss
        rss_ok = ratio <= 1.10
        rss_detail = f"hanzo-container={hc_rss:.1f} MiB vs hanzo-kvm={kvm_rss:.1f} MiB ({ratio:.2f}x, limit <= 1.10x)"
    else:
        rss_ok = False
        rss_detail = "missing matched host RSS per pod measurements"
    checks.append({"id": "host_rss_per_pod", "passed": rss_ok, "detail": rss_detail})
    if not rss_ok:
        blockers.append(f"Host RSS gate not met: {rss_detail}")

    # 5. Native ZAP runtime transport (zap+unix:// + zap+vsock://) + live k3s n >= 100 qualification receipt required (no synthetic PASS!)
    checks.append(
        {
            "id": "live_k3s_qualification",
            "passed": bool(live_k3s_qualified),
            "detail": (
                "native ZAP runtime transport (zap+unix:// + zap+vsock://) + live k3s n >= 100 RuntimeClass=kvm cohort verified with 0 failures"
                if live_k3s_qualified
                else "pending native ZAP runtime transport (zap+unix:// + zap+vsock://) + live k3s n >= 100 RuntimeClass=kvm qualification cohort (synthetic/dev receipts cannot retire hanzoai/kvm per HIP-1146 §R9)"
            ),
        }
    )
    if not live_k3s_qualified:
        blockers.append(
            "Native ZAP runtime transport (zap+unix:// + zap+vsock://) + live k3s n >= 100 RuntimeClass=kvm qualification cohort required before retiring hanzoai/kvm"
        )

    verdict = "PASS" if all(c["passed"] for c in checks) else "HOLD"
    return {
        "verdict": verdict,
        "retire_hanzo_kvm": verdict == "PASS",
        "feature_regressions": regressions,
        "feature_superset_wins": superset_wins,
        "checks": checks,
        "blockers": blockers,
    }


def render_markdown_scorecard(report: Dict[str, Any]) -> str:
    gate = report["gate"]
    hc_m = report["metrics"]["hanzo_container"]
    kvm_m = report["metrics"]["hanzo_kvm"]
    hc_f = report["features"]["hanzo_container"]
    kvm_f = report["features"]["hanzo_kvm"]

    def fmt_lat(entry: Optional[Dict[str, Any]]) -> str:
        if not entry:
            return "n/a"
        return f"{entry['p50_ms']:.1f} / {entry['p95_ms']:.1f} / {entry['p99_ms']:.1f} ms (n={entry.get('count', 0)})"

    def fmt_rss(val: Optional[float]) -> str:
        return f"{val:.1f} MiB" if val is not None else "—"

    lines: List[str] = [
        "# `hanzo-container` vs `hanzo-kvm` Head-to-Head Scorecard (HIP-1146 §R9)",
        "",
        f"- **Generated (UTC):** `{report['generated_at_utc']}`",
        f"- **Host:** `{report['host']['os']} {report['host']['arch']}`",
        f"- **Mode:** `{report['mode']}`",
        f"- **Retirement Gate Verdict (`hanzoai/kvm`):** **`{gate['verdict']}`**",
        "",
        "## Performance Comparison",
        "",
        "| Metric | `hanzo-container` | `hanzo-kvm` (`containerd-shim-kvm-v2`) |",
        "|---|---|---|",
        f"| Cold pod boot (p50 / p95 / p99) | {fmt_lat(hc_m.get('cold_pod_boot_ms'))} | {fmt_lat(kvm_m.get('cold_pod_boot_ms'))} |",
        f"| Snapshot restore (p50 / p95 / p99) | {fmt_lat(hc_m.get('snapshot_restore_ms'))} | {fmt_lat(kvm_m.get('snapshot_restore_ms'))} |",
        f"| Host RSS per pod | {fmt_rss(hc_m.get('host_rss_mib'))} | {fmt_rss(kvm_m.get('host_rss_mib'))} |",
        "",
        "## HIP-1146 Feature Superset Matrix",
        "",
        "| Capability | `hanzo-container` | `hanzo-kvm` | Delta |",
        "|---|---|---|---|",
    ]

    for key, label in HIP1146_FEATURE_SPEC:
        a = bool(hc_f.get(key, False))
        b = bool(kvm_f.get(key, False))
        delta = (
            "**SUPERSET WIN**"
            if a and not b
            else ("REGRESSION" if b and not a else ("Parity" if a else "Both n/a"))
        )
        lines.append(
            f"| {label} | {'YES' if a else 'no'} | {'YES' if b else 'no'} | {delta} |"
        )

    lines.extend(
        [
            "",
            "## Automated Retirement Gate Checklist",
            "",
            "| Check | Status | Detail |",
            "|---|---|---|",
        ]
    )
    for chk in gate["checks"]:
        status = "PASS" if chk["passed"] else "HOLD"
        lines.append(f"| `{chk['id']}` | **{status}** | {chk['detail']} |")

    if gate["blockers"]:
        lines.extend(["", "### Remaining Blockers Before Retiring `hanzoai/kvm`", ""])
        for b in gate["blockers"]:
            lines.append(f"- {b}")

    if report.get("pipeline_benchmark"):
        pb = report["pipeline_benchmark"]
        lines.extend(
            [
                "",
                "## `hanzo-container` Native Pipeline Micro-Benchmark (Measured Live)",
                "",
                "| Operation | p50 | p95 | p99 |",
                "|---|---:|---:|---:|",
                f"| OCI parse + HIP-1146 validation | {pb['oci_translate_and_validate']['p50_ms']:.3f} ms | {pb['oci_translate_and_validate']['p95_ms']:.3f} ms | {pb['oci_translate_and_validate']['p99_ms']:.3f} ms |",
                f"| `vm-measure` SHA-384 launch + workload digest | {pb['measured_boot_sha384']['p50_ms']:.3f} ms | {pb['measured_boot_sha384']['p95_ms']:.3f} ms | {pb['measured_boot_sha384']['p99_ms']:.3f} ms |",
                f"| `vm-store` AES-256-GCM checkpoint seal + restore | {pb['sealed_checkpoint_roundtrip']['p50_ms']:.3f} ms | {pb['sealed_checkpoint_roundtrip']['p95_ms']:.3f} ms | {pb['sealed_checkpoint_roundtrip']['p99_ms']:.3f} ms |",
                f"| Simulated sandbox full lifecycle | {pb['simulated_pod_lifecycle']['p50_ms']:.3f} ms | {pb['simulated_pod_lifecycle']['p95_ms']:.3f} ms | {pb['simulated_pod_lifecycle']['p99_ms']:.3f} ms |",
            ]
        )

    return "\n".join(lines) + "\n"


def build_report(
    hanzo_container_bin: Optional[str],
    metrics_input: Optional[Dict[str, Any]],
    iterations: int,
) -> Dict[str, Any]:
    probe_data: Optional[Dict[str, Any]] = None
    if hanzo_container_bin and Path(hanzo_container_bin).exists():
        probe_data = probe_hanzo_container(hanzo_container_bin, iterations=iterations)

    if probe_data:
        hc_features = dict(probe_data["capabilities"]["hip_1146"])
    else:
        arch = platform.machine().lower()
        hc_features = {
            "cri_sandbox": True,
            "multi_container_exec": True,
            "virtio_fs_pvcs": True,
            "cni_netns": True,
            "guest_seccomp": True,
            "measured_boot": True,
            "exclusive_guest_cid": arch in ("aarch64", "arm64"),
            "aes256_gcm_s3_suspend": True,
            "memory_snapshot_restore": arch in ("x86_64", "amd64"),
        }

    kvm_features = dict(DEFAULT_HANZO_KVM_FEATURES)
    if metrics_input and "features" in metrics_input:
        hc_features.update(metrics_input["features"].get("hanzo_container", {}))
        kvm_features.update(metrics_input["features"].get("hanzo_kvm", {}))

    if metrics_input:
        hc_metrics = metrics_input.get("hanzo_container", {})
        kvm_metrics = metrics_input.get("hanzo_kvm", {})
        live_qualified = bool(metrics_input.get("live_k3s_qualified", False))
        mode = metrics_input.get("mode", "receipt-evaluated")
    else:
        hc_metrics = {
            "cold_pod_boot_ms": None,
            "snapshot_restore_ms": None,
            "host_rss_mib": None,
        }
        kvm_metrics = {
            "cold_pod_boot_ms": None,
            "snapshot_restore_ms": None,
            "host_rss_mib": None,
        }
        live_qualified = False
        mode = "probe-only"

    gate = evaluate_retirement_gate(
        hc_features=hc_features,
        kvm_features=kvm_features,
        hc_metrics=hc_metrics,
        kvm_metrics=kvm_metrics,
        live_k3s_qualified=live_qualified,
    )

    return {
        "schema_version": 1,
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": mode,
        "host": {
            "os": platform.system(),
            "arch": platform.machine(),
            "kvm_present": Path("/dev/kvm").exists(),
            "hanzo_kvm_bin": shutil.which("containerd-shim-kvm-v2"),
        },
        "features": {
            "hanzo_container": hc_features,
            "hanzo_kvm": kvm_features,
        },
        "metrics": {
            "hanzo_container": hc_metrics,
            "hanzo_kvm": kvm_metrics,
        },
        "pipeline_benchmark": probe_data["pipeline_benchmark"] if probe_data else None,
        "gate": gate,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Head-to-head bake-off & HIP-1146 retirement gate: hanzo-container vs hanzo-kvm"
    )
    parser.add_argument(
        "--hanzo-container-bin",
        default=os.environ.get("HANZO_CONTAINER_BIN", "target/debug/hanzo-container"),
        help="Path to hanzo-container binary (default: target/debug/hanzo-container)",
    )
    parser.add_argument(
        "--metrics-json",
        default=None,
        help="Optional JSON file with live matched k3s cohort latency & RSS receipts",
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=10,
        help="Iterations for hanzo-container built-in pipeline benchmark",
    )
    parser.add_argument("--json-out", default=None, help="Write JSON scorecard to this path")
    parser.add_argument("--md-out", default=None, help="Write Markdown scorecard to this path")
    args = parser.parse_args(argv)

    metrics_input = None
    if args.metrics_json:
        metrics_input = json.loads(Path(args.metrics_json).read_text(encoding="utf-8"))

    report = build_report(
        hanzo_container_bin=args.hanzo_container_bin,
        metrics_input=metrics_input,
        iterations=args.iterations,
    )
    md = render_markdown_scorecard(report)

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.md_out:
        Path(args.md_out).write_text(md, encoding="utf-8")

    sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
