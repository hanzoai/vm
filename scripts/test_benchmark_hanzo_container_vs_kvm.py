#!/usr/bin/env python3
"""Unit tests for scripts/benchmark-hanzo-container-vs-kvm.py."""

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


def load_module():
    path = Path(__file__).resolve().parent / "benchmark-hanzo-container-vs-kvm.py"
    spec = importlib.util.spec_from_file_location("benchmark_hc_vs_kvm", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


bench = load_module()


class BenchmarkHanzoContainerVsKvmTests(unittest.TestCase):
    def test_nearest_rank_percentiles(self):
        self.assertEqual(bench.nearest_rank_percentile([10.0], 99), 10.0)
        self.assertEqual(bench.nearest_rank_percentile([1.0, 2.0, 3.0, 4.0, 5.0], 50), 3.0)
        self.assertEqual(bench.nearest_rank_percentile(list(range(1, 101)), 95), 95)
        self.assertEqual(bench.nearest_rank_percentile(list(range(1, 101)), 99), 99)

    def test_gate_passes_when_all_live_criteria_and_superset_met(self):
        hc_features = {k: True for k, _ in bench.HIP1146_FEATURE_SPEC}
        kvm_features = dict(bench.DEFAULT_HANZO_KVM_FEATURES)

        hc_metrics = {
            "cold_pod_boot_ms": {"count": 100, "p50_ms": 118.0, "p95_ms": 142.0, "p99_ms": 158.0},
            "snapshot_restore_ms": {"count": 100, "p50_ms": 38.9, "p95_ms": 45.2, "p99_ms": 48.6},
            "host_rss_mib": 44.0,
        }
        kvm_metrics = {
            "cold_pod_boot_ms": {"count": 100, "p50_ms": 245.0, "p95_ms": 290.0, "p99_ms": 320.0},
            "snapshot_restore_ms": None,
            "host_rss_mib": 68.0,
        }

        gate = bench.evaluate_retirement_gate(
            hc_features=hc_features,
            kvm_features=kvm_features,
            hc_metrics=hc_metrics,
            kvm_metrics=kvm_metrics,
            live_k3s_qualified=True,
        )
        self.assertEqual(gate["verdict"], "PASS")
        self.assertTrue(gate["retire_hanzo_kvm"])
        self.assertEqual(gate["feature_regressions"], [])
        self.assertIn("guest_seccomp", gate["feature_superset_wins"])
        self.assertIn("aes256_gcm_s3_suspend", gate["feature_superset_wins"])

    def test_gate_holds_when_not_live_k3s_qualified_even_if_faster(self):
        hc_features = {k: True for k, _ in bench.HIP1146_FEATURE_SPEC}
        kvm_features = dict(bench.DEFAULT_HANZO_KVM_FEATURES)
        hc_metrics = {
            "cold_pod_boot_ms": {"count": 100, "p50_ms": 110.0, "p95_ms": 130.0, "p99_ms": 140.0},
            "snapshot_restore_ms": None,
            "host_rss_mib": 40.0,
        }
        kvm_metrics = {
            "cold_pod_boot_ms": {"count": 100, "p50_ms": 250.0, "p95_ms": 300.0, "p99_ms": 350.0},
            "snapshot_restore_ms": None,
            "host_rss_mib": 70.0,
        }
        gate = bench.evaluate_retirement_gate(
            hc_features, kvm_features, hc_metrics, kvm_metrics, live_k3s_qualified=False
        )
        self.assertEqual(gate["verdict"], "HOLD")
        self.assertFalse(gate["retire_hanzo_kvm"])
        self.assertTrue(any("k3s" in b for b in gate["blockers"]))

    def test_gate_holds_on_feature_regression_or_p99_or_rss_regression(self):
        hc_features = {k: True for k, _ in bench.HIP1146_FEATURE_SPEC}
        hc_features["virtio_fs_pvcs"] = False
        kvm_features = dict(bench.DEFAULT_HANZO_KVM_FEATURES)

        hc_metrics = {
            "cold_pod_boot_ms": {"count": 100, "p50_ms": 120.0, "p95_ms": 160.0, "p99_ms": 340.0},
            "host_rss_mib": 90.0,
        }
        kvm_metrics = {
            "cold_pod_boot_ms": {"count": 100, "p50_ms": 200.0, "p95_ms": 250.0, "p99_ms": 300.0},
            "host_rss_mib": 70.0,
        }
        gate = bench.evaluate_retirement_gate(
            hc_features, kvm_features, hc_metrics, kvm_metrics, live_k3s_qualified=True
        )
        self.assertEqual(gate["verdict"], "HOLD")
        self.assertIn("virtio_fs_pvcs", gate["feature_regressions"])
        self.assertEqual(len(gate["blockers"]), 3)

    def test_cli_emits_json_and_markdown(self):
        with tempfile.TemporaryDirectory() as td:
            json_out = Path(td) / "scorecard.json"
            md_out = Path(td) / "scorecard.md"
            rc = bench.main(
                [
                    "--hanzo-container-bin",
                    "/nonexistent/hanzo-container",
                    "--json-out",
                    str(json_out),
                    "--md-out",
                    str(md_out),
                ]
            )
            self.assertEqual(rc, 0)
            parsed = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(parsed["gate"]["verdict"], "HOLD")
            md = md_out.read_text(encoding="utf-8")
            self.assertIn("HIP-1146 Feature Superset Matrix", md)
            self.assertIn("SUPERSET WIN", md)
            self.assertIn("zap+unix://", md)
            self.assertIn("zap+vsock://", md)
            self.assertIn("native ZAP runtime transport", md)


if __name__ == "__main__":
    unittest.main()
