#!/usr/bin/env python3
"""Unit tests for scripts/benchmark-boot.py (no /dev/kvm required)."""

import importlib.util
from pathlib import Path
import unittest


def load_module():
    path = Path(__file__).resolve().parent / "benchmark-boot.py"
    spec = importlib.util.spec_from_file_location("benchmark_boot", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


bench = load_module()


class BenchmarkBootTests(unittest.TestCase):
    def test_percentile_math(self):
        self.assertEqual(bench.percentile([10.0], 95), 10.0)
        self.assertAlmostEqual(bench.percentile([1.0, 2.0, 3.0, 4.0, 5.0], 50), 3.0)
        self.assertAlmostEqual(bench.percentile([10.0, 20.0, 30.0, 40.0], 95), 38.5)
        self.assertAlmostEqual(bench.percentile([10.0, 20.0, 30.0, 40.0], 99), 39.7)

    def test_parse_linux_and_darwin_rss(self):
        linux_stderr = (
            "hanzo-vm-trace:   112.4ms guest vsock ready\n"
            "hanzo-vm-trace:   118.9ms command done\n"
            "hanzo-vm-trace:   126.4ms vm stopped\n"
            "hanzo-vm-bench-rss: 40960\n"
        )
        res = bench.parse_timed_run("marker-1\n", linux_stderr, "marker-1", "Linux")
        self.assertAlmostEqual(res["guest_ready_ms"], 112.4)
        self.assertAlmostEqual(res["command_done_ms"], 118.9)
        self.assertAlmostEqual(res["stop_reclaim_ms"], 7.5)
        self.assertEqual(res["peak_child_rss_bytes"], 40960 * 1024)

        darwin_stderr = (
            "hanzo-vm-trace:    84.0ms guest vsock ready\n"
            "hanzo-vm-trace:    90.0ms command done\n"
            "hanzo-vm-trace:    95.5ms vm stopped\n"
            "  52428800  maximum resident set size\n"
        )
        res_mac = bench.parse_timed_run("", darwin_stderr, "", "Darwin")
        self.assertAlmostEqual(res_mac["guest_ready_ms"], 84.0)
        self.assertAlmostEqual(res_mac["stop_reclaim_ms"], 5.5)
        self.assertEqual(res_mac["peak_child_rss_bytes"], 52428800)

    def test_marker_mismatch_rejected(self):
        stderr = (
            "hanzo-vm-trace:   100.0ms guest vsock ready\n"
            "hanzo-vm-bench-rss: 20480\n"
        )
        with self.assertRaises(RuntimeError):
            bench.parse_timed_run("wrong-marker", stderr, "expected-marker", "Linux")

    def test_missing_ready_trace_rejected(self):
        with self.assertRaises(RuntimeError):
            bench.parse_timed_run("", "hanzo-vm-bench-rss: 20480\n", "", "Linux")

    def test_memory_restore_capability_detection(self):
        self.assertTrue(bench.supports_memory_restore("Linux", "x86_64"))
        self.assertFalse(bench.supports_memory_restore("Linux", "aarch64"))
        self.assertFalse(bench.supports_memory_restore("Darwin", "arm64"))

    def test_summarize_structure(self):
        samples = [
            {
                "guest_ready_ms": 100.0,
                "command_done_ms": 110.0,
                "stop_reclaim_ms": 5.0,
                "wall_ms": 130.0,
                "peak_child_rss_bytes": 100 * 1024 * 1024,
            },
            {
                "guest_ready_ms": 120.0,
                "command_done_ms": 135.0,
                "stop_reclaim_ms": 10.0,
                "wall_ms": 160.0,
                "peak_child_rss_bytes": 120 * 1024 * 1024,
            },
        ]
        summary = bench.summarize(samples)
        self.assertEqual(summary["count"], 2)
        self.assertAlmostEqual(summary["guest_ready_ms"]["p50"], 110.0)
        self.assertAlmostEqual(summary["stop_reclaim_ms"]["p50"], 7.5)


if __name__ == "__main__":
    unittest.main()
