#!/usr/bin/env python3
"""Unit tests for the HIP-1146 §R9 native ZAP qualification harness."""

from __future__ import annotations

import importlib.util
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent / "qualify-hanzo-container-r9.py"
SPEC = importlib.util.spec_from_file_location("qualify_hanzo_container_r9", SCRIPT_PATH)
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class TestQualifyHanzoContainerR9(unittest.TestCase):
    def test_zap_payload_roundtrip_and_strict_validation(self) -> None:
        req = {"method": "Connect", "params": {"id": "pod-1"}}
        payload = MOD.encode_zap_payload(req, MOD.ZAP_UNIX_TRANSPORT)
        decoded = MOD.decode_zap_payload(payload, MOD.ZAP_UNIX_TRANSPORT)
        self.assertEqual(decoded, req)

        # Wrong transport rejected
        with self.assertRaises(ValueError):
            MOD.decode_zap_payload(payload, "zap+vsock")

        # Corrupted wire protocol rejected
        bad = bytes([6]) + b"zap-v9" + payload[7:]
        with self.assertRaises(ValueError):
            MOD.decode_zap_payload(bad, MOD.ZAP_UNIX_TRANSPORT)

    def test_nearest_rank_matches_hip1146_definition(self) -> None:
        samples = [i * 1_000_000 for i in range(1, 101)]
        self.assertEqual(MOD.nearest_rank_ms(samples, 50), 50.0)
        self.assertEqual(MOD.nearest_rank_ms(samples, 95), 95.0)
        self.assertEqual(MOD.nearest_rank_ms(samples, 99), 99.0)

    def test_oci_spec_builder_enforces_isolated_namespaces(self) -> None:
        spec = MOD.make_sandbox_oci_spec(["/bin/echo", "ok"], cpus=2, memory_mib=1024, pod_name="test-pod")
        ns_types = {ns["type"] for ns in spec["linux"]["namespaces"]}
        self.assertEqual(ns_types, {"pid", "ipc", "network"})
        self.assertTrue(spec["process"]["noNewPrivileges"])
        self.assertEqual(spec["linux"]["resources"]["cpu"]["quota"], 200_000)
        self.assertEqual(spec["linux"]["resources"]["memory"]["limit"], 1024 * 1024 * 1024)

    def test_simulated_zap_server_roundtrip(self) -> None:
        """Smoke test ZapUnixClient against a real hanzo-container --simulate serve process if built."""
        candidates = [
            Path("/home/z/work/hanzo/vm/target/release/hanzo-container"),
            SCRIPT_PATH.parent.parent / "target" / "release" / "hanzo-container",
            SCRIPT_PATH.parent.parent / "target" / "debug" / "hanzo-container",
        ]
        hc_bin = next((p for p in candidates if p.exists()), None)
        if hc_bin is None:
            self.skipTest("hanzo-container binary not built")

        with tempfile.TemporaryDirectory(prefix="hc-zap-py-test-") as td:
            tmp = Path(td)
            bundle = tmp / "bundle"
            MOD.write_oci_bundle(bundle, MOD.make_sandbox_oci_spec(["/bin/echo", "ok"]))
            sock = tmp / "test.sock"
            proc = subprocess.Popen(
                [str(hc_bin), "--simulate", "--id", "sim-1", "--state-dir", str(tmp), "serve", "--socket", str(sock)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            try:
                import time

                deadline = time.monotonic() + 5.0
                while not sock.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(sock.exists(), "ZAP socket did not appear")

                with MOD.ZapUnixClient(sock) as client:
                    conn = client.call_ok("Connect", {"id": "sim-1"})
                    self.assertEqual(conn["data"]["version"], 2)
                    client.call_ok("Create", {"id": "sim-1", "bundle": str(bundle)})
                    client.call_ok("Start", {"id": "sim-1", "exec_id": ""})
                    st = client.call_ok("Stats", {"id": "sim-1"})
                    self.assertEqual(st["data"]["sandbox_state"], "RUNNING")
                    client.call_ok("Pause", {"id": "sim-1"})
                    client.call_ok("Resume", {"id": "sim-1"})
                    client.call_ok("Kill", {"id": "sim-1", "exec_id": "", "signal": 9, "all": True})
                    client.call_ok("Delete", {"id": "sim-1", "exec_id": ""})
                    client.call_ok("Shutdown", {"id": "sim-1", "now": False})
            finally:
                MOD.stop_daemon_safely(proc)


if __name__ == "__main__":
    unittest.main()
