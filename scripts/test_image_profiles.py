"""Offline checks of guest shape selection, before build tools or privileges."""
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest


class Profiles(unittest.TestCase):
    script = Path(__file__).resolve().with_name("prepare-rootfs.sh")

    def invoke(self, profile, *, home=None, probe=True, extra_env=None):
        env = {"PATH": "/usr/bin:/bin", "HOME": "/unused"}
        if profile is not None:
            env["HANZO_VM_PROFILE"] = profile
        if home:
            env["HANZO_VM_HOME"] = str(home)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["bash", str(self.script), *(["--print-packages"] if probe else [])],
            env=env, capture_output=True, text=True, timeout=5,
        )

    def test_base_is_unchanged_and_profiles_are_opt_in(self):
        base = self.invoke(None)
        self.assertEqual(base.returncode, 0)
        self.assertEqual(base.stdout, self.invoke("base").stdout)
        old = "ca-certificates curl git iproute2 iptables nftables openssh-client jq less procps xz-utils libgomp1 libatomic1"
        self.assertEqual(base.stdout.split(), old.split())
        coding = self.invoke("coding")
        self.assertEqual(coding.returncode, 0)
        self.assertEqual(coding.stdout.split(), old.split() + ["python3", "python3-pytest", "python3-numpy", "tmux"])
        k3s = self.invoke("k3s")
        self.assertEqual(k3s.returncode, 0)
        self.assertEqual(
            k3s.stdout.split(),
            old.split() + ["conntrack", "socat", "ethtool", "ipset", "util-linux", "mount", "e2fsprogs", "fuse-overlayfs"],
        )

    def test_no_arbitrary_package_or_default_overwrite(self):
        self.assertEqual(self.invoke("coding python3-dev").returncode, 2)
        self.assertEqual(self.invoke("k3s systemd").returncode, 2)
        for profile in ("coding", "k3s"):
            result = self.invoke(profile, probe=False)
            self.assertEqual(result.returncode, 2)
            self.assertIn("separate HANZO_VM_HOME", result.stderr)

    def test_k3s_static_binaries_require_pinned_sha256(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "out"
            fake = Path(tmp) / "k3s"
            fake.write_bytes(b"fake-k3s-binary")
            digest = hashlib.sha256(b"fake-k3s-binary").hexdigest()
            missing_sha = self.invoke("k3s", home=home, probe=False, extra_env={"K3S_BIN": str(fake)})
            self.assertEqual(missing_sha.returncode, 2)
            self.assertIn("K3S_SHA256", missing_sha.stderr)
            bad_sha = self.invoke(
                "k3s", home=home, probe=False, extra_env={"K3S_BIN": str(fake), "K3S_SHA256": "not-hex"},
            )
            self.assertEqual(bad_sha.returncode, 2)
            self.assertIn("64-hex", bad_sha.stderr)
            wrong = "0" * 64
            self.assertNotEqual(wrong, digest)
            mismatch = self.invoke(
                "k3s", home=home, probe=False, extra_env={"K3S_BIN": str(fake), "K3S_SHA256": wrong},
            )
            self.assertEqual(mismatch.returncode, 2)
            self.assertIn("SHA-256 mismatch", mismatch.stderr)
            zt_only_sha = self.invoke(
                "k3s", home=home, probe=False, extra_env={"ZT_SHA256": digest},
            )
            self.assertEqual(zt_only_sha.returncode, 2)
            self.assertIn("ZT_BIN", zt_only_sha.stderr)

    def test_cached_images_are_not_interchangeable(self):
        fixtures = self.script.parent / "fixtures"
        profiles = ("base", "coding", "k3s")
        for source in profiles:
            home = fixtures / source
            self.assertTrue((home / "rootfs.ext4").is_file())
            for requested in profiles:
                if source == requested:
                    continue
                result = self.invoke(requested, home=home, probe=False)
                self.assertEqual(result.returncode, 2)
                self.assertIn("cached rootfs profile differs", result.stderr)


if __name__ == "__main__":
    unittest.main()
