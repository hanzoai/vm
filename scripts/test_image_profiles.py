"""Offline checks of guest shape selection, before build tools or privileges."""
from pathlib import Path
import subprocess
import unittest


class Profiles(unittest.TestCase):
    script = Path(__file__).resolve().with_name("prepare-rootfs.sh")

    def invoke(self, profile, *, home=None, probe=True):
        env = {"PATH": "/usr/bin:/bin", "HOME": "/unused"}
        if profile is not None:
            env["HANZO_VM_PROFILE"] = profile
        if home:
            env["HANZO_VM_HOME"] = str(home)
        return subprocess.run(
            ["bash", str(self.script), *(["--print-packages"] if probe else [])],
            env=env, capture_output=True, text=True, timeout=5,
        )

    def test_base_is_unchanged_and_coding_is_opt_in(self):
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
        self.assertEqual(k3s.stdout.split(), old.split() + ["conntrack", "socat", "kmod", "ethtool", "util-linux"])

    def test_no_arbitrary_package_or_default_overwrite(self):
        self.assertEqual(self.invoke("coding python3-dev").returncode, 2)
        self.assertIn("separate HANZO_VM_HOME", self.invoke("coding", probe=False).stderr)
        self.assertIn("separate HANZO_VM_HOME", self.invoke("k3s", probe=False).stderr)

    def test_cached_images_are_not_interchangeable(self):
        fixtures = self.script.parent / "fixtures"
        for source, requested in (("base", "coding"), ("coding", "base"), ("base", "k3s")):
            home = fixtures / source
            self.assertTrue((home / "rootfs.ext4").is_file())
            result = self.invoke(requested, home=home, probe=False)
            self.assertEqual(result.returncode, 2)
            self.assertIn("cached rootfs profile differs", result.stderr)


if __name__ == "__main__":
    unittest.main()
