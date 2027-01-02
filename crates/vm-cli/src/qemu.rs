//! Cross-architecture QEMU fallback backend.
//!
//! Same-architecture launches always run on the native pure-Rust hypervisor
//! (KVM, Apple Virtualization.framework, WHPX) with zero QEMU. When `--arch`
//! targets an architecture different from the host, this module invokes a
//! stripped, tuned QEMU TCG machine.

use std::process::Command;

use anyhow::{bail, Context, Result};

/// Target guest CPU architecture selectable via `--arch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TargetArch {
    X86_64,
    Aarch64,
}

impl TargetArch {
    pub(crate) fn parse(raw: &str) -> Result<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "amd64" | "x86_64" | "x86-64" => Ok(Self::X86_64),
            "arm64" | "aarch64" => Ok(Self::Aarch64),
            other => bail!("unsupported --arch '{other}' (expected amd64 or arm64)"),
        }
    }

    pub(crate) const fn host() -> Self {
        #[cfg(target_arch = "x86_64")]
        {
            Self::X86_64
        }
        #[cfg(target_arch = "aarch64")]
        {
            Self::Aarch64
        }
    }

    pub(crate) const fn is_cross_arch_from(self, host: Self) -> bool {
        (self as u8) != (host as u8)
    }

    pub(crate) const fn qemu_binary(self) -> &'static str {
        match self {
            Self::X86_64 => "qemu-system-x86_64",
            Self::Aarch64 => "qemu-system-aarch64",
        }
    }
}

/// Parameters for launching a cross-arch guest via stripped QEMU TCG.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct QemuConfig {
    pub target: TargetArch,
    pub cpus: usize,
    pub memory_mb: u64,
    pub kernel: String,
    pub rootfs: String,
    pub initrd: Option<String>,
    pub cmdline: String,
    pub read_only_rootfs: bool,
    pub enable_net: bool,
}

/// Resolve whether the requested `--arch` requires cross-arch QEMU relative to `host`.
/// Returns `None` for same-arch (native pure-Rust hypervisor, zero QEMU).
pub(crate) fn resolve_cross_arch(requested: Option<&str>, host: TargetArch) -> Result<Option<TargetArch>> {
    let Some(raw) = requested else {
        return Ok(None);
    };
    let target = TargetArch::parse(raw)?;
    if target.is_cross_arch_from(host) {
        Ok(Some(target))
    } else {
        Ok(None)
    }
}

/// Construct the exact stripped QEMU invocation `(program, args)` for a cross-arch launch.
pub(crate) fn build_argv(cfg: &QemuConfig) -> (String, Vec<String>) {
    let bin = cfg.target.qemu_binary().to_string();
    let mut args: Vec<String> = match cfg.target {
        TargetArch::X86_64 => vec![
            "-M".into(),
            "microvm,x-option-roms=off,pit=off,pic=off,rtc=off,acpi=off".into(),
            "-accel".into(),
            "tcg,thread=multi,tb-size=512".into(),
            "-nodefaults".into(),
            "-no-user-config".into(),
            "-nographic".into(),
            "-serial".into(),
            "stdio".into(),
        ],
        TargetArch::Aarch64 => vec![
            "-M".into(),
            "virt,acpi=off".into(),
            "-cpu".into(),
            "max".into(),
            "-accel".into(),
            "tcg,thread=multi,tb-size=512".into(),
            "-nodefaults".into(),
            "-no-user-config".into(),
            "-nographic".into(),
            "-serial".into(),
            "stdio".into(),
        ],
    };

    args.extend([
        "-no-reboot".into(),
        "-smp".into(),
        cfg.cpus.to_string(),
        "-m".into(),
        format!("{}M", cfg.memory_mb),
        "-kernel".into(),
        cfg.kernel.clone(),
        "-append".into(),
        cfg.cmdline.clone(),
    ]);

    if let Some(ref initrd) = cfg.initrd {
        args.extend(["-initrd".into(), initrd.clone()]);
    }

    let ro_flag = if cfg.read_only_rootfs { ",readonly=on" } else { "" };
    args.extend([
        "-drive".into(),
        format!("file={},if=none,format=raw,id=root{}", cfg.rootfs, ro_flag),
        "-device".into(),
        "virtio-blk-device,drive=root".into(),
        "-device".into(),
        "virtio-rng-device".into(),
    ]);

    if cfg.enable_net {
        args.extend([
            "-netdev".into(),
            "user,id=net0".into(),
            "-device".into(),
            "virtio-net-device,netdev=net0".into(),
        ]);
    }

    (bin, args)
}

/// Execute the cross-arch QEMU backend and return its exit code.
pub(crate) fn run(cfg: &QemuConfig) -> Result<i32> {
    let (bin, args) = build_argv(cfg);
    let status = Command::new(&bin)
        .args(&args)
        .status()
        .with_context(|| format!("failed to launch cross-arch QEMU binary '{bin}'"))?;
    Ok(status.code().unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cfg(target: TargetArch) -> QemuConfig {
        QemuConfig {
            target,
            cpus: 2,
            memory_mb: 512,
            kernel: "/tmp/kernel".into(),
            rootfs: "/tmp/rootfs.ext4".into(),
            initrd: None,
            cmdline: "console=ttyS0 root=/dev/vda rw".into(),
            read_only_rootfs: false,
            enable_net: false,
        }
    }

    #[test]
    fn same_arch_uses_native_hypervisor_without_qemu() {
        assert_eq!(resolve_cross_arch(None, TargetArch::Aarch64).unwrap(), None);
        assert_eq!(resolve_cross_arch(Some("arm64"), TargetArch::Aarch64).unwrap(), None);
        assert_eq!(resolve_cross_arch(Some("aarch64"), TargetArch::Aarch64).unwrap(), None);
        assert_eq!(resolve_cross_arch(Some("amd64"), TargetArch::X86_64).unwrap(), None);
        assert_eq!(resolve_cross_arch(Some("x86_64"), TargetArch::X86_64).unwrap(), None);
    }

    #[test]
    fn cross_arch_detects_mismatched_target() {
        assert_eq!(
            resolve_cross_arch(Some("amd64"), TargetArch::Aarch64).unwrap(),
            Some(TargetArch::X86_64)
        );
        assert_eq!(
            resolve_cross_arch(Some("arm64"), TargetArch::X86_64).unwrap(),
            Some(TargetArch::Aarch64)
        );
        assert!(resolve_cross_arch(Some("mips64"), TargetArch::Aarch64).is_err());
    }

    #[test]
    fn x86_64_cross_arch_argv_matches_tuned_flags() {
        let (bin, args) = build_argv(&sample_cfg(TargetArch::X86_64));
        assert_eq!(bin, "qemu-system-x86_64");
        assert_eq!(
            &args[..9],
            &[
                "-M",
                "microvm,x-option-roms=off,pit=off,pic=off,rtc=off,acpi=off",
                "-accel",
                "tcg,thread=multi,tb-size=512",
                "-nodefaults",
                "-no-user-config",
                "-nographic",
                "-serial",
                "stdio",
            ]
        );
        assert!(args.contains(&"virtio-blk-device,drive=root".to_string()));
        assert!(args.contains(&"virtio-rng-device".to_string()));
    }

    #[test]
    fn aarch64_cross_arch_argv_matches_tuned_flags() {
        let (bin, args) = build_argv(&sample_cfg(TargetArch::Aarch64));
        assert_eq!(bin, "qemu-system-aarch64");
        assert_eq!(
            &args[..11],
            &[
                "-M",
                "virt,acpi=off",
                "-cpu",
                "max",
                "-accel",
                "tcg,thread=multi,tb-size=512",
                "-nodefaults",
                "-no-user-config",
                "-nographic",
                "-serial",
                "stdio",
            ]
        );
        assert!(args.contains(&"virtio-blk-device,drive=root".to_string()));
        assert!(args.contains(&"virtio-rng-device".to_string()));
    }
}
