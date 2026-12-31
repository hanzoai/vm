//! OCI bundle (`config.json` / `spec.json`) parser, HIP-1146 policy validator,
//! and translator into `hanzoai/vm`'s microVM configuration (`VmPlan` -> `vm::VmConfigBuilder`).

use std::collections::{BTreeMap, HashMap};
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use vm::{MountCacheMode, MountConfig, Sandbox, VirtioFsCacheMode, VmConfigBuilder};
use vm_measure::{Cache, Log, Measurement};

use crate::capabilities::VmmBackend;
use crate::netns::{NetworkAttachmentPlan, NetworkPolicy};

/// CRI annotation keys produced by containerd / kubelet.
pub const CRI_CONTAINER_TYPE: &str = "io.kubernetes.cri.container-type";
pub const CRI_SANDBOX_ID: &str = "io.kubernetes.cri.sandbox-id";
pub const CRI_SANDBOX_NAME: &str = "io.kubernetes.cri.sandbox-name";
pub const CRI_SANDBOX_NAMESPACE: &str = "io.kubernetes.cri.sandbox-namespace";
pub const CRI_SANDBOX_UID: &str = "io.kubernetes.cri.sandbox-uid";
pub const CRI_CONTAINER_NAME: &str = "io.kubernetes.cri.container-name";
pub const CRI_IMAGE_NAME: &str = "io.kubernetes.cri.image-name";

/// A pod annotated `hanzo.ai/kernel: own` runs in a microVM or not at all. It
/// only narrows where the pod may run, so any pod may set it.
pub const KERNEL: &str = "hanzo.ai/kernel";
pub const KERNEL_OWN: &str = "own";

/// Confidential computing annotations selecting hardware attestation requirements.
pub const CONFIDENTIAL_WORKLOAD: &str = "hanzo.ai/confidential";
pub const ATTESTATION_PLATFORM: &str = "hanzo.ai/attestation-platform";

/// Workload-aware virtio-fs cache policy annotation (`"direct"` | `"writeback"`).
pub const VFS_CACHE: &str = "hanzo.ai/vfs-cache";

/// Shared `hanzo-vfs` read-only cache mount injection annotation (`"true"` | `"false"`).
pub const VFS_SHARED_CACHE: &str = "hanzo.ai/vfs-shared-cache";

/// Canonical host and guest mount path for the shared read-only `hanzo-vfs` cache.
pub const HANZO_VFS_CACHE_PATH: &str = "/var/cache/hanzo-vfs";

/// Namespaces whose build workspaces and shared caches default to `VirtioFsCacheMode::Writeback`.
pub const WRITEBACK_DEFAULT_NAMESPACES: &[&str] = &["hanzo-ci", "hanzo-sandboxes"];

/// Alternative CRI-O annotation keys accepted for compatibility.
const CRIO_CONTAINER_TYPE: &str = "io.kubernetes.cri-o.ContainerType";
const CRIO_SANDBOX_ID: &str = "io.kubernetes.cri-o.SandboxID";

/// Annotation prefixes stripped unconditionally per HIP-1146 §R4.1.
const STRIPPED_ANNOTATION_PREFIXES: &[&str] = &[
    "io.katacontainers.",
    "io.containerd.kata.",
    "io.hanzo.override.",
    "org.opencontainers.runtime.override.",
];

/// Exact untrusted annotation keys stripped per HIP-1146 §R4.1.
const STRIPPED_ANNOTATION_KEYS: &[&str] = &[
    "io.kubernetes.cri.untrusted-workload",
    "io.kubernetes.cri-o.TrustedSandbox",
];

/// Forbidden host directories per HIP-1146 §R4.3 / §R5.
/// Any bind/virtio-fs host source equal to, containing, or descending from these
/// paths is unconditionally rejected.
const FORBIDDEN_HOST_PREFIXES: &[&str] = &[
    "/dev",
    "/proc",
    "/sys",
    "/run",
    "/var/run",
    "/var/lib/containerd",
    "/var/lib/docker",
    "/var/lib/containers",
    "/etc/kubernetes",
    "/etc/rancher",
    "/etc/hanzo",
    "/var/lib/kubelet",
    "/var/lib/rancher",
    "/var/lib/hanzo/agent",
    "/var/lib/hanzo/k8s",
    "/var/lib/hanzo/k3s",
    "/opt/kata",
    "/etc/kata-containers",
    "/etc/libvirt",
    "/var/lib/libvirt",
    "/etc/containerd",
    "/etc/systemd",
    "/var/spool/cron",
    "/usr",
    "/boot",
    "/root",
    "/etc/ssh",
];

/// Runtime socket filenames/fragments always rejected even outside `/run`.
const FORBIDDEN_SOCKET_NAMES: &[&str] = &[
    "docker.sock",
    "containerd.sock",
    "crio.sock",
    "cri-dockerd.sock",
    "podman.sock",
    "kubelet.sock",
    "libvirt-sock",
    "libvirt-sock-ro",
    "libvirt-admin-sock",
];

/// Privileged Linux capabilities rejected by strict HIP-1146 policy (§R4.1).
const FORBIDDEN_CAPABILITIES: &[&str] = &[
    "CAP_SYS_ADMIN",
    "CAP_SYS_MODULE",
    "CAP_SYS_RAWIO",
    "CAP_SYS_PTRACE",
    "CAP_SYS_BOOT",
    "CAP_MAC_ADMIN",
    "CAP_MAC_OVERRIDE",
    "CAP_DAC_READ_SEARCH",
    "CAP_BPF",
    "CAP_PERFMON",
];

/// Virtual filesystem types handled purely inside the guest kernel.
const GUEST_VIRTUAL_FS_TYPES: &[&str] = &[
    "proc", "sysfs", "devpts", "mqueue", "cgroup", "cgroup2", "devtmpfs", "debugfs", "tracefs",
];

/// Default microVM shape when OCI `linux.resources` omits limits.
pub const DEFAULT_VCPUS: usize = 2;
pub const MIN_VCPUS: usize = 1;
pub const MAX_VCPUS: usize = 64;
pub const DEFAULT_MEMORY_MB: u64 = 1024;
pub const MIN_MEMORY_MB: u64 = 128;
pub const MAX_MEMORY_MB: u64 = 131_072; // 128 GiB

// ---------------------------------------------------------------------------
// Raw OCI runtime-spec v1.0 / v1.1 serde structs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciSpec {
    #[serde(default)]
    pub oci_version: String,
    #[serde(default)]
    pub process: Option<OciProcess>,
    #[serde(default)]
    pub root: Option<OciRoot>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub mounts: Vec<OciMount>,
    #[serde(default)]
    pub linux: Option<OciLinux>,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciProcess {
    #[serde(default)]
    pub terminal: bool,
    #[serde(default)]
    pub user: OciUser,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub capabilities: Option<OciCapabilities>,
    #[serde(default)]
    pub rlimits: Vec<OciRlimit>,
    #[serde(default)]
    pub no_new_privileges: bool,
    #[serde(default)]
    pub oom_score_adj: Option<i32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciUser {
    #[serde(default)]
    pub uid: u32,
    #[serde(default)]
    pub gid: u32,
    #[serde(default)]
    pub additional_gids: Vec<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciCapabilities {
    #[serde(default)]
    pub bounding: Vec<String>,
    #[serde(default)]
    pub effective: Vec<String>,
    #[serde(default)]
    pub inheritable: Vec<String>,
    #[serde(default)]
    pub permitted: Vec<String>,
    #[serde(default)]
    pub ambient: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciRlimit {
    #[serde(rename = "type")]
    pub rlimit_type: String,
    pub hard: u64,
    pub soft: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciRoot {
    pub path: String,
    #[serde(default)]
    pub readonly: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciMount {
    pub destination: String,
    #[serde(rename = "type", default)]
    pub mount_type: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub options: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciLinux {
    #[serde(default)]
    pub resources: Option<OciResources>,
    #[serde(default)]
    pub namespaces: Vec<OciNamespace>,
    #[serde(default)]
    pub seccomp: Option<OciSeccomp>,
    #[serde(default)]
    pub devices: Vec<OciDevice>,
    #[serde(default)]
    pub masked_paths: Vec<String>,
    #[serde(default)]
    pub readonly_paths: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciResources {
    #[serde(default)]
    pub cpu: Option<OciCpu>,
    #[serde(default)]
    pub memory: Option<OciMemory>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciCpu {
    #[serde(default)]
    pub shares: Option<u64>,
    #[serde(default)]
    pub quota: Option<i64>,
    #[serde(default)]
    pub period: Option<u64>,
    #[serde(default)]
    pub cpus: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciMemory {
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub reservation: Option<i64>,
    #[serde(default)]
    pub swap: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciNamespace {
    #[serde(rename = "type")]
    pub ns_type: String,
    #[serde(default)]
    pub path: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciSeccomp {
    #[serde(default)]
    pub default_action: String,
    #[serde(default)]
    pub architectures: Vec<String>,
    #[serde(default)]
    pub syscalls: Vec<OciSeccompSyscall>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciSeccompSyscall {
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub action: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciDevice {
    pub path: String,
    #[serde(rename = "type", default)]
    pub dev_type: String,
    #[serde(default)]
    pub major: i64,
    #[serde(default)]
    pub minor: i64,
}

// ---------------------------------------------------------------------------
// Translated, HIP-1146 validated types
// ---------------------------------------------------------------------------

/// CRI container role detected from OCI annotations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContainerRole {
    /// Pod sandbox pause container: boots and owns the microVM.
    Sandbox,
    /// Workload container: executes inside an existing Pod sandbox's microVM.
    Workload,
}

/// Guest seccomp enforcement state (closing Kata `runtime-rs` `Seccomp: 0` gap).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SeccompMode {
    /// OCI spec supplied a filtering seccomp profile (default action != allow-all).
    EnforcedOciProfile {
        default_action: String,
        rule_count: usize,
    },
    /// OCI spec omitted seccomp; runtime injects HIP-1146 default guest seccomp filter.
    RuntimeDefault,
}

/// HIP-1146 security policy controlling OCI translation & validation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityPolicy {
    /// Reject host-bound sockets and HIP-1146 §R4.3 / §R5 forbidden mount paths.
    pub enforce_forbidden_mounts: bool,
    /// Reject `hostPID`, `hostIPC`, `hostNetwork` namespaces.
    pub deny_host_namespaces: bool,
    /// Reject explicit host device passthrough (`linux.devices`, GPUs, `/dev/kvm`, etc.).
    pub deny_host_devices: bool,
    /// Reject dangerous privileged capabilities (`CAP_SYS_ADMIN`, etc.).
    pub deny_privileged_capabilities: bool,
    /// Enforce guest seccomp (reject `SCMP_ACT_ALLOW` unconfined profiles; synthesize RuntimeDefault if omitted).
    pub enforce_guest_seccomp: bool,
    /// Require `noNewPrivileges = true` on workload containers (forced if unset unless explicitly disabled in dev).
    pub enforce_no_new_privileges: bool,
    /// Network namespace policy.
    pub network: NetworkPolicy,
    /// Maximum vCPUs allowed per sandbox.
    pub max_vcpus: usize,
    /// Maximum memory in MiB allowed per sandbox.
    pub max_memory_mb: u64,
    /// Optional explicit allowlist of host directories permitted for virtio-fs mounts
    /// (e.g. `/var/lib/hanzo/disks`). Empty means any non-forbidden absolute host path is allowed.
    #[serde(default)]
    pub allowed_share_roots: Vec<PathBuf>,
    /// Require hardware confidential-computing attestation (SEV-SNP, TDX, or NVIDIA CC).
    #[serde(default)]
    pub require_hardware_attestation: bool,
    /// Allowed hardware attestation platforms for confidential workloads (empty = any non-None platform).
    #[serde(default)]
    pub allowed_attestation_platforms: Vec<vm_measure::attest::HardwarePlatform>,
    /// Require active PCIe/NVLink TDISP IO-TEE isolation for NVIDIA CC workloads.
    #[serde(default)]
    pub require_io_tee: bool,
    /// Host path for the unified read-only `hanzo-vfs` shared cache injected into
    /// `hanzo-ci` / `hanzo-sandboxes` pods or pods annotated `hanzo.ai/vfs-shared-cache: "true"`.
    #[serde(default = "default_vfs_shared_cache_host_path")]
    pub vfs_shared_cache_host_path: PathBuf,
}

fn default_vfs_shared_cache_host_path() -> PathBuf {
    PathBuf::from(HANZO_VFS_CACHE_PATH)
}

impl Default for SecurityPolicy {
    fn default() -> Self {
        Self::hip1146_strict()
    }
}

impl SecurityPolicy {
    /// Strict production HIP-1146 policy.
    pub fn hip1146_strict() -> Self {
        Self {
            enforce_forbidden_mounts: true,
            deny_host_namespaces: true,
            deny_host_devices: true,
            deny_privileged_capabilities: true,
            enforce_guest_seccomp: true,
            enforce_no_new_privileges: true,
            network: NetworkPolicy::default(),
            max_vcpus: MAX_VCPUS,
            max_memory_mb: MAX_MEMORY_MB,
            allowed_share_roots: Vec::new(),
            require_hardware_attestation: false,
            allowed_attestation_platforms: Vec::new(),
            require_io_tee: false,
            vfs_shared_cache_host_path: default_vfs_shared_cache_host_path(),
        }
    }
}

/// Rootfs definition translated from OCI `root`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootfsSpec {
    pub path: PathBuf,
    pub readonly: bool,
}

/// Guest-local memory-backed tmpfs mount.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TmpfsMount {
    pub destination: String,
    pub options: Vec<String>,
    pub size_bytes: Option<u64>,
    pub read_only: bool,
}

/// Guest virtual filesystem mount (`proc`, `sysfs`, `devpts`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestVirtualMount {
    pub destination: String,
    pub fs_type: String,
    pub options: Vec<String>,
}

/// Validated virtio-fs host directory / PVC mount.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedMount {
    pub host_path: String,
    pub guest_path: String,
    pub read_only: bool,
    pub source_kind: SharedMountKind,
    #[serde(default)]
    pub cache_mode: VirtioFsCacheMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SharedMountKind {
    VirtioFs,
    BindToVirtioFs,
}

impl From<&SharedMount> for MountConfig {
    fn from(m: &SharedMount) -> Self {
        MountConfig {
            host_path: m.host_path.clone(),
            guest_path: m.guest_path.clone(),
            read_only: m.read_only,
            cache_mode: Some(MountCacheMode::from(m.cache_mode)),
        }
    }
}

/// Categorized mounts extracted from an OCI spec.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranslatedMounts {
    pub rootfs: RootfsSpec,
    pub virtio_fs: Vec<SharedMount>,
    pub tmpfs: Vec<TmpfsMount>,
    pub guest_virtual: Vec<GuestVirtualMount>,
}

/// Translated process configuration ready for `vm-proto` vsock or Linux namespace execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessPlan {
    pub args: Vec<String>,
    pub env: HashMap<String, String>,
    pub cwd: String,
    pub user: OciUser,
    pub no_new_privileges: bool,
    pub rlimits: Vec<OciRlimit>,
    pub terminal: bool,
    pub seccomp: SeccompMode,
    /// Unpacked OCI bundle rootfs directory for workload containers (omitted for sandbox pause).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs: Option<PathBuf>,
    /// Whether the container rootfs is configured read-only (`root.readonly`).
    #[serde(default)]
    pub readonly_rootfs: bool,
    /// Validated bind/virtio-fs mounts attached to this workload container.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<SharedMount>,
}

/// Host assets required to instantiate a real `vm::Sandbox`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmAssets {
    pub kernel_path: PathBuf,
    pub rootfs_image_path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initrd_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbd_uri: Option<String>,
    #[serde(default)]
    pub verbose_console: bool,
}

impl VmAssets {
    /// Default asset locations under `vm::default_data_dir()`.
    pub fn default_from_data_dir() -> Self {
        let base = PathBuf::from(vm::default_data_dir());
        Self {
            kernel_path: base.join("Image"),
            rootfs_image_path: base.join("rootfs.ext4"),
            initrd_path: None,
            nbd_uri: None,
            verbose_console: false,
        }
    }
}

/// Complete translated microVM & container plan produced from an OCI bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmPlan {
    pub container_id: String,
    pub role: ContainerRole,
    pub sandbox_id: String,
    pub sandbox_name: Option<String>,
    pub sandbox_namespace: Option<String>,
    pub container_name: Option<String>,
    pub image_name: Option<String>,
    pub hostname: Option<String>,
    pub backend: VmmBackend,
    pub cpus: usize,
    pub memory_mb: u64,
    pub process: ProcessPlan,
    pub mounts: TranslatedMounts,
    pub network: Option<NetworkAttachmentPlan>,
    pub annotations: BTreeMap<String, String>,
    pub stripped_annotations: Vec<String>,
    pub spec_sha384: String,
}

impl VmPlan {
    /// Whether the pod asked for a kernel of its own.
    pub fn own_kernel(&self) -> bool {
        self.annotations.get(KERNEL).is_some_and(|v| v == KERNEL_OWN)
    }

    /// Whether the pod requested confidential hardware-attested execution.
    pub fn is_confidential(&self) -> bool {
        self.annotations
            .get(CONFIDENTIAL_WORKLOAD)
            .is_some_and(|v| matches!(v.as_str(), "true" | "1" | "required"))
            || self
                .annotations
                .get(ATTESTATION_PLATFORM)
                .and_then(|v| vm_measure::attest::HardwarePlatform::from_label(v).ok())
                .is_some_and(|p| p.is_confidential())
    }

    /// Build the [`vm_measure::attest::AttestationPolicy`] for this plan against
    /// `expected_launch_digest` and the active [`SecurityPolicy`].
    pub fn attestation_policy(
        &self,
        expected_launch_digest: &str,
        policy: &SecurityPolicy,
    ) -> Result<vm_measure::attest::AttestationPolicy> {
        let require_confidential = policy.require_hardware_attestation || self.is_confidential();
        let mut allowed_platforms = policy.allowed_attestation_platforms.clone();
        if let Some(raw) = self.annotations.get(ATTESTATION_PLATFORM) {
            let requested = vm_measure::attest::HardwarePlatform::from_label(raw)?;
            if require_confidential && !requested.is_confidential() {
                bail!("confidential workload cannot request attestation platform 'none'");
            }
            if !allowed_platforms.is_empty() && !allowed_platforms.contains(&requested) {
                bail!(
                    "requested attestation platform '{}' is disallowed by SecurityPolicy",
                    requested.label()
                );
            }
            allowed_platforms = vec![requested];
        }
        Ok(vm_measure::attest::AttestationPolicy {
            expected_launch_digest: expected_launch_digest.to_string(),
            require_confidential,
            allowed_platforms,
            require_io_tee: policy.require_io_tee,
        })
    }

    /// Verify a hardware attestation quote against this plan's launch digest and policy.
    pub fn verify_hardware_attestation(
        &self,
        quote: &vm_measure::attest::AttestationQuote,
        expected_launch_digest: &str,
        policy: &SecurityPolicy,
    ) -> Result<vm_measure::attest::VerifiedAttestation> {
        let attest_policy = self.attestation_policy(expected_launch_digest, policy)?;
        vm_measure::attest::verify_attestation_quote(quote, &attest_policy)
    }

    /// Parse an OCI `config.json` (or `spec.json`) inside `bundle_dir` and translate it.
    pub fn from_bundle_dir(
        container_id: &str,
        bundle_dir: &Path,
        policy: &SecurityPolicy,
    ) -> Result<Self> {
        let config_path = if bundle_dir.join("config.json").exists() {
            bundle_dir.join("config.json")
        } else if bundle_dir.join("spec.json").exists() {
            bundle_dir.join("spec.json")
        } else {
            bail!(
                "OCI bundle '{}' contains neither config.json nor spec.json",
                bundle_dir.display()
            );
        };
        let raw = std::fs::read(&config_path)
            .with_context(|| format!("reading OCI spec {}", config_path.display()))?;
        let spec: OciSpec = serde_json::from_slice(&raw)
            .with_context(|| format!("parsing OCI spec {}", config_path.display()))?;
        Self::from_oci_spec(container_id, bundle_dir, &spec, &raw, policy)
    }

    /// Translate an in-memory `OciSpec` with HIP-1146 enforcement.
    pub fn from_oci_spec(
        container_id: &str,
        bundle_dir: &Path,
        spec: &OciSpec,
        raw_spec_bytes: &[u8],
        policy: &SecurityPolicy,
    ) -> Result<Self> {
        ensure!(!container_id.is_empty(), "container_id must not be empty");

        // 1. Strip untrusted / Kata override annotations (HIP-1146 §R4.1).
        let (annotations, stripped_annotations) = sanitize_annotations(&spec.annotations);

        // 2. Detect CRI role & sandbox binding.
        let (role, sandbox_id) = detect_cri_role(container_id, &annotations)?;

        // 3. Enforce host namespace & host device prohibitions (HIP-1146 §R4.1).
        if let Some(ref linux) = spec.linux {
            if policy.deny_host_devices && !linux.devices.is_empty() {
                let paths: Vec<&str> = linux.devices.iter().map(|d| d.path.as_str()).collect();
                bail!(
                    "HIP-1146 §R4.1 violation: host device passthrough is forbidden: {:?}",
                    paths
                );
            }
            if policy.deny_host_namespaces {
                enforce_isolated_namespaces(&linux.namespaces)?;
            }
        }

        // 4. Translate resources -> vCPUs & memory MiB.
        let (cpus, memory_mb) = translate_resources(
            spec.linux.as_ref().and_then(|l| l.resources.as_ref()),
            policy,
        )?;

        // 5. Translate & validate process (args, env, cwd, uid/gid, rlimits, caps, seccomp).
        let mut process = translate_process(
            spec.process.as_ref(),
            spec.linux.as_ref().and_then(|l| l.seccomp.as_ref()),
            role,
            policy,
        )?;

        // 6. Classify & validate mounts (rootfs, virtio-fs, tmpfs, guest virtual, reject forbidden).
        let sandbox_uid = annotations.get(CRI_SANDBOX_UID).map(String::as_str);
        let sandbox_namespace = annotations.get(CRI_SANDBOX_NAMESPACE).cloned();
        let vfs_cache_override = parse_vfs_cache_annotation(&annotations)?;
        let wants_shared_cache =
            wants_vfs_shared_cache(&annotations, sandbox_namespace.as_deref())?;
        let mut mounts = translate_mounts(
            bundle_dir,
            spec.root.as_ref(),
            &spec.mounts,
            sandbox_uid,
            Some(&sandbox_id),
            sandbox_namespace.as_deref(),
            vfs_cache_override,
            policy,
        )?;
        let mut is_private_checks = false;
        if role == ContainerRole::Workload {
            process.rootfs = Some(mounts.rootfs.path.clone());
            process.readonly_rootfs = mounts.rootfs.readonly;
            process.mounts = mounts.virtio_fs.clone();
            if crate::checks::requested(&process) {
                is_private_checks = true;
                crate::checks::validate(&process, sandbox_uid, &sandbox_id)?;
                mounts.rootfs.readonly = true;
                for m in &mut mounts.virtio_fs {
                    if crate::checks::force_readonly(&process, &m.guest_path) {
                        m.read_only = true;
                    }
                }
                process.mounts.clone_from(&mounts.virtio_fs);
                process.readonly_rootfs = true;
            }
        }
        if !is_private_checks && wants_shared_cache {
            maybe_inject_vfs_shared_cache(
                &mut mounts.virtio_fs,
                &policy.vfs_shared_cache_host_path,
                vfs_cache_override,
                policy.enforce_forbidden_mounts,
            )?;
            if role == ContainerRole::Workload {
                process.mounts.clone_from(&mounts.virtio_fs);
            }
        }

        // 7. Build CNI network attachment plan for Pod sandboxes.
        let network = if role == ContainerRole::Sandbox {
            let net_ns = spec
                .linux
                .as_ref()
                .and_then(|l| l.namespaces.iter().find(|n| n.ns_type == "network"));
            let plan = NetworkAttachmentPlan::build(
                &sandbox_id,
                net_ns.is_some(),
                net_ns.and_then(|n| n.path.as_deref()),
                cpus,
                &policy.network,
            )?;
            Some(plan)
        } else {
            None
        };

        let spec_sha384 = vm_measure::Digest::of(raw_spec_bytes).hex();

        Ok(Self {
            container_id: container_id.to_string(),
            role,
            sandbox_id,
            sandbox_name: annotations.get(CRI_SANDBOX_NAME).cloned(),
            sandbox_namespace,
            container_name: annotations.get(CRI_CONTAINER_NAME).cloned(),
            image_name: annotations.get(CRI_IMAGE_NAME).cloned(),
            hostname: spec.hostname.clone(),
            backend: VmmBackend::host_default(),
            cpus,
            memory_mb,
            process,
            mounts,
            network,
            annotations,
            stripped_annotations,
            spec_sha384,
        })
    }

    /// Translate this plan into a real `hanzoai/vm` [`VmConfigBuilder`].
    pub fn to_vm_config_builder(
        &self,
        assets: &VmAssets,
        network_fd: Option<i32>,
    ) -> Result<VmConfigBuilder> {
        let mut builder = Sandbox::builder()
            .kernel(assets.kernel_path.to_string_lossy().to_string())
            .rootfs(assets.rootfs_image_path.to_string_lossy().to_string())
            .cpus(self.cpus)
            .memory_mb(self.memory_mb)
            .console(false)
            .verbose(assets.verbose_console)
            .sync_disk(false);

        if let Some(ref initrd) = assets.initrd_path {
            builder = builder.initrd(initrd.to_string_lossy().to_string());
        }
        if let Some(ref nbd) = assets.nbd_uri {
            builder = builder.nbd_uri(nbd.clone());
        }
        if let Some(fd) = network_fd {
            builder = builder.network_fd(fd);
        }
        for mount in &self.mounts.virtio_fs {
            builder = builder.mount(MountConfig::from(mount));
        }

        Ok(builder)
    }

    /// Compute a SHA-384 extend-only `vm-measure` measurement over the launch assets
    /// and OCI workload identity.
    pub fn measure(&self, assets: &VmAssets, cache: &mut Cache) -> Result<Measurement> {
        let mut launch = Log::default();
        measure_file_or_ref(&mut launch, "kernel", "kernel-ref", &assets.kernel_path, cache)?;
        launch.text("cmdline", &vm::command_line(assets.verbose_console, false));
        if let Some(ref initrd) = assets.initrd_path {
            measure_file_or_ref(&mut launch, "initrd", "initrd-ref", initrd, cache)?;
        }
        measure_file_or_ref(
            &mut launch,
            "root",
            "root-ref",
            &assets.rootfs_image_path,
            cache,
        )?;
        launch.text(
            "shape",
            &format!(
                "backend={} cpus={} memory={}MB",
                self.backend, self.cpus, self.memory_mb
            ),
        );

        let mut workload = Log::default();
        workload.text("sandbox_id", &self.sandbox_id);
        workload.text("oci_spec_sha384", &self.spec_sha384);
        if let Some(ref image) = self.image_name {
            workload.text("image", image);
        }
        workload.text(
            "seccomp",
            match &self.process.seccomp {
                SeccompMode::RuntimeDefault => "runtime-default",
                SeccompMode::EnforcedOciProfile { default_action, .. } => default_action.as_str(),
            },
        );
        cache.save();

        Ok(Measurement {
            launch,
            workload,
            hardware: vm_measure::attest::Status::default(),
        })
    }
}

fn measure_file_or_ref(
    log: &mut Log,
    file_name: &str,
    ref_name: &str,
    path: &Path,
    cache: &mut Cache,
) -> Result<()> {
    match log.file(file_name, path, cache) {
        Ok(()) => Ok(()),
        Err(err) => {
            if err
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            {
                log.text(ref_name, &path.display().to_string());
                Ok(())
            } else {
                Err(err)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn sanitize_annotations(
    input: &BTreeMap<String, String>,
) -> (BTreeMap<String, String>, Vec<String>) {
    let mut kept = BTreeMap::new();
    let mut stripped = Vec::new();
    for (k, v) in input {
        let is_forbidden = STRIPPED_ANNOTATION_PREFIXES
            .iter()
            .any(|p| k.starts_with(p))
            || STRIPPED_ANNOTATION_KEYS.contains(&k.as_str());
        if is_forbidden {
            stripped.push(k.clone());
        } else {
            kept.insert(k.clone(), v.clone());
        }
    }
    (kept, stripped)
}

fn detect_cri_role(
    container_id: &str,
    annotations: &BTreeMap<String, String>,
) -> Result<(ContainerRole, String)> {
    let raw_type = annotations
        .get(CRI_CONTAINER_TYPE)
        .or_else(|| annotations.get(CRIO_CONTAINER_TYPE))
        .map(String::as_str);

    match raw_type {
        Some("sandbox") | None => Ok((ContainerRole::Sandbox, container_id.to_string())),
        Some("container") => {
            let sandbox_id = annotations
                .get(CRI_SANDBOX_ID)
                .or_else(|| annotations.get(CRIO_SANDBOX_ID))
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "CRI workload container '{}' missing required '{}' annotation",
                        container_id,
                        CRI_SANDBOX_ID
                    )
                })?;
            Ok((ContainerRole::Workload, sandbox_id.to_string()))
        }
        Some(other) => bail!(
            "unsupported CRI container-type annotation '{other}' (expected 'sandbox' or 'container')"
        ),
    }
}

fn enforce_isolated_namespaces(namespaces: &[OciNamespace]) -> Result<()> {
    let has_pid = namespaces.iter().any(|n| n.ns_type == "pid");
    let has_ipc = namespaces.iter().any(|n| n.ns_type == "ipc");
    if !has_pid {
        bail!("HIP-1146 §R4.1 violation: hostPID is forbidden (missing isolated pid namespace)");
    }
    if !has_ipc {
        bail!("HIP-1146 §R4.1 violation: hostIPC is forbidden (missing isolated ipc namespace)");
    }
    for ns in namespaces {
        if let Some(ref path) = ns.path {
            if (ns.ns_type == "pid" && path == "/proc/1/ns/pid")
                || (ns.ns_type == "ipc" && path == "/proc/1/ns/ipc")
                || (ns.ns_type == "mount" && path == "/proc/1/ns/mnt")
            {
                bail!(
                    "HIP-1146 §R4.1 violation: sharing host {} namespace ('{}') is forbidden",
                    ns.ns_type,
                    path
                );
            }
        }
    }
    Ok(())
}

fn translate_resources(
    resources: Option<&OciResources>,
    policy: &SecurityPolicy,
) -> Result<(usize, u64)> {
    let mut cpus = DEFAULT_VCPUS;
    let mut memory_mb = DEFAULT_MEMORY_MB;

    if let Some(res) = resources {
        if let Some(ref cpu) = res.cpu {
            if let Some(quota) = cpu.quota {
                if quota > 0 {
                    let period = cpu.period.filter(|&p| p > 0).unwrap_or(100_000);
                    let computed = (quota as u64).div_ceil(period);
                    cpus = (computed as usize).clamp(MIN_VCPUS, policy.max_vcpus);
                }
            }
        }
        if let Some(ref mem) = res.memory {
            if let Some(limit) = mem.limit {
                if limit > 0 {
                    let mib = (limit as u64).div_ceil(1024 * 1024);
                    if mib > policy.max_memory_mb {
                        bail!(
                            "requested memory {} MiB exceeds policy maximum {} MiB",
                            mib,
                            policy.max_memory_mb
                        );
                    }
                    memory_mb = mib.max(MIN_MEMORY_MB);
                }
            }
        }
    }

    Ok((cpus, memory_mb))
}

fn translate_process(
    process: Option<&OciProcess>,
    seccomp: Option<&OciSeccomp>,
    role: ContainerRole,
    policy: &SecurityPolicy,
) -> Result<ProcessPlan> {
    // Check forbidden capabilities (HIP-1146 §R4.1) without cloning `OciProcess`.
    if policy.deny_privileged_capabilities {
        if let Some(caps) = process.and_then(|p| p.capabilities.as_ref()) {
            for cap in caps
                .effective
                .iter()
                .chain(caps.permitted.iter())
                .chain(caps.bounding.iter())
                .chain(caps.ambient.iter())
            {
                if FORBIDDEN_CAPABILITIES.contains(&cap.as_str()) {
                    bail!("HIP-1146 §R4.1 violation: privileged capability '{cap}' is forbidden");
                }
            }
        }
    }

    // Seccomp enforcement: never allow `Seccomp: 0` / unconfined under strict HIP-1146.
    let seccomp_mode = match seccomp {
        Some(sc) => {
            if policy.enforce_guest_seccomp
                && (sc.default_action.is_empty()
                    || sc.default_action == "SCMP_ACT_ALLOW" && sc.syscalls.is_empty())
            {
                bail!(
                    "HIP-1146 violation: unconfined seccomp profile (defaultAction='{}', 0 rules) is rejected",
                    sc.default_action
                );
            }
            SeccompMode::EnforcedOciProfile {
                default_action: sc.default_action.clone(),
                rule_count: sc.syscalls.len(),
            }
        }
        None => SeccompMode::RuntimeDefault,
    };

    let no_new_privileges = if policy.enforce_no_new_privileges && role == ContainerRole::Workload {
        true
    } else {
        process.is_some_and(|p| p.no_new_privileges)
    };

    let raw_env = process.map(|p| p.env.as_slice()).unwrap_or(&[]);
    let mut env = HashMap::with_capacity(raw_env.len());
    for entry in raw_env {
        if let Some((k, v)) = entry.split_once('=') {
            env.insert(k.to_string(), v.to_string());
        }
    }

    let raw_args = process.map(|p| p.args.as_slice()).unwrap_or(&[]);
    let args = if raw_args.is_empty() {
        if role == ContainerRole::Sandbox {
            vec!["/pause".to_string()]
        } else {
            bail!("OCI process.args must not be empty for workload container");
        }
    } else {
        raw_args.to_vec()
    };

    let cwd = match process.map(|p| p.cwd.as_str()) {
        Some(c) if !c.is_empty() => c.to_string(),
        _ => "/".to_string(),
    };

    Ok(ProcessPlan {
        args,
        env,
        cwd,
        user: process.map(|p| p.user.clone()).unwrap_or_default(),
        no_new_privileges,
        rlimits: process.map(|p| p.rlimits.clone()).unwrap_or_default(),
        terminal: process.is_some_and(|p| p.terminal),
        seccomp: seccomp_mode,
        rootfs: None,
        readonly_rootfs: false,
        mounts: Vec::new(),
    })
}

/// Parse the `hanzo.ai/vfs-cache` pod annotation (`"direct"` | `"writeback"`).
pub fn parse_vfs_cache_annotation(
    annotations: &BTreeMap<String, String>,
) -> Result<Option<VirtioFsCacheMode>> {
    let Some(raw) = annotations.get(VFS_CACHE) else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("direct") {
        Ok(Some(VirtioFsCacheMode::Direct))
    } else if trimmed.eq_ignore_ascii_case("writeback") {
        Ok(Some(VirtioFsCacheMode::Writeback))
    } else {
        bail!(
            "invalid '{}' annotation '{}': expected 'direct' or 'writeback'",
            VFS_CACHE,
            raw
        );
    }
}

/// Whether the pod belongs to a namespace whose build workspaces and shared caches
/// default to [`VirtioFsCacheMode::Writeback`].
pub fn is_writeback_namespace(namespace: Option<&str>) -> bool {
    namespace.is_some_and(|ns| WRITEBACK_DEFAULT_NAMESPACES.contains(&ns))
}

/// Whether a path points at the shared `hanzo-vfs` dependency cache tree.
pub fn is_hanzo_vfs_cache_path(path: &str) -> bool {
    path == HANZO_VFS_CACHE_PATH
        || path
            .strip_prefix(HANZO_VFS_CACHE_PATH)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Whether this pod should receive the read-only host `/var/cache/hanzo-vfs` mount
/// over native virtio-fs.
pub fn wants_vfs_shared_cache(
    annotations: &BTreeMap<String, String>,
    namespace: Option<&str>,
) -> Result<bool> {
    if let Some(raw) = annotations.get(VFS_SHARED_CACHE) {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("true") || trimmed == "1" {
            return Ok(true);
        }
        if trimmed.eq_ignore_ascii_case("false") || trimmed == "0" {
            return Ok(false);
        }
        bail!(
            "invalid '{}' annotation '{}': expected 'true' or 'false'",
            VFS_SHARED_CACHE,
            raw
        );
    }
    Ok(is_writeback_namespace(namespace))
}

fn is_kubelet_system_mount(guest_path: &str) -> bool {
    matches!(
        guest_path,
        "/etc/resolv.conf" | "/etc/hosts" | "/etc/hostname" | "/dev/termination-log"
    ) || guest_path.starts_with("/var/run/secrets/")
}

/// Choose the per-mount [`VirtioFsCacheMode`] for a validated virtio-fs mount:
/// - Explicit `hanzo.ai/vfs-cache` pod annotation takes precedence.
/// - Read-only `/var/cache/hanzo-vfs` mounts default to `Writeback`.
/// - Read-write build workspaces in `hanzo-ci` / `hanzo-sandboxes` default to `Writeback`.
/// - All other mounts (including stateful DB PVCs) default to `Direct`.
pub fn resolve_mount_cache_mode(
    explicit_override: Option<VirtioFsCacheMode>,
    namespace: Option<&str>,
    host_path: &str,
    guest_path: &str,
    read_only: bool,
) -> VirtioFsCacheMode {
    if let Some(mode) = explicit_override {
        return mode;
    }
    if read_only && (is_hanzo_vfs_cache_path(host_path) || is_hanzo_vfs_cache_path(guest_path)) {
        return VirtioFsCacheMode::Writeback;
    }
    if !read_only && is_writeback_namespace(namespace) && !is_kubelet_system_mount(guest_path) {
        return VirtioFsCacheMode::Writeback;
    }
    VirtioFsCacheMode::Direct
}

/// Inject the read-only host `hanzo-vfs` shared cache directory over native virtio-fs
/// when the host directory exists and the pod has not already mounted `/var/cache/hanzo-vfs`.
fn maybe_inject_vfs_shared_cache(
    virtio_fs: &mut Vec<SharedMount>,
    host_cache_dir: &Path,
    explicit_override: Option<VirtioFsCacheMode>,
    enforce_forbidden_mounts: bool,
) -> Result<()> {
    if virtio_fs
        .iter()
        .any(|m| m.guest_path == HANZO_VFS_CACHE_PATH)
    {
        return Ok(());
    }
    if !host_cache_dir.is_dir() {
        return Ok(());
    }
    let normalized = normalize_absolute_path(&host_cache_dir.to_string_lossy())?;
    if enforce_forbidden_mounts {
        check_forbidden_path(&normalized)?;
        if let Ok(canon) = std::fs::canonicalize(&normalized) {
            check_forbidden_path(&canon.to_string_lossy())?;
        }
    }
    virtio_fs.push(SharedMount {
        host_path: normalized,
        guest_path: HANZO_VFS_CACHE_PATH.to_string(),
        read_only: true,
        source_kind: SharedMountKind::VirtioFs,
        cache_mode: explicit_override.unwrap_or(VirtioFsCacheMode::Writeback),
    });
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn translate_mounts(
    bundle_dir: &Path,
    root: Option<&OciRoot>,
    mounts: &[OciMount],
    sandbox_uid: Option<&str>,
    sandbox_id: Option<&str>,
    sandbox_namespace: Option<&str>,
    vfs_cache_override: Option<VirtioFsCacheMode>,
    policy: &SecurityPolicy,
) -> Result<TranslatedMounts> {
    let rootfs = match root {
        Some(r) => {
            let raw = Path::new(&r.path);
            let resolved = if raw.is_absolute() {
                raw.to_path_buf()
            } else {
                bundle_dir.join(raw)
            };
            RootfsSpec {
                path: resolved,
                readonly: r.readonly,
            }
        }
        None => RootfsSpec {
            path: bundle_dir.join("rootfs"),
            readonly: true,
        },
    };

    let mut virtio_fs = Vec::new();
    let mut tmpfs = Vec::new();
    let mut guest_virtual = Vec::new();

    for m in mounts {
        ensure!(
            !m.destination.is_empty() && m.destination.starts_with('/'),
            "mount destination must be an absolute path: '{}'",
            m.destination
        );

        let is_bind =
            m.mount_type == "bind" || m.options.iter().any(|o| o == "bind" || o == "rbind");
        let is_virtiofs = m.mount_type == "virtiofs" || m.mount_type == "virtio-fs";

        if m.mount_type == "tmpfs" {
            let size_bytes = parse_tmpfs_size(&m.options);
            let read_only = is_mount_readonly(&m.options, false);
            tmpfs.push(TmpfsMount {
                destination: m.destination.clone(),
                options: m.options.clone(),
                size_bytes,
                read_only,
            });
            continue;
        }

        if GUEST_VIRTUAL_FS_TYPES.contains(&m.mount_type.as_str()) && !is_bind {
            guest_virtual.push(GuestVirtualMount {
                destination: m.destination.clone(),
                fs_type: m.mount_type.clone(),
                options: m.options.clone(),
            });
            continue;
        }

        if is_virtiofs || is_bind {
            if policy.enforce_forbidden_mounts {
                validate_host_mount_source_for_sandbox(
                    &m.source,
                    &policy.allowed_share_roots,
                    sandbox_uid,
                    sandbox_id,
                )?;
            }
            // HIP-1146 §R3: mount read-only by default unless `rw` explicitly requested.
            let read_only = is_mount_readonly(&m.options, true);
            let host_path = normalize_absolute_path(&m.source)?;
            let cache_mode = resolve_mount_cache_mode(
                vfs_cache_override,
                sandbox_namespace,
                &host_path,
                &m.destination,
                read_only,
            );
            virtio_fs.push(SharedMount {
                host_path,
                guest_path: m.destination.clone(),
                read_only,
                source_kind: if is_virtiofs {
                    SharedMountKind::VirtioFs
                } else {
                    SharedMountKind::BindToVirtioFs
                },
                cache_mode,
            });
            continue;
        }

        // Unknown non-bind filesystem types with a host path source must still be validated.
        if m.source.starts_with('/') && policy.enforce_forbidden_mounts {
            validate_host_mount_source_for_sandbox(
                &m.source,
                &policy.allowed_share_roots,
                sandbox_uid,
                sandbox_id,
            )?;
        }
        guest_virtual.push(GuestVirtualMount {
            destination: m.destination.clone(),
            fs_type: if m.mount_type.is_empty() {
                "none".to_string()
            } else {
                m.mount_type.clone()
            },
            options: m.options.clone(),
        });
    }

    Ok(TranslatedMounts {
        rootfs,
        virtio_fs,
        tmpfs,
        guest_virtual,
    })
}

/// Validate a host bind/virtio-fs source path against HIP-1146 §R4.3 / §R5.
pub fn validate_host_mount_source(source: &str, allowed_roots: &[PathBuf]) -> Result<()> {
    validate_host_mount_source_for_sandbox(source, allowed_roots, None, None)
}

#[cfg(test)]
fn validate_host_mount_source_for_pod(
    source: &str,
    allowed_roots: &[PathBuf],
    sandbox_uid: Option<&str>,
) -> Result<()> {
    validate_host_mount_source_for_sandbox(source, allowed_roots, sandbox_uid, None)
}

fn validate_host_mount_source_for_sandbox(
    source: &str,
    allowed_roots: &[PathBuf],
    sandbox_uid: Option<&str>,
    sandbox_id: Option<&str>,
) -> Result<()> {
    ensure!(!source.is_empty(), "host mount source must not be empty");
    ensure!(
        !source.contains('\0'),
        "host mount source contains NUL byte"
    );

    let normalized = normalize_absolute_path(source)?;

    // Kubelet mounts pod-scoped projected/secret/configmap/emptyDir volumes, `/etc/hosts`,
    // and `/dev/termination-log` under `/var/lib/kubelet/pods/<THIS_POD_UID>/...`, and
    // containerd CRI mounts sandbox-scoped `resolv.conf`, `hostname`, and `shm` under
    // `.../io.containerd.grpc.v1.cri/sandboxes/<THIS_SANDBOX_ID>/{resolv.conf,hostname,shm}`.
    // Permit ONLY paths strictly scoped to this container's own Pod UID or Sandbox ID while
    // continuing to reject root dirs, PKI, kubeconfig, runtime sockets, and cross-pod paths.
    let pod_scoped = is_pod_scoped_kubelet_mount(&normalized, sandbox_uid)
        || is_sandbox_scoped_cri_mount(&normalized, sandbox_id)
        || is_k3s_pvc_storage_mount(&normalized)
        || is_ptp_clock_device(&normalized);
    if !pod_scoped {
        check_forbidden_path(&normalized)?;
    }
    if let Ok(canonical) = std::fs::canonicalize(&normalized) {
        let canon_str = canonical.to_string_lossy();
        let canon_scoped = is_pod_scoped_kubelet_mount(&canon_str, sandbox_uid)
            || is_sandbox_scoped_cri_mount(&canon_str, sandbox_id)
            || is_k3s_pvc_storage_mount(&canon_str)
            || is_ptp_clock_device(&canon_str);
        if !canon_scoped {
            check_forbidden_path(&canon_str)?;
        }
    }

    if !allowed_roots.is_empty() && !pod_scoped {
        let candidate = Path::new(&normalized);
        let permitted = allowed_roots.iter().any(|root| candidate.starts_with(root));
        if !permitted {
            bail!(
                "HIP-1146 §R4.3 violation: host mount '{}' is outside allowed share roots",
                normalized
            );
        }
    }

    Ok(())
}

pub(crate) fn is_pod_scoped_kubelet_mount(normalized: &str, sandbox_uid: Option<&str>) -> bool {
    let Some(uid) = sandbox_uid else {
        return false;
    };
    if uid.is_empty()
        || uid.len() > 128
        || !uid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return false;
    }
    for sock in FORBIDDEN_SOCKET_NAMES {
        if normalized.ends_with(sock) {
            return false;
        }
    }
    for root_prefix in [
        "/var/lib/kubelet/pods/",
        "/var/lib/rancher/k3s/agent/kubelet/pods/",
        "/var/lib/hanzo/k3s/agent/kubelet/pods/",
        "/var/lib/hanzo/k8s/agent/kubelet/pods/",
        "/var/lib/hanzo/agent/kubelet/pods/",
    ] {
        if let Some(after_pods) = normalized.strip_prefix(root_prefix) {
            if let Some(rest) = after_pods.strip_prefix(uid).and_then(|s| s.strip_prefix('/')) {
                return rest == "etc-hosts"
                    || rest == "volumes"
                    || rest.starts_with("volumes/")
                    || rest == "volume-subpaths"
                    || rest.starts_with("volume-subpaths/")
                    || rest == "containers"
                    || rest.starts_with("containers/")
                    || rest == "plugins"
                    || rest.starts_with("plugins/");
            }
        }
    }
    false
}

fn is_k3s_pvc_storage_mount(normalized: &str) -> bool {
    for sock in FORBIDDEN_SOCKET_NAMES {
        if normalized.ends_with(sock) {
            return false;
        }
    }
    for root_prefix in [
        "/var/lib/rancher/k3s/storage/",
        "/var/lib/hanzo/k3s/storage/",
        "/var/lib/hanzo/k8s/storage/",
    ] {
        if let Some(rest) = normalized.strip_prefix(root_prefix) {
            let first = rest.split('/').next().unwrap_or("");
            if first.starts_with("pvc-")
                && first.len() > 4
                && first
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
            {
                return true;
            }
        }
    }
    false
}

fn is_ptp_clock_device(normalized: &str) -> bool {
    let Some(suffix) = normalized.strip_prefix("/dev/ptp") else {
        return false;
    };
    !suffix.is_empty() && suffix.len() <= 3 && suffix.bytes().all(|b| b.is_ascii_digit())
}

pub(crate) fn is_sandbox_scoped_cri_mount(normalized: &str, sandbox_id: Option<&str>) -> bool {
    let Some(sid) = sandbox_id else {
        return false;
    };
    if sid.is_empty()
        || sid.len() > 128
        || !sid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return false;
    }
    for sock in FORBIDDEN_SOCKET_NAMES {
        if normalized.ends_with(sock) {
            return false;
        }
    }
    for root_prefix in [
        "/run/k3s/containerd/io.containerd.grpc.v1.cri/sandboxes/",
        "/run/containerd/io.containerd.grpc.v1.cri/sandboxes/",
        "/var/lib/rancher/k3s/agent/containerd/io.containerd.grpc.v1.cri/sandboxes/",
        "/var/lib/hanzo/k3s/agent/containerd/io.containerd.grpc.v1.cri/sandboxes/",
        "/var/lib/hanzo/k8s/agent/containerd/io.containerd.grpc.v1.cri/sandboxes/",
        "/var/lib/hanzo/agent/containerd/io.containerd.grpc.v1.cri/sandboxes/",
        "/tmp/hanzo-container/cri/sandboxes/",
        "/var/lib/hanzo/cri-store/cri/sandboxes/",
        "/var/lib/rancher/k3s/storage/.hanzo-vm/cri/sandboxes/",
        "/tmp/hanzo-container/cri/bundles/",
        "/var/lib/hanzo/cri-store/cri/bundles/",
        "/var/lib/rancher/k3s/storage/.hanzo-vm/cri/bundles/",
    ] {
        if let Some(after) = normalized.strip_prefix(root_prefix) {
            if let Some(rest) = after.strip_prefix(sid).and_then(|s| s.strip_prefix('/')) {
                return matches!(rest, "resolv.conf" | "hostname" | "shm");
            }
        }
    }
    false
}

fn normalize_absolute_path(raw: &str) -> Result<String> {
    let path = Path::new(raw);
    ensure!(
        path.is_absolute(),
        "HIP-1146 §R4.3 violation: host mount source must be absolute: '{raw}'"
    );
    let mut out = String::with_capacity(raw.len());
    for comp in path.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                bail!(
                    "HIP-1146 §R4.3 violation: path traversal ('..') forbidden in host mount '{raw}'"
                );
            }
            Component::Normal(seg) => {
                out.push('/');
                out.push_str(&seg.to_string_lossy());
            }
            Component::Prefix(_) => {
                bail!("unsupported path prefix in host mount '{raw}'");
            }
        }
    }
    if out.is_empty() {
        bail!("HIP-1146 §R4.3 violation: mounting host root '/' is forbidden");
    }
    Ok(out)
}

fn check_forbidden_path(normalized: &str) -> Result<()> {
    // Reject known runtime socket names anywhere in the filesystem.
    for sock in FORBIDDEN_SOCKET_NAMES {
        if normalized.ends_with(sock) {
            bail!(
                "HIP-1146 §R5 violation: host container runtime socket '{normalized}' is forbidden"
            );
        }
    }

    // Reject `/etc/cron*` (every immediate entry beginning with `cron`).
    if normalized.starts_with("/etc/cron") {
        bail!("HIP-1146 §R4.3 violation: forbidden host path '{normalized}' matches /etc/cron*");
    }

    // Reject exact matches or descendants of every forbidden tree (zero heap allocs).
    for prefix in FORBIDDEN_HOST_PREFIXES {
        if let Some(rest) = normalized.strip_prefix(*prefix) {
            if rest.is_empty() || rest.starts_with('/') {
                bail!(
                    "HIP-1146 §R4.3/§R5 violation: forbidden host mount path '{normalized}' \
                     (matches forbidden tree '{prefix}')"
                );
            }
        }
    }

    Ok(())
}

fn is_mount_readonly(options: &[String], default_ro: bool) -> bool {
    let mut ro = default_ro;
    for opt in options {
        match opt.as_str() {
            "ro" => ro = true,
            "rw" => ro = false,
            _ => {}
        }
    }
    ro
}

fn parse_tmpfs_size(options: &[String]) -> Option<u64> {
    for opt in options {
        if let Some(val) = opt.strip_prefix("size=") {
            let val = val.trim();
            if let Some(n) = val.strip_suffix('k').or_else(|| val.strip_suffix('K')) {
                return n.parse::<u64>().ok().map(|v| v.saturating_mul(1024));
            }
            if let Some(n) = val.strip_suffix('m').or_else(|| val.strip_suffix('M')) {
                return n.parse::<u64>().ok().map(|v| v.saturating_mul(1024 * 1024));
            }
            if let Some(n) = val.strip_suffix('g').or_else(|| val.strip_suffix('G')) {
                return n
                    .parse::<u64>()
                    .ok()
                    .map(|v| v.saturating_mul(1024 * 1024 * 1024));
            }
            return val.parse::<u64>().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_sandbox_spec() -> OciSpec {
        let mut annotations = BTreeMap::new();
        annotations.insert(CRI_CONTAINER_TYPE.into(), "sandbox".into());
        annotations.insert(CRI_SANDBOX_NAME.into(), "agent-pod-1".into());
        annotations.insert(CRI_SANDBOX_NAMESPACE.into(), "tenant-a".into());
        annotations.insert(CRI_IMAGE_NAME.into(), "ghcr.io/hanzoai/pause:3.10".into());
        annotations.insert(
            "io.katacontainers.config.hypervisor.kernel".into(),
            "/evil/kernel".into(),
        );
        annotations.insert("io.containerd.kata.override".into(), "true".into());

        OciSpec {
            oci_version: "1.1.0".into(),
            hostname: Some("agent-pod-1".into()),
            root: Some(OciRoot {
                path: "rootfs".into(),
                readonly: true,
            }),
            process: Some(OciProcess {
                terminal: false,
                user: OciUser {
                    uid: 1000,
                    gid: 1000,
                    additional_gids: vec![1000],
                },
                args: vec!["/pause".into()],
                env: vec!["PATH=/usr/bin:/bin".into(), "HANZO_ENV=prod".into()],
                cwd: "/".into(),
                no_new_privileges: true,
                rlimits: vec![OciRlimit {
                    rlimit_type: "RLIMIT_NOFILE".into(),
                    hard: 65536,
                    soft: 65536,
                }],
                capabilities: None,
                oom_score_adj: None,
            }),
            mounts: vec![
                OciMount {
                    destination: "/proc".into(),
                    mount_type: "proc".into(),
                    source: "proc".into(),
                    options: vec![],
                },
                OciMount {
                    destination: "/tmp".into(),
                    mount_type: "tmpfs".into(),
                    source: "tmpfs".into(),
                    options: vec!["rw".into(), "size=64m".into()],
                },
                OciMount {
                    destination: "/workspace".into(),
                    mount_type: "virtiofs".into(),
                    source: "/var/lib/hanzo/disks/pvc-001".into(),
                    options: vec!["rw".into()],
                },
                OciMount {
                    destination: "/data-ro".into(),
                    mount_type: "bind".into(),
                    source: "/var/lib/hanzo/shared/models".into(),
                    options: vec!["bind".into()],
                },
            ],
            linux: Some(OciLinux {
                resources: Some(OciResources {
                    cpu: Some(OciCpu {
                        quota: Some(350_000),
                        period: Some(100_000),
                        shares: None,
                        cpus: None,
                    }),
                    memory: Some(OciMemory {
                        limit: Some(2 * 1024 * 1024 * 1024),
                        reservation: None,
                        swap: None,
                    }),
                }),
                namespaces: vec![
                    OciNamespace {
                        ns_type: "pid".into(),
                        path: None,
                    },
                    OciNamespace {
                        ns_type: "ipc".into(),
                        path: None,
                    },
                    OciNamespace {
                        ns_type: "network".into(),
                        path: Some("/var/run/netns/cni-12345678".into()),
                    },
                ],
                seccomp: Some(OciSeccomp {
                    default_action: "SCMP_ACT_ERRNO".into(),
                    architectures: vec!["SCMP_ARCH_AARCH64".into()],
                    syscalls: vec![OciSeccompSyscall {
                        names: vec!["read".into(), "write".into()],
                        action: "SCMP_ACT_ALLOW".into(),
                    }],
                }),
                devices: vec![],
                masked_paths: vec![],
                readonly_paths: vec![],
            }),
            annotations,
        }
    }

    #[test]
    fn translates_sandbox_spec_resources_mounts_and_strips_kata_annotations() {
        let tmp = tempfile::tempdir().unwrap();
        let spec = sample_sandbox_spec();
        let raw = serde_json::to_vec(&spec).unwrap();
        let policy = SecurityPolicy::hip1146_strict();

        let plan = VmPlan::from_oci_spec("sb-001", tmp.path(), &spec, &raw, &policy).unwrap();
        assert_eq!(plan.role, ContainerRole::Sandbox);
        assert_eq!(plan.sandbox_id, "sb-001");
        assert_eq!(plan.cpus, 4); // ceil(350_000 / 100_000) = 4
        assert_eq!(plan.memory_mb, 2048);
        assert_eq!(plan.process.user.uid, 1000);
        assert_eq!(plan.process.env.get("HANZO_ENV").unwrap(), "prod");
        assert!(matches!(
            plan.process.seccomp,
            SeccompMode::EnforcedOciProfile { rule_count: 1, .. }
        ));

        // Mount categorization
        assert_eq!(plan.mounts.virtio_fs.len(), 2);
        assert!(!plan.mounts.virtio_fs[0].read_only); // explicit rw
        assert!(plan.mounts.virtio_fs[1].read_only); // default ro per HIP-1146 §R3
        assert_eq!(plan.mounts.tmpfs.len(), 1);
        assert_eq!(plan.mounts.tmpfs[0].size_bytes, Some(64 * 1024 * 1024));
        assert_eq!(plan.mounts.guest_virtual.len(), 1);

        // Kata annotations stripped, CRI annotations preserved
        assert!(!plan
            .annotations
            .contains_key("io.katacontainers.config.hypervisor.kernel"));
        assert!(!plan.annotations.contains_key("io.containerd.kata.override"));
        assert_eq!(plan.stripped_annotations.len(), 2);
        assert_eq!(
            plan.annotations.get(CRI_SANDBOX_NAME).map(String::as_str),
            Some("agent-pod-1")
        );

        // Network plan populated
        let net = plan.network.as_ref().unwrap();
        assert_eq!(
            net.netns_path,
            Some(PathBuf::from("/var/run/netns/cni-12345678"))
        );
    }

    #[test]
    fn rejects_forbidden_host_mounts_and_runtime_sockets() {
        let tmp = tempfile::tempdir().unwrap();
        let policy = SecurityPolicy::hip1146_strict();

        let forbidden_sources = [
            "/var/run/docker.sock",
            "/run/containerd/containerd.sock",
            "/run/k3s/containerd/containerd.sock",
            "/etc/kubernetes/admin.conf",
            "/var/lib/kubelet/pods/abc/volumes",
            "/opt/kata/bin/kata-runtime",
            "/etc/libvirt/libvirtd.conf",
            "/var/lib/libvirt/images/disk.img",
            "/custom/dir/libvirt-sock",
            "/etc/cron.d/backdoor",
            "/etc/ssh/authorized_keys",
            "/dev/kvm",
            "/proc/sys",
            "/sys/fs/cgroup",
            "/var/lib/hanzo/disks/../../etc/shadow",
            "/custom/dir/docker.sock",
        ];

        for bad in forbidden_sources {
            let mut spec = sample_sandbox_spec();
            spec.mounts.push(OciMount {
                destination: "/escape".into(),
                mount_type: "bind".into(),
                source: bad.into(),
                options: vec!["bind".into(), "rw".into()],
            });
            let raw = serde_json::to_vec(&spec).unwrap();
            let err = VmPlan::from_oci_spec("sb-bad", tmp.path(), &spec, &raw, &policy)
                .expect_err(&format!("expected forbidden mount '{bad}' to be rejected"));
            assert!(
                err.to_string().contains("HIP-1146"),
                "expected HIP-1146 diagnostic for '{bad}', got: {err}"
            );
        }
    }

    #[test]
    fn rejects_privileged_capabilities_host_devices_and_unconfined_seccomp() {
        let tmp = tempfile::tempdir().unwrap();
        let policy = SecurityPolicy::hip1146_strict();

        // Privileged capability
        let mut spec = sample_sandbox_spec();
        spec.process.as_mut().unwrap().capabilities = Some(OciCapabilities {
            effective: vec!["CAP_SYS_ADMIN".into()],
            ..Default::default()
        });
        let raw = serde_json::to_vec(&spec).unwrap();
        assert!(VmPlan::from_oci_spec("sb-cap", tmp.path(), &spec, &raw, &policy).is_err());

        // Host device passthrough
        let mut spec = sample_sandbox_spec();
        spec.linux.as_mut().unwrap().devices.push(OciDevice {
            path: "/dev/nvidia0".into(),
            dev_type: "c".into(),
            major: 195,
            minor: 0,
        });
        let raw = serde_json::to_vec(&spec).unwrap();
        assert!(VmPlan::from_oci_spec("sb-dev", tmp.path(), &spec, &raw, &policy).is_err());

        // Unconfined seccomp
        let mut spec = sample_sandbox_spec();
        spec.linux.as_mut().unwrap().seccomp = Some(OciSeccomp {
            default_action: "SCMP_ACT_ALLOW".into(),
            architectures: vec![],
            syscalls: vec![],
        });
        let raw = serde_json::to_vec(&spec).unwrap();
        assert!(VmPlan::from_oci_spec("sb-seccomp", tmp.path(), &spec, &raw, &policy).is_err());
    }

    #[test]
    fn detects_workload_container_and_requires_sandbox_id() {
        let tmp = tempfile::tempdir().unwrap();
        let policy = SecurityPolicy::hip1146_strict();

        let mut spec = sample_sandbox_spec();
        spec.annotations
            .insert(CRI_CONTAINER_TYPE.into(), "container".into());
        spec.annotations
            .insert(CRI_SANDBOX_ID.into(), "sb-parent-42".into());
        spec.process.as_mut().unwrap().args = vec!["/bin/sh".into(), "-c".into(), "echo hi".into()];
        let raw = serde_json::to_vec(&spec).unwrap();

        let plan = VmPlan::from_oci_spec("ctr-app-1", tmp.path(), &spec, &raw, &policy).unwrap();
        assert_eq!(plan.role, ContainerRole::Workload);
        assert_eq!(plan.sandbox_id, "sb-parent-42");
        assert!(plan.network.is_none());

        // Missing sandbox-id fails
        spec.annotations.remove(CRI_SANDBOX_ID);
        let raw = serde_json::to_vec(&spec).unwrap();
        assert!(VmPlan::from_oci_spec("ctr-orphan", tmp.path(), &spec, &raw, &policy).is_err());
    }

    #[test]
    fn measures_launch_and_workload_via_vm_measure() {
        let tmp = tempfile::tempdir().unwrap();
        let kernel = tmp.path().join("Image");
        let rootfs = tmp.path().join("rootfs.ext4");
        std::fs::write(&kernel, b"fake-kernel-image-bytes").unwrap();
        std::fs::write(&rootfs, b"fake-rootfs-ext4-bytes").unwrap();

        let assets = VmAssets {
            kernel_path: kernel,
            rootfs_image_path: rootfs,
            initrd_path: None,
            nbd_uri: None,
            verbose_console: false,
        };

        let spec = sample_sandbox_spec();
        let raw = serde_json::to_vec(&spec).unwrap();
        let plan =
            VmPlan::from_oci_spec("sb-m1", tmp.path(), &spec, &raw, &SecurityPolicy::default())
                .unwrap();

        let mut cache = Cache::none();
        let m1 = plan.measure(&assets, &mut cache).unwrap();
        let m2 = plan.measure(&assets, &mut cache).unwrap();
        assert_eq!(m1.launch.register(), m2.launch.register());
        assert_eq!(m1.workload.register(), m2.workload.register());
        assert_eq!(m1.bind(), m2.bind());
        // Verified round-trip through vm-measure JSON
        assert_eq!(Measurement::from_json(&m1.to_json()).unwrap(), m1);
    }

    #[test]
    fn allows_pod_scoped_kubelet_mounts_and_rejects_cross_pod() {
        let uid = Some("47b7d1ef-840c-4736-b593-a679f6d45b8c");
        assert!(validate_host_mount_source_for_pod(
            "/var/lib/kubelet/pods/47b7d1ef-840c-4736-b593-a679f6d45b8c/volumes/kubernetes.io~projected/kube-api-access-tcv44",
            &[],
            uid
        )
        .is_ok());
        assert!(validate_host_mount_source_for_pod(
            "/var/lib/kubelet/pods/47b7d1ef-840c-4736-b593-a679f6d45b8c/etc-hosts",
            &[],
            uid
        )
        .is_ok());
        assert!(validate_host_mount_source_for_pod(
            "/var/lib/kubelet/pods/47b7d1ef-840c-4736-b593-a679f6d45b8c/containers/app/abcd",
            &[],
            uid
        )
        .is_ok());
        assert!(validate_host_mount_source_for_pod(
            "/var/lib/hanzo/agent/kubelet/pods/47b7d1ef-840c-4736-b593-a679f6d45b8c/volumes/kubernetes.io~projected/kube-api-access",
            &[],
            uid
        )
        .is_ok());
        assert!(validate_host_mount_source_for_pod(
            "/var/lib/hanzo/k8s/agent/kubelet/pods/47b7d1ef-840c-4736-b593-a679f6d45b8c/volumes/kubernetes.io~projected/kube-api-access",
            &[],
            uid
        )
        .is_ok());
        assert!(validate_host_mount_source_for_pod(
            "/var/lib/hanzo/agent/kubelet/pods/other-pod-uid/volumes/secret",
            &[],
            uid
        )
        .is_err());
        // Cross-pod, kubelet root, PKI, and sockets MUST remain rejected.
        assert!(validate_host_mount_source_for_pod(
            "/var/lib/kubelet/pods/other-pod-uid/volumes/secret",
            &[],
            uid
        )
        .is_err());
        assert!(validate_host_mount_source_for_pod(
            "/var/lib/kubelet/pki/kubelet.key",
            &[],
            uid
        )
        .is_err());
        assert!(validate_host_mount_source_for_pod(
            "/var/lib/kubelet/pods/47b7d1ef-840c-4736-b593-a679f6d45b8c/volumes/docker.sock",
            &[],
            uid
        )
        .is_err());
    }

    #[test]
    fn rejects_untrusted_host_dev_gpu_mounts_and_devices_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let strict = SecurityPolicy::hip1146_strict();

        // Arbitrary host /dev bind mounts (including GPU/VFIO/DRI nodes) are refused fail-closed.
        for dev_path in [
            "/dev",
            "/dev/nvidia0",
            "/dev/nvidiactl",
            "/dev/kfd",
            "/dev/dri/renderD128",
            "/dev/vfio/12",
        ] {
            let mut spec = sample_sandbox_spec();
            spec.mounts.push(OciMount {
                destination: dev_path.to_string(),
                mount_type: "bind".to_string(),
                source: dev_path.to_string(),
                options: vec!["rbind".to_string(), "ro".to_string()],
            });
            let raw = serde_json::to_vec(&spec).unwrap();
            let err = VmPlan::from_oci_spec("sb-dev-mount", tmp.path(), &spec, &raw, &strict)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("forbidden host mount path"),
                "expected '{dev_path}' bind mount rejection, got: {err}"
            );
        }

        // Direct OCI linux.devices passthrough is also refused fail-closed by default.
        let mut dev_spec = sample_sandbox_spec();
        dev_spec.linux.as_mut().unwrap().devices.push(OciDevice {
            path: "/dev/nvidia0".to_string(),
            dev_type: "c".to_string(),
            major: 195,
            minor: 0,
        });
        let raw = serde_json::to_vec(&dev_spec).unwrap();
        let err = VmPlan::from_oci_spec("sb-dev-node", tmp.path(), &dev_spec, &raw, &strict)
            .unwrap_err()
            .to_string();
        assert!(err.contains("host device passthrough is forbidden"), "{err}");

        // Explicit opt-out permits host devices when the operator consciously allows it.
        let mut opted_in = strict;
        opted_in.deny_host_devices = false;
        assert!(
            VmPlan::from_oci_spec("sb-dev-node-optin", tmp.path(), &dev_spec, &raw, &opted_in)
                .is_ok()
        );
    }

    #[test]
    fn sandbox_scoped_cri_mounts_are_strictly_isolated() {
        let tmp = tempfile::tempdir().unwrap();
        let b = tmp.path().join("wl");
        std::fs::create_dir_all(b.join("rootfs")).unwrap();

        let make_spec = |source: &str, dest: &str| {
            let mut annotations = BTreeMap::new();
            annotations.insert(CRI_CONTAINER_TYPE.to_string(), "container".to_string());
            annotations.insert(CRI_SANDBOX_ID.to_string(), "sb-own-123".to_string());
            OciSpec {
                oci_version: "1.0.2".into(),
                process: Some(OciProcess {
                    args: vec!["/bin/true".into()],
                    ..Default::default()
                }),
                root: Some(OciRoot {
                    path: "rootfs".into(),
                    readonly: true,
                }),
                mounts: vec![OciMount {
                    destination: dest.into(),
                    mount_type: "bind".into(),
                    source: source.into(),
                    options: vec!["rbind".into(), "ro".into()],
                }],
                linux: Some(OciLinux {
                    namespaces: vec![
                        OciNamespace {
                            ns_type: "pid".into(),
                            path: None,
                        },
                        OciNamespace {
                            ns_type: "ipc".into(),
                            path: None,
                        },
                    ],
                    ..Default::default()
                }),
                annotations,
                ..Default::default()
            }
        };

        let policy = SecurityPolicy::hip1146_strict();
        // Own sandbox resolv.conf & shm are allowed.
        for (src, dst) in [
            (
                "/run/k3s/containerd/io.containerd.grpc.v1.cri/sandboxes/sb-own-123/resolv.conf",
                "/etc/resolv.conf",
            ),
            (
                "/var/lib/hanzo/k3s/agent/containerd/io.containerd.grpc.v1.cri/sandboxes/sb-own-123/shm",
                "/dev/shm",
            ),
            (
                "/tmp/hanzo-container/cri/sandboxes/sb-own-123/resolv.conf",
                "/etc/resolv.conf",
            ),
            (
                "/var/lib/hanzo/cri-store/cri/sandboxes/sb-own-123/hostname",
                "/etc/hostname",
            ),
            (
                "/var/lib/rancher/k3s/storage/.hanzo-vm/cri/sandboxes/sb-own-123/shm",
                "/dev/shm",
            ),
            (
                "/var/lib/rancher/k3s/storage/.hanzo-vm/cri/bundles/sb-own-123/resolv.conf",
                "/etc/resolv.conf",
            ),
        ] {
            let spec = make_spec(src, dst);
            let raw = serde_json::to_vec(&spec).unwrap();
            assert!(
                VmPlan::from_oci_spec("c1", &b, &spec, &raw, &policy).is_ok(),
                "expected allow for {src}"
            );
        }
        // Cross-sandbox or containerd.sock MUST be rejected fail-closed.
        for src in [
            "/run/k3s/containerd/io.containerd.grpc.v1.cri/sandboxes/other-pod-999/resolv.conf",
            "/run/k3s/containerd/containerd.sock",
            "/run/k3s/containerd/io.containerd.grpc.v1.cri/sandboxes/sb-own-123/config.json",
            "/var/lib/rancher/k3s/storage/.hanzo-vm/cri/sandboxes/other-pod-999/resolv.conf",
            "/var/lib/rancher/k3s/storage/.hanzo-vm/cri/bundles/sb-own-123/config.json",
            "/var/lib/rancher/k3s/storage/.hanzo-vm/cri/bundles/other-pod-999/resolv.conf",
        ] {
            let spec = make_spec(src, "/etc/resolv.conf");
            let raw = serde_json::to_vec(&spec).unwrap();
            assert!(
                VmPlan::from_oci_spec("c1", &b, &spec, &raw, &policy).is_err(),
                "expected deny for {src}"
            );
        }
    }

    #[test]
    fn allows_k3s_pvc_storage_and_ptp_clock_only() {
        for src in [
            "/var/lib/rancher/k3s/storage/pvc-6affcb31-3206-4208-a4ee-1477e4c7b130_hanzo_kv-data-kv-2",
            "/var/lib/rancher/k3s/storage/pvc-6affcb31-3206-4208-a4ee-1477e4c7b130_hanzo_kv-data-kv-2/data",
            "/var/lib/hanzo/k3s/storage/pvc-abc123_hanzo_db/pgdata",
            "/dev/ptp0",
            "/dev/ptp12",
        ] {
            assert!(
                validate_host_mount_source(src, &[]).is_ok(),
                "expected allow for {src}"
            );
        }
        for src in [
            "/var/lib/rancher/k3s/server/token",
            "/var/lib/rancher/k3s/storage",
            "/var/lib/rancher/k3s/storage/other",
            "/var/lib/rancher/k3s/storage/pvc-",
            "/var/lib/rancher/k3s/storage/pvc-x/../server/token",
            "/var/lib/rancher/k3s/storage/pvc-x/docker.sock",
            "/dev/mem",
            "/dev/kvm",
            "/dev/ptp",
            "/dev/ptp1234",
            "/dev/ptp0a",
        ] {
            assert!(
                validate_host_mount_source(src, &[]).is_err(),
                "expected deny for {src}"
            );
        }
    }

    #[test]
    fn confidential_workload_verifies_nvidia_cc_quote_and_rejects_none_platform() {
        let tmp = tempfile::tempdir().unwrap();
        let mut spec = sample_sandbox_spec();
        spec.annotations
            .insert(CONFIDENTIAL_WORKLOAD.into(), "true".into());
        spec.annotations
            .insert(ATTESTATION_PLATFORM.into(), "nvidia-cc".into());
        let raw = serde_json::to_vec(&spec).unwrap();
        let mut policy = SecurityPolicy::hip1146_strict();
        policy.require_io_tee = true;

        let plan = VmPlan::from_oci_spec("sb-cc-gpu", tmp.path(), &spec, &raw, &policy).unwrap();
        assert!(plan.is_confidential());

        let launch = vm_measure::Digest::of(b"launch-image-v1").hex();
        let quote = vm_measure::attest::AttestationQuote {
            platform: vm_measure::attest::HardwarePlatform::NvidiaCC,
            measurement_digest: "ab".repeat(64),
            launch_digest: launch.clone(),
            raw_quote_hex: "ef".repeat(96),
            nvidia_cc: Some(vm_measure::attest::NvidiaCcEvidence {
                spdm_digest: vm_measure::Digest::of(b"spdm-gpu-0").hex(),
                rim_digest: vm_measure::Digest::of(b"rim-hopper").hex(),
                nras_token: Some("nras-eat-jwt".into()),
                io_tee_active: true,
            }),
        };
        let verified = plan
            .verify_hardware_attestation(&quote, &launch, &policy)
            .unwrap();
        assert_eq!(
            verified.platform,
            vm_measure::attest::HardwarePlatform::NvidiaCC
        );
        assert!(verified.io_tee_verified);

        // Platform::None is rejected for confidential workloads.
        let mut unattested = quote;
        unattested.platform = vm_measure::attest::Platform::None;
        assert!(plan
            .verify_hardware_attestation(&unattested, &launch, &policy)
            .is_err());
    }

    #[test]
    fn vfs_cache_annotation_parsing_and_workload_aware_selection() {
        let mut ann = BTreeMap::new();
        assert_eq!(parse_vfs_cache_annotation(&ann).unwrap(), None);

        ann.insert(VFS_CACHE.into(), "direct".into());
        assert_eq!(
            parse_vfs_cache_annotation(&ann).unwrap(),
            Some(VirtioFsCacheMode::Direct)
        );
        ann.insert(VFS_CACHE.into(), "Writeback".into());
        assert_eq!(
            parse_vfs_cache_annotation(&ann).unwrap(),
            Some(VirtioFsCacheMode::Writeback)
        );
        ann.insert(VFS_CACHE.into(), "invalid".into());
        assert!(parse_vfs_cache_annotation(&ann).is_err());

        // Stateful data services (`sql`, `kv`, `datastore`, `s3`) default to Direct.
        assert_eq!(
            resolve_mount_cache_mode(
                None,
                Some("hanzo"),
                "/var/lib/hanzo/disks/pvc-sql",
                "/var/lib/postgresql/data",
                false
            ),
            VirtioFsCacheMode::Direct
        );
        assert_eq!(
            resolve_mount_cache_mode(
                None,
                Some("default"),
                "/var/lib/hanzo/disks/pvc-kv",
                "/data",
                false
            ),
            VirtioFsCacheMode::Direct
        );

        // hanzo-ci and hanzo-sandboxes rw build workspaces default to Writeback.
        for ns in ["hanzo-ci", "hanzo-sandboxes"] {
            assert_eq!(
                resolve_mount_cache_mode(
                    None,
                    Some(ns),
                    "/var/lib/hanzo/workspaces/job-1",
                    "/workspace",
                    false
                ),
                VirtioFsCacheMode::Writeback
            );
            // System mounts remain Direct even in writeback namespaces.
            assert_eq!(
                resolve_mount_cache_mode(
                    None,
                    Some(ns),
                    "/var/lib/kubelet/pods/u/etc-hosts",
                    "/etc/hosts",
                    true
                ),
                VirtioFsCacheMode::Direct
            );
            assert_eq!(
                resolve_mount_cache_mode(
                    None,
                    Some(ns),
                    "/var/lib/kubelet/pods/u/containers/c/termination-log",
                    "/dev/termination-log",
                    false
                ),
                VirtioFsCacheMode::Direct
            );
        }

        // Read-only /var/cache/hanzo-vfs mounts default to Writeback in every namespace.
        assert_eq!(
            resolve_mount_cache_mode(
                None,
                Some("default"),
                HANZO_VFS_CACHE_PATH,
                HANZO_VFS_CACHE_PATH,
                true
            ),
            VirtioFsCacheMode::Writeback
        );
        // Writable /var/cache/hanzo-vfs outside writeback namespaces stays Direct.
        assert_eq!(
            resolve_mount_cache_mode(
                None,
                Some("default"),
                HANZO_VFS_CACHE_PATH,
                HANZO_VFS_CACHE_PATH,
                false
            ),
            VirtioFsCacheMode::Direct
        );

        // Explicit pod annotation overrides automatic selection in either direction.
        assert_eq!(
            resolve_mount_cache_mode(
                Some(VirtioFsCacheMode::Direct),
                Some("hanzo-ci"),
                "/var/lib/hanzo/workspaces/job-1",
                "/workspace",
                false
            ),
            VirtioFsCacheMode::Direct
        );
        assert_eq!(
            resolve_mount_cache_mode(
                Some(VirtioFsCacheMode::Writeback),
                Some("hanzo"),
                "/var/lib/hanzo/disks/pvc-build",
                "/build",
                false
            ),
            VirtioFsCacheMode::Writeback
        );
    }

    #[test]
    fn hanzo_vfs_shared_cache_mount_planning_and_injection() {
        let tmp = tempfile::tempdir().unwrap();
        let host_cache = tmp.path().join("hanzo-vfs");
        std::fs::create_dir_all(&host_cache).unwrap();

        let mut policy = SecurityPolicy::hip1146_strict();
        policy.vfs_shared_cache_host_path = host_cache.clone();

        // 1. Default tenant namespace does NOT inject shared cache, and rw mounts stay Direct.
        let spec_default = sample_sandbox_spec();
        let raw_default = serde_json::to_vec(&spec_default).unwrap();
        let plan_default =
            VmPlan::from_oci_spec("sb-db", tmp.path(), &spec_default, &raw_default, &policy)
                .unwrap();
        assert_eq!(plan_default.mounts.virtio_fs.len(), 2);
        assert!(plan_default
            .mounts
            .virtio_fs
            .iter()
            .all(|m| m.cache_mode == VirtioFsCacheMode::Direct));
        assert!(!plan_default
            .mounts
            .virtio_fs
            .iter()
            .any(|m| m.guest_path == HANZO_VFS_CACHE_PATH));

        // 2. hanzo-ci namespace auto-injects read-only /var/cache/hanzo-vfs (Writeback)
        //    and sets rw workspace mount to Writeback.
        let mut spec_ci = sample_sandbox_spec();
        spec_ci
            .annotations
            .insert(CRI_SANDBOX_NAMESPACE.into(), "hanzo-ci".into());
        let raw_ci = serde_json::to_vec(&spec_ci).unwrap();
        let plan_ci =
            VmPlan::from_oci_spec("sb-ci", tmp.path(), &spec_ci, &raw_ci, &policy).unwrap();
        let ws = plan_ci
            .mounts
            .virtio_fs
            .iter()
            .find(|m| m.guest_path == "/workspace")
            .expect("workspace mount");
        assert_eq!(ws.cache_mode, VirtioFsCacheMode::Writeback);
        let injected = plan_ci
            .mounts
            .virtio_fs
            .iter()
            .find(|m| m.guest_path == HANZO_VFS_CACHE_PATH)
            .expect("shared hanzo-vfs cache should be injected for hanzo-ci");
        assert!(injected.read_only);
        assert_eq!(injected.source_kind, SharedMountKind::VirtioFs);
        assert_eq!(injected.cache_mode, VirtioFsCacheMode::Writeback);
        assert_eq!(MountConfig::from(injected).cache_mode, Some(MountCacheMode::Writeback));

        // 3. Explicit hanzo.ai/vfs-shared-cache: "true" injects cache in non-CI namespace,
        //    while keeping existing rw mounts Direct.
        let mut spec_optin = sample_sandbox_spec();
        spec_optin
            .annotations
            .insert(VFS_SHARED_CACHE.into(), "true".into());
        let raw_optin = serde_json::to_vec(&spec_optin).unwrap();
        let plan_optin =
            VmPlan::from_oci_spec("sb-optin", tmp.path(), &spec_optin, &raw_optin, &policy)
                .unwrap();
        let optin_ws = plan_optin
            .mounts
            .virtio_fs
            .iter()
            .find(|m| m.guest_path == "/workspace")
            .unwrap();
        assert_eq!(optin_ws.cache_mode, VirtioFsCacheMode::Direct);
        let optin_cache = plan_optin
            .mounts
            .virtio_fs
            .iter()
            .find(|m| m.guest_path == HANZO_VFS_CACHE_PATH)
            .expect("opt-in shared cache should be injected");
        assert!(optin_cache.read_only);
        assert_eq!(optin_cache.cache_mode, VirtioFsCacheMode::Writeback);

        // 4. Explicit hanzo.ai/vfs-shared-cache: "false" disables injection in hanzo-sandboxes,
        //    and explicit hanzo.ai/vfs-cache: "direct" forces Direct on workspace.
        let mut spec_optout = sample_sandbox_spec();
        spec_optout
            .annotations
            .insert(CRI_SANDBOX_NAMESPACE.into(), "hanzo-sandboxes".into());
        spec_optout
            .annotations
            .insert(VFS_SHARED_CACHE.into(), "false".into());
        spec_optout
            .annotations
            .insert(VFS_CACHE.into(), "direct".into());
        let raw_optout = serde_json::to_vec(&spec_optout).unwrap();
        let plan_optout =
            VmPlan::from_oci_spec("sb-optout", tmp.path(), &spec_optout, &raw_optout, &policy)
                .unwrap();
        assert!(!plan_optout
            .mounts
            .virtio_fs
            .iter()
            .any(|m| m.guest_path == HANZO_VFS_CACHE_PATH));
        assert!(plan_optout
            .mounts
            .virtio_fs
            .iter()
            .all(|m| m.cache_mode == VirtioFsCacheMode::Direct));

        // 5. Missing host /var/cache/hanzo-vfs directory is gracefully skipped.
        let mut missing_policy = SecurityPolicy::hip1146_strict();
        missing_policy.vfs_shared_cache_host_path = tmp.path().join("does-not-exist");
        let plan_missing =
            VmPlan::from_oci_spec("sb-missing", tmp.path(), &spec_ci, &raw_ci, &missing_policy)
                .unwrap();
        assert!(!plan_missing
            .mounts
            .virtio_fs
            .iter()
            .any(|m| m.guest_path == HANZO_VFS_CACHE_PATH));

        // 6. Invalid annotation values fail closed.
        let mut spec_bad_cache = sample_sandbox_spec();
        spec_bad_cache
            .annotations
            .insert(VFS_CACHE.into(), "turbo".into());
        assert!(VmPlan::from_oci_spec(
            "sb-bad1",
            tmp.path(),
            &spec_bad_cache,
            &serde_json::to_vec(&spec_bad_cache).unwrap(),
            &policy
        )
        .is_err());

        let mut spec_bad_shared = sample_sandbox_spec();
        spec_bad_shared
            .annotations
            .insert(VFS_SHARED_CACHE.into(), "maybe".into());
        assert!(VmPlan::from_oci_spec(
            "sb-bad2",
            tmp.path(),
            &spec_bad_shared,
            &serde_json::to_vec(&spec_bad_shared).unwrap(),
            &policy
        )
        .is_err());
    }
}
