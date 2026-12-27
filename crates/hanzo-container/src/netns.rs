//! CNI network namespace and TAP interface wiring model & validation.
//!
//! Each Kubernetes Pod sandbox runs inside an isolated CNI network namespace
//! created by containerd/CNI before sandbox start. `hanzo-container` validates
//! that the namespace is NOT the host network namespace (HIP-1146 §R4.1),
//! derives a deterministic TAP interface name within Linux's `IFNAMSIZ` (15
//! bytes), generates a locally-administered unicast MAC address, and tracks
//! teardown state cleanly.

use std::path::{Component, Path, PathBuf};

use anyhow::{bail, ensure, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Maximum Linux network interface name length (`IFNAMSIZ - 1`).
pub const MAX_IFNAME_LEN: usize = 15;

/// Default guest MTU matching standard Ethernet / VXLAN-safe CNI bridges.
pub const DEFAULT_MTU: u32 = 1500;

/// Approved host prefixes for CNI network namespace bind files.
const ALLOWED_NETNS_PREFIXES: &[&str] = &[
    "/var/run/netns/",
    "/run/netns/",
    "/run/cni/",
    "/var/run/cni/",
];

/// Network isolation policy enforced during netns validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPolicy {
    /// Reject pods sharing the host network namespace (HIP-1146 §R4.1).
    pub deny_host_network: bool,
    /// Enforce default-deny egress outside guest unless explicitly allowed (HIP-1146 §R3).
    pub default_deny_egress: bool,
    /// Optional additional trusted netns path prefixes (e.g. test temp dirs).
    #[serde(default)]
    pub extra_allowed_prefixes: Vec<String>,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            deny_host_network: true,
            default_deny_egress: true,
            extra_allowed_prefixes: Vec::new(),
        }
    }
}

/// Guest + host TAP wiring parameters derived for a Pod sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TapConfig {
    /// Host TAP device name (`hztap-<8 hex chars>`, <= 15 bytes).
    pub host_tap_name: String,
    /// Guest interface name (typically `eth0`).
    pub guest_ifname: String,
    /// Locally-administered unicast MAC address (`02:xx:xx:xx:xx:xx`).
    pub mac_address: String,
    /// Interface MTU.
    pub mtu: u32,
    /// Number of virtio-net queues (1 per vCPU, capped at 4).
    pub queue_pairs: usize,
    /// Enable virtio-net vhost offload when available.
    pub vhost_net: bool,
}

/// Full validated CNI network attachment plan for a Pod sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkAttachmentPlan {
    pub sandbox_id: String,
    /// Validated CNI network namespace path, or `None` for isolated loopback-only sandboxes.
    pub netns_path: Option<PathBuf>,
    /// TAP device configuration wired into the microVM's virtio-net device.
    pub tap: TapConfig,
    /// Whether host default-deny egress filtering is enabled.
    pub default_deny_egress: bool,
    /// Optional static IPv4/IPv6 CIDR learned from CNI metadata or annotations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_cidr: Option<String>,
    /// Optional default gateway address inside the CNI netns.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
}

/// Teardown plan recorded so sandbox delete reclaims TAP + netns bindings cleanly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkTeardownPlan {
    pub sandbox_id: String,
    pub host_tap_name: String,
    pub netns_path: Option<PathBuf>,
}

impl NetworkAttachmentPlan {
    /// Build and validate a CNI network plan for `sandbox_id`.
    ///
    /// - `has_network_ns_entry`: whether OCI `linux.namespaces` contained a `network` entry.
    /// - `netns_path`: the optional `path` field on that `network` namespace entry.
    ///   - If `has_network_ns_entry == false`, the container shares the host network
    ///     namespace -> rejected when `policy.deny_host_network == true`.
    ///   - If `has_network_ns_entry == true` and `netns_path == None`, containerd requested
    ///     a fresh private network namespace (loopback-only or runtime-created).
    ///   - If `netns_path == Some(path)`, validates the CNI netns path is safe and not
    ///     PID 1's host netns.
    pub fn build(
        sandbox_id: &str,
        has_network_ns_entry: bool,
        netns_path: Option<&str>,
        vcpus: usize,
        policy: &NetworkPolicy,
    ) -> Result<Self> {
        ensure!(!sandbox_id.is_empty(), "sandbox_id must not be empty");

        if !has_network_ns_entry && policy.deny_host_network {
            bail!(
                "HIP-1146 §R4.1 violation: hostNetwork is forbidden \
                 (OCI spec omits isolated network namespace)"
            );
        }

        let validated_path = match netns_path {
            Some(raw) if !raw.trim().is_empty() => Some(validate_netns_path(raw.trim(), policy)?),
            _ => None,
        };

        let tap = TapConfig {
            host_tap_name: derive_tap_name(sandbox_id),
            guest_ifname: "eth0".to_string(),
            mac_address: derive_local_mac(sandbox_id),
            mtu: DEFAULT_MTU,
            queue_pairs: vcpus.clamp(1, 4),
            vhost_net: cfg!(target_os = "linux"),
        };

        Ok(Self {
            sandbox_id: sandbox_id.to_string(),
            netns_path: validated_path,
            tap,
            default_deny_egress: policy.default_deny_egress,
            pod_cidr: None,
            gateway: None,
        })
    }

    /// Verify that a live CNI netns path exists on disk when launching a real microVM.
    pub fn verify_live_netns(&self) -> Result<()> {
        if let Some(ref path) = self.netns_path {
            ensure!(
                path.exists(),
                "CNI network namespace path does not exist: {}",
                path.display()
            );
        }
        Ok(())
    }

    /// Produce the deterministic teardown record for resource reclaim on sandbox delete.
    pub fn teardown_plan(&self) -> NetworkTeardownPlan {
        NetworkTeardownPlan {
            sandbox_id: self.sandbox_id.clone(),
            host_tap_name: self.tap.host_tap_name.clone(),
            netns_path: self.netns_path.clone(),
        }
    }
}

/// Validate a CNI network namespace path against traversal and host-netns escape.
pub fn validate_netns_path(raw: &str, policy: &NetworkPolicy) -> Result<PathBuf> {
    ensure!(!raw.contains('\0'), "netns path contains NUL byte");
    let path = Path::new(raw);
    ensure!(path.is_absolute(), "CNI netns path must be absolute: {raw}");
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            bail!("CNI netns path must not contain '..' traversal: {raw}");
        }
    }

    // Host PID 1 network namespace is always hostNetwork.
    if policy.deny_host_network && (raw == "/proc/1/ns/net" || raw == "/proc/self/ns/net") {
        bail!("HIP-1146 §R4.1 violation: host network namespace '{raw}' is forbidden");
    }

    // Permit standard CNI netns directories, `/proc/<pid>/ns/net` (pid > 1), or
    // explicitly configured prefixes.
    let in_known_prefix = ALLOWED_NETNS_PREFIXES
        .iter()
        .any(|prefix| raw.starts_with(prefix))
        || policy
            .extra_allowed_prefixes
            .iter()
            .any(|prefix| raw.starts_with(prefix.as_str()));

    let is_non_init_proc_netns = is_proc_pid_netns(raw);

    if !in_known_prefix && !is_non_init_proc_netns {
        bail!(
            "CNI netns path '{raw}' is outside approved CNI netns directories \
             (/var/run/netns/, /run/netns/, /run/cni/, /proc/<pid>/ns/net)"
        );
    }

    Ok(path.to_path_buf())
}

fn is_proc_pid_netns(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("/proc/") else {
        return false;
    };
    let Some(pid_str) = rest.strip_suffix("/ns/net") else {
        return false;
    };
    match pid_str.parse::<u32>() {
        Ok(pid) => pid > 1,
        Err(_) => false,
    }
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

#[inline]
fn push_hex_byte(out: &mut Vec<u8>, b: u8) {
    out.push(HEX_LOWER[(b >> 4) as usize]);
    out.push(HEX_LOWER[(b & 0x0f) as usize]);
}

/// Derive a collision-resistant TAP name `hztap-<8-hex>` (14 bytes <= 15-byte `IFNAMSIZ - 1`).
pub fn derive_tap_name(sandbox_id: &str) -> String {
    let digest = Sha256::digest(sandbox_id.as_bytes());
    let mut out = Vec::with_capacity(14);
    out.extend_from_slice(b"hztap-");
    for &b in &digest[..4] {
        push_hex_byte(&mut out, b);
    }
    let name = String::from_utf8(out).expect("ASCII TAP name");
    debug_assert!(name.len() <= MAX_IFNAME_LEN);
    name
}

/// Derive a deterministic locally-administered unicast MAC address for a sandbox.
pub fn derive_local_mac(sandbox_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"hanzo-container-mac:");
    hasher.update(sandbox_id.as_bytes());
    let digest = hasher.finalize();
    // Set locally administered bit (0x02) and clear multicast bit (0x01).
    let b0 = (digest[0] & 0xfe) | 0x02;
    let mut out = Vec::with_capacity(17);
    push_hex_byte(&mut out, b0);
    for &b in &digest[1..6] {
        out.push(b':');
        push_hex_byte(&mut out, b);
    }
    String::from_utf8(out).expect("ASCII MAC address")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_cni_netns_produces_bounded_tap_and_local_mac() {
        let policy = NetworkPolicy::default();
        let plan = NetworkAttachmentPlan::build(
            "pod-sandbox-alpha-1234567890",
            true,
            Some("/var/run/netns/cni-a1b2c3d4-e5f6"),
            2,
            &policy,
        )
        .unwrap();

        assert_eq!(
            plan.netns_path,
            Some(PathBuf::from("/var/run/netns/cni-a1b2c3d4-e5f6"))
        );
        assert!(plan.tap.host_tap_name.starts_with("hztap-"));
        assert!(plan.tap.host_tap_name.len() <= MAX_IFNAME_LEN);
        assert_eq!(plan.tap.guest_ifname, "eth0");
        assert_eq!(plan.tap.mtu, 1500);
        assert!(plan.default_deny_egress);

        // Verify locally administered unicast MAC bit
        let first_octet = u8::from_str_radix(&plan.tap.mac_address[0..2], 16).unwrap();
        assert_eq!(first_octet & 0x03, 0x02);
    }

    #[test]
    fn host_network_omitted_or_pid1_is_rejected() {
        let policy = NetworkPolicy::default();

        // Missing network namespace entry -> hostNetwork
        let err = NetworkAttachmentPlan::build("sb-1", false, None, 2, &policy).unwrap_err();
        assert!(err.to_string().contains("hostNetwork"), "{err}");

        // Explicit /proc/1/ns/net -> hostNetwork
        let err = NetworkAttachmentPlan::build("sb-1", true, Some("/proc/1/ns/net"), 2, &policy)
            .unwrap_err();
        assert!(err.to_string().contains("host network"), "{err}");

        // Path traversal rejected
        let err = NetworkAttachmentPlan::build(
            "sb-1",
            true,
            Some("/var/run/netns/../../proc/1/ns/net"),
            2,
            &policy,
        )
        .unwrap_err();
        assert!(err.to_string().contains(".."), "{err}");

        // Arbitrary host path rejected
        assert!(NetworkAttachmentPlan::build(
            "sb-1",
            true,
            Some("/etc/kubernetes/admin.conf"),
            2,
            &policy
        )
        .is_err());

        // Non-init /proc/<pid>/ns/net is permitted
        let ok = NetworkAttachmentPlan::build("sb-1", true, Some("/proc/4242/ns/net"), 2, &policy)
            .unwrap();
        assert_eq!(ok.netns_path, Some(PathBuf::from("/proc/4242/ns/net")));
    }

    #[test]
    fn private_unnamed_netns_is_allowed_for_isolated_loopback() {
        let policy = NetworkPolicy::default();
        let plan = NetworkAttachmentPlan::build("sb-loopback", true, None, 1, &policy).unwrap();
        assert_eq!(plan.netns_path, None);
        assert_eq!(plan.tap.queue_pairs, 1);
    }
}
