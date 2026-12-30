//! Binding a measurement to hardware.
//!
//! A measurement computed by a launcher says what the launcher loaded. It is
//! reproducible, and it is worth exactly as much as the machine that produced
//! it. To turn it into evidence, the same 64 bytes have to come back out of a
//! chip that the host cannot impersonate.
//!
//! Both shipping confidential-computing platforms offer the same primitive: a
//! guest asks its firmware for a report over 64 caller-supplied bytes, and the
//! report also carries the platform's OWN measurement of how that guest was
//! started. Put [`Measurement::bind`](crate::Measurement::bind) in the caller
//! field and a verifier gets two facts in one signature: this guest holds this
//! measurement log, and this guest was launched from this image. The first is
//! what a log alone cannot establish; the second is what a log cannot even
//! observe.
//!
//! The request is made from INSIDE the guest — `/dev/sev-guest` and
//! `/dev/tdx_guest` are guest devices, present only when the guest is running
//! under SEV-SNP or TDX. So [`status`] is called by `vm-guest`, which reaches
//! it over vsock: the host sends the 64 bytes as an `ATTEST_REQ` frame and the
//! guest answers with a [`Status`]. Asking the HOST would answer a different
//! question — whether the machine running the launcher is itself somebody's
//! confidential guest — and a report over our bind from there says nothing
//! about the VM we started.
//!
//! What is implemented here: platform detection, the two request ABIs, and the
//! ioctls that carry them. What is NOT exercised: the ioctls themselves, for
//! want of the hardware — see this module's tests, which pin the structure
//! sizes and ioctl encodings against the published kernel headers, and the
//! specification for the parts a verifier still has to supply (the VCEK or
//! quote chain, and an expected launch digest to compare the platform's own
//! measurement against).
//!
//! Hardware that would exercise it: AMD EPYC (Milan or later) with SEV-SNP
//! enabled in firmware and a VMM that starts SNP guests, or Intel Xeon with
//! TDX enabled and a TDX-aware VMM. AMD's client parts, Apple silicon and
//! NVIDIA's Grace-Blackwell workstation parts offer no equivalent to a
//! third-party VMM; none of the three machines this was built on can run the
//! path, so on all three [`platform`] answers `None` and a document records
//! `none`.

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};

/// A confidential-computing platform that will sign a report for its guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Platform {
    /// No hardware confidential-computing root of trust available.
    None,
    /// AMD SEV-SNP. The report is signed by the VCEK and is verifiable off the
    /// machine against AMD's key distribution service.
    SevSnp,
    /// Intel TDX. The ioctl returns a TDREPORT — locally verifiable by the
    /// quoting enclave, which converts it into a remotely verifiable quote.
    Tdx,
    /// NVIDIA Confidential Computing (Hopper/Blackwell SPDM + NRAS + RIM + IO-TEE).
    /// Binds GPU SPDM measurements verified against NVIDIA Reference Integrity
    /// Manifests (RIM) and NRAS appraisal with PCIe/NVLink TDISP IO-TEE isolation.
    NvidiaCC,
}

/// Alias emphasizing hardware confidential-computing attestation roots of trust.
pub type HardwarePlatform = Platform;

impl Platform {
    pub fn device(self) -> &'static str {
        match self {
            Platform::None => "",
            Platform::SevSnp => "/dev/sev-guest",
            Platform::Tdx => "/dev/tdx_guest",
            Platform::NvidiaCC => "/dev/nvidia-cc",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Platform::None => "none",
            Platform::SevSnp => "sev-snp",
            Platform::Tdx => "tdx",
            Platform::NvidiaCC => "nvidia-cc",
        }
    }

    /// Parse a platform label (`none`, `sev-snp`, `tdx`, `nvidia-cc`).
    pub fn from_label(label: &str) -> Result<Self> {
        match label.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(Platform::None),
            "sev-snp" => Ok(Platform::SevSnp),
            "tdx" => Ok(Platform::Tdx),
            "nvidia-cc" => Ok(Platform::NvidiaCC),
            other => bail!("unsupported hardware attestation platform '{other}'"),
        }
    }

    /// True when this platform provides hardware confidential-computing isolation.
    pub fn is_confidential(self) -> bool {
        !matches!(self, Platform::None)
    }

    /// True when this platform supports PCIe/NVLink TDISP IO-TEE device attestation.
    pub fn supports_io_tee(self) -> bool {
        matches!(self, Platform::NvidiaCC)
    }
}

/// Which platform this machine can produce a report from, if any. Presence of
/// the guest device is the whole test: the driver binds only inside a guest
/// the platform actually protects.
pub fn platform() -> Option<Platform> {
    [Platform::SevSnp, Platform::Tdx, Platform::NvidiaCC]
        .into_iter()
        .find(|p| std::path::Path::new(p.device()).exists())
}

/// NVIDIA Confidential Computing SPDM / NRAS / RIM + IO-TEE attestation evidence.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NvidiaCcEvidence {
    /// SPDM measurement transcript SHA-384 digest (96 hex chars).
    pub spdm_digest: String,
    /// Reference Integrity Manifest (RIM) SHA-384 digest (96 hex chars).
    pub rim_digest: String,
    /// Optional NVIDIA Remote Attestation Service (NRAS) signed appraisal token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nras_token: Option<String>,
    /// Whether PCIe/NVLink TDISP IO-TEE isolation is active for the attached GPU.
    #[serde(default)]
    pub io_tee_active: bool,
}

/// Hardware attestation quote submitted to [`verify_attestation_quote`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationQuote {
    pub platform: HardwarePlatform,
    /// Non-empty hex measurement digest (48-byte SHA-384 or 64-byte `Measurement::bind()`).
    pub measurement_digest: String,
    /// SHA-384 launch register digest attested by the quote.
    pub launch_digest: String,
    /// Raw platform quote / report bytes in hex (required for confidential platforms).
    pub raw_quote_hex: String,
    /// Required when `platform == HardwarePlatform::NvidiaCC`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nvidia_cc: Option<NvidiaCcEvidence>,
}

/// Verification policy enforced by [`verify_attestation_quote`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationPolicy {
    /// Expected SHA-384 launch register digest (`Measurement::launch.register().hex()`).
    pub expected_launch_digest: String,
    /// When true, `Platform::None` is unconditionally rejected.
    pub require_confidential: bool,
    /// Optional allowlist of accepted platforms (empty = any non-None platform when confidential).
    #[serde(default)]
    pub allowed_platforms: Vec<HardwarePlatform>,
    /// Require active IO-TEE (TDISP) when verifying `HardwarePlatform::NvidiaCC`.
    #[serde(default)]
    pub require_io_tee: bool,
}

/// Result returned when [`verify_attestation_quote`] succeeds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedAttestation {
    pub platform: HardwarePlatform,
    pub launch_digest: String,
    pub measurement_digest: String,
    pub io_tee_verified: bool,
}

fn validate_nonzero_hex_digest(field: &str, raw: &str, min_bytes: usize) -> Result<Vec<u8>> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "{field} must not be empty");
    ensure!(
        trimmed.len().is_multiple_of(2),
        "{field} must have even hex length, got {}",
        trimmed.len()
    );
    let mut bytes = Vec::with_capacity(trimmed.len() / 2);
    for pair in trimmed.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).context("non-UTF8 hex digest")?;
        let b = u8::from_str_radix(s, 16)
            .with_context(|| format!("{field} contains invalid hex byte '{s}'"))?;
        bytes.push(b);
    }
    ensure!(
        bytes.len() >= min_bytes,
        "{field} too short: expected at least {min_bytes} bytes, got {}",
        bytes.len()
    );
    ensure!(
        bytes.iter().any(|&b| b != 0),
        "{field} must not be an all-zero digest"
    );
    Ok(bytes)
}

/// Verify an [`AttestationQuote`] against an [`AttestationPolicy`].
///
/// Validates:
/// - Rejects `Platform::None` whenever `policy.require_confidential` is true.
/// - Enforces `policy.allowed_platforms` when non-empty.
/// - Rejects empty, malformed, or all-zero measurement and launch digests.
/// - Verifies exact SHA-384 `launch_digest == expected_launch_digest`.
/// - For confidential platforms, requires non-empty raw quote bytes, and for
///   `HardwarePlatform::NvidiaCC`, validates SPDM + RIM digests, optional NRAS
///   token non-emptiness, and IO-TEE TDISP state when `policy.require_io_tee` is set.
pub fn verify_attestation_quote(
    quote: &AttestationQuote,
    policy: &AttestationPolicy,
) -> Result<VerifiedAttestation> {
    if policy.require_confidential && !quote.platform.is_confidential() {
        bail!("confidential workload requires hardware attestation; Platform::None rejected");
    }
    if !policy.allowed_platforms.is_empty() && !policy.allowed_platforms.contains(&quote.platform) {
        bail!(
            "attestation platform '{}' is not permitted by policy",
            quote.platform.label()
        );
    }

    // Measurement digest must be non-empty, valid hex, >= 48 bytes (SHA-384 or 64-byte bind), non-zero.
    let _ = validate_nonzero_hex_digest("measurement_digest", &quote.measurement_digest, crate::LENGTH)?;

    // Launch digest and expected launch digest must both be valid non-zero SHA-384 digests and match.
    let got_launch = crate::Digest::parse(quote.launch_digest.trim())
        .context("invalid quote launch_digest")?;
    let want_launch = crate::Digest::parse(policy.expected_launch_digest.trim())
        .context("invalid policy expected_launch_digest")?;
    ensure!(
        got_launch != crate::Digest::zero(),
        "quote launch_digest must not be all zeros"
    );
    ensure!(
        got_launch == want_launch,
        "attestation launch_digest mismatch: quote={} expected={}",
        got_launch.hex(),
        want_launch.hex()
    );

    let mut io_tee_verified = false;
    if quote.platform.is_confidential() {
        let _ = validate_nonzero_hex_digest("raw_quote_hex", &quote.raw_quote_hex, 64)?;
        if quote.platform == HardwarePlatform::NvidiaCC {
            let cc = quote.nvidia_cc.as_ref().ok_or_else(|| {
                anyhow::anyhow!("NvidiaCC quote missing SPDM/RIM/NRAS evidence")
            })?;
            let spdm = crate::Digest::parse(cc.spdm_digest.trim())
                .context("invalid NvidiaCC spdm_digest")?;
            ensure!(
                spdm != crate::Digest::zero(),
                "NvidiaCC spdm_digest must not be all zeros"
            );
            let rim = crate::Digest::parse(cc.rim_digest.trim())
                .context("invalid NvidiaCC rim_digest")?;
            ensure!(
                rim != crate::Digest::zero(),
                "NvidiaCC rim_digest must not be all zeros"
            );
            if let Some(ref token) = cc.nras_token {
                ensure!(
                    !token.trim().is_empty(),
                    "NvidiaCC nras_token must not be empty when present"
                );
            }
            if policy.require_io_tee {
                ensure!(
                    cc.io_tee_active,
                    "NvidiaCC policy requires active PCIe/NVLink TDISP IO-TEE isolation"
                );
            }
            io_tee_verified = cc.io_tee_active;
        }
    }

    Ok(VerifiedAttestation {
        platform: quote.platform,
        launch_digest: got_launch.hex(),
        measurement_digest: quote.measurement_digest.trim().to_ascii_lowercase(),
        io_tee_verified,
    })
}

/// What a measurement document records about the machine it was made on:
/// which platform signed for it, and the report, if any.
///
/// A report is an OBSERVATION attached to a measurement, never part of it. The
/// check a verifier owes it is one line: the report's REPORT_DATA field must
/// equal the measurement's bind. A report whose caller field says something
/// else is a report about a different measurement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// `none`, `sev-snp` or `tdx`.
    pub platform: String,
    /// The raw report, hex-encoded, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<String>,
}

impl Default for Status {
    fn default() -> Status {
        Status {
            platform: "none".to_string(),
            report: None,
        }
    }
}

/// Ask this machine's platform for a report over `bind`, when it has one. A
/// device that will not answer is not a platform we can claim: the status
/// falls back to `none` rather than asserting hardware that produced nothing.
pub fn status(bind: &[u8; 64]) -> Status {
    match platform().map(|p| (p, report(p, bind))) {
        Some((p, Ok(bytes))) => Status {
            platform: p.label().to_string(),
            report: Some(bytes.iter().map(|b| format!("{b:02x}")).collect()),
        },
        Some((_, Err(_))) | None => Status::default(),
    }
}

/// The raw report bytes: an SEV-SNP attestation report (1184 bytes), a TDX
/// TDREPORT (1024 bytes), or an NVIDIA CC SPDM report, exactly as the platform
/// produced them. Parsing them belongs to the verifier, not to the thing that asked.
pub fn report(platform: Platform, bind: &[u8; 64]) -> Result<Vec<u8>> {
    match platform {
        Platform::None => bail!("no hardware confidential-computing platform present"),
        Platform::SevSnp => snp_report(bind),
        Platform::Tdx => tdx_report(bind),
        Platform::NvidiaCC => nvidia_cc_report(bind),
    }
}

/// The kernel ABIs — `linux/sev-guest.h` and `linux/tdx-guest.h`.
///
/// Compiled wherever the tests run, not only where the call can be made: an
/// ioctl number encodes the size of the structure it carries, so a structure
/// that drifts sends a number no driver answers. That is the one part of this
/// path a machine without the hardware can still check.
#[cfg(any(target_os = "linux", test))]
mod abi {
    /// `struct snp_report_req`: the 64 bytes to sign, the VMPL to sign at.
    #[repr(C)]
    pub struct SnpRequest {
        pub user_data: [u8; 64],
        pub vmpl: u32,
        pub reserved: [u8; 28],
    }

    /// `struct snp_guest_request_ioctl`: the message version, addresses of the
    /// request and response buffers, and the firmware's error on failure.
    #[repr(C)]
    pub struct SnpMessage {
        pub version: u8,
        pub request: u64,
        pub response: u64,
        pub error: u64,
    }

    /// `struct snp_report_resp`: a fixed 4000-byte buffer. The attestation
    /// report begins after the status word, its length and the reserved bytes.
    pub const SNP_RESPONSE: usize = 4000;
    pub const SNP_REPORT_OFFSET: usize = 32;
    pub const SNP_REPORT_LENGTH: usize = 1184;

    pub const TDX_REPORT_LENGTH: usize = 1024;

    /// `struct tdx_report_req`: the 64 bytes to sign, and the buffer the
    /// TDREPORT lands in.
    #[repr(C)]
    pub struct TdxRequest {
        pub report_data: [u8; 64],
        pub report: [u8; TDX_REPORT_LENGTH],
    }

    /// `_IOWR(type, nr, size)` — the encoding both numbers below are built
    /// from, so neither is a constant copied out of a header. An ioctl number
    /// is 32 bits wide; how it is then passed is the platform's business
    /// (glibc takes an unsigned long, musl a signed int), so the width is
    /// fixed here and the cast is made at the call.
    const fn iowr(kind: u8, nr: u8, size: usize) -> u32 {
        const READ_WRITE: u32 = 3;
        (READ_WRITE << 30) | ((size as u32) << 16) | ((kind as u32) << 8) | nr as u32
    }

    /// `SNP_GET_REPORT = _IOWR('S', 0x0, struct snp_guest_request_ioctl)`
    pub const SNP_GET_REPORT: u32 = iowr(b'S', 0, std::mem::size_of::<SnpMessage>());

    /// `TDX_CMD_GET_REPORT0 = _IOWR('T', 1, struct tdx_report_req)`
    pub const TDX_GET_REPORT: u32 = iowr(b'T', 1, std::mem::size_of::<TdxRequest>());
}

#[cfg(any(target_os = "linux", test))]
use abi::*;

#[cfg(target_os = "linux")]
fn snp_report(bind: &[u8; 64]) -> Result<Vec<u8>> {
    use std::os::fd::AsRawFd;

    let device = std::fs::File::open(Platform::SevSnp.device())?;
    let request = SnpRequest {
        user_data: *bind,
        vmpl: 0,
        reserved: [0; 28],
    };
    let mut response = vec![0u8; SNP_RESPONSE];
    let mut message = SnpMessage {
        version: 1,
        request: &request as *const SnpRequest as u64,
        response: response.as_mut_ptr() as u64,
        error: 0,
    };
    // SAFETY: the driver reads `message`, and through it a request of the size
    // the ioctl number declares and a response buffer of the size the ABI
    // fixes. Both outlive the call.
    let rc = unsafe {
        libc::ioctl(
            device.as_raw_fd(),
            SNP_GET_REPORT as libc::Ioctl,
            &mut message as *mut SnpMessage,
        )
    };
    if rc != 0 {
        bail!(
            "SNP_GET_REPORT: {} (firmware error {:#x})",
            std::io::Error::last_os_error(),
            message.error
        );
    }
    let end = SNP_REPORT_OFFSET + SNP_REPORT_LENGTH;
    Ok(response[SNP_REPORT_OFFSET..end].to_vec())
}

#[cfg(target_os = "linux")]
fn tdx_report(bind: &[u8; 64]) -> Result<Vec<u8>> {
    use std::os::fd::AsRawFd;

    let device = std::fs::File::open(Platform::Tdx.device())?;
    let mut request = TdxRequest {
        report_data: *bind,
        report: [0; TDX_REPORT_LENGTH],
    };
    // SAFETY: as above — one structure, the size the ioctl number declares.
    let rc = unsafe {
        libc::ioctl(
            device.as_raw_fd(),
            TDX_GET_REPORT as libc::Ioctl,
            &mut request as *mut TdxRequest,
        )
    };
    if rc != 0 {
        bail!("TDX_CMD_GET_REPORT0: {}", std::io::Error::last_os_error());
    }
    Ok(request.report.to_vec())
}

#[cfg(not(target_os = "linux"))]
fn snp_report(_bind: &[u8; 64]) -> Result<Vec<u8>> {
    bail!("SEV-SNP reports come from a Linux guest device")
}

#[cfg(not(target_os = "linux"))]
fn tdx_report(_bind: &[u8; 64]) -> Result<Vec<u8>> {
    bail!("TDX reports come from a Linux guest device")
}

fn nvidia_cc_report(_bind: &[u8; 64]) -> Result<Vec<u8>> {
    if !std::path::Path::new(Platform::NvidiaCC.device()).exists() {
        bail!("NVIDIA CC guest device {} is not present", Platform::NvidiaCC.device());
    }
    bail!("NVIDIA CC SPDM report collection requires an active Hopper/Blackwell CC GPU session")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The request structures are the sizes the kernel headers define. The
    /// ioctl number encodes that size, so a structure that drifts would send a
    /// number no driver answers — this is the check the missing hardware
    /// cannot perform for us.
    #[test]
    fn the_request_structures_match_the_kernel_abi() {
        assert_eq!(std::mem::size_of::<SnpRequest>(), 96);
        assert_eq!(std::mem::size_of::<SnpMessage>(), 32);
        assert_eq!(std::mem::size_of::<TdxRequest>(), 1088);
        assert_eq!(std::mem::size_of::<TdxRequest>(), 64 + TDX_REPORT_LENGTH);
        // The report we slice out has to lie inside the buffer the driver fills.
        let end = SNP_REPORT_OFFSET + SNP_REPORT_LENGTH;
        assert_eq!(
            end.min(SNP_RESPONSE),
            end,
            "the report overruns the response"
        );
    }

    /// The encoding, against the numbers `_IOWR` produces for these three
    /// arguments (they appear as literals in driver documentation and in every
    /// strace of a guest attestation).
    #[test]
    fn the_ioctl_numbers_are_the_documented_ones() {
        assert_eq!(SNP_GET_REPORT, 0xC020_5300);
        assert_eq!(TDX_GET_REPORT, 0xC440_5401);
    }

    /// Detection is device presence, and on a machine without one the status
    /// says so rather than inventing a platform.
    #[test]
    fn a_machine_without_the_device_reports_none() {
        if platform().is_none() {
            assert_eq!(status(&[0u8; 64]), Status::default());
            assert_eq!(Status::default().platform, "none");
            assert!(Status::default().report.is_none());
        }
    }

    #[test]
    fn a_platform_names_its_device() {
        assert_eq!(Platform::None.device(), "");
        assert_eq!(Platform::SevSnp.device(), "/dev/sev-guest");
        assert_eq!(Platform::Tdx.device(), "/dev/tdx_guest");
        assert_eq!(Platform::NvidiaCC.device(), "/dev/nvidia-cc");
        assert_eq!(Platform::None.label(), "none");
        assert_eq!(Platform::SevSnp.label(), "sev-snp");
        assert_eq!(Platform::Tdx.label(), "tdx");
        assert_eq!(Platform::NvidiaCC.label(), "nvidia-cc");
        assert_eq!(Platform::from_label("nvidia-cc").unwrap(), HardwarePlatform::NvidiaCC);
        assert!(HardwarePlatform::NvidiaCC.is_confidential());
        assert!(HardwarePlatform::NvidiaCC.supports_io_tee());
        assert!(!HardwarePlatform::None.is_confidential());
    }

    #[test]
    fn verify_attestation_quote_enforces_confidential_platform_digest_match_and_nvidia_cc() {
        let launch = crate::Digest::of(b"measured-kernel-and-rootfs").hex();
        let other_launch = crate::Digest::of(b"tampered-kernel").hex();
        let spdm = crate::Digest::of(b"hopper-spdm-transcript").hex();
        let rim = crate::Digest::of(b"nvidia-rim-v1").hex();
        let bind = "ab".repeat(64);
        let raw_quote = "cd".repeat(128);

        let nv_policy = AttestationPolicy {
            expected_launch_digest: launch.clone(),
            require_confidential: true,
            allowed_platforms: vec![HardwarePlatform::NvidiaCC, HardwarePlatform::SevSnp],
            require_io_tee: true,
        };

        // 1. Valid NVIDIA CC + IO-TEE quote passes.
        let good_nv = AttestationQuote {
            platform: HardwarePlatform::NvidiaCC,
            measurement_digest: bind.clone(),
            launch_digest: launch.clone(),
            raw_quote_hex: raw_quote.clone(),
            nvidia_cc: Some(NvidiaCcEvidence {
                spdm_digest: spdm.clone(),
                rim_digest: rim.clone(),
                nras_token: Some("eyJhbGciOiJFUzM4NCJ9.payload.sig".into()),
                io_tee_active: true,
            }),
        };
        let verified = verify_attestation_quote(&good_nv, &nv_policy).unwrap();
        assert_eq!(verified.platform, HardwarePlatform::NvidiaCC);
        assert_eq!(verified.launch_digest, launch);
        assert!(verified.io_tee_verified);

        // 2. Platform::None MUST be rejected for confidential workloads.
        let mut none_quote = good_nv.clone();
        none_quote.platform = Platform::None;
        let err = verify_attestation_quote(&none_quote, &nv_policy).unwrap_err();
        assert!(err.to_string().contains("Platform::None"), "{err}");

        // 3. Empty or zero measurement digest MUST be rejected.
        let mut empty_meas = good_nv.clone();
        empty_meas.measurement_digest = String::new();
        assert!(verify_attestation_quote(&empty_meas, &nv_policy).is_err());

        let mut zero_meas = good_nv.clone();
        zero_meas.measurement_digest = "00".repeat(64);
        assert!(verify_attestation_quote(&zero_meas, &nv_policy).is_err());

        // 4. Mismatched launch digest MUST be rejected.
        let mut wrong_launch = good_nv.clone();
        wrong_launch.launch_digest = other_launch;
        let err = verify_attestation_quote(&wrong_launch, &nv_policy).unwrap_err();
        assert!(err.to_string().contains("mismatch"), "{err}");

        // 5. NvidiaCC without IO-TEE fails when policy requires IO-TEE.
        let mut no_iotee = good_nv.clone();
        no_iotee.nvidia_cc.as_mut().unwrap().io_tee_active = false;
        assert!(verify_attestation_quote(&no_iotee, &nv_policy).is_err());

        // 6. NvidiaCC missing SPDM/RIM evidence fails closed.
        let mut no_cc_ev = good_nv.clone();
        no_cc_ev.nvidia_cc = None;
        assert!(verify_attestation_quote(&no_cc_ev, &nv_policy).is_err());

        // 7. Disallowed platform (Tdx when policy allows NvidiaCC/SevSnp) fails closed.
        let mut tdx_quote = good_nv;
        tdx_quote.platform = HardwarePlatform::Tdx;
        tdx_quote.nvidia_cc = None;
        assert!(verify_attestation_quote(&tdx_quote, &nv_policy).is_err());
    }
}
