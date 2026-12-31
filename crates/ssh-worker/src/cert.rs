//! Fail-closed Hanzo IAM SSH user certificate verification.
//!
//! Supports short-lived OpenSSH user certificates signed by Hanzo IAM CA keys using
//! either FIPS 204 ML-DSA (`ssh-mldsa44@hanzo.ai`, `ssh-mldsa65@hanzo.ai`,
//! `ssh-mldsa87@hanzo.ai`) or Ed25519 (`ssh-ed25519`).
//!
//! Invariants:
//! - Raw uncertified public keys are unconditionally rejected (fail-closed).
//! - Non-user certificates (`cert_type != 1`) and wildcard certs (empty principals) fail closed.
//! - Non-expiring (`valid_before == u64::MAX`), inverted, not-yet-valid, or expired certs fail closed.
//! - Unknown critical options fail closed (`PROTOCOL.certkeys`).
//! - Certificates must carry a non-empty `key_id` (actor audit identifier) and at least one
//!   validated org claim (`orgs@hanzo.ai`, `home@hanzo.ai`, `owner@hanzo.ai`, `org@hanzo.ai`,
//!   or `hanzo:<org>/<user>:<subject>` `key_id` prefix).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fmt;

use aws_lc_rs::signature::{UnparsedPublicKey, ED25519, ML_DSA_44, ML_DSA_65, ML_DSA_87};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;

use crate::command::is_valid_org;

/// OpenSSH `PROTOCOL.certkeys` user certificate type constant.
pub const SSH_CERT_TYPE_USER: u32 = 1;
/// OpenSSH `PROTOCOL.certkeys` infinite expiry sentinel (rejected fail-closed).
pub const SSH_CERT_TIME_INFINITY: u64 = u64::MAX;

pub const KEY_ALG_ED25519: &str = "ssh-ed25519";
pub const KEY_ALG_MLDSA44: &str = "ssh-mldsa44@hanzo.ai";
pub const KEY_ALG_MLDSA65: &str = "ssh-mldsa65@hanzo.ai";
pub const KEY_ALG_MLDSA87: &str = "ssh-mldsa87@hanzo.ai";

pub const CERT_ALG_ED25519: &str = "ssh-ed25519-cert-v01@openssh.com";
pub const CERT_ALG_MLDSA44: &str = "ssh-mldsa44-cert-v01@hanzo.ai";
pub const CERT_ALG_MLDSA65: &str = "ssh-mldsa65-cert-v01@hanzo.ai";
pub const CERT_ALG_MLDSA87: &str = "ssh-mldsa87-cert-v01@hanzo.ai";

/// Error returned when SSH certificate parsing or verification fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertError {
    pub message: String,
}

impl CertError {
    fn new(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
        }
    }
}

impl fmt::Display for CertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CertError {}

/// Supported SSH public key algorithms for user keys and Hanzo IAM CA keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicKeyAlg {
    Ed25519,
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl PublicKeyAlg {
    pub fn from_name(name: &str) -> Result<Self, CertError> {
        match name {
            KEY_ALG_ED25519 => Ok(Self::Ed25519),
            KEY_ALG_MLDSA44 => Ok(Self::MlDsa44),
            KEY_ALG_MLDSA65 => Ok(Self::MlDsa65),
            KEY_ALG_MLDSA87 => Ok(Self::MlDsa87),
            other => Err(CertError::new(format!("unsupported key algorithm {other}"))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => KEY_ALG_ED25519,
            Self::MlDsa44 => KEY_ALG_MLDSA44,
            Self::MlDsa65 => KEY_ALG_MLDSA65,
            Self::MlDsa87 => KEY_ALG_MLDSA87,
        }
    }

    pub const fn cert_alg_name(self) -> &'static str {
        match self {
            Self::Ed25519 => CERT_ALG_ED25519,
            Self::MlDsa44 => CERT_ALG_MLDSA44,
            Self::MlDsa65 => CERT_ALG_MLDSA65,
            Self::MlDsa87 => CERT_ALG_MLDSA87,
        }
    }

    pub fn from_cert_alg(name: &str) -> Result<Self, CertError> {
        match name {
            CERT_ALG_ED25519 => Ok(Self::Ed25519),
            CERT_ALG_MLDSA44 => Ok(Self::MlDsa44),
            CERT_ALG_MLDSA65 => Ok(Self::MlDsa65),
            CERT_ALG_MLDSA87 => Ok(Self::MlDsa87),
            other => Err(CertError::new(format!(
                "raw or unsupported SSH key type {other}; Hanzo IAM user certificate required"
            ))),
        }
    }

    pub fn verify_raw(self, raw_pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), CertError> {
        let res = match self {
            Self::Ed25519 => UnparsedPublicKey::new(&ED25519, raw_pk).verify(msg, sig),
            Self::MlDsa44 => UnparsedPublicKey::new(&ML_DSA_44, raw_pk).verify(msg, sig),
            Self::MlDsa65 => UnparsedPublicKey::new(&ML_DSA_65, raw_pk).verify(msg, sig),
            Self::MlDsa87 => UnparsedPublicKey::new(&ML_DSA_87, raw_pk).verify(msg, sig),
        };
        res.map_err(|_| CertError::new("invalid cryptographic signature"))
    }
}

/// Wire-encoded SSH public key (`string alg || string raw_key_bytes`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshPublicKey {
    pub alg: PublicKeyAlg,
    pub raw: Vec<u8>,
}

impl SshPublicKey {
    pub fn to_wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.alg.as_str().len() + self.raw.len());
        put_ssh_str(&mut out, self.alg.as_str().as_bytes());
        put_ssh_str(&mut out, &self.raw);
        out
    }

    pub fn from_wire(blob: &[u8]) -> Result<Self, CertError> {
        let mut r = WireReader::new(blob);
        let alg_str = r.read_utf8()?;
        let alg = PublicKeyAlg::from_name(alg_str)?;
        let raw = r.read_bytes()?.to_vec();
        if !r.is_empty() {
            return Err(CertError::new("trailing bytes in SSH public key blob"));
        }
        if raw.is_empty() {
            return Err(CertError::new("empty SSH public key material"));
        }
        Ok(Self { alg, raw })
    }

    /// Parse one or more OpenSSH `authorized_keys`-format CA lines.
    pub fn parse_authorized_keys(text: &str) -> Result<Vec<Self>, CertError> {
        let mut out = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let mut parts = trimmed.split_whitespace();
            let declared_alg = parts
                .next()
                .ok_or_else(|| CertError::new("malformed authorized_keys CA line"))?;
            let b64 = parts
                .next()
                .ok_or_else(|| CertError::new("missing base64 key blob in CA line"))?;
            let blob = BASE64
                .decode(b64.as_bytes())
                .map_err(|_| CertError::new("invalid base64 in CA public key"))?;
            let parsed = Self::from_wire(&blob)?;
            if parsed.alg.as_str() != declared_alg {
                return Err(CertError::new("CA key algorithm prefix mismatch"));
            }
            out.push(parsed);
        }
        Ok(out)
    }

    /// Verify an SSH-wire-encoded signature blob (`string sig_alg || string raw_sig`).
    pub fn verify_ssh_signature(&self, msg: &[u8], sig_blob: &[u8]) -> Result<(), CertError> {
        let mut r = WireReader::new(sig_blob);
        let sig_alg = r.read_utf8()?;
        let raw_sig = r.read_bytes()?;
        if !r.is_empty() {
            return Err(CertError::new("trailing bytes in SSH signature blob"));
        }
        if sig_alg != self.alg.as_str() {
            return Err(CertError::new(format!(
                "signature algorithm {sig_alg} does not match key algorithm {}",
                self.alg.as_str()
            )));
        }
        self.alg.verify_raw(&self.raw, msg, raw_sig)
    }
}

/// Verified Hanzo IAM SSH user identity bound to an authenticated SSH session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIdentity {
    pub principal: String,
    pub key_id: String,
    pub serial: u64,
    pub valid_after: u64,
    pub valid_before: u64,
    pub orgs: Vec<String>,
    pub user_key: SshPublicKey,
}

/// Parsed OpenSSH user certificate prior to policy verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUserCert {
    pub user_key: SshPublicKey,
    pub serial: u64,
    pub cert_type: u32,
    pub key_id: String,
    pub valid_principals: Vec<String>,
    pub valid_after: u64,
    pub valid_before: u64,
    pub critical_options: Vec<(String, Vec<u8>)>,
    pub extensions: Vec<(String, Vec<u8>)>,
    pub ca_key: SshPublicKey,
    pub signed_body_len: usize,
    pub signature_blob: Vec<u8>,
}

/// Parse an OpenSSH user certificate wire blob (`PROTOCOL.certkeys`).
pub fn parse_user_cert(blob: &[u8]) -> Result<ParsedUserCert, CertError> {
    let mut r = WireReader::new(blob);
    let alg_name = r.read_utf8()?;
    let user_alg = PublicKeyAlg::from_cert_alg(alg_name)?;
    let _nonce = r.read_bytes()?;
    let raw_user_pk = r.read_bytes()?.to_vec();
    if raw_user_pk.is_empty() {
        return Err(CertError::new("empty user public key in SSH certificate"));
    }
    let serial = r.read_u64()?;
    let cert_type = r.read_u32()?;
    let key_id = r.read_utf8()?.to_string();

    let principals_raw = r.read_bytes()?;
    let valid_principals = parse_string_list(principals_raw)?;

    let valid_after = r.read_u64()?;
    let valid_before = r.read_u64()?;

    let crit_raw = r.read_bytes()?;
    let critical_options = parse_kv_list(crit_raw)?;

    let ext_raw = r.read_bytes()?;
    let extensions = parse_kv_list(ext_raw)?;

    let _reserved = r.read_bytes()?;
    let ca_key_blob = r.read_bytes()?;
    let ca_key = SshPublicKey::from_wire(ca_key_blob)?;

    let signed_body_len = r.pos();
    let signature_blob = r.read_bytes()?.to_vec();
    if !r.is_empty() {
        return Err(CertError::new("trailing bytes in SSH certificate"));
    }

    Ok(ParsedUserCert {
        user_key: SshPublicKey {
            alg: user_alg,
            raw: raw_user_pk,
        },
        serial,
        cert_type,
        key_id,
        valid_principals,
        valid_after,
        valid_before,
        critical_options,
        extensions,
        ca_key,
        signed_body_len,
        signature_blob,
    })
}

/// Fail-closed Hanzo IAM SSH CA verifier.
#[derive(Clone)]
pub struct IamCertVerifier {
    trusted_cas: Vec<SshPublicKey>,
}

impl IamCertVerifier {
    pub fn new(trusted_cas: Vec<SshPublicKey>) -> Self {
        Self { trusted_cas }
    }

    pub fn trusted_ca_count(&self) -> usize {
        self.trusted_cas.len()
    }

    /// Verify a wire-encoded OpenSSH user certificate blob at Unix epoch `now_unix`
    /// for requested SSH username `ssh_user` (standard `"git"` selects the first valid
    /// principal; any other username must appear verbatim in `valid_principals`).
    pub fn verify_cert(
        &self,
        cert_blob: &[u8],
        ssh_user: &str,
        now_unix: u64,
    ) -> Result<VerifiedIdentity, CertError> {
        if self.trusted_cas.is_empty() {
            return Err(CertError::new(
                "no trusted Hanzo IAM SSH user CAs configured",
            ));
        }

        let cert = parse_user_cert(cert_blob)?;

        if cert.cert_type != SSH_CERT_TYPE_USER {
            return Err(CertError::new("SSH certificate is not a user certificate"));
        }
        let key_id = cert.key_id.trim();
        if key_id.is_empty() {
            return Err(CertError::new(
                "SSH certificate key_id (actor ID) must be non-empty",
            ));
        }
        if cert.valid_principals.is_empty() {
            return Err(CertError::new(
                "SSH certificate must specify at least one valid principal",
            ));
        }
        if cert.valid_before == SSH_CERT_TIME_INFINITY || cert.valid_before <= cert.valid_after {
            return Err(CertError::new(
                "SSH certificate must have a finite validity window",
            ));
        }
        if now_unix < cert.valid_after {
            return Err(CertError::new("SSH certificate is not yet valid"));
        }
        if now_unix >= cert.valid_before {
            return Err(CertError::new("SSH certificate has expired"));
        }

        // Fail closed on any unrecognized critical option (PROTOCOL.certkeys).
        if let Some((opt, _)) = cert.critical_options.first() {
            return Err(CertError::new(format!(
                "unsupported SSH certificate critical option {opt}"
            )));
        }

        // Resolve principal: standard Git clients connect as user "git".
        let principal = if ssh_user == "git" {
            cert.valid_principals[0].trim()
        } else {
            cert.valid_principals
                .iter()
                .map(|p| p.trim())
                .find(|&p| p == ssh_user)
                .ok_or_else(|| {
                    CertError::new("SSH user not listed in certificate valid_principals")
                })?
        };
        if principal.is_empty() {
            return Err(CertError::new("SSH certificate principal is empty"));
        }

        // Match signing CA against trusted Hanzo IAM User CA keys.
        let ca_wire = cert.ca_key.to_wire();
        let trusted = self
            .trusted_cas
            .iter()
            .any(|ca| constant_time_eq(&ca.to_wire(), &ca_wire));
        if !trusted {
            return Err(CertError::new("untrusted SSH certificate authority"));
        }

        // Verify cryptographic CA signature over cert_blob[..signed_body_len].
        cert.ca_key
            .verify_ssh_signature(&cert_blob[..cert.signed_body_len], &cert.signature_blob)?;

        let orgs = extract_cert_orgs(&cert.extensions, key_id);
        if orgs.is_empty() {
            return Err(CertError::new(
                "IAM SSH certificate carries no valid org claim",
            ));
        }

        Ok(VerifiedIdentity {
            principal: principal.to_string(),
            key_id: key_id.to_string(),
            serial: cert.serial,
            valid_after: cert.valid_after,
            valid_before: cert.valid_before,
            orgs,
            user_key: cert.user_key,
        })
    }
}

fn extract_cert_orgs(extensions: &[(String, Vec<u8>)], key_id: &str) -> Vec<String> {
    let mut set = BTreeSet::new();
    let mut add = |candidate: &str| {
        let c = candidate.trim();
        if !c.is_empty() && is_valid_org(c) {
            set.insert(c.to_string());
        }
    };

    for (name, data) in extensions {
        if let Some(val) = decode_extension_string(data) {
            match name.as_str() {
                "orgs@hanzo.ai" => {
                    for part in val.split(',') {
                        add(part);
                    }
                }
                "home@hanzo.ai" | "owner@hanzo.ai" | "org@hanzo.ai" => add(&val),
                _ => {}
            }
        }
    }

    // Fallback matching hanzoai/iam sshca KeyId format: "hanzo:<org>/<user>:<subject>".
    if let Some(rest) = key_id.strip_prefix("hanzo:") {
        if let Some((org_part, _)) = rest.split_once('/') {
            add(org_part);
        }
    }

    set.into_iter().collect()
}

fn decode_extension_string(data: &[u8]) -> Option<String> {
    if data.is_empty() {
        return None;
    }
    // Standard OpenSSH / Go x/crypto/ssh wraps non-empty extension values in an SSH string.
    if data.len() >= 4 {
        let inner_len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
        if inner_len + 4 == data.len() {
            return std::str::from_utf8(&data[4..]).ok().map(str::to_string);
        }
    }
    std::str::from_utf8(data).ok().map(str::to_string)
}

fn parse_string_list(raw: &[u8]) -> Result<Vec<String>, CertError> {
    let mut r = WireReader::new(raw);
    let mut out = Vec::new();
    while !r.is_empty() {
        out.push(r.read_utf8()?.to_string());
    }
    Ok(out)
}

fn parse_kv_list(raw: &[u8]) -> Result<Vec<(String, Vec<u8>)>, CertError> {
    let mut r = WireReader::new(raw);
    let mut out = Vec::new();
    while !r.is_empty() {
        let k = r.read_utf8()?.to_string();
        let v = r.read_bytes()?.to_vec();
        out.push((k, v));
    }
    Ok(out)
}

pub(crate) fn put_ssh_str(dst: &mut Vec<u8>, bytes: &[u8]) {
    dst.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    dst.extend_from_slice(bytes);
}

pub(crate) fn put_ssh_u32(dst: &mut Vec<u8>, v: u32) {
    dst.extend_from_slice(&v.to_be_bytes());
}

#[cfg(test)]
pub(crate) fn put_ssh_u64(dst: &mut Vec<u8>, v: u64) {
    dst.extend_from_slice(&v.to_be_bytes());
}

pub(crate) struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    pub fn read_u8(&mut self) -> Result<u8, CertError> {
        let b = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| CertError::new("truncated SSH wire u8"))?;
        self.pos += 1;
        Ok(b)
    }

    pub fn read_u32(&mut self) -> Result<u32, CertError> {
        let end = self
            .pos
            .checked_add(4)
            .ok_or_else(|| CertError::new("SSH wire offset overflow"))?;
        let s = self
            .buf
            .get(self.pos..end)
            .ok_or_else(|| CertError::new("truncated SSH wire u32"))?;
        self.pos = end;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    pub fn read_u64(&mut self) -> Result<u64, CertError> {
        let end = self
            .pos
            .checked_add(8)
            .ok_or_else(|| CertError::new("SSH wire offset overflow"))?;
        let s = self
            .buf
            .get(self.pos..end)
            .ok_or_else(|| CertError::new("truncated SSH wire u64"))?;
        self.pos = end;
        Ok(u64::from_be_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    pub fn read_bytes(&mut self) -> Result<&'a [u8], CertError> {
        let len = self.read_u32()? as usize;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| CertError::new("SSH wire length overflow"))?;
        let s = self
            .buf
            .get(self.pos..end)
            .ok_or_else(|| CertError::new("truncated SSH wire string"))?;
        self.pos = end;
        Ok(s)
    }

    pub fn read_utf8(&mut self) -> Result<&'a str, CertError> {
        let raw = self.read_bytes()?;
        std::str::from_utf8(raw).map_err(|_| CertError::new("invalid UTF-8 in SSH wire string"))
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Parameters for building a signed OpenSSH user certificate in tests.
#[cfg(test)]
pub(crate) struct TestCertSpec<'a> {
    pub user_key: &'a SshPublicKey,
    pub ca_key: &'a SshPublicKey,
    pub cert_type: u32,
    pub serial: u64,
    pub key_id: &'a str,
    pub principals: &'a [&'a str],
    pub valid_after: u64,
    pub valid_before: u64,
    pub critical_options: &'a [(&'a str, &'a str)],
    pub extensions: &'a [(&'a str, &'a str)],
}

/// Helper to build a signed OpenSSH user certificate wire blob for tests and tooling.
#[cfg(test)]
pub(crate) fn build_signed_cert<F>(spec: &TestCertSpec<'_>, sign_fn: F) -> Vec<u8>
where
    F: FnOnce(&[u8]) -> Vec<u8>,
{
    let mut body = Vec::new();
    put_ssh_str(&mut body, spec.user_key.alg.cert_alg_name().as_bytes());
    put_ssh_str(&mut body, &[0x42u8; 32]); // nonce
    put_ssh_str(&mut body, &spec.user_key.raw);
    put_ssh_u64(&mut body, spec.serial);
    put_ssh_u32(&mut body, spec.cert_type);
    put_ssh_str(&mut body, spec.key_id.as_bytes());

    let mut plist = Vec::new();
    for p in spec.principals {
        put_ssh_str(&mut plist, p.as_bytes());
    }
    put_ssh_str(&mut body, &plist);

    put_ssh_u64(&mut body, spec.valid_after);
    put_ssh_u64(&mut body, spec.valid_before);

    let mut crit = Vec::new();
    for (k, v) in spec.critical_options {
        put_ssh_str(&mut crit, k.as_bytes());
        let mut inner = Vec::new();
        if !v.is_empty() {
            put_ssh_str(&mut inner, v.as_bytes());
        }
        put_ssh_str(&mut crit, &inner);
    }
    put_ssh_str(&mut body, &crit);

    let mut ext = Vec::new();
    for (k, v) in spec.extensions {
        put_ssh_str(&mut ext, k.as_bytes());
        let mut inner = Vec::new();
        if !v.is_empty() {
            put_ssh_str(&mut inner, v.as_bytes());
        }
        put_ssh_str(&mut ext, &inner);
    }
    put_ssh_str(&mut body, &ext);

    put_ssh_str(&mut body, &[]); // reserved
    put_ssh_str(&mut body, &spec.ca_key.to_wire());

    let raw_sig = sign_fn(&body);
    let mut sig_blob = Vec::new();
    put_ssh_str(&mut sig_blob, spec.ca_key.alg.as_str().as_bytes());
    put_ssh_str(&mut sig_blob, &raw_sig);
    put_ssh_str(&mut body, &sig_blob);
    body
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};

    fn ed25519_keypair() -> (Ed25519KeyPair, SshPublicKey) {
        let kp = Ed25519KeyPair::generate().expect("generate ed25519");
        let pub_key = SshPublicKey {
            alg: PublicKeyAlg::Ed25519,
            raw: kp.public_key().as_ref().to_vec(),
        };
        (kp, pub_key)
    }

    fn mldsa65_keypair() -> (PqdsaKeyPair, SshPublicKey) {
        let kp = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).expect("generate ml-dsa-65");
        let pub_key = SshPublicKey {
            alg: PublicKeyAlg::MlDsa65,
            raw: kp.public_key().as_ref().to_vec(),
        };
        (kp, pub_key)
    }

    #[test]
    fn verifies_valid_ed25519_and_mldsa65_iam_certs() {
        let now = 1_760_000_000u64;
        let (ed_ca, ed_ca_pub) = ed25519_keypair();
        let (pq_ca, pq_ca_pub) = mldsa65_keypair();
        let (_user_kp, user_pub) = ed25519_keypair();

        let verifier = IamCertVerifier::new(vec![ed_ca_pub.clone(), pq_ca_pub.clone()]);

        let ed_cert = build_signed_cert(
            &TestCertSpec {
                user_key: &user_pub,
                ca_key: &ed_ca_pub,
                cert_type: SSH_CERT_TYPE_USER,
                serial: 42,
                key_id: "hanzo:acme/alice:usr_alice",
                principals: &["usr_alice"],
                valid_after: now - 60,
                valid_before: now + 3600,
                critical_options: &[],
                extensions: &[("orgs@hanzo.ai", "acme,hanzo")],
            },
            |msg| ed_ca.sign(msg).as_ref().to_vec(),
        );
        let id = verifier
            .verify_cert(&ed_cert, "git", now)
            .expect("valid Ed25519 IAM cert");
        assert_eq!(id.principal, "usr_alice");
        assert_eq!(id.key_id, "hanzo:acme/alice:usr_alice");
        assert_eq!(id.orgs, vec!["acme".to_string(), "hanzo".to_string()]);

        let pq_cert = build_signed_cert(
            &TestCertSpec {
                user_key: &user_pub,
                ca_key: &pq_ca_pub,
                cert_type: SSH_CERT_TYPE_USER,
                serial: 43,
                key_id: "hanzo:hanzo/bob:usr_bob",
                principals: &["usr_bob"],
                valid_after: now - 60,
                valid_before: now + 3600,
                critical_options: &[],
                extensions: &[("home@hanzo.ai", "hanzo")],
            },
            |msg| {
                let mut sig = vec![0u8; ML_DSA_65_SIGNING.signature_len()];
                let n = pq_ca.sign(msg, &mut sig).expect("ml-dsa-65 sign");
                sig.truncate(n);
                sig
            },
        );
        let pq_id = verifier
            .verify_cert(&pq_cert, "git", now)
            .expect("valid ML-DSA-65 IAM cert");
        assert_eq!(pq_id.principal, "usr_bob");
        assert_eq!(pq_id.orgs, vec!["hanzo".to_string()]);
    }

    #[test]
    fn rejects_raw_keys_expired_untrusted_empty_actor_and_bad_principals() {
        let now = 1_760_000_000u64;
        let (ca, ca_pub) = ed25519_keypair();
        let (rogue, rogue_pub) = ed25519_keypair();
        let (_user_kp, user_pub) = ed25519_keypair();
        let verifier = IamCertVerifier::new(vec![ca_pub.clone()]);

        // 1. Raw uncertified SSH key fails closed.
        assert!(verifier
            .verify_cert(&user_pub.to_wire(), "git", now)
            .is_err());

        // 2. Expired cert fails closed.
        let expired = build_signed_cert(
            &TestCertSpec {
                user_key: &user_pub,
                ca_key: &ca_pub,
                cert_type: SSH_CERT_TYPE_USER,
                serial: 1,
                key_id: "hanzo:acme/alice:usr_alice",
                principals: &["usr_alice"],
                valid_after: now - 3600,
                valid_before: now - 1,
                critical_options: &[],
                extensions: &[("home@hanzo.ai", "acme")],
            },
            |msg| ca.sign(msg).as_ref().to_vec(),
        );
        assert!(verifier.verify_cert(&expired, "git", now).is_err());

        // 3. Infinite expiry cert fails closed.
        let infinite = build_signed_cert(
            &TestCertSpec {
                user_key: &user_pub,
                ca_key: &ca_pub,
                cert_type: SSH_CERT_TYPE_USER,
                serial: 2,
                key_id: "hanzo:acme/alice:usr_alice",
                principals: &["usr_alice"],
                valid_after: now - 60,
                valid_before: SSH_CERT_TIME_INFINITY,
                critical_options: &[],
                extensions: &[("home@hanzo.ai", "acme")],
            },
            |msg| ca.sign(msg).as_ref().to_vec(),
        );
        assert!(verifier.verify_cert(&infinite, "git", now).is_err());

        // 4. Empty key_id (actor ID) fails closed.
        let empty_actor = build_signed_cert(
            &TestCertSpec {
                user_key: &user_pub,
                ca_key: &ca_pub,
                cert_type: SSH_CERT_TYPE_USER,
                serial: 3,
                key_id: "",
                principals: &["usr_alice"],
                valid_after: now - 60,
                valid_before: now + 3600,
                critical_options: &[],
                extensions: &[("home@hanzo.ai", "acme")],
            },
            |msg| ca.sign(msg).as_ref().to_vec(),
        );
        assert!(verifier.verify_cert(&empty_actor, "git", now).is_err());

        // 5. Wildcard (empty principals) fails closed.
        let wildcard = build_signed_cert(
            &TestCertSpec {
                user_key: &user_pub,
                ca_key: &ca_pub,
                cert_type: SSH_CERT_TYPE_USER,
                serial: 4,
                key_id: "hanzo:acme/alice:usr_alice",
                principals: &[],
                valid_after: now - 60,
                valid_before: now + 3600,
                critical_options: &[],
                extensions: &[("home@hanzo.ai", "acme")],
            },
            |msg| ca.sign(msg).as_ref().to_vec(),
        );
        assert!(verifier.verify_cert(&wildcard, "git", now).is_err());

        // 6. Rogue CA fails closed.
        let rogue_cert = build_signed_cert(
            &TestCertSpec {
                user_key: &user_pub,
                ca_key: &rogue_pub,
                cert_type: SSH_CERT_TYPE_USER,
                serial: 5,
                key_id: "hanzo:acme/alice:usr_alice",
                principals: &["usr_alice"],
                valid_after: now - 60,
                valid_before: now + 3600,
                critical_options: &[],
                extensions: &[("home@hanzo.ai", "acme")],
            },
            |msg| rogue.sign(msg).as_ref().to_vec(),
        );
        assert!(verifier.verify_cert(&rogue_cert, "git", now).is_err());

        // 7. Host cert (type 2) fails closed.
        let host_cert = build_signed_cert(
            &TestCertSpec {
                user_key: &user_pub,
                ca_key: &ca_pub,
                cert_type: 2,
                serial: 6,
                key_id: "hanzo:acme/alice:usr_alice",
                principals: &["usr_alice"],
                valid_after: now - 60,
                valid_before: now + 3600,
                critical_options: &[],
                extensions: &[("home@hanzo.ai", "acme")],
            },
            |msg| ca.sign(msg).as_ref().to_vec(),
        );
        assert!(verifier.verify_cert(&host_cert, "git", now).is_err());

        // 8. Unknown critical option fails closed.
        let crit_cert = build_signed_cert(
            &TestCertSpec {
                user_key: &user_pub,
                ca_key: &ca_pub,
                cert_type: SSH_CERT_TYPE_USER,
                serial: 7,
                key_id: "hanzo:acme/alice:usr_alice",
                principals: &["usr_alice"],
                valid_after: now - 60,
                valid_before: now + 3600,
                critical_options: &[("force-command", "/bin/sh")],
                extensions: &[("home@hanzo.ai", "acme")],
            },
            |msg| ca.sign(msg).as_ref().to_vec(),
        );
        assert!(verifier.verify_cert(&crit_cert, "git", now).is_err());

        // 9. Wrong non-"git" SSH username fails closed.
        let valid_cert = build_signed_cert(
            &TestCertSpec {
                user_key: &user_pub,
                ca_key: &ca_pub,
                cert_type: SSH_CERT_TYPE_USER,
                serial: 8,
                key_id: "hanzo:acme/alice:usr_alice",
                principals: &["usr_alice"],
                valid_after: now - 60,
                valid_before: now + 3600,
                critical_options: &[],
                extensions: &[("home@hanzo.ai", "acme")],
            },
            |msg| ca.sign(msg).as_ref().to_vec(),
        );
        assert!(verifier
            .verify_cert(&valid_cert, "usr_mallory", now)
            .is_err());
    }

    #[test]
    fn parses_authorized_keys_ca_lines() {
        let (_, ed_pub) = ed25519_keypair();
        let (_, pq_pub) = mldsa65_keypair();
        let text = format!(
            "# Hanzo IAM CAs\n{} {} ed-ca\n{} {} pq-ca\n",
            ed_pub.alg.as_str(),
            BASE64.encode(ed_pub.to_wire()),
            pq_pub.alg.as_str(),
            BASE64.encode(pq_pub.to_wire()),
        );
        let parsed = SshPublicKey::parse_authorized_keys(&text).expect("parse CA lines");
        assert_eq!(parsed, vec![ed_pub, pq_pub]);
    }
}
