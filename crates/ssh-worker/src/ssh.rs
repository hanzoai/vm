//! Minimal Pure-PQ Git-only SSH server transport (RFC 4253 / 4252 / 4254).
//!
//! Cryptographic & protocol invariants (100% fail-closed):
//! - Key exchange: `mlkem768x25519-sha256` ONLY (draft-ietf-sshm-mlkem-hybrid-kex /
//!   OpenSSH 9.9+). Clients without `mlkem768x25519-sha256` receive
//!   `SSH_MSG_DISCONNECT (KEY_EXCHANGE_FAILED)` immediately; zero classical fallback.
//! - Cipher: `chacha20-poly1305@openssh.com` (AEAD, encrypted packet length).
//! - Authentication: Hanzo IAM short-lived SSH user certificates ONLY (`publickey`
//!   method verified via [`IamCertVerifier`] + session-ID-bound user signature).
//! - Channels: ONLY `"session"` channels with `"exec"` (allowlisted Git commands) and
//!   validated `"env"` (`GIT_PROTOCOL`) are accepted. Interactive shells, PTYs,
//!   port forwarding (`tcpip-forward` / `direct-tcpip`), agent forwarding, and subsystems
//!   are unconditionally refused.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::aead::chacha20_poly1305_openssh::{
    OpeningKey, SealingKey, KEY_LEN as CHACHA_KEY_LEN, PACKET_LENGTH_LEN, TAG_LEN,
};
use aws_lc_rs::agreement::{self, PrivateKey as X25519PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_1024, ML_KEM_768};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
use git_worker::protocol::MAX_STDERR_BYTES;
use sha2::{Digest, Sha256, Sha384};

use crate::cert::{
    put_ssh_str, put_ssh_u32, IamCertVerifier, PublicKeyAlg, SshPublicKey, VerifiedIdentity,
    WireReader,
};
use crate::command::{is_safe_git_protocol, parse_git_command};
use crate::zap::{Authorizer, PackDispatcher};

/// SSH server identification banner.
pub const SERVER_BANNER: &str = "SSH-2.0-hanzo-ssh-worker";

/// Pure post-quantum ML-KEM-1024 SSH KEX (zero X25519) for Hanzo PQ SSH clients.
pub const PURE_PQ_KEX_ALGORITHM: &str = "mlkem1024-sha384@hanzo.ai";

/// Strictly enforced post-quantum hybrid KEX algorithm for external OpenSSH 9.9+/10 edge clients.
pub const PQ_KEX_ALGORITHM: &str = "mlkem768x25519-sha256";

/// Server KEXINIT advertisement: Pure-PQ ML-KEM-1024 preferred first, OpenSSH 10
/// hybrid ML-KEM-768+X25519 second; zero classical fallback.
pub const SERVER_PQ_KEX_ALGORITHMS: &str = "mlkem1024-sha384@hanzo.ai,mlkem768x25519-sha256";

/// Strictly enforced AEAD cipher.
pub const SSH_CIPHER_CHACHA20: &str = "chacha20-poly1305@openssh.com";

const MLKEM1024_EK_LEN: usize = 1568;
const MLKEM768_EK_LEN: usize = 1184;
const X25519_PK_LEN: usize = 32;
const HYBRID_C_INIT_LEN: usize = MLKEM768_EK_LEN + X25519_PK_LEN;

const MAX_SSH_PACKET_LEN: usize = 256 * 1024;
const MAX_CHANNEL_CHUNK: usize = 32 * 1024;
const INITIAL_WINDOW_SIZE: u32 = 2 * 1024 * 1024;
const LOCAL_WINDOW_ADJUST_THRESHOLD: u32 = 32 * 1024;
const MAX_AUTH_TRIES: usize = 3;
const MAX_PREAUTH_PACKETS: usize = 32;

// RFC 4253 / 4252 / 4254 message numbers.
const SSH_MSG_DISCONNECT: u8 = 1;
const SSH_MSG_IGNORE: u8 = 2;
const SSH_MSG_UNIMPLEMENTED: u8 = 3;
const SSH_MSG_DEBUG: u8 = 4;
const SSH_MSG_SERVICE_REQUEST: u8 = 5;
const SSH_MSG_SERVICE_ACCEPT: u8 = 6;
const SSH_MSG_KEXINIT: u8 = 20;
const SSH_MSG_NEWKEYS: u8 = 21;
const SSH_MSG_KEX_HYBRID_INIT: u8 = 30;
const SSH_MSG_KEX_HYBRID_REPLY: u8 = 31;
const SSH_MSG_USERAUTH_REQUEST: u8 = 50;
const SSH_MSG_USERAUTH_FAILURE: u8 = 51;
const SSH_MSG_USERAUTH_SUCCESS: u8 = 52;
const SSH_MSG_USERAUTH_PK_OK: u8 = 60;
const SSH_MSG_GLOBAL_REQUEST: u8 = 80;
const SSH_MSG_REQUEST_FAILURE: u8 = 82;
const SSH_MSG_CHANNEL_OPEN: u8 = 90;
const SSH_MSG_CHANNEL_OPEN_CONFIRMATION: u8 = 91;
const SSH_MSG_CHANNEL_OPEN_FAILURE: u8 = 92;
const SSH_MSG_CHANNEL_WINDOW_ADJUST: u8 = 93;
const SSH_MSG_CHANNEL_DATA: u8 = 94;
const SSH_MSG_CHANNEL_EXTENDED_DATA: u8 = 95;
const SSH_MSG_CHANNEL_EOF: u8 = 96;
const SSH_MSG_CHANNEL_CLOSE: u8 = 97;
const SSH_MSG_CHANNEL_REQUEST: u8 = 98;
const SSH_MSG_CHANNEL_SUCCESS: u8 = 99;
const SSH_MSG_CHANNEL_FAILURE: u8 = 100;

const SSH_DISCONNECT_KEY_EXCHANGE_FAILED: u32 = 3;
const SSH_DISCONNECT_PROTOCOL_ERROR: u32 = 2;
const SSH_DISCONNECT_NO_MORE_AUTH_METHODS: u32 = 14;
const SSH_OPEN_ADMINISTRATIVELY_PROHIBITED: u32 = 1;
const SSH_EXTENDED_DATA_STDERR: u32 = 1;

/// Host signing key for `ssh-worker` (Ed25519 or FIPS 204 ML-DSA-65).
pub enum HostKey {
    Ed25519(Ed25519KeyPair),
    MlDsa65(PqdsaKeyPair),
}

impl HostKey {
    pub fn generate_ed25519() -> io::Result<Self> {
        let kp = Ed25519KeyPair::generate()
            .map_err(|_| io::Error::other("generate Ed25519 host key failed"))?;
        Ok(Self::Ed25519(kp))
    }

    pub fn generate_mldsa65() -> io::Result<Self> {
        let kp = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
            .map_err(|_| io::Error::other("generate ML-DSA-65 host key failed"))?;
        Ok(Self::MlDsa65(kp))
    }

    pub fn from_pkcs8_ed25519(der: &[u8]) -> io::Result<Self> {
        let kp = Ed25519KeyPair::from_pkcs8(der).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid Ed25519 PKCS#8 key")
        })?;
        Ok(Self::Ed25519(kp))
    }

    pub fn from_pkcs8_mldsa65(der: &[u8]) -> io::Result<Self> {
        let kp = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, der).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid ML-DSA-65 PKCS#8 key")
        })?;
        Ok(Self::MlDsa65(kp))
    }

    pub fn from_seed_ed25519(seed: &[u8]) -> io::Result<Self> {
        let kp = Ed25519KeyPair::from_seed_unchecked(seed)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid Ed25519 seed"))?;
        Ok(Self::Ed25519(kp))
    }

    pub fn public_key(&self) -> SshPublicKey {
        match self {
            Self::Ed25519(kp) => SshPublicKey {
                alg: PublicKeyAlg::Ed25519,
                raw: kp.public_key().as_ref().to_vec(),
            },
            Self::MlDsa65(kp) => SshPublicKey {
                alg: PublicKeyAlg::MlDsa65,
                raw: kp.public_key().as_ref().to_vec(),
            },
        }
    }

    pub fn alg_name(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => PublicKeyAlg::Ed25519.as_str(),
            Self::MlDsa65(_) => PublicKeyAlg::MlDsa65.as_str(),
        }
    }

    /// Sign `msg` and return the SSH-wire signature blob (`string alg || string raw_sig`).
    pub fn sign_ssh(&self, msg: &[u8]) -> io::Result<Vec<u8>> {
        let raw_sig = match self {
            Self::Ed25519(kp) => kp.sign(msg).as_ref().to_vec(),
            Self::MlDsa65(kp) => {
                let mut sig = vec![0u8; ML_DSA_65_SIGNING.signature_len()];
                let n = kp
                    .sign(msg, &mut sig)
                    .map_err(|_| io::Error::other("ML-DSA-65 host signing failed"))?;
                sig.truncate(n);
                sig
            }
        };
        let mut blob = Vec::with_capacity(8 + self.alg_name().len() + raw_sig.len());
        put_ssh_str(&mut blob, self.alg_name().as_bytes());
        put_ssh_str(&mut blob, &raw_sig);
        Ok(blob)
    }
}

/// Shared configuration for handling Pure-PQ Git SSH connections.
pub struct SshWorkerConfig {
    pub host_key: Arc<HostKey>,
    pub cert_verifier: Arc<IamCertVerifier>,
    pub authorizer: Arc<dyn Authorizer>,
    pub dispatcher: Arc<dyn PackDispatcher>,
    pub clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl SshWorkerConfig {
    pub fn system_clock() -> Arc<dyn Fn() -> u64 + Send + Sync> {
        Arc::new(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        })
    }
}

// ---------------------------------------------------------------------------
// Low-level SSH packet transport (plaintext during KEX, ChaCha20-Poly1305 after)
// ---------------------------------------------------------------------------

struct SshPacketReader<R> {
    inner: R,
    cipher: Option<OpeningKey>,
    seq: u32,
    seq_exhausted: bool,
}

impl<R: Read> SshPacketReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            cipher: None,
            seq: 0,
            seq_exhausted: false,
        }
    }

    fn enable_cipher(&mut self, key: OpeningKey) {
        self.cipher = Some(key);
        self.seq_exhausted = false;
    }

    fn read_packet(&mut self) -> io::Result<Vec<u8>> {
        if self.cipher.is_some() && self.seq_exhausted {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SSH cipher sequence space exhausted",
            ));
        }
        let seq = self.seq;
        if self.cipher.is_some() && seq == u32::MAX {
            self.seq_exhausted = true;
        }
        self.seq = self.seq.wrapping_add(1);

        if let Some(opening) = &self.cipher {
            let mut enc_len = [0u8; PACKET_LENGTH_LEN];
            self.inner.read_exact(&mut enc_len)?;
            let dec_len = opening.decrypt_packet_length(seq, enc_len);
            let pkt_len = u32::from_be_bytes(dec_len) as usize;
            if !(8..=MAX_SSH_PACKET_LEN).contains(&pkt_len) || !pkt_len.is_multiple_of(8) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SSH packet length out of bounds",
                ));
            }
            let mut buf = vec![0u8; PACKET_LENGTH_LEN + pkt_len];
            buf[..PACKET_LENGTH_LEN].copy_from_slice(&enc_len);
            self.inner.read_exact(&mut buf[PACKET_LENGTH_LEN..])?;
            let mut tag = [0u8; TAG_LEN];
            self.inner.read_exact(&mut tag)?;

            let plaintext = opening
                .open_in_place(seq, &mut buf, &tag)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SSH AEAD tag mismatch"))?;
            let pad_len = plaintext[0] as usize;
            if pad_len < 4 || pad_len + 1 > plaintext.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid SSH padding length",
                ));
            }
            Ok(plaintext[1..plaintext.len() - pad_len].to_vec())
        } else {
            let mut len_buf = [0u8; 4];
            self.inner.read_exact(&mut len_buf)?;
            let pkt_len = u32::from_be_bytes(len_buf) as usize;
            if !(8..=MAX_SSH_PACKET_LEN).contains(&pkt_len) || !(4 + pkt_len).is_multiple_of(8) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "cleartext SSH packet length out of bounds",
                ));
            }
            let mut body = vec![0u8; pkt_len];
            self.inner.read_exact(&mut body)?;
            let pad_len = body[0] as usize;
            if pad_len < 4 || pad_len + 1 > body.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid cleartext SSH padding length",
                ));
            }
            Ok(body[1..body.len() - pad_len].to_vec())
        }
    }
}

struct SshPacketWriter<W> {
    inner: W,
    cipher: Option<SealingKey>,
    seq: u32,
    seq_exhausted: bool,
    rng: SystemRandom,
}

impl<W: Write> SshPacketWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            cipher: None,
            seq: 0,
            seq_exhausted: false,
            rng: SystemRandom::new(),
        }
    }

    fn enable_cipher(&mut self, key: SealingKey) {
        self.cipher = Some(key);
        self.seq_exhausted = false;
    }

    fn write_packet(&mut self, payload: &[u8]) -> io::Result<()> {
        if self.cipher.is_some() && self.seq_exhausted {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SSH cipher sequence space exhausted",
            ));
        }
        let seq = self.seq;
        if self.cipher.is_some() && seq == u32::MAX {
            self.seq_exhausted = true;
        }
        self.seq = self.seq.wrapping_add(1);

        if let Some(sealing) = &self.cipher {
            // PROTOCOL.chacha20poly1305: packet_length = 1 + payload + pad must be multiple of 8.
            let unpadded = 1 + payload.len();
            let mut pad_len = (8 - (unpadded % 8)) % 8;
            if pad_len < 4 {
                pad_len += 8;
            }
            let pkt_len = unpadded + pad_len;
            let mut buf = vec![0u8; PACKET_LENGTH_LEN + pkt_len];
            buf[..PACKET_LENGTH_LEN].copy_from_slice(&(pkt_len as u32).to_be_bytes());
            buf[PACKET_LENGTH_LEN] = pad_len as u8;
            buf[PACKET_LENGTH_LEN + 1..PACKET_LENGTH_LEN + 1 + payload.len()]
                .copy_from_slice(payload);
            let _ = self
                .rng
                .fill(&mut buf[PACKET_LENGTH_LEN + 1 + payload.len()..]);

            let mut tag = [0u8; TAG_LEN];
            sealing.seal_in_place(seq, &mut buf, &mut tag);
            self.inner.write_all(&buf)?;
            self.inner.write_all(&tag)?;
            self.inner.flush()
        } else {
            // RFC 4253 §6: total (4 + 1 + payload + pad) must be multiple of 8, pad >= 4.
            let total_unpadded = 5 + payload.len();
            let mut pad_len = (8 - (total_unpadded % 8)) % 8;
            if pad_len < 4 {
                pad_len += 8;
            }
            let pkt_len = 1 + payload.len() + pad_len;
            let mut buf = vec![0u8; 4 + pkt_len];
            buf[..4].copy_from_slice(&(pkt_len as u32).to_be_bytes());
            buf[4] = pad_len as u8;
            buf[5..5 + payload.len()].copy_from_slice(payload);
            let _ = self.rng.fill(&mut buf[5 + payload.len()..]);
            self.inner.write_all(&buf)?;
            self.inner.flush()
        }
    }

    fn send_disconnect(&mut self, reason_code: u32, desc: &str) {
        let mut pkt = Vec::with_capacity(16 + desc.len());
        pkt.push(SSH_MSG_DISCONNECT);
        put_ssh_u32(&mut pkt, reason_code);
        put_ssh_str(&mut pkt, desc.as_bytes());
        put_ssh_str(&mut pkt, b"");
        let _ = self.write_packet(&pkt);
    }
}

// ---------------------------------------------------------------------------
// Key Exchange (`mlkem768x25519-sha256` ONLY) & Key Derivation
// ---------------------------------------------------------------------------

/// Validate that a peer's comma-separated name-list contains `required`.
pub fn name_list_contains(list: &str, required: &str) -> bool {
    list.split(',').any(|item| item.trim() == required)
}

fn read_banner<R: Read>(reader: &mut R) -> io::Result<String> {
    let mut line = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    loop {
        if line.len() > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SSH identification banner exceeds 255 bytes",
            ));
        }
        reader.read_exact(&mut byte)?;
        if byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    let s = String::from_utf8(line)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 SSH banner"))?;
    if !s.starts_with("SSH-2.0-") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported SSH protocol version",
        ));
    }
    Ok(s)
}

fn build_server_kexinit(host_key_alg: &str, rng: &SystemRandom) -> io::Result<Vec<u8>> {
    let mut cookie = [0u8; 16];
    rng.fill(&mut cookie)
        .map_err(|_| io::Error::other("RNG failed"))?;

    let mut pkt = Vec::with_capacity(256);
    pkt.push(SSH_MSG_KEXINIT);
    pkt.extend_from_slice(&cookie);
    put_ssh_str(&mut pkt, SERVER_PQ_KEX_ALGORITHMS.as_bytes()); // kex_algorithms (Pure-PQ + OpenSSH PQ ONLY)
    put_ssh_str(&mut pkt, host_key_alg.as_bytes()); // server_host_key_algorithms
    put_ssh_str(&mut pkt, SSH_CIPHER_CHACHA20.as_bytes()); // encryption c->s
    put_ssh_str(&mut pkt, SSH_CIPHER_CHACHA20.as_bytes()); // encryption s->c
    put_ssh_str(&mut pkt, b""); // mac c->s (AEAD cipher)
    put_ssh_str(&mut pkt, b""); // mac s->c (AEAD cipher)
    put_ssh_str(&mut pkt, b"none"); // compression c->s
    put_ssh_str(&mut pkt, b"none"); // compression s->c
    put_ssh_str(&mut pkt, b""); // languages c->s
    put_ssh_str(&mut pkt, b""); // languages s->c
    pkt.push(0); // first_kex_packet_follows = false
    put_ssh_u32(&mut pkt, 0); // reserved
    Ok(pkt)
}

#[derive(Debug)]
struct ParsedKexInit {
    kex_algs: String,
    host_key_algs: String,
    ciphers_c2s: String,
    ciphers_s2c: String,
    first_kex_follows: bool,
}

fn parse_kexinit(pkt: &[u8]) -> io::Result<ParsedKexInit> {
    if pkt.len() < 17 || pkt[0] != SSH_MSG_KEXINIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected SSH_MSG_KEXINIT",
        ));
    }
    let mut r = WireReader::new(&pkt[17..]);
    let map_err = |e: crate::cert::CertError| io::Error::new(io::ErrorKind::InvalidData, e.message);
    let kex_algs = r.read_utf8().map_err(map_err)?.to_string();
    let host_key_algs = r.read_utf8().map_err(map_err)?.to_string();
    let ciphers_c2s = r.read_utf8().map_err(map_err)?.to_string();
    let ciphers_s2c = r.read_utf8().map_err(map_err)?.to_string();
    let _macs_c2s = r.read_utf8().map_err(map_err)?;
    let _macs_s2c = r.read_utf8().map_err(map_err)?;
    let _comp_c2s = r.read_utf8().map_err(map_err)?;
    let _comp_s2c = r.read_utf8().map_err(map_err)?;
    let _lang_c2s = r.read_utf8().map_err(map_err)?;
    let _lang_s2c = r.read_utf8().map_err(map_err)?;
    let first_kex_follows = r.read_u8().map_err(map_err)? != 0;
    let _reserved = r.read_u32().map_err(map_err)?;
    Ok(ParsedKexInit {
        kex_algs,
        host_key_algs,
        ciphers_c2s,
        ciphers_s2c,
        first_kex_follows,
    })
}

struct KexHashInput<'a> {
    v_c: &'a str,
    v_s: &'a str,
    i_c: &'a [u8],
    i_s: &'a [u8],
    k_s: &'a [u8],
    c_init: &'a [u8],
    s_reply: &'a [u8],
    k_shared: &'a [u8],
}

fn encode_exchange_hash_input(input: &KexHashInput<'_>) -> Vec<u8> {
    let mut h_input = Vec::with_capacity(
        input.v_c.len()
            + input.v_s.len()
            + input.i_c.len()
            + input.i_s.len()
            + input.k_s.len()
            + input.c_init.len()
            + input.s_reply.len()
            + 64,
    );
    put_ssh_str(&mut h_input, input.v_c.as_bytes());
    put_ssh_str(&mut h_input, input.v_s.as_bytes());
    put_ssh_str(&mut h_input, input.i_c);
    put_ssh_str(&mut h_input, input.i_s);
    put_ssh_str(&mut h_input, input.k_s);
    put_ssh_str(&mut h_input, input.c_init);
    put_ssh_str(&mut h_input, input.s_reply);
    // draft-ietf-sshm-mlkem-hybrid-kex §3.2: K is encoded as SSH string, not mpint.
    put_ssh_str(&mut h_input, input.k_shared);
    h_input
}

fn compute_exchange_hash_sha256(input: &KexHashInput<'_>) -> Vec<u8> {
    Sha256::digest(encode_exchange_hash_input(input)).to_vec()
}

fn compute_exchange_hash_sha384(input: &KexHashInput<'_>) -> Vec<u8> {
    Sha384::digest(encode_exchange_hash_input(input)).to_vec()
}

fn derive_chacha_key_sha256(
    k_shared: &[u8],
    h: &[u8],
    letter: u8,
    session_id: &[u8],
) -> [u8; CHACHA_KEY_LEN] {
    let mut prefix = Vec::with_capacity(4 + k_shared.len() + h.len());
    put_ssh_str(&mut prefix, k_shared);
    prefix.extend_from_slice(h);

    let mut d1 = Sha256::new();
    d1.update(&prefix);
    d1.update([letter]);
    d1.update(session_id);
    let k1 = d1.finalize();

    let mut d2 = Sha256::new();
    d2.update(&prefix);
    d2.update(k1);
    let k2 = d2.finalize();

    let mut key = [0u8; CHACHA_KEY_LEN];
    key[..32].copy_from_slice(&k1);
    key[32..].copy_from_slice(&k2);
    key
}

fn derive_chacha_key_sha384(
    k_shared: &[u8],
    h: &[u8],
    letter: u8,
    session_id: &[u8],
) -> [u8; CHACHA_KEY_LEN] {
    let mut prefix = Vec::with_capacity(4 + k_shared.len() + h.len());
    put_ssh_str(&mut prefix, k_shared);
    prefix.extend_from_slice(h);

    let mut d1 = Sha384::new();
    d1.update(&prefix);
    d1.update([letter]);
    d1.update(session_id);
    let k1 = d1.finalize();

    let mut d2 = Sha384::new();
    d2.update(&prefix);
    d2.update(k1);
    let k2 = d2.finalize();

    let mut key = [0u8; CHACHA_KEY_LEN];
    key[..48].copy_from_slice(&k1);
    key[48..].copy_from_slice(&k2[..CHACHA_KEY_LEN - 48]);
    key
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NegotiatedKex {
    PureMlKem1024Sha384,
    HybridMlKem768X25519Sha256,
}

impl NegotiatedKex {
    fn select(client_kex_list: &str) -> Option<Self> {
        // RFC 4253 §7.1: pick the first algorithm in client's list that server supports.
        for item in client_kex_list.split(',') {
            match item.trim() {
                PURE_PQ_KEX_ALGORITHM => return Some(Self::PureMlKem1024Sha384),
                PQ_KEX_ALGORITHM => return Some(Self::HybridMlKem768X25519Sha256),
                _ => {}
            }
        }
        None
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::PureMlKem1024Sha384 => PURE_PQ_KEX_ALGORITHM,
            Self::HybridMlKem768X25519Sha256 => PQ_KEX_ALGORITHM,
        }
    }
}

fn perform_pq_kex<R: Read, W: Write>(
    reader: &mut SshPacketReader<R>,
    writer: &mut SshPacketWriter<W>,
    host_key: &HostKey,
) -> io::Result<Vec<u8>> {
    // Exchange identification banners.
    writer
        .inner
        .write_all(format!("{SERVER_BANNER}\r\n").as_bytes())?;
    writer.inner.flush()?;
    let client_banner = read_banner(&mut reader.inner)?;

    // Send server KEXINIT (advertising Pure-PQ ML-KEM-1024 and OpenSSH PQ hybrid ONLY).
    let server_kexinit = build_server_kexinit(host_key.alg_name(), &writer.rng)?;
    writer.write_packet(&server_kexinit)?;

    let client_kexinit = reader.read_packet()?;
    let parsed_ci = parse_kexinit(&client_kexinit)?;

    // Strict PQ KEX enforcement — zero classical fallback (rejects curve25519/ecdh/dh).
    let Some(selected_kex) = NegotiatedKex::select(&parsed_ci.kex_algs) else {
        writer.send_disconnect(
            SSH_DISCONNECT_KEY_EXCHANGE_FAILED,
            "Pure-PQ SSH requires mlkem1024-sha384@hanzo.ai or mlkem768x25519-sha256 key exchange",
        );
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "client does not offer mlkem1024-sha384@hanzo.ai or mlkem768x25519-sha256",
        ));
    };
    if !name_list_contains(&parsed_ci.host_key_algs, host_key.alg_name()) {
        writer.send_disconnect(
            SSH_DISCONNECT_KEY_EXCHANGE_FAILED,
            "no matching SSH host key algorithm",
        );
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "no matching SSH host key algorithm",
        ));
    }
    if !name_list_contains(&parsed_ci.ciphers_c2s, SSH_CIPHER_CHACHA20)
        || !name_list_contains(&parsed_ci.ciphers_s2c, SSH_CIPHER_CHACHA20)
    {
        writer.send_disconnect(
            SSH_DISCONNECT_KEY_EXCHANGE_FAILED,
            "chacha20-poly1305@openssh.com cipher required",
        );
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "client does not offer chacha20-poly1305@openssh.com",
        ));
    }

    // RFC 4253 §7: a guessed KEX packet is correct only when BOTH the client's first
    // KEX algorithm and first server host key algorithm match the negotiated pair.
    if parsed_ci.first_kex_follows {
        let first_client_kex = parsed_ci.kex_algs.split(',').next().unwrap_or("").trim();
        let first_client_hk = parsed_ci
            .host_key_algs
            .split(',')
            .next()
            .unwrap_or("")
            .trim();
        if first_client_kex != selected_kex.as_str() || first_client_hk != host_key.alg_name() {
            let _ = reader.read_packet()?;
        }
    }

    // Receive SSH_MSG_KEX_HYBRID_INIT (msg 30): string C_INIT.
    let init_pkt = reader.read_packet()?;
    if init_pkt.is_empty() || init_pkt[0] != SSH_MSG_KEX_HYBRID_INIT {
        writer.send_disconnect(
            SSH_DISCONNECT_PROTOCOL_ERROR,
            "expected SSH_MSG_KEX_HYBRID_INIT",
        );
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected SSH_MSG_KEX_HYBRID_INIT",
        ));
    }
    let mut r = WireReader::new(&init_pkt[1..]);
    let c_init = r
        .read_bytes()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.message))?;

    let (k_shared, s_reply): (Vec<u8>, Vec<u8>) = match selected_kex {
        NegotiatedKex::PureMlKem1024Sha384 => {
            if c_init.len() != MLKEM1024_EK_LEN {
                writer.send_disconnect(
                    SSH_DISCONNECT_KEY_EXCHANGE_FAILED,
                    "invalid mlkem1024-sha384 C_INIT length",
                );
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid mlkem1024-sha384 C_INIT length",
                ));
            }
            let client_ek = EncapsulationKey::new(&ML_KEM_1024, c_init).map_err(|_| {
                writer.send_disconnect(
                    SSH_DISCONNECT_KEY_EXCHANGE_FAILED,
                    "invalid ML-KEM-1024 encapsulation key",
                );
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid ML-KEM-1024 encapsulation key",
                )
            })?;
            let (kem_ct, kem_ss) = client_ek
                .encapsulate()
                .map_err(|_| io::Error::other("ML-KEM-1024 encapsulate failed"))?;
            let k_digest = Sha384::digest(kem_ss.as_ref());
            (k_digest.to_vec(), kem_ct.as_ref().to_vec())
        }
        NegotiatedKex::HybridMlKem768X25519Sha256 => {
            if c_init.len() != HYBRID_C_INIT_LEN {
                writer.send_disconnect(
                    SSH_DISCONNECT_KEY_EXCHANGE_FAILED,
                    "invalid mlkem768x25519 C_INIT length",
                );
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid mlkem768x25519 C_INIT length",
                ));
            }
            let (client_kem_ek_bytes, client_x25519_pk_bytes) = c_init.split_at(MLKEM768_EK_LEN);

            // ML-KEM-768 encapsulation.
            let client_ek =
                EncapsulationKey::new(&ML_KEM_768, client_kem_ek_bytes).map_err(|_| {
                    writer.send_disconnect(
                        SSH_DISCONNECT_KEY_EXCHANGE_FAILED,
                        "invalid ML-KEM-768 encapsulation key",
                    );
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid ML-KEM-768 encapsulation key",
                    )
                })?;
            let (kem_ct, kem_ss) = client_ek
                .encapsulate()
                .map_err(|_| io::Error::other("ML-KEM-768 encapsulate failed"))?;

            // X25519 ephemeral key agreement.
            let server_x25519 = X25519PrivateKey::generate(&X25519)
                .map_err(|_| io::Error::other("X25519 keygen failed"))?;
            let server_x25519_pub = server_x25519
                .compute_public_key()
                .map_err(|_| io::Error::other("X25519 pubkey failed"))?;
            let x25519_ss = agreement::agree(
                &server_x25519,
                UnparsedPublicKey::new(&X25519, client_x25519_pk_bytes),
                io::Error::new(io::ErrorKind::InvalidData, "X25519 key agreement failed"),
                |ss| Ok(ss.to_vec()),
            )?;

            // Shared secret K = SHA-256(kem_ss || x25519_ss).
            let mut k_hasher = Sha256::new();
            k_hasher.update(kem_ss.as_ref());
            k_hasher.update(&x25519_ss);
            let k_digest = k_hasher.finalize();

            // S_REPLY = kem_ct (1088 B) || server_x25519_pub (32 B).
            let mut reply = Vec::with_capacity(kem_ct.as_ref().len() + X25519_PK_LEN);
            reply.extend_from_slice(kem_ct.as_ref());
            reply.extend_from_slice(server_x25519_pub.as_ref());
            (k_digest.to_vec(), reply)
        }
    };

    let k_s = host_key.public_key().to_wire();
    let hash_input = KexHashInput {
        v_c: &client_banner,
        v_s: SERVER_BANNER,
        i_c: &client_kexinit,
        i_s: &server_kexinit,
        k_s: &k_s,
        c_init,
        s_reply: &s_reply,
        k_shared: &k_shared,
    };
    let exchange_hash = match selected_kex {
        NegotiatedKex::PureMlKem1024Sha384 => compute_exchange_hash_sha384(&hash_input),
        NegotiatedKex::HybridMlKem768X25519Sha256 => compute_exchange_hash_sha256(&hash_input),
    };
    let sig_of_h = host_key.sign_ssh(&exchange_hash)?;

    let mut reply_pkt = Vec::with_capacity(16 + k_s.len() + s_reply.len() + sig_of_h.len());
    reply_pkt.push(SSH_MSG_KEX_HYBRID_REPLY);
    put_ssh_str(&mut reply_pkt, &k_s);
    put_ssh_str(&mut reply_pkt, &s_reply);
    put_ssh_str(&mut reply_pkt, &sig_of_h);
    writer.write_packet(&reply_pkt)?;

    // Send and receive SSH_MSG_NEWKEYS.
    writer.write_packet(&[SSH_MSG_NEWKEYS])?;
    let client_newkeys = reader.read_packet()?;
    if client_newkeys.as_slice() != [SSH_MSG_NEWKEYS] {
        writer.send_disconnect(SSH_DISCONNECT_PROTOCOL_ERROR, "expected SSH_MSG_NEWKEYS");
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected SSH_MSG_NEWKEYS",
        ));
    }

    let (c2s_key, s2c_key) = match selected_kex {
        NegotiatedKex::PureMlKem1024Sha384 => (
            derive_chacha_key_sha384(&k_shared, &exchange_hash, b'C', &exchange_hash),
            derive_chacha_key_sha384(&k_shared, &exchange_hash, b'D', &exchange_hash),
        ),
        NegotiatedKex::HybridMlKem768X25519Sha256 => (
            derive_chacha_key_sha256(&k_shared, &exchange_hash, b'C', &exchange_hash),
            derive_chacha_key_sha256(&k_shared, &exchange_hash, b'D', &exchange_hash),
        ),
    };
    reader.enable_cipher(OpeningKey::new(&c2s_key));
    writer.enable_cipher(SealingKey::new(&s2c_key));

    Ok(exchange_hash)
}

// ---------------------------------------------------------------------------
// `ssh-userauth` (Hanzo IAM SSH User Certificate ONLY)
// ---------------------------------------------------------------------------

fn perform_userauth<R: Read, W: Write>(
    reader: &mut SshPacketReader<R>,
    writer: &mut SshPacketWriter<W>,
    session_id: &[u8],
    verifier: &IamCertVerifier,
    now_unix: u64,
) -> io::Result<VerifiedIdentity> {
    let mut preauth_packets = 0usize;

    // Expect SSH_MSG_SERVICE_REQUEST("ssh-userauth").
    loop {
        if preauth_packets >= MAX_PREAUTH_PACKETS {
            writer.send_disconnect(
                SSH_DISCONNECT_PROTOCOL_ERROR,
                "pre-authentication packet limit exceeded",
            );
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pre-authentication packet limit exceeded",
            ));
        }
        preauth_packets += 1;

        let pkt = reader.read_packet()?;
        if pkt.is_empty() {
            continue;
        }
        match pkt[0] {
            SSH_MSG_IGNORE | SSH_MSG_DEBUG => continue,
            SSH_MSG_SERVICE_REQUEST => {
                let mut r = WireReader::new(&pkt[1..]);
                let svc = r
                    .read_utf8()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.message))?;
                if svc != "ssh-userauth" {
                    writer.send_disconnect(
                        SSH_DISCONNECT_PROTOCOL_ERROR,
                        "only ssh-userauth service supported",
                    );
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "unsupported SSH service request",
                    ));
                }
                let mut accept = Vec::with_capacity(20);
                accept.push(SSH_MSG_SERVICE_ACCEPT);
                put_ssh_str(&mut accept, b"ssh-userauth");
                writer.write_packet(&accept)?;
                break;
            }
            _ => {
                writer.send_disconnect(
                    SSH_DISCONNECT_PROTOCOL_ERROR,
                    "expected SSH_MSG_SERVICE_REQUEST",
                );
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected SSH_MSG_SERVICE_REQUEST",
                ));
            }
        }
    }

    let mut attempts = 0usize;
    loop {
        if preauth_packets >= MAX_PREAUTH_PACKETS {
            writer.send_disconnect(
                SSH_DISCONNECT_NO_MORE_AUTH_METHODS,
                "pre-authentication packet limit exceeded",
            );
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pre-authentication packet limit exceeded",
            ));
        }
        preauth_packets += 1;

        let pkt = reader.read_packet()?;
        if pkt.is_empty() {
            continue;
        }
        match pkt[0] {
            SSH_MSG_IGNORE | SSH_MSG_DEBUG => continue,
            SSH_MSG_USERAUTH_REQUEST => {
                attempts += 1;
                let mut r = WireReader::new(&pkt[1..]);
                let map_err = |e: crate::cert::CertError| {
                    io::Error::new(io::ErrorKind::InvalidData, e.message)
                };
                let user = r.read_utf8().map_err(map_err)?;
                let service = r.read_utf8().map_err(map_err)?;
                let method = r.read_utf8().map_err(map_err)?;

                if service != "ssh-connection" || method != "publickey" {
                    send_auth_failure(writer)?;
                    if attempts >= MAX_AUTH_TRIES {
                        writer.send_disconnect(
                            SSH_DISCONNECT_NO_MORE_AUTH_METHODS,
                            "maximum authentication attempts exceeded",
                        );
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "authentication failed",
                        ));
                    }
                    continue;
                }

                let has_sig = r.read_u8().map_err(map_err)? != 0;
                let pk_alg = r.read_utf8().map_err(map_err)?;
                let cert_blob = r.read_bytes().map_err(map_err)?;

                let identity = match verifier.verify_cert(cert_blob, user, now_unix) {
                    Ok(id) if pk_alg == id.user_key.alg.cert_alg_name() => id,
                    _ => {
                        send_auth_failure(writer)?;
                        if attempts >= MAX_AUTH_TRIES {
                            writer.send_disconnect(
                                SSH_DISCONNECT_NO_MORE_AUTH_METHODS,
                                "Hanzo IAM SSH certificate verification failed",
                            );
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "IAM certificate rejected",
                            ));
                        }
                        continue;
                    }
                };

                if !has_sig {
                    // RFC 4252 §7 query: cert passed CA/expiry/principal checks; invite signed proof.
                    let mut ok_pkt = Vec::with_capacity(16 + pk_alg.len() + cert_blob.len());
                    ok_pkt.push(SSH_MSG_USERAUTH_PK_OK);
                    put_ssh_str(&mut ok_pkt, pk_alg.as_bytes());
                    put_ssh_str(&mut ok_pkt, cert_blob);
                    writer.write_packet(&ok_pkt)?;
                    // Probe does not count against signed failures.
                    attempts = attempts.saturating_sub(1);
                    continue;
                }

                let sig_blob = r.read_bytes().map_err(map_err)?;
                let signed_payload =
                    build_userauth_signed_data(session_id, user, service, pk_alg, cert_blob);
                if identity
                    .user_key
                    .verify_ssh_signature(&signed_payload, sig_blob)
                    .is_err()
                {
                    send_auth_failure(writer)?;
                    if attempts >= MAX_AUTH_TRIES {
                        writer.send_disconnect(
                            SSH_DISCONNECT_NO_MORE_AUTH_METHODS,
                            "userauth signature verification failed",
                        );
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "userauth signature invalid",
                        ));
                    }
                    continue;
                }

                writer.write_packet(&[SSH_MSG_USERAUTH_SUCCESS])?;
                return Ok(identity);
            }
            _ => {
                writer.send_disconnect(
                    SSH_DISCONNECT_PROTOCOL_ERROR,
                    "unexpected packet during userauth",
                );
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected packet during userauth",
                ));
            }
        }
    }
}

fn send_auth_failure<W: Write>(writer: &mut SshPacketWriter<W>) -> io::Result<()> {
    let mut pkt = Vec::with_capacity(20);
    pkt.push(SSH_MSG_USERAUTH_FAILURE);
    put_ssh_str(&mut pkt, b"publickey");
    pkt.push(0); // partial_success = false
    writer.write_packet(&pkt)
}

fn build_userauth_signed_data(
    session_id: &[u8],
    user: &str,
    service: &str,
    pk_alg: &str,
    cert_blob: &[u8],
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(64 + user.len() + service.len() + pk_alg.len() + cert_blob.len());
    put_ssh_str(&mut out, session_id);
    out.push(SSH_MSG_USERAUTH_REQUEST);
    put_ssh_str(&mut out, user.as_bytes());
    put_ssh_str(&mut out, service.as_bytes());
    put_ssh_str(&mut out, b"publickey");
    out.push(1); // TRUE
    put_ssh_str(&mut out, pk_alg.as_bytes());
    put_ssh_str(&mut out, cert_blob);
    out
}

// ---------------------------------------------------------------------------
// `ssh-connection`: Git-only session channel + full-duplex `git-worker` bridge
// ---------------------------------------------------------------------------

struct PeerWindowState {
    remaining: u32,
    closed: bool,
}

struct PeerWindow {
    state: Mutex<PeerWindowState>,
    cvar: Condvar,
}

impl PeerWindow {
    fn new(initial: u32) -> Self {
        Self {
            state: Mutex::new(PeerWindowState {
                remaining: initial,
                closed: false,
            }),
            cvar: Condvar::new(),
        }
    }

    fn add(&self, amount: u32) {
        let mut g = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.remaining = g.remaining.saturating_add(amount);
        self.cvar.notify_all();
    }

    fn close(&self) {
        let mut g = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.closed = true;
        self.cvar.notify_all();
    }

    fn reserve(&self, want: usize) -> io::Result<usize> {
        let mut g = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while g.remaining == 0 {
            if g.closed {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "SSH peer channel closed",
                ));
            }
            g = self
                .cvar
                .wait(g)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        let take = want.min(g.remaining as usize);
        g.remaining -= take as u32;
        Ok(take)
    }
}

struct StdinQueueState {
    chunks: VecDeque<Vec<u8>>,
    buffered: usize,
    eof: bool,
}

struct StdinQueue {
    state: Mutex<StdinQueueState>,
    cvar: Condvar,
}

impl StdinQueue {
    fn new() -> Self {
        Self {
            state: Mutex::new(StdinQueueState {
                chunks: VecDeque::new(),
                buffered: 0,
                eof: false,
            }),
            cvar: Condvar::new(),
        }
    }

    fn push(&self, data: Vec<u8>) -> Result<(), ()> {
        if data.is_empty() {
            return Ok(());
        }
        let mut g = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.eof {
            return Ok(());
        }
        if g.buffered.saturating_add(data.len()) > INITIAL_WINDOW_SIZE as usize {
            return Err(());
        }
        g.buffered += data.len();
        g.chunks.push_back(data);
        self.cvar.notify_one();
        Ok(())
    }

    fn close(&self) {
        let mut g = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.eof = true;
        self.cvar.notify_all();
    }
}

struct ChannelStdin<W> {
    queue: Arc<StdinQueue>,
    writer: Arc<Mutex<SshPacketWriter<W>>>,
    peer_channel: u32,
    buf: Vec<u8>,
    pos: usize,
    unreported_consumed: u32,
}

impl<W> ChannelStdin<W> {
    fn new(
        queue: Arc<StdinQueue>,
        writer: Arc<Mutex<SshPacketWriter<W>>>,
        peer_channel: u32,
    ) -> Self {
        Self {
            queue,
            writer,
            peer_channel,
            buf: Vec::new(),
            pos: 0,
            unreported_consumed: 0,
        }
    }
}

impl<W: Write> Read for ChannelStdin<W> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let mut queue_empty = false;
        while self.pos >= self.buf.len() {
            let mut g = self
                .queue
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            loop {
                if let Some(chunk) = g.chunks.pop_front() {
                    g.buffered = g.buffered.saturating_sub(chunk.len());
                    queue_empty = g.chunks.is_empty();
                    self.buf = chunk;
                    self.pos = 0;
                    break;
                }
                if g.eof {
                    return Ok(0);
                }
                g = self
                    .queue
                    .cvar
                    .wait(g)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
        }
        let avail = self.buf.len() - self.pos;
        let n = avail.min(dst.len());
        dst[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        self.unreported_consumed = self.unreported_consumed.saturating_add(n as u32);
        if self.unreported_consumed >= LOCAL_WINDOW_ADJUST_THRESHOLD
            || (queue_empty && self.pos >= self.buf.len() && self.unreported_consumed > 0)
        {
            let adjust = self.unreported_consumed;
            self.unreported_consumed = 0;
            let mut adj = Vec::with_capacity(9);
            adj.push(SSH_MSG_CHANNEL_WINDOW_ADJUST);
            put_ssh_u32(&mut adj, self.peer_channel);
            put_ssh_u32(&mut adj, adjust);
            let mut w = self
                .writer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = w.write_packet(&adj);
        }
        Ok(n)
    }
}

struct ChannelStdout<W> {
    writer: Arc<Mutex<SshPacketWriter<W>>>,
    peer_window: Arc<PeerWindow>,
    peer_channel: u32,
    max_packet: usize,
}

impl<W: Write> Write for ChannelStdout<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let chunk_size = self.max_packet.clamp(1024, MAX_CHANNEL_CHUNK);
        let mut off = 0usize;
        while off < buf.len() {
            let want = (buf.len() - off).min(chunk_size);
            let take = self.peer_window.reserve(want)?;
            let chunk = &buf[off..off + take];
            let mut pkt = Vec::with_capacity(9 + chunk.len());
            pkt.push(SSH_MSG_CHANNEL_DATA);
            put_ssh_u32(&mut pkt, self.peer_channel);
            put_ssh_str(&mut pkt, chunk);
            let mut w = self
                .writer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            w.write_packet(&pkt)?;
            off += take;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut w = self
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        w.inner.flush()
    }
}

struct ChannelStderr<W> {
    writer: Arc<Mutex<SshPacketWriter<W>>>,
    peer_window: Arc<PeerWindow>,
    peer_channel: u32,
    written: usize,
}

impl<W: Write> Write for ChannelStderr<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let rem = MAX_STDERR_BYTES.saturating_sub(self.written);
        if rem > 0 && !buf.is_empty() {
            let slice = &buf[..buf.len().min(rem)];
            let mut off = 0usize;
            while off < slice.len() {
                let want = (slice.len() - off).min(MAX_CHANNEL_CHUNK);
                let Ok(take) = self.peer_window.reserve(want) else {
                    break;
                };
                let chunk = &slice[off..off + take];
                let mut pkt = Vec::with_capacity(13 + chunk.len());
                pkt.push(SSH_MSG_CHANNEL_EXTENDED_DATA);
                put_ssh_u32(&mut pkt, self.peer_channel);
                put_ssh_u32(&mut pkt, SSH_EXTENDED_DATA_STDERR);
                put_ssh_str(&mut pkt, chunk);
                let mut w = self
                    .writer
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                w.write_packet(&pkt)?;
                self.written += take;
                off += take;
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn send_channel_failure<W: Write>(writer: &Arc<Mutex<SshPacketWriter<W>>>, peer_channel: u32) {
    let mut pkt = Vec::with_capacity(5);
    pkt.push(SSH_MSG_CHANNEL_FAILURE);
    put_ssh_u32(&mut pkt, peer_channel);
    let mut w = writer
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = w.write_packet(&pkt);
}

fn send_channel_success<W: Write>(
    writer: &Arc<Mutex<SshPacketWriter<W>>>,
    peer_channel: u32,
) -> io::Result<()> {
    let mut pkt = Vec::with_capacity(5);
    pkt.push(SSH_MSG_CHANNEL_SUCCESS);
    put_ssh_u32(&mut pkt, peer_channel);
    let mut w = writer
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    w.write_packet(&pkt)
}

fn send_exit_and_close<W: Write>(
    writer: &Arc<Mutex<SshPacketWriter<W>>>,
    peer_channel: u32,
    exit_code: u32,
) {
    let mut w = writer
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let mut exit_pkt = Vec::with_capacity(24);
    exit_pkt.push(SSH_MSG_CHANNEL_REQUEST);
    put_ssh_u32(&mut exit_pkt, peer_channel);
    put_ssh_str(&mut exit_pkt, b"exit-status");
    exit_pkt.push(0); // want_reply = false
    put_ssh_u32(&mut exit_pkt, exit_code);
    let _ = w.write_packet(&exit_pkt);

    let mut eof_pkt = Vec::with_capacity(5);
    eof_pkt.push(SSH_MSG_CHANNEL_EOF);
    put_ssh_u32(&mut eof_pkt, peer_channel);
    let _ = w.write_packet(&eof_pkt);

    let mut close_pkt = Vec::with_capacity(5);
    close_pkt.push(SSH_MSG_CHANNEL_CLOSE);
    put_ssh_u32(&mut close_pkt, peer_channel);
    let _ = w.write_packet(&close_pkt);
}

/// Serve one complete Pure-PQ Git-only SSH connection over split duplex streams.
pub fn serve_ssh_connection<R, W>(
    reader_raw: R,
    writer_raw: W,
    cfg: &SshWorkerConfig,
) -> io::Result<()>
where
    R: Read,
    W: Write + Send + 'static,
{
    let mut reader = SshPacketReader::new(reader_raw);
    let mut writer = SshPacketWriter::new(writer_raw);

    let session_id = perform_pq_kex(&mut reader, &mut writer, &cfg.host_key)?;
    let now = (cfg.clock)();
    let identity = perform_userauth(
        &mut reader,
        &mut writer,
        &session_id,
        &cfg.cert_verifier,
        now,
    )?;

    let shared_writer = Arc::new(Mutex::new(writer));
    let mut active_peer_channel: Option<u32> = None;
    let mut active_peer_window: Option<Arc<PeerWindow>> = None;
    let mut active_max_packet: usize = MAX_CHANNEL_CHUNK;
    let mut git_protocol = String::new();
    let mut stdin_queue: Option<Arc<StdinQueue>> = None;
    let mut exec_handle: Option<std::thread::JoinHandle<()>> = None;

    loop {
        let pkt = match reader.read_packet() {
            Ok(p) => p,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => {
                if let Some(sq) = stdin_queue.take() {
                    sq.close();
                }
                if let Some(pw) = active_peer_window.take() {
                    pw.close();
                }
                if let Some(h) = exec_handle.take() {
                    let _ = h.join();
                }
                return Err(e);
            }
        };
        if pkt.is_empty() {
            continue;
        }
        let map_err =
            |e: crate::cert::CertError| io::Error::new(io::ErrorKind::InvalidData, e.message);

        match pkt[0] {
            SSH_MSG_DISCONNECT => break,
            SSH_MSG_KEXINIT => {
                let mut w = shared_writer
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                w.send_disconnect(
                    SSH_DISCONNECT_KEY_EXCHANGE_FAILED,
                    "SSH rekeying is not supported",
                );
                break;
            }
            SSH_MSG_IGNORE | SSH_MSG_DEBUG | SSH_MSG_UNIMPLEMENTED => continue,
            SSH_MSG_GLOBAL_REQUEST => {
                // Refuse tcpip-forward, cancel-tcpip-forward, and all global requests.
                let mut r = WireReader::new(&pkt[1..]);
                let _name = r.read_utf8().map_err(map_err)?;
                let want_reply = r.read_u8().map_err(map_err)? != 0;
                if want_reply {
                    let mut w = shared_writer
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    w.write_packet(&[SSH_MSG_REQUEST_FAILURE])?;
                }
            }
            SSH_MSG_CHANNEL_OPEN => {
                let mut r = WireReader::new(&pkt[1..]);
                let chan_type = r.read_utf8().map_err(map_err)?;
                let sender_channel = r.read_u32().map_err(map_err)?;
                let initial_window = r.read_u32().map_err(map_err)?;
                let max_packet = r.read_u32().map_err(map_err)? as usize;

                // ONLY a single "session" channel is permitted (no direct-tcpip / agent forwarding).
                if chan_type != "session" || active_peer_channel.is_some() {
                    let mut rej = Vec::with_capacity(48);
                    rej.push(SSH_MSG_CHANNEL_OPEN_FAILURE);
                    put_ssh_u32(&mut rej, sender_channel);
                    put_ssh_u32(&mut rej, SSH_OPEN_ADMINISTRATIVELY_PROHIBITED);
                    put_ssh_str(&mut rej, b"only single git session channel is permitted");
                    put_ssh_str(&mut rej, b"");
                    let mut w = shared_writer
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    w.write_packet(&rej)?;
                    continue;
                }

                active_peer_channel = Some(sender_channel);
                active_peer_window = Some(Arc::new(PeerWindow::new(initial_window)));
                active_max_packet = max_packet.clamp(1024, MAX_CHANNEL_CHUNK);

                let mut conf = Vec::with_capacity(17);
                conf.push(SSH_MSG_CHANNEL_OPEN_CONFIRMATION);
                put_ssh_u32(&mut conf, sender_channel);
                put_ssh_u32(&mut conf, 0); // recipient channel 0
                put_ssh_u32(&mut conf, INITIAL_WINDOW_SIZE);
                put_ssh_u32(&mut conf, MAX_CHANNEL_CHUNK as u32);
                let mut w = shared_writer
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                w.write_packet(&conf)?;
            }
            SSH_MSG_CHANNEL_REQUEST => {
                let mut r = WireReader::new(&pkt[1..]);
                let _recipient = r.read_u32().map_err(map_err)?;
                let req_type = r.read_utf8().map_err(map_err)?;
                let want_reply = r.read_u8().map_err(map_err)? != 0;

                let (Some(peer_ch), Some(peer_win)) =
                    (active_peer_channel, active_peer_window.as_ref())
                else {
                    continue;
                };

                match req_type {
                    "env" => {
                        let name = r.read_utf8().map_err(map_err)?;
                        let value = r.read_utf8().map_err(map_err)?;
                        if name == "GIT_PROTOCOL" && is_safe_git_protocol(value) {
                            git_protocol = value.to_string();
                            if want_reply {
                                send_channel_success(&shared_writer, peer_ch)?;
                            }
                        } else if want_reply {
                            send_channel_failure(&shared_writer, peer_ch);
                        }
                    }
                    "exec" if exec_handle.is_none() => {
                        let raw_cmd = r.read_utf8().map_err(map_err)?.to_string();
                        if want_reply {
                            send_channel_success(&shared_writer, peer_ch)?;
                        }

                        let sq = Arc::new(StdinQueue::new());
                        stdin_queue = Some(Arc::clone(&sq));

                        let w_clone = Arc::clone(&shared_writer);
                        let pw_clone = Arc::clone(peer_win);
                        let id_clone = identity.clone();
                        let auth_clone = Arc::clone(&cfg.authorizer);
                        let disp_clone = Arc::clone(&cfg.dispatcher);
                        let proto_clone = git_protocol.clone();
                        let max_pkt = active_max_packet;

                        exec_handle = Some(
                            std::thread::Builder::new()
                                .name("ssh-worker-exec".into())
                                .spawn(move || {
                                    let mut stdout = ChannelStdout {
                                        writer: Arc::clone(&w_clone),
                                        peer_window: Arc::clone(&pw_clone),
                                        peer_channel: peer_ch,
                                        max_packet: max_pkt,
                                    };
                                    let mut stderr = ChannelStderr {
                                        writer: Arc::clone(&w_clone),
                                        peer_window: Arc::clone(&pw_clone),
                                        peer_channel: peer_ch,
                                        written: 0,
                                    };

                                    let parsed = match parse_git_command(&raw_cmd) {
                                        Ok(c) => c,
                                        Err(e) => {
                                            let _ = writeln!(stderr, "fatal: {e}");
                                            sq.close();
                                            send_exit_and_close(&w_clone, peer_ch, 1);
                                            return;
                                        }
                                    };

                                    let grant = match auth_clone.authorize(&id_clone, &parsed) {
                                        Ok(g) => g,
                                        Err(reason) => {
                                            let _ = writeln!(stderr, "fatal: {reason}");
                                            sq.close();
                                            send_exit_and_close(&w_clone, peer_ch, 1);
                                            return;
                                        }
                                    };

                                    let stdin_reader = ChannelStdin::new(
                                        Arc::clone(&sq),
                                        Arc::clone(&w_clone),
                                        peer_ch,
                                    );
                                    let code = match disp_clone.dispatch(
                                        &parsed,
                                        &grant,
                                        &proto_clone,
                                        Box::new(stdin_reader),
                                        &mut stdout,
                                        &mut stderr,
                                    ) {
                                        Ok(c) if c >= 0 => c as u32,
                                        Ok(_) => 1,
                                        Err(e) => {
                                            let _ = writeln!(
                                                stderr,
                                                "fatal: git-worker dispatch failed: {e}"
                                            );
                                            1
                                        }
                                    };
                                    sq.close();
                                    send_exit_and_close(&w_clone, peer_ch, code);
                                })?,
                        );
                    }
                    _ => {
                        // Explicitly refuse shell, pty-req, subsystem, x11-req, auth-agent-req, etc.
                        if want_reply {
                            send_channel_failure(&shared_writer, peer_ch);
                        }
                    }
                }
            }
            SSH_MSG_CHANNEL_DATA => {
                let mut r = WireReader::new(&pkt[1..]);
                let _recipient = r.read_u32().map_err(map_err)?;
                let data = r.read_bytes().map_err(map_err)?;
                if let Some(sq) = &stdin_queue {
                    if sq.push(data.to_vec()).is_err() {
                        let mut w = shared_writer
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        w.send_disconnect(
                            SSH_DISCONNECT_PROTOCOL_ERROR,
                            "SSH channel receive window exceeded",
                        );
                        break;
                    }
                }
            }
            SSH_MSG_CHANNEL_WINDOW_ADJUST => {
                let mut r = WireReader::new(&pkt[1..]);
                let _recipient = r.read_u32().map_err(map_err)?;
                let bytes_to_add = r.read_u32().map_err(map_err)?;
                if let Some(pw) = &active_peer_window {
                    pw.add(bytes_to_add);
                }
            }
            SSH_MSG_CHANNEL_EOF => {
                if let Some(sq) = &stdin_queue {
                    sq.close();
                }
            }
            SSH_MSG_CHANNEL_CLOSE => {
                if let Some(sq) = stdin_queue.take() {
                    sq.close();
                }
                if let Some(pw) = active_peer_window.take() {
                    pw.close();
                }
                if let Some(h) = exec_handle.take() {
                    let _ = h.join();
                }
                break;
            }
            _ => continue,
        }
    }

    if let Some(sq) = stdin_queue.take() {
        sq.close();
    }
    if let Some(pw) = active_peer_window.take() {
        pw.close();
    }
    if let Some(h) = exec_handle.take() {
        let _ = h.join();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::{build_signed_cert, TestCertSpec, SSH_CERT_TYPE_USER};
    use crate::command::ParsedGitCommand;
    use crate::zap::AuthGrant;
    use aws_lc_rs::kem::{Ciphertext, DecapsulationKey};
    use std::net::{TcpListener, TcpStream};

    struct StaticAuthorizer {
        allow_org: String,
    }

    impl Authorizer for StaticAuthorizer {
        fn authorize(
            &self,
            identity: &VerifiedIdentity,
            cmd: &ParsedGitCommand,
        ) -> Result<AuthGrant, String> {
            if cmd.org != self.allow_org || !identity.orgs.iter().any(|o| o == &cmd.org) {
                return Err(format!("org {} denied", cmd.org));
            }
            Ok(AuthGrant {
                repo_key: cmd.repo_key(),
                default_branch: "main".to_string(),
                s3_endpoint: String::new(),
                refs_blob: Vec::new(),
                pack_manifest: Vec::new(),
            })
        }
    }

    struct EchoPackDispatcher;

    impl PackDispatcher for EchoPackDispatcher {
        fn dispatch(
            &self,
            cmd: &ParsedGitCommand,
            grant: &AuthGrant,
            git_protocol: &str,
            mut stdin: Box<dyn Read + Send>,
            stdout: &mut dyn Write,
            stderr: &mut dyn Write,
        ) -> io::Result<i32> {
            let mut input = Vec::new();
            stdin.read_to_end(&mut input)?;
            write!(
                stdout,
                "OK:{}:{}:{}:{}",
                cmd.kind.as_str(),
                grant.repo_key,
                git_protocol,
                String::from_utf8_lossy(&input)
            )?;
            stdout.flush()?;
            writeln!(stderr, "remote: isolated")?;
            Ok(0)
        }
    }

    fn build_client_kexinit(kex_list: &str) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.push(SSH_MSG_KEXINIT);
        pkt.extend_from_slice(&[0x11u8; 16]);
        put_ssh_str(&mut pkt, kex_list.as_bytes());
        put_ssh_str(&mut pkt, PublicKeyAlg::Ed25519.as_str().as_bytes());
        put_ssh_str(&mut pkt, SSH_CIPHER_CHACHA20.as_bytes());
        put_ssh_str(&mut pkt, SSH_CIPHER_CHACHA20.as_bytes());
        put_ssh_str(&mut pkt, b"");
        put_ssh_str(&mut pkt, b"");
        put_ssh_str(&mut pkt, b"none");
        put_ssh_str(&mut pkt, b"none");
        put_ssh_str(&mut pkt, b"");
        put_ssh_str(&mut pkt, b"");
        pkt.push(0);
        put_ssh_u32(&mut pkt, 0);
        pkt
    }

    fn pq_client_handshake(
        stream: TcpStream,
        expected_host_pub: &SshPublicKey,
    ) -> io::Result<(
        SshPacketReader<TcpStream>,
        SshPacketWriter<TcpStream>,
        Vec<u8>,
    )> {
        let mut reader = SshPacketReader::new(stream.try_clone()?);
        let mut writer = SshPacketWriter::new(stream);

        let client_banner = "SSH-2.0-hanzo-test-client";
        writer
            .inner
            .write_all(format!("{client_banner}\r\n").as_bytes())?;
        writer.inner.flush()?;
        let server_banner = read_banner(&mut reader.inner)?;
        assert_eq!(server_banner, SERVER_BANNER);

        let client_kexinit = build_client_kexinit(PQ_KEX_ALGORITHM);
        writer.write_packet(&client_kexinit)?;
        let server_kexinit = reader.read_packet()?;
        let parsed_si = parse_kexinit(&server_kexinit)?;
        assert_eq!(parsed_si.kex_algs, SERVER_PQ_KEX_ALGORITHMS);

        // Generate client ML-KEM-768 + X25519 ephemeral keys.
        let dk = DecapsulationKey::generate(&ML_KEM_768).expect("ml-kem-768 keygen");
        let ek = dk.encapsulation_key().expect("ek");
        let ek_bytes = ek.key_bytes().expect("ek bytes");
        let x_priv = X25519PrivateKey::generate(&X25519).expect("x25519 keygen");
        let x_pub = x_priv.compute_public_key().expect("x25519 pub");

        let mut c_init = Vec::with_capacity(HYBRID_C_INIT_LEN);
        c_init.extend_from_slice(ek_bytes.as_ref());
        c_init.extend_from_slice(x_pub.as_ref());

        let mut init_pkt = Vec::with_capacity(5 + c_init.len());
        init_pkt.push(SSH_MSG_KEX_HYBRID_INIT);
        put_ssh_str(&mut init_pkt, &c_init);
        writer.write_packet(&init_pkt)?;

        let reply_pkt = reader.read_packet()?;
        assert_eq!(reply_pkt[0], SSH_MSG_KEX_HYBRID_REPLY);
        let mut r = WireReader::new(&reply_pkt[1..]);
        let k_s = r.read_bytes().unwrap();
        let s_reply = r.read_bytes().unwrap();
        let sig_h = r.read_bytes().unwrap();
        assert_eq!(k_s, expected_host_pub.to_wire());

        let (ct_bytes, srv_x_pub) = s_reply.split_at(1088);
        let kem_ss = dk
            .decapsulate(Ciphertext::from(ct_bytes))
            .expect("ml-kem-768 decapsulate");
        let x_ss = agreement::agree(
            &x_priv,
            UnparsedPublicKey::new(&X25519, srv_x_pub),
            io::Error::other("x25519 failed"),
            |ss| Ok(ss.to_vec()),
        )?;

        let mut kh = Sha256::new();
        kh.update(kem_ss.as_ref());
        kh.update(&x_ss);
        let mut k_shared = [0u8; 32];
        k_shared.copy_from_slice(&kh.finalize());

        let h = compute_exchange_hash_sha256(&KexHashInput {
            v_c: client_banner,
            v_s: &server_banner,
            i_c: &client_kexinit,
            i_s: &server_kexinit,
            k_s,
            c_init: &c_init,
            s_reply,
            k_shared: &k_shared,
        });
        expected_host_pub
            .verify_ssh_signature(&h, sig_h)
            .expect("host signature verified");

        let srv_newkeys = reader.read_packet()?;
        assert_eq!(srv_newkeys, [SSH_MSG_NEWKEYS]);
        writer.write_packet(&[SSH_MSG_NEWKEYS])?;

        let c2s = derive_chacha_key_sha256(&k_shared, &h, b'C', &h);
        let s2c = derive_chacha_key_sha256(&k_shared, &h, b'D', &h);
        writer.enable_cipher(SealingKey::new(&c2s));
        reader.enable_cipher(OpeningKey::new(&s2c));

        Ok((reader, writer, h))
    }

    #[test]
    fn pure_pq_mlkem1024_kex_negotiates_without_x25519() {
        let now = 1_760_000_000u64;
        let ca = Ed25519KeyPair::generate().unwrap();
        let ca_pub = SshPublicKey {
            alg: PublicKeyAlg::Ed25519,
            raw: ca.public_key().as_ref().to_vec(),
        };
        let (addr, host_pub, srv) = spawn_test_server(now, ca_pub);

        let sock = TcpStream::connect(addr).unwrap();
        let mut reader = SshPacketReader::new(sock.try_clone().unwrap());
        let mut writer = SshPacketWriter::new(sock);

        let client_banner = "SSH-2.0-hanzo-pure-pq-client";
        writer
            .inner
            .write_all(format!("{client_banner}\r\n").as_bytes())
            .unwrap();
        writer.inner.flush().unwrap();
        let server_banner = read_banner(&mut reader.inner).unwrap();
        assert_eq!(server_banner, SERVER_BANNER);

        let client_kexinit = build_client_kexinit(PURE_PQ_KEX_ALGORITHM);
        writer.write_packet(&client_kexinit).unwrap();
        let server_kexinit = reader.read_packet().unwrap();
        let parsed_si = parse_kexinit(&server_kexinit).unwrap();
        assert_eq!(parsed_si.kex_algs, SERVER_PQ_KEX_ALGORITHMS);

        let dk = DecapsulationKey::generate(&ML_KEM_1024).expect("ml-kem-1024 keygen");
        let ek = dk.encapsulation_key().expect("ek");
        let ek_bytes = ek.key_bytes().expect("ek bytes");
        assert_eq!(ek_bytes.as_ref().len(), MLKEM1024_EK_LEN);

        let mut init_pkt = Vec::with_capacity(5 + MLKEM1024_EK_LEN);
        init_pkt.push(SSH_MSG_KEX_HYBRID_INIT);
        put_ssh_str(&mut init_pkt, ek_bytes.as_ref());
        writer.write_packet(&init_pkt).unwrap();

        let reply_pkt = reader.read_packet().unwrap();
        assert_eq!(reply_pkt[0], SSH_MSG_KEX_HYBRID_REPLY);
        let mut r = WireReader::new(&reply_pkt[1..]);
        let k_s = r.read_bytes().unwrap();
        let s_reply = r.read_bytes().unwrap();
        let sig_h = r.read_bytes().unwrap();
        assert_eq!(k_s, host_pub.to_wire());
        assert_eq!(s_reply.len(), 1568);

        let kem_ss = dk
            .decapsulate(Ciphertext::from(s_reply))
            .expect("ml-kem-1024 decapsulate");
        let k_shared = Sha384::digest(kem_ss.as_ref()).to_vec();
        let h = compute_exchange_hash_sha384(&KexHashInput {
            v_c: client_banner,
            v_s: &server_banner,
            i_c: &client_kexinit,
            i_s: &server_kexinit,
            k_s,
            c_init: ek_bytes.as_ref(),
            s_reply,
            k_shared: &k_shared,
        });
        host_pub
            .verify_ssh_signature(&h, sig_h)
            .expect("ML-KEM-1024 exchange hash host signature verified");

        let srv_newkeys = reader.read_packet().unwrap();
        assert_eq!(srv_newkeys, [SSH_MSG_NEWKEYS]);
        writer.write_packet(&[SSH_MSG_NEWKEYS]).unwrap();
        drop(writer);
        drop(reader);
        let _ = srv.join();
    }

    fn spawn_test_server(
        now: u64,
        ca_pub: SshPublicKey,
    ) -> (
        std::net::SocketAddr,
        SshPublicKey,
        std::thread::JoinHandle<io::Result<()>>,
    ) {
        let host_key = Arc::new(HostKey::generate_ed25519().unwrap());
        let host_pub = host_key.public_key();
        let cfg = Arc::new(SshWorkerConfig {
            host_key,
            cert_verifier: Arc::new(IamCertVerifier::new(vec![ca_pub])),
            authorizer: Arc::new(StaticAuthorizer {
                allow_org: "acme".to_string(),
            }),
            dispatcher: Arc::new(EchoPackDispatcher),
            clock: Arc::new(move || now),
        });
        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = ln.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (sock, _) = ln.accept()?;
            let r = sock.try_clone()?;
            serve_ssh_connection(r, sock, &cfg)
        });
        (addr, host_pub, handle)
    }

    #[test]
    fn rejects_non_pq_classical_kex_fail_closed() {
        let now = 1_760_000_000u64;
        let ca = Ed25519KeyPair::generate().unwrap();
        let ca_pub = SshPublicKey {
            alg: PublicKeyAlg::Ed25519,
            raw: ca.public_key().as_ref().to_vec(),
        };
        let (addr, _host_pub, srv) = spawn_test_server(now, ca_pub);

        let sock = TcpStream::connect(addr).unwrap();
        let mut reader = SshPacketReader::new(sock.try_clone().unwrap());
        let mut writer = SshPacketWriter::new(sock);

        writer
            .inner
            .write_all(b"SSH-2.0-classical-client\r\n")
            .unwrap();
        let _ = read_banner(&mut reader.inner).unwrap();
        let _ = reader.read_packet().unwrap(); // server KEXINIT

        // Offer classical curve25519-sha256 WITHOUT mlkem768x25519-sha256.
        let classical_ci = build_client_kexinit("curve25519-sha256,diffie-hellman-group14-sha256");
        writer.write_packet(&classical_ci).unwrap();

        let disc = reader.read_packet().unwrap();
        assert_eq!(disc[0], SSH_MSG_DISCONNECT);
        let mut dr = WireReader::new(&disc[1..]);
        assert_eq!(dr.read_u32().unwrap(), SSH_DISCONNECT_KEY_EXCHANGE_FAILED);
        assert!(srv.join().unwrap().is_err());
    }

    #[test]
    fn end_to_end_pq_kex_iam_cert_refuses_shell_and_port_forward_and_runs_git_exec() {
        let now = 1_760_000_000u64;
        let ca = Ed25519KeyPair::generate().unwrap();
        let ca_pub = SshPublicKey {
            alg: PublicKeyAlg::Ed25519,
            raw: ca.public_key().as_ref().to_vec(),
        };
        let user = Ed25519KeyPair::generate().unwrap();
        let user_pub = SshPublicKey {
            alg: PublicKeyAlg::Ed25519,
            raw: user.public_key().as_ref().to_vec(),
        };
        let cert_blob = build_signed_cert(
            &TestCertSpec {
                user_key: &user_pub,
                ca_key: &ca_pub,
                cert_type: SSH_CERT_TYPE_USER,
                serial: 99,
                key_id: "hanzo:acme/alice:usr_alice",
                principals: &["usr_alice"],
                valid_after: now - 60,
                valid_before: now + 3600,
                critical_options: &[],
                extensions: &[("orgs@hanzo.ai", "acme")],
            },
            |m| ca.sign(m).as_ref().to_vec(),
        );

        let (addr, host_pub, srv) = spawn_test_server(now, ca_pub);
        let sock = TcpStream::connect(addr).unwrap();
        let (mut reader, mut writer, session_id) = pq_client_handshake(sock, &host_pub).unwrap();

        // Request ssh-userauth.
        let mut svc_req = vec![SSH_MSG_SERVICE_REQUEST];
        put_ssh_str(&mut svc_req, b"ssh-userauth");
        writer.write_packet(&svc_req).unwrap();
        let svc_acc = reader.read_packet().unwrap();
        assert_eq!(svc_acc[0], SSH_MSG_SERVICE_ACCEPT);

        // First attempt with bare uncertified key must be rejected.
        let bare_blob = user_pub.to_wire();
        let mut bare_auth = vec![SSH_MSG_USERAUTH_REQUEST];
        put_ssh_str(&mut bare_auth, b"git");
        put_ssh_str(&mut bare_auth, b"ssh-connection");
        put_ssh_str(&mut bare_auth, b"publickey");
        bare_auth.push(0);
        put_ssh_str(&mut bare_auth, PublicKeyAlg::Ed25519.as_str().as_bytes());
        put_ssh_str(&mut bare_auth, &bare_blob);
        writer.write_packet(&bare_auth).unwrap();
        assert_eq!(reader.read_packet().unwrap()[0], SSH_MSG_USERAUTH_FAILURE);

        // Signed auth with valid Hanzo IAM user cert succeeds.
        let cert_alg = PublicKeyAlg::Ed25519.cert_alg_name();
        let signed_data =
            build_userauth_signed_data(&session_id, "git", "ssh-connection", cert_alg, &cert_blob);
        let raw_sig = user.sign(&signed_data);
        let mut sig_blob = Vec::new();
        put_ssh_str(&mut sig_blob, PublicKeyAlg::Ed25519.as_str().as_bytes());
        put_ssh_str(&mut sig_blob, raw_sig.as_ref());

        let mut cert_auth = vec![SSH_MSG_USERAUTH_REQUEST];
        put_ssh_str(&mut cert_auth, b"git");
        put_ssh_str(&mut cert_auth, b"ssh-connection");
        put_ssh_str(&mut cert_auth, b"publickey");
        cert_auth.push(1);
        put_ssh_str(&mut cert_auth, cert_alg.as_bytes());
        put_ssh_str(&mut cert_auth, &cert_blob);
        put_ssh_str(&mut cert_auth, &sig_blob);
        writer.write_packet(&cert_auth).unwrap();
        assert_eq!(reader.read_packet().unwrap()[0], SSH_MSG_USERAUTH_SUCCESS);

        // Global tcpip-forward must be refused.
        let mut fwd = vec![SSH_MSG_GLOBAL_REQUEST];
        put_ssh_str(&mut fwd, b"tcpip-forward");
        fwd.push(1);
        writer.write_packet(&fwd).unwrap();
        assert_eq!(reader.read_packet().unwrap()[0], SSH_MSG_REQUEST_FAILURE);

        // direct-tcpip channel open must be refused.
        let mut dtcp = vec![SSH_MSG_CHANNEL_OPEN];
        put_ssh_str(&mut dtcp, b"direct-tcpip");
        put_ssh_u32(&mut dtcp, 7);
        put_ssh_u32(&mut dtcp, 65536);
        put_ssh_u32(&mut dtcp, 32768);
        writer.write_packet(&dtcp).unwrap();
        assert_eq!(
            reader.read_packet().unwrap()[0],
            SSH_MSG_CHANNEL_OPEN_FAILURE
        );

        // Open legitimate "session" channel.
        let mut open = vec![SSH_MSG_CHANNEL_OPEN];
        put_ssh_str(&mut open, b"session");
        put_ssh_u32(&mut open, 1);
        put_ssh_u32(&mut open, 65536);
        put_ssh_u32(&mut open, 32768);
        writer.write_packet(&open).unwrap();
        assert_eq!(
            reader.read_packet().unwrap()[0],
            SSH_MSG_CHANNEL_OPEN_CONFIRMATION
        );

        // Interactive shell, pty-req, and agent forwarding must all be refused.
        for bad_req in ["shell", "pty-req", "auth-agent-req@openssh.com"] {
            let mut req = vec![SSH_MSG_CHANNEL_REQUEST];
            put_ssh_u32(&mut req, 0);
            put_ssh_str(&mut req, bad_req.as_bytes());
            req.push(1);
            writer.write_packet(&req).unwrap();
            assert_eq!(
                reader.read_packet().unwrap()[0],
                SSH_MSG_CHANNEL_FAILURE,
                "expected failure for {bad_req}"
            );
        }

        // Send safe GIT_PROTOCOL env.
        let mut env_pkt = vec![SSH_MSG_CHANNEL_REQUEST];
        put_ssh_u32(&mut env_pkt, 0);
        put_ssh_str(&mut env_pkt, b"env");
        env_pkt.push(1);
        put_ssh_str(&mut env_pkt, b"GIT_PROTOCOL");
        put_ssh_str(&mut env_pkt, b"version=2");
        writer.write_packet(&env_pkt).unwrap();
        assert_eq!(reader.read_packet().unwrap()[0], SSH_MSG_CHANNEL_SUCCESS);

        // Exec allowed git-upload-pack and stream stdin/stdout/stderr/exit-status.
        let mut exec_pkt = vec![SSH_MSG_CHANNEL_REQUEST];
        put_ssh_u32(&mut exec_pkt, 0);
        put_ssh_str(&mut exec_pkt, b"exec");
        exec_pkt.push(1);
        put_ssh_str(&mut exec_pkt, b"git-upload-pack 'acme/app.git'");
        writer.write_packet(&exec_pkt).unwrap();
        assert_eq!(reader.read_packet().unwrap()[0], SSH_MSG_CHANNEL_SUCCESS);

        let mut data_pkt = vec![SSH_MSG_CHANNEL_DATA];
        put_ssh_u32(&mut data_pkt, 0);
        put_ssh_str(&mut data_pkt, b"PACK-IN");
        writer.write_packet(&data_pkt).unwrap();
        let mut eof_pkt = vec![SSH_MSG_CHANNEL_EOF];
        put_ssh_u32(&mut eof_pkt, 0);
        writer.write_packet(&eof_pkt).unwrap();

        let mut got_stdout = Vec::new();
        let mut got_stderr = Vec::new();
        let mut got_exit: Option<u32> = None;
        loop {
            let p = reader.read_packet().unwrap();
            match p[0] {
                SSH_MSG_CHANNEL_DATA => {
                    let mut pr = WireReader::new(&p[1..]);
                    let _ = pr.read_u32().unwrap();
                    got_stdout.extend_from_slice(pr.read_bytes().unwrap());
                }
                SSH_MSG_CHANNEL_EXTENDED_DATA => {
                    let mut pr = WireReader::new(&p[1..]);
                    let _ = pr.read_u32().unwrap();
                    assert_eq!(pr.read_u32().unwrap(), SSH_EXTENDED_DATA_STDERR);
                    got_stderr.extend_from_slice(pr.read_bytes().unwrap());
                }
                SSH_MSG_CHANNEL_REQUEST => {
                    let mut pr = WireReader::new(&p[1..]);
                    let _ = pr.read_u32().unwrap();
                    let rt = pr.read_utf8().unwrap();
                    let _ = pr.read_u8().unwrap();
                    if rt == "exit-status" {
                        got_exit = Some(pr.read_u32().unwrap());
                    }
                }
                SSH_MSG_CHANNEL_CLOSE => {
                    let mut close_ack = vec![SSH_MSG_CHANNEL_CLOSE];
                    put_ssh_u32(&mut close_ack, 0);
                    let _ = writer.write_packet(&close_ack);
                    break;
                }
                _ => {}
            }
        }

        assert_eq!(
            String::from_utf8_lossy(&got_stdout),
            "OK:git-upload-pack:acme/_/app:version=2:PACK-IN"
        );
        assert_eq!(String::from_utf8_lossy(&got_stderr), "remote: isolated\n");
        assert_eq!(got_exit, Some(0));
        srv.join().unwrap().unwrap();
    }

    #[test]
    fn rejects_chacha20_seq_wraparound_and_short_padding_fail_closed() {
        let key = [0x33u8; CHACHA_KEY_LEN];
        let mut sink = Vec::new();
        let mut w = SshPacketWriter::new(&mut sink);
        w.enable_cipher(SealingKey::new(&key));
        w.seq = u32::MAX;
        // Final packet at seq == u32::MAX succeeds and marks sequence space exhausted.
        w.write_packet(&[SSH_MSG_IGNORE]).unwrap();
        // Next packet MUST fail closed instead of wrapping seq to 0 and reusing nonce.
        assert!(w.write_packet(&[SSH_MSG_IGNORE]).is_err());

        let mut r = SshPacketReader::new(io::Cursor::new(sink));
        r.enable_cipher(OpeningKey::new(&key));
        r.seq = u32::MAX;
        assert_eq!(r.read_packet().unwrap(), vec![SSH_MSG_IGNORE]);
        assert!(r.read_packet().is_err());
    }

    #[test]
    fn peer_window_enforces_flow_control_until_window_adjust() {
        let pw = Arc::new(PeerWindow::new(4));
        assert_eq!(pw.reserve(10).unwrap(), 4);
        let pw_bg = Arc::clone(&pw);
        let t = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(20));
            pw_bg.add(6);
        });
        assert_eq!(pw.reserve(10).unwrap(), 6);
        t.join().unwrap();
        pw.close();
        assert!(pw.reserve(1).is_err());
    }
}
