//! Hardware-isolated, ephemeral, zero-idle-RAM Pure-PQ Git-only SSH worker for Hanzo VM.
//!
//! Eliminates long-running HA `ds/git` pods and in-process `:2222` SSH listeners inside `cloud`:
//! - [`command`]: Strict zero-shell Git-only command parser allowing only `git-upload-pack`,
//!   `git-receive-pack`, and `git-upload-archive` on validated `<org>/<repo>` or
//!   `<org>/<project>/<repo>` paths.
//! - [`cert`]: Fail-closed Hanzo IAM SSH user certificate verification supporting Ed25519
//!   and FIPS 204 ML-DSA (44/65/87) CA keys; raw uncertified SSH keys are rejected.
//! - [`ssh`]: Minimal RFC 4253/4252/4254 Git-only SSH server transport enforcing
//!   `mlkem768x25519-sha256` KEX and `chacha20-poly1305@openssh.com`, refusing shells,
//!   PTYs, port forwarding, and agent forwarding fail-closed.
//! - [`zap`]: Pure-PQ mTLS 1.3 (`MLKEM1024` + `ML-DSA-65/87`, zero ALPN) binary ZAP v2
//!   (`0x82`/`0x83`/`0x84`) client for `cloud` `/v1/git/ssh/authorize` and ephemeral per-op
//!   `git-worker` dispatch over `vsock://`, `unix://`, or `zap+pq://`.
//! - [`server`]: Idle-timeout listener lifecycle and startup credential-environment scrubbing.

#![forbid(unsafe_code)]

pub mod cert;
pub mod command;
pub mod server;
pub mod ssh;
pub mod zap;
