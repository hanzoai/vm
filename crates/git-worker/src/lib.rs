//! Hardware-isolated, ephemeral, zero-idle-RAM Git pack worker and host warm-pool
//! `AF_VSOCK` dispatcher speaking 100% Pure Native Binary ZAP v2 (`0x82`/`0x83`/`0x84`).
//!
//! - [`protocol`]: Zero-copy ZAP v2 framing (`[be32 len][ZAP\0 v2]`) and exact binary
//!   `GitWorkerRequest` / `GitWorkerResponse` / `PackManifestEntry` codecs.
//! - [`vsock`]: Linux `AF_VSOCK` (default port `5252`) and Unix domain socket listeners
//!   and dialers.
//! - [`exec`]: Hardened stateless `git` execution inside a per-invocation RAII scratch
//!   directory with cleared environment, bounded 8 KiB stderr, concurrent `0x84` pack
//!   streaming, ref diffing, and SHA-256 pack/idx digests.
//! - [`client`]: Host-side ZAP v2 client and warm-pool vsock dispatcher for `hanzo-vm`
//!   and `cloud/apps/git`.

pub mod client;
pub mod exec;
pub mod protocol;
pub mod vsock;
