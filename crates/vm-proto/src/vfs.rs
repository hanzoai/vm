//! Workload-aware virtio-fs cache modes and `--share` specification parsing.

use serde::{Deserialize, Serialize};

use crate::volume;

/// Maximum virtio-fs tag length in bytes (`virtio_fs_config.tag[36]`).
pub const MAX_VIRTIO_FS_TAG_LEN: usize = 36;

/// Per-mount virtio-fs guest caching policy.
///
/// Defaults to [`VirtioFsCacheMode::Direct`] so host-shared and stateful data
/// mounts (`sql`, `kv`, `datastore`, `s3`) bypass guest double page-caching and
/// keep VM RSS lean. Build workspaces (`hanzo-ci`, `hanzo-sandboxes`) and
/// read-only shared caches opt into [`VirtioFsCacheMode::Writeback`] for fast
/// directory walks, stat storms, and buffered writes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VirtioFsCacheMode {
    /// Zero guest double page-cache: `FOPEN_DIRECT_IO` + zero entry/attr TTLs.
    #[default]
    Direct,
    /// Guest writeback page-cache: `FUSE_WRITEBACK_CACHE` + `FOPEN_KEEP_CACHE` + positive TTLs.
    Writeback,
}

impl VirtioFsCacheMode {
    /// Parse a cache mode label (`direct`, `writeback`, and legacy aliases
    /// `never`/`nocache` -> `Direct`, `always` -> `Writeback`).
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.eq_ignore_ascii_case("direct")
            || s.eq_ignore_ascii_case("never")
            || s.eq_ignore_ascii_case("nocache")
        {
            Some(Self::Direct)
        } else if s.eq_ignore_ascii_case("writeback") || s.eq_ignore_ascii_case("always") {
            Some(Self::Writeback)
        } else {
            None
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Writeback => "writeback",
        }
    }
}

/// Parsed `--share tag:host_path[:ro|:rw][:direct|:writeback]` specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtioFsShareSpec {
    pub tag: String,
    pub host_path: String,
    pub read_only: bool,
    pub cache_mode: VirtioFsCacheMode,
}

impl VirtioFsShareSpec {
    /// Parse `tag:host_path[:ro|:rw][:direct|:writeback]` (options may be
    /// separated by `:` or `,` in any order).
    ///
    /// Defaults to `read_only = true` for host directories (`false` for
    /// `vfs+unix:` volumes) and [`VirtioFsCacheMode::Direct`].
    pub fn parse(raw: &str) -> Result<Self, String> {
        let (tag, rest) = raw.split_once(':').ok_or_else(|| {
            "expected TAG:HOST_PATH[:ro|:rw][:direct|:writeback] format".to_string()
        })?;
        validate_tag(tag)?;

        let (host_path, raw_opts, default_ro) = if let Some(after_scheme) = volume::socket(rest) {
            let (sock, opts) = split_path_and_opts(after_scheme);
            if sock.is_empty() {
                return Err(format!(
                    "share '{tag}': missing socket path after '{}'",
                    volume::SCHEME
                ));
            }
            (format!("{}{}", volume::SCHEME, sock), opts, false)
        } else {
            let (path, opts) = split_path_and_opts(rest);
            if path.is_empty() {
                return Err(format!("share '{tag}': host path cannot be empty"));
            }
            (path.to_string(), opts, true)
        };

        let mut read_only: Option<bool> = None;
        let mut cache_mode: Option<VirtioFsCacheMode> = None;

        if let Some(opts) = raw_opts {
            for tok in opts.split([':', ',']) {
                match tok {
                    "ro" => {
                        if read_only == Some(false) {
                            return Err("conflicting share options: both 'ro' and 'rw' specified"
                                .to_string());
                        }
                        read_only = Some(true);
                    }
                    "rw" => {
                        if read_only == Some(true) {
                            return Err("conflicting share options: both 'ro' and 'rw' specified"
                                .to_string());
                        }
                        read_only = Some(false);
                    }
                    "direct" | "nocache" | "cache=direct" | "cache=never" => {
                        if cache_mode == Some(VirtioFsCacheMode::Writeback) {
                            return Err(
                                "conflicting share cache options: both 'direct' and 'writeback' specified"
                                    .to_string(),
                            );
                        }
                        cache_mode = Some(VirtioFsCacheMode::Direct);
                    }
                    "writeback" | "cache=writeback" | "cache=always" => {
                        if cache_mode == Some(VirtioFsCacheMode::Direct) {
                            return Err(
                                "conflicting share cache options: both 'direct' and 'writeback' specified"
                                    .to_string(),
                            );
                        }
                        cache_mode = Some(VirtioFsCacheMode::Writeback);
                    }
                    other => {
                        return Err(format!(
                            "invalid share option '{other}': expected 'ro', 'rw', 'direct', or 'writeback'"
                        ));
                    }
                }
            }
        }

        Ok(Self {
            tag: tag.to_string(),
            host_path,
            read_only: read_only.unwrap_or(default_ro),
            cache_mode: cache_mode.unwrap_or_default(),
        })
    }
}

fn validate_tag(tag: &str) -> Result<(), String> {
    if tag.is_empty() || tag.len() > MAX_VIRTIO_FS_TAG_LEN {
        return Err(format!(
            "virtio-fs share tag '{tag}' must be 1..={MAX_VIRTIO_FS_TAG_LEN} bytes"
        ));
    }
    if tag.bytes().any(|b| !b.is_ascii_graphic() || b == b'/') {
        return Err(format!("invalid characters in virtio-fs share tag '{tag}'"));
    }
    Ok(())
}

/// Split `HOST_PATH[:OPTS]` while preserving any colons in parent directory names.
fn split_path_and_opts(s: &str) -> (&str, Option<&str>) {
    let base_start = s.rfind('/').map(|i| i + 1).unwrap_or(0);
    match s[base_start..].find(':') {
        Some(rel_colon) => {
            let split_at = base_start + rel_colon;
            (&s[..split_at], Some(&s[split_at + 1..]))
        }
        None => (s, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_mode_defaults_to_direct_and_parses_aliases() {
        assert_eq!(VirtioFsCacheMode::default(), VirtioFsCacheMode::Direct);
        assert_eq!(VirtioFsCacheMode::parse("direct"), Some(VirtioFsCacheMode::Direct));
        assert_eq!(VirtioFsCacheMode::parse("DIRECT"), Some(VirtioFsCacheMode::Direct));
        assert_eq!(VirtioFsCacheMode::parse("never"), Some(VirtioFsCacheMode::Direct));
        assert_eq!(VirtioFsCacheMode::parse("nocache"), Some(VirtioFsCacheMode::Direct));
        assert_eq!(
            VirtioFsCacheMode::parse("writeback"),
            Some(VirtioFsCacheMode::Writeback)
        );
        assert_eq!(
            VirtioFsCacheMode::parse("Writeback"),
            Some(VirtioFsCacheMode::Writeback)
        );
        assert_eq!(
            VirtioFsCacheMode::parse("always"),
            Some(VirtioFsCacheMode::Writeback)
        );
        assert_eq!(VirtioFsCacheMode::parse("bogus"), None);
    }

    #[test]
    fn share_spec_parses_modes_and_rejects_invalid() {
        let s1 = VirtioFsShareSpec::parse("data:/var/lib/sql").unwrap();
        assert_eq!(s1.tag, "data");
        assert_eq!(s1.host_path, "/var/lib/sql");
        assert!(s1.read_only);
        assert_eq!(s1.cache_mode, VirtioFsCacheMode::Direct);

        let s2 = VirtioFsShareSpec::parse("ws:/work/repo:rw:writeback").unwrap();
        assert_eq!(s2.tag, "ws");
        assert_eq!(s2.host_path, "/work/repo");
        assert!(!s2.read_only);
        assert_eq!(s2.cache_mode, VirtioFsCacheMode::Writeback);

        let s3 = VirtioFsShareSpec::parse("cache:/var/cache/hanzo-vfs:ro:writeback").unwrap();
        assert!(s3.read_only);
        assert_eq!(s3.cache_mode, VirtioFsCacheMode::Writeback);

        let s4 = VirtioFsShareSpec::parse("db:/var/lib/kv:direct,rw").unwrap();
        assert!(!s4.read_only);
        assert_eq!(s4.cache_mode, VirtioFsCacheMode::Direct);

        let s5 = VirtioFsShareSpec::parse("vol:vfs+unix:/tmp/v.sock:writeback").unwrap();
        assert_eq!(s5.host_path, "vfs+unix:/tmp/v.sock");
        assert!(!s5.read_only);
        assert_eq!(s5.cache_mode, VirtioFsCacheMode::Writeback);

        assert!(VirtioFsShareSpec::parse("notag").is_err());
        assert!(VirtioFsShareSpec::parse(":/tmp/a").is_err());
        assert!(VirtioFsShareSpec::parse("a/b:/tmp/a").is_err());
        assert!(VirtioFsShareSpec::parse(&format!("{}:/tmp/a", "x".repeat(37))).is_err());
        assert!(VirtioFsShareSpec::parse("t:").is_err());
        assert!(VirtioFsShareSpec::parse("t:/tmp/a:ro:rw").is_err());
        assert!(VirtioFsShareSpec::parse("t:/tmp/a:direct:writeback").is_err());
        assert!(VirtioFsShareSpec::parse("t:/tmp/a:bogus").is_err());
        assert!(VirtioFsShareSpec::parse("t:/tmp/a:ro:").is_err());
    }
}
