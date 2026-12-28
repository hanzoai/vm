//! Local persistent OCI image store backing ZAP CRI `ImageService` operations.
//!
//! Pulls real OCI Distribution v2 images via [`crate::cri::oci::pull_oci_image`],
//! unpacks layers into `<images_dir>/<short_hex>/rootfs`, persists parsed
//! [`OciImageConfig`] in `config.json`, and supports an explicit `oci-local://`
//! offline scheme for deterministic local/air-gapped tests.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{ensure, Result};
use sha2::{Digest, Sha256};

use crate::cri::oci::{parse_image_ref, pull_oci_image, OciImageConfig};
use crate::cri::registry::load_registries_yaml_auth;
use crate::cri::types::{
    CriAuthConfig, CriFilesystemIdentifier, CriFilesystemUsage, CriImage, CriImageFilter,
    CriImageFsInfoResult, CriImageSpec, CriImageStatusResult, CriListImagesResult,
    CriPodSandboxConfig, CriPullImageResult,
};
use crate::protocol::RUNTIME_TYPE;

/// Explicit offline/local image scheme (`oci-local://<repo>[:<tag>]`) that skips network pull.
pub const OCI_LOCAL_SCHEME: &str = "oci-local://";

fn now_unix_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as i64
}

/// Thread-safe local image metadata and unpacked rootfs store for `hanzo-vm` CRI.
pub struct ImageStore {
    images_dir: PathBuf,
    images: Mutex<BTreeMap<String, CriImage>>,
    /// One pull per image reference: a second pull of the same image waits for
    /// the first and reuses its rootfs instead of downloading it again.
    inflight: Mutex<BTreeMap<String, Arc<Mutex<()>>>>,
}

impl ImageStore {
    pub fn open(images_dir: PathBuf) -> Self {
        let loaded = load_image_index(&images_dir.join("index.json"));
        Self {
            images_dir,
            images: Mutex::new(loaded),
            inflight: Mutex::new(BTreeMap::new()),
        }
    }

    /// The image id for `raw_ref` when it is indexed and its rootfs is unpacked.
    fn cached(&self, raw_ref: &str, normalized: &str) -> Option<String> {
        let candidate = {
            let map = self.images.lock().unwrap();
            let existing = map
                .values()
                .find(|img| image_matches(img, raw_ref) || image_matches(img, normalized))?;
            let hex = existing.id.strip_prefix("sha256:")?;
            if hex.len() < 24 {
                return None;
            }
            (existing.id.clone(), self.images_dir.join(&hex[..24]).join("rootfs"))
        };
        candidate.1.is_dir().then_some(candidate.0)
    }

    /// The gate serialising pulls of one image reference.
    fn gate(&self, normalized: &str) -> Arc<Mutex<()>> {
        self.inflight
            .lock()
            .unwrap()
            .entry(normalized.to_string())
            .or_default()
            .clone()
    }

    pub fn count(&self) -> usize {
        self.images.lock().unwrap().len()
    }

    pub fn resolve_ref(&self, query: &str) -> String {
        if query.trim().is_empty() {
            return String::new();
        }
        let map = self.images.lock().unwrap();
        map.values()
            .find(|img| image_matches(img, query))
            .map(|img| img.id.clone())
            .unwrap_or_else(|| normalize_image_ref(query))
    }

    /// Return the unpacked rootfs directory (`<images_dir>/<short_hex>/rootfs`) for a pulled image.
    pub fn rootfs_dir(&self, query: &str) -> Option<PathBuf> {
        let dir = self.image_dir(query)?;
        let rootfs = dir.join("rootfs");
        rootfs.is_dir().then_some(rootfs)
    }

    /// Return the parsed [`OciImageConfig`] (`<images_dir>/<short_hex>/config.json`) for a pulled image.
    pub fn image_config(&self, query: &str) -> Option<OciImageConfig> {
        let dir = self.image_dir(query)?;
        let raw = std::fs::read(dir.join("config.json")).ok()?;
        serde_json::from_slice(&raw).ok()
    }

    fn image_dir(&self, query: &str) -> Option<PathBuf> {
        let map = self.images.lock().unwrap();
        let img = map.values().find(|img| image_matches(img, query))?;
        let hex = img.id.strip_prefix("sha256:")?;
        if hex.len() < 24 {
            return None;
        }
        Some(self.images_dir.join(&hex[..24]))
    }

    pub fn list(&self, filter: Option<CriImageFilter>) -> Result<CriListImagesResult> {
        let query = filter
            .and_then(|f| f.image)
            .map(|spec| spec.image)
            .unwrap_or_default();
        let map = self.images.lock().unwrap();
        let images = map
            .values()
            .filter(|img| query.is_empty() || image_matches(img, &query))
            .cloned()
            .collect();
        Ok(CriListImagesResult { images })
    }

    pub fn status(&self, image: CriImageSpec, verbose: bool) -> Result<CriImageStatusResult> {
        ensure!(!image.image.is_empty(), "image reference must not be empty");
        let map = self.images.lock().unwrap();
        let found = map
            .values()
            .find(|img| image_matches(img, &image.image))
            .cloned();
        let mut info = BTreeMap::new();
        if verbose {
            if let Some(ref img) = found {
                info.insert("id".into(), img.id.clone());
                info.insert("size".into(), img.size.to_string());
                info.insert("store".into(), self.images_dir.display().to_string());
            }
        }
        Ok(CriImageStatusResult { image: found, info })
    }

    pub fn pull(
        &self,
        image: CriImageSpec,
        auth: Option<CriAuthConfig>,
        _sandbox_config: Option<CriPodSandboxConfig>,
    ) -> Result<CriPullImageResult> {
        let raw_ref = image.image.trim();
        ensure!(!raw_ref.is_empty(), "image reference must not be empty");

        // Explicit offline/local fallback (`oci-local://...`) for deterministic air-gapped tests.
        if let Some(local_name) = raw_ref.strip_prefix(OCI_LOCAL_SCHEME) {
            return self.pull_local_offline(local_name, image.annotations);
        }

        let parsed_ref = parse_image_ref(raw_ref)?;
        let normalized = parsed_ref.display_normalized();

        // Return cached image immediately if already pulled AND unpacked on disk.
        if let Some(image_ref) = self.cached(raw_ref, &normalized) {
            return Ok(CriPullImageResult { image_ref });
        }
        let gate = self.gate(&normalized);
        let _turn = gate.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(image_ref) = self.cached(raw_ref, &normalized) {
            return Ok(CriPullImageResult { image_ref });
        }

        // Fall back to registries.yaml auth when caller supplies no credentials.
        let effective_auth = match auth {
            Some(ref a)
                if !a.username.is_empty()
                    || !a.password.is_empty()
                    || !a.auth.is_empty()
                    || !a.registry_token.is_empty()
                    || !a.identity_token.is_empty() =>
            {
                Some(a.clone())
            }
            _ => load_registries_yaml_auth(&parsed_ref.registry),
        };

        // Perform real OCI Distribution v2 pull outside the index lock.
        let pulled = pull_oci_image(&self.images_dir, raw_ref, effective_auth.as_ref())?;
        let repo_digest = format!("{}@{}", pulled.display_repo, pulled.manifest_digest);
        let index_repo_digest = pulled
            .index_digest
            .as_ref()
            .map(|idx_digest| format!("{}@{}", pulled.display_repo, idx_digest));
        let repo_tag = parsed_ref.display_tag();

        let mut map = self.images.lock().unwrap();
        if let Some(ref tag) = repo_tag {
            for (id, other) in map.iter_mut() {
                if id != &pulled.image_id {
                    other.repo_tags.retain(|t| t != tag);
                }
            }
        }
        let entry = map
            .entry(pulled.image_id.clone())
            .or_insert_with(|| CriImage {
                id: pulled.image_id.clone(),
                repo_tags: Vec::new(),
                repo_digests: Vec::new(),
                size: pulled.size_bytes,
                uid: None,
                username: String::new(),
                spec: Some(CriImageSpec {
                    image: pulled.normalized_ref.clone(),
                    annotations: image.annotations.clone(),
                }),
                pinned: false,
            });
        if let Some(tag) = repo_tag {
            if !entry.repo_tags.iter().any(|t| t == &tag) {
                entry.repo_tags.push(tag);
            }
        }
        if let Some(idx_rd) = index_repo_digest {
            if !entry.repo_digests.iter().any(|d| d == &idx_rd) {
                entry.repo_digests.push(idx_rd);
            }
        }
        if !entry.repo_digests.iter().any(|d| d == &repo_digest) {
            entry.repo_digests.push(repo_digest);
        }
        entry.size = pulled.size_bytes;
        save_image_index(&self.images_dir.join("index.json"), &map)?;

        Ok(CriPullImageResult {
            image_ref: pulled.image_id,
        })
    }

    fn pull_local_offline(
        &self,
        local_name: &str,
        annotations: BTreeMap<String, String>,
    ) -> Result<CriPullImageResult> {
        let trimmed = local_name.trim();
        ensure!(!trimmed.is_empty(), "oci-local:// image name must not be empty");
        let normalized = normalize_image_ref(trimmed);

        {
            let map = self.images.lock().unwrap();
            if let Some(existing) = map
                .values()
                .find(|img| image_matches(img, trimmed) || image_matches(img, &normalized))
            {
                return Ok(CriPullImageResult {
                    image_ref: existing.id.clone(),
                });
            }
        }

        let mut hasher = Sha256::new();
        hasher.update(normalized.as_bytes());
        let hex = format!("{:x}", hasher.finalize());
        let image_id = format!("sha256:{hex}");
        let repo = normalized
            .rsplit_once(':')
            .map(|(r, _)| r)
            .unwrap_or(&normalized);
        let repo_digest = format!("{repo}@{image_id}");

        let img_dir = self.images_dir.join(&hex[..24]);
        let rootfs = img_dir.join("rootfs");
        std::fs::create_dir_all(&rootfs)?;
        crate::cri::layers::set_dir_0755(&self.images_dir);
        crate::cri::layers::set_dir_0755(&img_dir);
        crate::cri::layers::set_dir_0755(&rootfs);
        let manifest_bytes = serde_json::to_vec_pretty(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "id": image_id,
            "reference": normalized,
            "digest": repo_digest,
            "runtime": RUNTIME_TYPE,
            "offline": true,
        }))?;
        std::fs::write(img_dir.join("manifest.json"), &manifest_bytes)?;
        crate::cri::layers::set_file_0644(&img_dir.join("manifest.json"));
        let cfg_bytes = serde_json::to_vec_pretty(&OciImageConfig::default())?;
        std::fs::write(img_dir.join("config.json"), &cfg_bytes)?;
        crate::cri::layers::set_file_0644(&img_dir.join("config.json"));

        let record = CriImage {
            id: image_id.clone(),
            repo_tags: vec![normalized.clone()],
            repo_digests: vec![repo_digest],
            size: (manifest_bytes.len() + cfg_bytes.len()) as u64,
            uid: None,
            username: String::new(),
            spec: Some(CriImageSpec {
                image: normalized,
                annotations,
            }),
            pinned: false,
        };
        let mut map = self.images.lock().unwrap();
        map.entry(image_id.clone()).or_insert(record);
        save_image_index(&self.images_dir.join("index.json"), &map)?;

        Ok(CriPullImageResult {
            image_ref: image_id,
        })
    }

    pub fn remove(&self, image: CriImageSpec) -> Result<()> {
        ensure!(!image.image.is_empty(), "image reference must not be empty");
        // Rename the image directory aside under the index lock (O(1)) so a concurrent
        // re-pull of the same digest cannot collide, then perform the recursive delete
        // completely outside the mutex to avoid stalling ImageStatus/CreateContainer.
        let dir_to_delete = {
            let mut map = self.images.lock().unwrap();
            let target_id = map
                .values()
                .find(|img| image_matches(img, &image.image))
                .map(|img| img.id.clone());
            if let Some(id) = target_id {
                map.remove(&id);
                let _ = save_image_index(&self.images_dir.join("index.json"), &map);
                id.strip_prefix("sha256:")
                    .filter(|hex| hex.len() >= 24)
                    .and_then(|hex| {
                        static RM_SEQ: AtomicU64 = AtomicU64::new(0);
                        let src = self.images_dir.join(&hex[..24]);
                        if !src.exists() {
                            return None;
                        }
                        let seq = RM_SEQ.fetch_add(1, Ordering::Relaxed);
                        let staged = self.images_dir.join(format!(
                            ".rm-{}-{}-{seq}",
                            &hex[..24],
                            std::process::id()
                        ));
                        match std::fs::rename(&src, &staged) {
                            Ok(()) => Some(staged),
                            Err(_) => Some(src),
                        }
                    })
            } else {
                None
            }
        };
        if let Some(dir) = dir_to_delete {
            let _ = std::fs::remove_dir_all(dir);
        }
        Ok(())
    }

    pub fn fs_info(&self) -> Result<CriImageFsInfoResult> {
        std::fs::create_dir_all(&self.images_dir)?;
        crate::cri::layers::set_dir_0755(&self.images_dir);
        let (used_bytes, inodes_used) = dir_usage(&self.images_dir);
        let usage = CriFilesystemUsage {
            timestamp: now_unix_ns(),
            fs_id: CriFilesystemIdentifier {
                mountpoint: cadvisor_mountpoint(&self.images_dir),
            },
            used_bytes,
            inodes_used,
        };
        Ok(CriImageFsInfoResult {
            image_filesystems: vec![usage],
            container_filesystems: Vec::new(),
        })
    }
}

pub(crate) const fn linux_dev_major(dev: u64) -> u64 {
    ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff_u64)
}

#[cfg(target_os = "linux")]
fn cadvisor_mountpoint(images_dir: &Path) -> String {
    use std::os::unix::fs::MetadataExt;
    if let Ok(meta) = std::fs::metadata(images_dir) {
        if linux_dev_major(meta.dev()) == 0 {
            if let Ok(root_meta) = std::fs::metadata("/") {
                if linux_dev_major(root_meta.dev()) != 0 {
                    return "/".to_string();
                }
            }
        }
    }
    images_dir.display().to_string()
}

#[cfg(not(target_os = "linux"))]
fn cadvisor_mountpoint(images_dir: &Path) -> String {
    let _ = linux_dev_major(0);
    images_dir.display().to_string()
}

pub fn normalize_image_ref(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .strip_prefix(OCI_LOCAL_SCHEME)
        .unwrap_or_else(|| raw.trim());
    if trimmed.is_empty() || trimmed.starts_with("sha256:") {
        return trimmed.to_string();
    }
    if let Ok(parsed) = parse_image_ref(trimmed) {
        return parsed.display_normalized();
    }
    trimmed.to_string()
}

fn image_matches(img: &CriImage, query: &str) -> bool {
    let q = query
        .trim()
        .strip_prefix(OCI_LOCAL_SCHEME)
        .unwrap_or_else(|| query.trim());
    if q.is_empty() {
        return true;
    }
    if q.starts_with("sha256:") {
        return img.id == q;
    }
    if let Ok(parsed) = parse_image_ref(q) {
        if let Some(ref d) = parsed.digest {
            let repo_digest = format!("{}@{d}", parsed.display_repo());
            return img.id == *d || img.repo_digests.iter().any(|rd| rd == &repo_digest);
        }
        let norm = parsed.display_normalized();
        return img.id == q
            || img.repo_tags.iter().any(|t| t == q || t == &norm)
            || img.repo_digests.iter().any(|d| d == q || d == &norm);
    }
    if let Some((_, d)) = q.split_once('@') {
        return img.id == d || img.repo_digests.iter().any(|rd| rd == q);
    }
    img.id == q
        || img.repo_tags.iter().any(|t| t == q)
        || img.repo_digests.iter().any(|d| d == q)
}

fn load_image_index(path: &Path) -> BTreeMap<String, CriImage> {
    std::fs::read(path)
        .ok()
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .unwrap_or_default()
}

fn save_image_index(path: &Path, images: &BTreeMap<String, CriImage>) -> Result<()> {
    static SAVE_SEQ: AtomicU64 = AtomicU64::new(0);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        crate::cri::layers::set_dir_0755(parent);
    }
    let raw = serde_json::to_vec_pretty(images)?;
    let seq = SAVE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("json.tmp-{}-{seq}", std::process::id()));
    std::fs::write(&tmp, raw)?;
    crate::cri::layers::set_file_0644(&tmp);
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn dir_usage(dir: &Path) -> (u64, u64) {
    let mut bytes = 0u64;
    let mut inodes = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        if let Ok(entries) = std::fs::read_dir(&cur) {
            for entry in entries.flatten() {
                inodes += 1;
                if let Ok(meta) = entry.metadata() {
                    if meta.is_dir() {
                        stack.push(entry.path());
                    } else {
                        bytes += meta.len();
                    }
                }
            }
        }
    }
    (bytes, inodes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_pulls_of_one_image_share_a_gate() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ImageStore::open(dir.path().to_path_buf()));
        let a = store.gate("oci.hanzo.ai/hanzoai/git-runner:9.2.2");
        let b = store.gate("oci.hanzo.ai/hanzoai/git-runner:9.2.2");
        let c = store.gate("oci.hanzo.ai/hanzoai/sandbox:1.3.17");
        assert!(Arc::ptr_eq(&a, &b));
        assert!(!Arc::ptr_eq(&a, &c));

        // The second puller blocks until the first releases its turn.
        let held = a.lock().unwrap();
        let s = Arc::clone(&store);
        let waiter = std::thread::spawn(move || {
            let g = s.gate("oci.hanzo.ai/hanzoai/git-runner:9.2.2");
            let _turn = g.lock().unwrap();
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(!waiter.is_finished());
        drop(held);
        waiter.join().unwrap();
    }

    #[test]
    fn image_matches_respects_index_and_manifest_digests_and_rejects_stale_tag() {
        let cfg_id = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
        let idx_dig = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
        let man_dig = "sha256:3333333333333333333333333333333333333333333333333333333333333333";
        let new_dig = "sha256:4444444444444444444444444444444444444444444444444444444444444444";

        let img = CriImage {
            id: cfg_id.into(),
            repo_tags: vec!["oci.hanzo.ai/hanzoai/kv:9.2.2".into()],
            repo_digests: vec![
                format!("oci.hanzo.ai/hanzoai/kv@{idx_dig}"),
                format!("oci.hanzo.ai/hanzoai/kv@{man_dig}"),
            ],
            size: 1024,
            uid: None,
            username: String::new(),
            spec: None,
            pinned: false,
        };

        assert!(image_matches(&img, "oci.hanzo.ai/hanzoai/kv:9.2.2"));
        assert!(image_matches(
            &img,
            &format!("oci.hanzo.ai/hanzoai/kv@{idx_dig}")
        ));
        assert!(image_matches(
            &img,
            &format!("oci.hanzo.ai/hanzoai/kv:9.2.2@{idx_dig}")
        ));
        assert!(image_matches(
            &img,
            &format!("oci.hanzo.ai/hanzoai/kv@{man_dig}")
        ));
        assert!(image_matches(&img, cfg_id));

        // Explicit @sha256:... MUST NOT false-match a stale :tag with a different digest!
        assert!(!image_matches(
            &img,
            &format!("oci.hanzo.ai/hanzoai/kv:9.2.2@{new_dig}")
        ));
        assert!(!image_matches(
            &img,
            &format!("oci.hanzo.ai/hanzoai/kv@{new_dig}")
        ));
        assert!(!image_matches(
            &img,
            &format!("oci.hanzo.ai/hanzoai/other@{idx_dig}")
        ));
    }

    #[test]
    fn linux_dev_major_distinguishes_virtual_from_block_superblocks() {
        assert_eq!(linux_dev_major(36), 0); // virtiofs / tmpfs anonymous superblock (major 0, minor 36)
        assert_eq!(linux_dev_major(254 << 8), 254); // virtio-blk /dev/vda
        assert_eq!(linux_dev_major((259 << 8) | 1), 259); // nvme /dev/nvme0n1p1
    }
}
