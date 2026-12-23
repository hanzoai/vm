//! Local persistent OCI image store backing ZAP CRI `ImageService` operations.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{ensure, Result};
use sha2::{Digest, Sha256};

use crate::cri::types::{
    CriAuthConfig, CriFilesystemIdentifier, CriFilesystemUsage, CriImage, CriImageFilter,
    CriImageFsInfoResult, CriImageSpec, CriImageStatusResult, CriListImagesResult,
    CriPodSandboxConfig, CriPullImageResult,
};
use crate::protocol::RUNTIME_TYPE;

fn now_unix_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as i64
}

/// Thread-safe local image metadata and content store for `hanzo-vm` CRI.
pub struct ImageStore {
    images_dir: PathBuf,
    images: Mutex<BTreeMap<String, CriImage>>,
}

impl ImageStore {
    pub fn open(images_dir: PathBuf) -> Self {
        let loaded = load_image_index(&images_dir.join("index.json"));
        Self {
            images_dir,
            images: Mutex::new(loaded),
        }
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
        _auth: Option<CriAuthConfig>,
        _sandbox_config: Option<CriPodSandboxConfig>,
    ) -> Result<CriPullImageResult> {
        let raw_ref = image.image.trim();
        ensure!(!raw_ref.is_empty(), "image reference must not be empty");
        let normalized = normalize_image_ref(raw_ref);

        let mut map = self.images.lock().unwrap();
        if let Some(existing) = map
            .values()
            .find(|img| image_matches(img, raw_ref) || image_matches(img, &normalized))
        {
            return Ok(CriPullImageResult {
                image_ref: existing.id.clone(),
            });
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
        std::fs::create_dir_all(&img_dir)?;
        let manifest_bytes = serde_json::to_vec_pretty(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "id": image_id,
            "reference": normalized,
            "digest": repo_digest,
            "runtime": RUNTIME_TYPE,
        }))?;
        std::fs::write(img_dir.join("manifest.json"), &manifest_bytes)?;

        let record = CriImage {
            id: image_id.clone(),
            repo_tags: vec![normalized.clone()],
            repo_digests: vec![repo_digest],
            size: manifest_bytes.len() as u64,
            uid: None,
            username: String::new(),
            spec: Some(CriImageSpec {
                image: normalized,
                annotations: image.annotations,
            }),
            pinned: false,
        };
        map.insert(image_id.clone(), record);
        save_image_index(&self.images_dir.join("index.json"), &map)?;

        Ok(CriPullImageResult {
            image_ref: image_id,
        })
    }

    pub fn remove(&self, image: CriImageSpec) -> Result<()> {
        ensure!(!image.image.is_empty(), "image reference must not be empty");
        let mut map = self.images.lock().unwrap();
        let target_id = map
            .values()
            .find(|img| image_matches(img, &image.image))
            .map(|img| img.id.clone());
        if let Some(id) = target_id {
            map.remove(&id);
            if let Some(hex) = id.strip_prefix("sha256:") {
                if hex.len() >= 24 {
                    let _ = std::fs::remove_dir_all(self.images_dir.join(&hex[..24]));
                }
            }
            let _ = save_image_index(&self.images_dir.join("index.json"), &map);
        }
        Ok(())
    }

    pub fn fs_info(&self) -> Result<CriImageFsInfoResult> {
        std::fs::create_dir_all(&self.images_dir)?;
        let (used_bytes, inodes_used) = dir_usage(&self.images_dir);
        let usage = CriFilesystemUsage {
            timestamp: now_unix_ns(),
            fs_id: CriFilesystemIdentifier {
                mountpoint: self.images_dir.display().to_string(),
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

pub fn normalize_image_ref(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with("sha256:") {
        return trimmed.to_string();
    }
    let with_registry = if !trimmed.contains('/') {
        format!("docker.io/library/{trimmed}")
    } else {
        let first = trimmed.split('/').next().unwrap_or("");
        if first.contains('.') || first.contains(':') || first == "localhost" {
            trimmed.to_string()
        } else {
            format!("docker.io/{trimmed}")
        }
    };
    let last_segment = with_registry.rsplit('/').next().unwrap_or("");
    if last_segment.contains(':') || last_segment.contains('@') {
        with_registry
    } else {
        format!("{with_registry}:latest")
    }
}

fn image_matches(img: &CriImage, query: &str) -> bool {
    let q = query.trim();
    if q.is_empty() {
        return true;
    }
    let norm = normalize_image_ref(q);
    img.id == q
        || img.repo_tags.iter().any(|t| t == q || t == &norm)
        || img.repo_digests.iter().any(|d| d == q || d == &norm)
}

fn load_image_index(path: &Path) -> BTreeMap<String, CriImage> {
    std::fs::read(path)
        .ok()
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .unwrap_or_default()
}

fn save_image_index(path: &Path, images: &BTreeMap<String, CriImage>) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let raw = serde_json::to_vec_pretty(images)?;
    std::fs::write(path, raw)?;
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
