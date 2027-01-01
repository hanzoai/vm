//! Local persistent OCI image store backing ZAP CRI `ImageService` operations.
//!
//! Pulls real OCI Distribution v2 images via [`crate::cri::oci::pull_oci_image`],
//! unpacks layers into `<images_dir>/<short_hex>/rootfs`, persists parsed
//! [`OciImageConfig`] in `config.json`, and supports an explicit `oci-local://`
//! offline scheme for deterministic local/air-gapped tests.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};

use crate::cri::oci::{
    oci_pull_progress_timeout, oci_pull_timeout, parse_image_ref, pull_oci_image_with_control,
    OciImageConfig, OciImageRef, PullControl,
};
use crate::cri::registry::{cloud, load_registries_yaml_auth};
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

#[derive(Default)]
struct FsScan {
    generation: u64,
    // None while a single scanner is running. Keep its result for all waiters.
    sample: Mutex<Option<(Instant, Result<CriImageFsInfoResult, String>)>>,
    done: Condvar,
}

type InflightKey = (String, String); // (normalized_ref, auth_fingerprint)
type DirUsageCache = Mutex<HashMap<(String, u64, u64), (u64, u64)>>;

struct InflightPullState {
    waiters: usize,
    result: Option<std::result::Result<String, String>>,
}

struct InflightPull {
    cancel: Arc<AtomicBool>,
    state: Mutex<InflightPullState>,
    done: Condvar,
}

impl InflightPull {
    fn new() -> Self {
        Self {
            cancel: Arc::new(AtomicBool::new(false)),
            state: Mutex::new(InflightPullState {
                waiters: 1,
                result: None,
            }),
            done: Condvar::new(),
        }
    }

    fn finish(
        &self,
        inflight: &Mutex<BTreeMap<InflightKey, Arc<InflightPull>>>,
        key: &InflightKey,
        this: &Arc<InflightPull>,
        outcome: std::result::Result<String, String>,
    ) {
        {
            let mut map = inflight.lock().unwrap_or_else(|e| e.into_inner());
            if map.get(key).is_some_and(|cur| Arc::ptr_eq(cur, this)) {
                map.remove(key);
            }
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.result = Some(outcome);
        drop(st);
        self.done.notify_all();
    }
}

/// Thread-safe local image metadata and unpacked rootfs store for `hanzo-vm` CRI.
pub struct ImageStore {
    images_dir: PathBuf,
    // Serialize samples independently of the image index and per-pull locks.
    fs_sample: Mutex<Option<Arc<FsScan>>>,
    fs_generation: Arc<AtomicU64>,
    dir_usage_cache: Arc<DirUsageCache>,
    // Writers serialize index replacement. Readers retain the last published snapshot.
    writer: Arc<Mutex<()>>,
    images: Arc<Mutex<Arc<BTreeMap<String, CriImage>>>>,
    /// Single-flight in-flight pulls keyed by `(normalized_ref, auth_fingerprint)`.
    /// Concurrent callers share one pull (both success and failure) and can cancel
    /// independently without triggering serial retry storms.
    inflight: Arc<Mutex<BTreeMap<InflightKey, Arc<InflightPull>>>>,
}

impl ImageStore {
    pub fn open(images_dir: PathBuf) -> Self {
        let loaded = load_image_index(&images_dir.join("index.json"));
        Self {
            images_dir,
            fs_sample: Mutex::new(None),
            fs_generation: Arc::new(AtomicU64::new(0)),
            dir_usage_cache: Arc::new(Mutex::new(HashMap::new())),
            writer: Arc::new(Mutex::new(())),
            images: Arc::new(Mutex::new(Arc::new(loaded))),
            inflight: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    fn snapshot(&self) -> Arc<BTreeMap<String, CriImage>> {
        Arc::clone(&self.images.lock().unwrap())
    }

    // Hold writer from the initial snapshot through publication. Neither serialization
    // nor the atomic rename may hold the mutex used by inventory requests.
    fn publish(&self, next: BTreeMap<String, CriImage>) -> Result<()> {
        publish_index_into(&self.images_dir, &self.images, &self.fs_generation, next)
    }

    fn dir_for_id(&self, id: &str) -> Option<PathBuf> {
        let hex = id.strip_prefix("sha256:")?;
        (hex.len() >= 24).then(|| self.images_dir.join(&hex[..24]))
    }

    fn rootfs_exists(&self, id: &str) -> bool {
        self.dir_for_id(id)
            .is_some_and(|dir| dir.join("rootfs").is_dir())
    }

    /// The image id for `raw_ref` when it is indexed and its rootfs is unpacked.
    fn cached(&self, raw_ref: &str, normalized: &str) -> Option<String> {
        cached_in(&self.images_dir, &self.images, raw_ref, normalized)
    }

    fn run_singleflight_pull<F>(
        &self,
        key: InflightKey,
        timeout: Duration,
        is_cancelled: &dyn Fn() -> bool,
        spawn_leader: F,
    ) -> Result<String>
    where
        F: FnOnce(Arc<InflightPull>, InflightKey) -> Result<()>,
    {
        ensure!(!is_cancelled(), "image pull cancelled");
        let (pull, is_leader) = {
            let mut map = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = map.get(&key) {
                let mut st = existing.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.result.is_none() && !existing.cancel.load(Ordering::Acquire) {
                    st.waiters += 1;
                    (Arc::clone(existing), false)
                } else {
                    drop(st);
                    let fresh = Arc::new(InflightPull::new());
                    map.insert(key.clone(), Arc::clone(&fresh));
                    (fresh, true)
                }
            } else {
                let fresh = Arc::new(InflightPull::new());
                map.insert(key.clone(), Arc::clone(&fresh));
                (fresh, true)
            }
        };

        if is_leader {
            if let Err(err) = spawn_leader(Arc::clone(&pull), key.clone()) {
                pull.finish(&self.inflight, &key, &pull, Err(format!("{err:#}")));
                let mut st = pull.state.lock().unwrap_or_else(|e| e.into_inner());
                st.waiters = st.waiters.saturating_sub(1);
                return Err(err);
            }
        }

        let deadline = Instant::now() + timeout;
        let mut st = pull.state.lock().unwrap_or_else(|e| e.into_inner());
        let outcome = loop {
            if let Some(ref res) = st.result {
                break res.clone();
            }
            if is_cancelled() {
                break Err("image pull cancelled".to_string());
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break Err(format!(
                    "image pull timed out after {}s for '{}'",
                    timeout.as_secs(),
                    key.0
                ));
            }
            let wait_slice = rem.min(Duration::from_millis(200));
            let (guard, _) = pull.done.wait_timeout(st, wait_slice).unwrap();
            st = guard;
        };
        st.waiters = st.waiters.saturating_sub(1);
        let cancel_bg = st.waiters == 0 && st.result.is_none();
        drop(st);

        if cancel_bg {
            pull.cancel.store(true, Ordering::Release);
            let mut map = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
            if map.get(&key).is_some_and(|cur| Arc::ptr_eq(cur, &pull)) {
                map.remove(&key);
            }
        }

        outcome.map_err(|msg| anyhow::anyhow!("{msg}"))
    }

    pub fn count(&self) -> usize {
        self.images.lock().unwrap().len()
    }

    pub fn resolve_ref(&self, query: &str) -> String {
        if query.trim().is_empty() {
            return String::new();
        }
        let map = self.snapshot();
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
        let map = self.snapshot();
        let img = map.values().find(|img| image_matches(img, query))?;
        self.dir_for_id(&img.id)
    }

    pub fn list(&self, filter: Option<CriImageFilter>) -> Result<CriListImagesResult> {
        let query = filter
            .and_then(|f| f.image)
            .map(|spec| spec.image)
            .unwrap_or_default();
        let map = self.snapshot();
        let images = map
            .values()
            .filter(|img| query.is_empty() || image_matches(img, &query))
            .cloned()
            .collect();
        Ok(CriListImagesResult { images })
    }

    fn evict_stale_matching(&self, query: &str) -> Result<Option<CriImage>> {
        let _writer = self.writer.lock().unwrap();
        let snapshot = self.snapshot();
        let stale_ids: Vec<String> = snapshot
            .values()
            .filter(|img| image_matches(img, query) && !self.rootfs_exists(&img.id))
            .map(|img| img.id.clone())
            .collect();
        let live = snapshot
            .values()
            .find(|img| image_matches(img, query) && self.rootfs_exists(&img.id))
            .cloned();
        if !stale_ids.is_empty() {
            let mut next = (*snapshot).clone();
            for id in &stale_ids {
                next.remove(id);
            }
            self.publish(next)?;
        }
        Ok(live)
    }

    pub fn status(&self, image: CriImageSpec, verbose: bool) -> Result<CriImageStatusResult> {
        ensure!(!image.image.is_empty(), "image reference must not be empty");
        let candidate = {
            let map = self.snapshot();
            map.values()
                .find(|img| image_matches(img, &image.image))
                .cloned()
        };
        let found = match candidate {
            Some(img) if self.rootfs_exists(&img.id) => Some(img),
            Some(_) => self.evict_stale_matching(&image.image)?,
            None => None,
        };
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
        sandbox_config: Option<CriPodSandboxConfig>,
    ) -> Result<CriPullImageResult> {
        self.pull_with_cancel(image, auth, sandbox_config, None, &|| false)
    }

    pub(crate) fn pull_with_cancel(
        &self,
        image: CriImageSpec,
        auth: Option<CriAuthConfig>,
        _sandbox_config: Option<CriPodSandboxConfig>,
        active: Option<Arc<()>>,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<CriPullImageResult> {
        let raw_ref = image.image.trim();
        ensure!(!raw_ref.is_empty(), "image reference must not be empty");
        ensure!(!is_cancelled(), "image pull cancelled");

        // Explicit offline/local fallback (`oci-local://...`) for deterministic air-gapped tests.
        if let Some(local_name) = raw_ref.strip_prefix(OCI_LOCAL_SCHEME) {
            ensure!(
                !auth.as_ref().is_some_and(cloud::marked),
                "Cloud IAM requires the pinned registry"
            );
            return self.pull_local_offline(local_name, image.annotations);
        }

        let parsed_ref = parse_image_ref(raw_ref)?;
        let cloud_token = cloud::credential(&parsed_ref, auth.as_ref())?;
        let normalized = parsed_ref.display_normalized();

        // A warm rootfs does not prove access. Recheck the grant on every explicit Cloud pull.
        if let Some(image_ref) = self.cached(raw_ref, &normalized) {
            if let Some(token) = cloud_token {
                cloud::cached(token, &parsed_ref)?;
            }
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

        let key = (normalized.clone(), auth_fingerprint(effective_auth.as_ref()));
        let pull_timeout = oci_pull_timeout();
        let progress_timeout = oci_pull_progress_timeout();
        let raw_ref_owned = raw_ref.to_string();
        let annotations = image.annotations;

        let image_ref = self.run_singleflight_pull(
            key,
            pull_timeout,
            is_cancelled,
            |pull, key| {
                let images_dir = self.images_dir.clone();
                let writer = Arc::clone(&self.writer);
                let images = Arc::clone(&self.images);
                let fs_generation = Arc::clone(&self.fs_generation);
                let inflight = Arc::clone(&self.inflight);
                let parsed_for_bg = parsed_ref.clone();
                let normalized_for_bg = normalized.clone();
                std::thread::Builder::new()
                    .name("cri-image-pull".into())
                    .spawn(move || {
                        let _active = active;
                        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            execute_oci_pull_and_commit(
                                &images_dir,
                                &writer,
                                &images,
                                &fs_generation,
                                &raw_ref_owned,
                                &normalized_for_bg,
                                &parsed_for_bg,
                                effective_auth.as_ref(),
                                annotations,
                                &PullControl::new(
                                    Arc::clone(&pull.cancel),
                                    pull_timeout,
                                    progress_timeout,
                                ),
                            )
                        }))
                        .map_err(|_| "OCI image pull panicked".to_string())
                        .and_then(|res| res.map_err(|e| format!("{e:#}")));
                        pull.finish(&inflight, &key, &pull, outcome);
                    })
                    .context("spawning OCI image pull worker")?;
                Ok(())
            },
        )?;

        Ok(CriPullImageResult { image_ref })
    }

    fn pull_local_offline(
        &self,
        local_name: &str,
        annotations: BTreeMap<String, String>,
    ) -> Result<CriPullImageResult> {
        let trimmed = local_name.trim();
        ensure!(!trimmed.is_empty(), "oci-local:// image name must not be empty");
        let normalized = normalize_image_ref(trimmed);
        let _writer = self.writer.lock().unwrap();

        {
            let map = self.snapshot();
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
        let mut map = (*self.snapshot()).clone();
        map.entry(image_id.clone()).or_insert(record);
        self.publish(map)?;

        Ok(CriPullImageResult {
            image_ref: image_id,
        })
    }

    pub fn remove(&self, image: CriImageSpec) -> Result<()> {
        ensure!(!image.image.is_empty(), "image reference must not be empty");
        let staged = {
            let _writer = self.writer.lock().unwrap();
            let snapshot = self.snapshot();
            let Some(target) = snapshot
                .values()
                .find(|img| image_matches(img, &image.image))
            else {
                return Ok(());
            };
            let hex = target.id.strip_prefix("sha256:").unwrap_or_default();
            ensure!(
                hex.len() == 64 && hex.bytes().all(|c| c.is_ascii_hexdigit()),
                "invalid image digest"
            );
            let mut map = (*snapshot).clone();
            map.remove(&target.id);
            let src = self.images_dir.join(&hex[..24]);
            static RM_SEQ: AtomicU64 = AtomicU64::new(0);
            let seq = RM_SEQ.fetch_add(1, Ordering::Relaxed);
            let staged =
                self.images_dir
                    .join(format!(".rm-{}-{}-{seq}", &hex[..24], std::process::id()));
            // An index write may block or fail. Keep the published rootfs usable
            // until readers can observe the successful removal.
            self.publish(map)?;
            match std::fs::rename(&src, &staged) {
                Ok(()) => Some(staged),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                Err(err) => return Err(err.into()),
            }
        };
        // Never fall back to removing the live path. A fresh pull may own it.
        if let Some(dir) = staged {
            std::fs::remove_dir_all(dir)?;
            self.fs_generation.fetch_add(1, Ordering::Release);
        }
        Ok(())
    }

    pub fn fs_info(&self) -> Result<CriImageFsInfoResult> {
        let cache = Arc::clone(&self.dir_usage_cache);
        self.fs_info_with(Duration::from_secs(2), move |path| {
            Self::measure_fs_cached(path, &cache)
        })
    }

    // A recursive walk on virtiofs can take longer than the entire kubelet
    // summary deadline. Bound each wait without cancelling or duplicating a
    // slow walk. A later poll can use its original measured sample.
    fn fs_info_with(
        &self,
        budget: Duration,
        measure: impl FnOnce(&Path) -> Result<CriImageFsInfoResult> + Send + 'static,
    ) -> Result<CriImageFsInfoResult> {
        const MAX_AGE: Duration = Duration::from_secs(60);
        let mut cache = self.fs_sample.lock().unwrap();
        let generation = self.fs_generation.load(Ordering::Acquire);
        let reusable = cache.as_ref().filter(|scan| {
            let sample = scan.sample.lock().unwrap();
            sample.as_ref().is_none_or(|(at, result)| {
                scan.generation == generation && at.elapsed() < MAX_AGE && result.is_ok()
            })
        });
        let scan = if let Some(scan) = reusable {
            Arc::clone(scan)
        } else {
            let scan = Arc::new(FsScan {
                generation,
                ..Default::default()
            });
            let worker = Arc::clone(&scan);
            let path = self.images_dir.clone();
            std::thread::Builder::new()
                .name("cri-image-fs".into())
                .spawn(move || {
                    let result =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| measure(&path)))
                            .map_err(|_| "image filesystem measurement panicked".to_owned())
                            .and_then(|r| r.map_err(|e| e.to_string()));
                    *worker.sample.lock().unwrap() = Some((Instant::now(), result));
                    worker.done.notify_all();
                })?;
            *cache = Some(Arc::clone(&scan));
            scan
        };
        drop(cache);
        let (sample, _) = scan
            .done
            .wait_timeout_while(scan.sample.lock().unwrap(), budget, |v| v.is_none())
            .unwrap();
        ensure!(
            scan.generation == self.fs_generation.load(Ordering::Acquire),
            "image store changed during filesystem measurement"
        );
        match sample.as_ref() {
            Some((_, Ok(result))) => Ok(result.clone()),
            Some((_, Err(err))) => anyhow::bail!("{err}"),
            None => anyhow::bail!("image filesystem measurement still in progress"),
        }
    }

    fn measure_fs_cached(path: &Path, cache: &DirUsageCache) -> Result<CriImageFsInfoResult> {
        std::fs::create_dir_all(path)?;
        crate::cri::layers::set_dir_0755(path);
        let (used_bytes, inodes_used) = dir_usage_cached(path, cache)?;
        Ok(Self::build_fs_info(path, used_bytes, inodes_used))
    }

    #[cfg(test)]
    fn measure_fs(path: &Path) -> Result<CriImageFsInfoResult> {
        std::fs::create_dir_all(path)?;
        crate::cri::layers::set_dir_0755(path);
        let (used_bytes, inodes_used) = dir_usage(path)?;
        Ok(Self::build_fs_info(path, used_bytes, inodes_used))
    }

    fn build_fs_info(path: &Path, used_bytes: u64, inodes_used: u64) -> CriImageFsInfoResult {
        let usage = CriFilesystemUsage {
            timestamp: now_unix_ns(),
            fs_id: CriFilesystemIdentifier {
                mountpoint: cadvisor_mountpoint(path),
            },
            used_bytes,
            inodes_used,
        };
        CriImageFsInfoResult {
            image_filesystems: vec![usage],
            container_filesystems: Vec::new(),
        }
    }
}

fn publish_index_into(
    images_dir: &Path,
    images: &Mutex<Arc<BTreeMap<String, CriImage>>>,
    fs_generation: &AtomicU64,
    next: BTreeMap<String, CriImage>,
) -> Result<()> {
    save_image_index(&images_dir.join("index.json"), &next)?;
    *images.lock().unwrap() = Arc::new(next);
    fs_generation.fetch_add(1, Ordering::Release);
    Ok(())
}

fn cached_in(
    images_dir: &Path,
    images: &Mutex<Arc<BTreeMap<String, CriImage>>>,
    raw_ref: &str,
    normalized: &str,
) -> Option<String> {
    let candidate = {
        let map = Arc::clone(&images.lock().unwrap());
        let existing = map
            .values()
            .find(|img| image_matches(img, raw_ref) || image_matches(img, normalized))?;
        let hex = existing.id.strip_prefix("sha256:")?;
        if hex.len() < 24 {
            return None;
        }
        (
            existing.id.clone(),
            images_dir.join(&hex[..24]).join("rootfs"),
        )
    };
    candidate.1.is_dir().then_some(candidate.0)
}

fn auth_fingerprint(auth: Option<&CriAuthConfig>) -> String {
    let Some(a) = auth else {
        return String::new();
    };
    let mut h = Sha256::new();
    for part in [
        a.username.as_str(),
        a.password.as_str(),
        a.auth.as_str(),
        a.server_address.as_str(),
        a.identity_token.as_str(),
        a.registry_token.as_str(),
    ] {
        h.update((part.len() as u64).to_le_bytes());
        h.update(part.as_bytes());
    }
    format!("{:x}", h.finalize())
}

#[allow(clippy::too_many_arguments)]
fn execute_oci_pull_and_commit(
    images_dir: &Path,
    writer: &Mutex<()>,
    images: &Mutex<Arc<BTreeMap<String, CriImage>>>,
    fs_generation: &AtomicU64,
    raw_ref: &str,
    normalized: &str,
    parsed_ref: &OciImageRef,
    effective_auth: Option<&CriAuthConfig>,
    annotations: BTreeMap<String, String>,
    ctrl: &PullControl,
) -> Result<String> {
    ctrl.check()?;
    // If another pull just committed this exact reference before we started, reuse it.
    if let Some(image_ref) = effective_auth
        .is_none_or(|a| !cloud::marked(a))
        .then(|| cached_in(images_dir, images, raw_ref, normalized))
        .flatten()
    {
        return Ok(image_ref);
    }

    // Perform real OCI Distribution v2 pull outside the index lock.
    let pulled = pull_oci_image_with_control(images_dir, raw_ref, effective_auth, ctrl)?;
    ctrl.check()?;
    let repo_digest = format!("{}@{}", pulled.display_repo, pulled.manifest_digest);
    let index_repo_digest = pulled
        .index_digest
        .as_ref()
        .map(|idx_digest| format!("{}@{}", pulled.display_repo, idx_digest));
    let repo_tag = parsed_ref.display_tag();

    let _writer = writer.lock().unwrap();
    // A removal may have won between OCI publication and this index update.
    ensure!(pulled.rootfs_dir.is_dir(), "image removed during pull");
    let mut map = (**images.lock().unwrap()).clone();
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
                annotations,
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
    publish_index_into(images_dir, images, fs_generation, map)?;
    Ok(pulled.image_id)
}

#[cfg(any(target_os = "linux", test))]
pub(crate) const fn linux_dev_major(dev: u64) -> u64 {
    ((dev >> 8) & 0xfff) | ((dev >> 32) & 0xffff_f000)
}

#[cfg(any(target_os = "linux", test))]
pub(crate) const fn linux_dev_minor(dev: u64) -> u64 {
    (dev & 0xff) | ((dev >> 12) & 0xffff_ff00)
}

#[cfg(any(target_os = "linux", test))]
fn mountinfo_is_virtiofs(mountinfo: &str, major: u64, minor: u64) -> bool {
    let target_dev = format!("{major}:{minor}");
    for line in mountinfo.lines() {
        let Some((before_sep, after_sep)) = line.split_once(" - ") else {
            continue;
        };
        let Some(dev) = before_sep.split_whitespace().nth(2) else {
            continue;
        };
        if dev == target_dev && after_sep.split_whitespace().next() == Some("virtiofs") {
            return true;
        }
    }
    false
}

/// Resolve a cAdvisor-compatible mountpoint for `ImageFsInfo`.
///
/// Upstream cAdvisor (`v0.52.x`) does not index anonymous `virtiofs` superblocks
/// (`major:0, minor:N`) and fails kubelet image GC with `ImageGCFailed: failed to find
/// device for major:0, minor:N`. When `images_dir` lives on `virtiofs` inside a microVM
/// whose `/` rootfs is a real block device, report `"/"` so cAdvisor resolves disk capacity
/// cleanly while preserving the exact store path on all other filesystems (`ext4`, `xfs`,
/// `tmpfs`, `overlay`, `btrfs`, etc.).
#[cfg(target_os = "linux")]
fn cadvisor_mountpoint(images_dir: &Path) -> String {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = std::fs::metadata(images_dir) else {
        return images_dir.display().to_string();
    };
    let major = linux_dev_major(meta.dev());
    let minor = linux_dev_minor(meta.dev());
    if major != 0 {
        return images_dir.display().to_string();
    }
    let Ok(mountinfo) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return images_dir.display().to_string();
    };
    if !mountinfo_is_virtiofs(&mountinfo, major, minor) {
        return images_dir.display().to_string();
    }
    if std::fs::metadata("/")
        .ok()
        .is_some_and(|root| linux_dev_major(root.dev()) != 0)
    {
        return "/".to_string();
    }
    images_dir.display().to_string()
}

#[cfg(not(target_os = "linux"))]
fn cadvisor_mountpoint(images_dir: &Path) -> String {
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
    let result = std::fs::write(&tmp, raw).and_then(|()| {
        crate::cri::layers::set_file_0644(&tmp);
        std::fs::rename(&tmp, path)
    });
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result?;
    Ok(())
}

#[cfg(unix)]
fn is_published_image_dir(name: &str, dir: &Path) -> bool {
    name.len() == 24
        && name.bytes().all(|b| b.is_ascii_hexdigit())
        && dir.join("rootfs").is_dir()
        && dir.join("manifest.json").is_file()
}

/// Measure `images_dir` usage while caching immutable published `<24-hex>` image
/// directories by `(name, dev, ino)` so repeated `ImageFsInfo` refreshes on `:nocache`
/// virtiofs avoid re-walking unchanged image rootfs trees.
#[cfg(unix)]
fn dir_usage_cached(dir: &Path, cache: &DirUsageCache) -> std::io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let mut bytes = 0u64;
    let mut inodes = 0u64;
    let mut links = std::collections::HashSet::new();
    let mut live_keys = std::collections::HashSet::new();

    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let meta = match entry.metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            meta => meta?,
        };
        if !meta.is_dir() && meta.nlink() > 1 && !links.insert((meta.dev(), meta.ino())) {
            continue;
        }
        bytes += meta.blocks() * 512;
        inodes += 1;
        if meta.is_dir() {
            let path = entry.path();
            let published_name = entry
                .file_name()
                .to_str()
                .filter(|name| is_published_image_dir(name, &path))
                .map(str::to_owned);
            if let Some(name) = published_name {
                let key = (name, meta.dev(), meta.ino());
                let cached = cache.lock().unwrap().get(&key).copied();
                let (sub_bytes, sub_inodes) = match cached {
                    Some(pair) => pair,
                    None => match dir_usage(&path) {
                        Ok(pair) => {
                            cache.lock().unwrap().insert(key.clone(), pair);
                            pair
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(e) => return Err(e),
                    },
                };
                live_keys.insert(key);
                bytes += sub_bytes;
                inodes += sub_inodes;
                continue;
            }
            match dir_usage(&path) {
                Ok((sub_bytes, sub_inodes)) => {
                    bytes += sub_bytes;
                    inodes += sub_inodes;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            }
        }
    }
    cache.lock().unwrap().retain(|k, _| live_keys.contains(k));
    Ok((bytes, inodes))
}

#[cfg(not(unix))]
fn dir_usage_cached(dir: &Path, _cache: &DirUsageCache) -> std::io::Result<(u64, u64)> {
    dir_usage(dir)
}

fn dir_usage(dir: &Path) -> std::io::Result<(u64, u64)> {
    let mut bytes = 0u64;
    let mut inodes = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    #[cfg(unix)]
    let mut links = std::collections::HashSet::new();
    while let Some(cur) = stack.pop() {
        // An image removal can rename and unlink entries mid-scan. Propagate
        // other failures instead of reporting an unreadable store as empty.
        let entries = match std::fs::read_dir(&cur) {
            Err(e) if cur != dir && e.kind() == std::io::ErrorKind::NotFound => continue,
            entries => entries?,
        };
        for entry in entries {
            let entry = entry?;
            // DirEntry::metadata does not follow symlinks into another tree.
            let meta = match entry.metadata() {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                meta => meta?,
            };
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if !meta.is_dir() && meta.nlink() > 1 && !links.insert((meta.dev(), meta.ino())) {
                    continue;
                }
                bytes += meta.blocks() * 512;
            }
            #[cfg(not(unix))]
            if !meta.is_dir() {
                bytes += meta.len();
            }
            inodes += 1;
            if meta.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    Ok((bytes, inodes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local(name: &str) -> CriImageSpec {
        CriImageSpec {
            image: format!("oci-local://{name}:1"),
            ..Default::default()
        }
    }

    #[test]
    fn inventory_reads_the_committed_index_while_a_writer_is_paused() {
        let dir = tempfile::tempdir().unwrap();
        let store = ImageStore::open(dir.path().to_owned());
        let pulled = store.pull(local("one"), None, None).unwrap();
        let image = CriImageSpec {
            image: pulled.image_ref.clone(),
            ..Default::default()
        };
        let writer = store.writer.lock().unwrap();
        let mut pending = (*store.snapshot()).clone();
        pending.get_mut(&pulled.image_ref).unwrap().pinned = true;

        std::thread::scope(|scope| {
            let (tx, rx) = std::sync::mpsc::channel();
            let reader = &store;
            scope.spawn(move || {
                assert_eq!(reader.count(), 1);
                assert!(!reader.list(None).unwrap().images[0].pinned);
                assert!(!reader.status(image, true).unwrap().image.unwrap().pinned);
                tx.send(()).unwrap();
            });
            let result = rx.recv_timeout(Duration::from_secs(3));
            store.publish(pending).unwrap();
            drop(writer);
            result.expect("inventory waited for the writer");
        });
        assert!(store.list(None).unwrap().images[0].pinned);
        let reopened = ImageStore::open(dir.path().to_owned());
        assert_eq!(store.list(None).unwrap(), reopened.list(None).unwrap());
    }

    #[test]
    fn failed_index_replace_keeps_the_prior_image_and_no_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = ImageStore::open(dir.path().to_owned());
        let pulled = store.pull(local("one"), None, None).unwrap();
        let index = dir.path().join("index.json");
        std::fs::rename(&index, dir.path().join("old")).unwrap();
        std::fs::create_dir(&index).unwrap();
        assert!(store.pull(local("two"), None, None).is_err());
        assert_eq!(store.count(), 1);
        let spec = CriImageSpec {
            image: pulled.image_ref.clone(),
            ..Default::default()
        };
        assert!(store.remove(spec.clone()).is_err());
        assert_eq!(store.count(), 1);
        assert!(store.rootfs_dir(&pulled.image_ref).is_some());
        assert!(dir.path().read_dir().unwrap().all(|entry| {
            let name = entry.unwrap().file_name();
            let name = name.to_string_lossy();
            !name.starts_with("index.json.tmp-") && !name.starts_with(".rm-")
        }));
        std::fs::remove_dir(&index).unwrap();
        store.remove(spec).unwrap();
        assert_eq!(ImageStore::open(dir.path().to_owned()).count(), 0);
    }

    #[test]
    fn independent_pulls_keep_both_commits_after_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let store = ImageStore::open(dir.path().to_owned());
        std::thread::scope(|scope| {
            scope.spawn(|| store.pull(local("one"), None, None).unwrap());
            scope.spawn(|| store.pull(local("two"), None, None).unwrap());
        });
        let reopened = ImageStore::open(dir.path().to_owned());
        assert_eq!(reopened.count(), 2);
        assert_eq!(store.list(None).unwrap(), reopened.list(None).unwrap());
    }

    #[test]
    fn singleflight_pull_coalesces_success_failure_and_cancellation() {
        use std::sync::atomic::AtomicUsize;

        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ImageStore::open(dir.path().to_path_buf()));
        let key = ("oci.hanzo.ai/hanzoai/runner:1.0.8".to_string(), String::new());

        // 1. Concurrent callers share one failing pull (no 9x serial retry cascade).
        let launches = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = std::sync::mpsc::channel();
        let rx = Arc::new(Mutex::new(rx));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let s = Arc::clone(&store);
            let k = key.clone();
            let launches = Arc::clone(&launches);
            let rx = Arc::clone(&rx);
            handles.push(std::thread::spawn(move || {
                s.run_singleflight_pull(k, Duration::from_secs(5), &|| false, |pull, key| {
                    launches.fetch_add(1, Ordering::Relaxed);
                    let inflight = Arc::clone(&s.inflight);
                    let rx = Arc::clone(&rx);
                    std::thread::spawn(move || {
                        let _ = rx.lock().unwrap().recv_timeout(Duration::from_secs(5));
                        pull.finish(
                            &inflight,
                            &key,
                            &pull,
                            Err("registry 502 error".to_string()),
                        );
                    });
                    Ok(())
                })
            }));
        }
        std::thread::sleep(Duration::from_millis(60));
        tx.send(()).unwrap();
        for h in handles {
            let err = h.join().unwrap().unwrap_err();
            assert!(err.to_string().contains("registry 502 error"), "{err}");
        }
        assert_eq!(launches.load(Ordering::Relaxed), 1);
        assert!(store.inflight.lock().unwrap().is_empty());

        // 2. Cancelling all waiters immediately cancels the background pull and clears inflight.
        let bg_cancel_flag = Arc::new(Mutex::new(None::<Arc<AtomicBool>>));
        let caller_cancel = Arc::new(AtomicBool::new(false));
        let s = Arc::clone(&store);
        let k = key.clone();
        let flag_slot = Arc::clone(&bg_cancel_flag);
        let c_flag = Arc::clone(&caller_cancel);
        let waiter = std::thread::spawn(move || {
            s.run_singleflight_pull(
                k,
                Duration::from_secs(30),
                &|| c_flag.load(Ordering::Acquire),
                |pull, _key| {
                    *flag_slot.lock().unwrap() = Some(Arc::clone(&pull.cancel));
                    Ok(())
                },
            )
        });
        std::thread::sleep(Duration::from_millis(50));
        caller_cancel.store(true, Ordering::Release);
        let t0 = Instant::now();
        let err = waiter.join().unwrap().unwrap_err();
        assert!(err.to_string().contains("cancelled"), "{err}");
        assert!(t0.elapsed() < Duration::from_secs(2));
        let observed = bg_cancel_flag.lock().unwrap().clone().unwrap();
        assert!(observed.load(Ordering::Acquire));
        assert!(store.inflight.lock().unwrap().is_empty());
    }

    #[test]
    fn virtiofs_mountinfo_detection_and_dev_decoding() {
        assert_eq!(linux_dev_major(32), 0);
        assert_eq!(linux_dev_minor(32), 32);
        assert_eq!(linux_dev_major(0x10302), 259);
        assert_eq!(linux_dev_minor(0x10302), 2);
        assert_eq!(linux_dev_major(254 << 8), 254);
        assert_eq!(linux_dev_minor(254 << 8), 0);

        let sample = "\
29 1 254:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n\
36 29 0:32 / /var/lib/rancher/k3s/storage rw,relatime shared:8 - virtiofs storage rw\n\
40 29 0:35 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw\n";
        assert!(mountinfo_is_virtiofs(sample, 0, 32));
        assert!(!mountinfo_is_virtiofs(sample, 0, 35));
        assert!(!mountinfo_is_virtiofs(sample, 254, 1));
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
    fn fs_slow_scan_bounds_waiters_and_finishes_once() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ImageStore::open(dir.path().to_owned()));
        let (release, gate) = std::sync::mpsc::channel();
        let started = Instant::now();
        let first = store.fs_info_with(Duration::from_millis(20), move |path| {
            gate.recv_timeout(Duration::from_secs(5))?;
            ImageStore::measure_fs(path)
        });
        assert!(first.unwrap_err().to_string().contains("in progress"));
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    let err = store
                        .fs_info_with(Duration::from_millis(20), |_| {
                            anyhow::bail!("unexpected duplicate scan")
                        })
                        .unwrap_err();
                    assert!(err.to_string().contains("in progress"));
                });
            }
        });
        assert!(started.elapsed() < Duration::from_secs(2));
        std::fs::write(dir.path().join("payload"), [1; 4096]).unwrap();
        release.send(()).unwrap();
        let sample = store
            .fs_info_with(Duration::from_secs(2), |_| {
                anyhow::bail!("slow sample was discarded")
            })
            .unwrap();
        assert_eq!(sample.image_filesystems[0].inodes_used, 1);
        assert_eq!(store.fs_info().unwrap(), sample);
    }

    #[test]
    fn fs_scan_errors_and_generation_changes_are_not_samples() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ImageStore::open(dir.path().to_owned()));
        let budget = Duration::from_secs(2);
        let failed = store.fs_info_with(budget, |_| anyhow::bail!("measurement error"));
        assert_eq!(failed.unwrap_err().to_string(), "measurement error");
        let source = Arc::clone(&store);
        let invalidated = store.fs_info_with(budget, move |path| {
            let measurement = ImageStore::measure_fs(path)?;
            source.fs_generation.fetch_add(1, Ordering::Release);
            Ok(measurement)
        });
        assert!(invalidated.unwrap_err().to_string().contains("changed"));
        std::fs::write(dir.path().join("new"), [1; 4096]).unwrap();
        assert_eq!(store.fs_info().unwrap().image_filesystems[0].inodes_used, 1);
    }

    #[test]
    fn fs_sample_keeps_store_path_timestamp_and_tracks_mutations() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("images");
        let store = ImageStore::open(root.clone());
        let initial = store.fs_info().unwrap();
        assert_eq!(
            initial.image_filesystems[0].fs_id.mountpoint,
            root.display().to_string()
        );
        std::fs::write(root.join("external"), [1; 4096]).unwrap();
        assert_eq!(store.fs_info().unwrap(), initial);
        let scan = store.fs_sample.lock().unwrap().clone().unwrap();
        scan.sample.lock().unwrap().as_mut().unwrap().0 -= Duration::from_secs(61);
        let expired = store.fs_info().unwrap();
        assert_eq!(expired.image_filesystems[0].inodes_used, 1);
        let image = CriImageSpec {
            image: "oci-local://tiny:1".into(),
            ..Default::default()
        };
        let pulled = store.pull(image, None, None).unwrap();
        let full = store.fs_info().unwrap();
        assert!(full.image_filesystems[0].inodes_used > 1);
        store
            .remove(CriImageSpec {
                image: pulled.image_ref,
                ..Default::default()
            })
            .unwrap();
        let removed = store.fs_info().unwrap();
        assert!(removed.image_filesystems[0].inodes_used < full.image_filesystems[0].inodes_used);
    }

    #[cfg(unix)]
    #[test]
    fn usage_counts_allocated_blocks_and_unique_hard_links() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("sparse");
        std::fs::File::create(&file)
            .unwrap()
            .set_len(1 << 30)
            .unwrap();
        std::fs::hard_link(&file, dir.path().join("alias")).unwrap();
        let measured = std::fs::metadata(&file).unwrap().blocks() * 512;
        assert_eq!(dir_usage(dir.path()).unwrap(), (measured, 1));
        assert!(dir_usage(&file).is_err());
    }

    #[test]
    fn status_evicts_stale_entry_and_returns_none_when_rootfs_missing() {
        let dir = tempfile::tempdir().unwrap();
        let store = ImageStore::open(dir.path().to_owned());
        let pulled = store.pull(local("ghost"), None, None).unwrap();
        let spec_by_tag = CriImageSpec {
            image: "ghost:1".into(),
            ..Default::default()
        };
        let spec_by_id = CriImageSpec {
            image: pulled.image_ref.clone(),
            ..Default::default()
        };

        assert!(store.status(spec_by_tag.clone(), true).unwrap().image.is_some());

        // Simulate an externally deleted rootfs directory while index.json still lists it.
        let rootfs = store.rootfs_dir(&pulled.image_ref).unwrap();
        std::fs::remove_dir_all(&rootfs).unwrap();

        let status = store.status(spec_by_tag.clone(), true).unwrap();
        assert!(status.image.is_none());
        assert!(status.info.is_empty());
        assert_eq!(store.count(), 0);
        assert_eq!(ImageStore::open(dir.path().to_owned()).count(), 0);

        // Also verify lookup by sha256 digest when the whole image directory is missing.
        let pulled2 = store.pull(local("ghost2"), None, None).unwrap();
        let img_dir2 = store.dir_for_id(&pulled2.image_ref).unwrap();
        std::fs::remove_dir_all(&img_dir2).unwrap();
        let spec_by_id2 = CriImageSpec {
            image: pulled2.image_ref.clone(),
            ..Default::default()
        };
        assert!(store.status(spec_by_id2.clone(), false).unwrap().image.is_none());
        assert_eq!(store.count(), 0);

        // A subsequent pull heals the entry and status reports it present again.
        let repulled = store.pull(local("ghost"), None, None).unwrap();
        assert_eq!(repulled.image_ref, pulled.image_ref);
        assert_eq!(
            store.status(spec_by_id, false).unwrap().image.unwrap().id,
            pulled.image_ref
        );
    }
}
