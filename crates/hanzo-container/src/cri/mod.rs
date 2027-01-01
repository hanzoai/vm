//! Native binary ZAP CRI (`RuntimeService` + `ImageService`) for `hanzo-vm`.
//!
//! Backs all 19 core Kubelet CRI operations over `ZAP1` binary frames (`zap+unix://` /
//! `zap+tcp://`) directly against [`RuntimeManager`], [`ImageStore`], and [`CniManager`],
//! with zero `ttrpc`, zero `protobuf`, and zero `containerd`.

mod bundle;
pub mod cni;
pub mod cred_provider;
pub mod images;
pub mod layers;
pub mod oci;
pub mod oci_zap;
mod registry;
pub mod types;

pub use cni::{CniAttachment, CniConfig, CniManager, ManagedNetns};
pub use cred_provider::{
    CredentialProviderAuthConfig, CredentialProviderOptions, CredentialProviderRequest,
    CredentialProviderResponse, IamToken, IamTransport, CREDENTIAL_PROVIDER_API_VERSION,
};
pub use images::{normalize_image_ref, ImageStore, OCI_LOCAL_SCHEME};
pub use layers::{
    cleanup_bundle_rootfs, copy_rootfs_dir, materialize_rootfs, sweep_bundles, unpack_oci_layer,
};
pub use oci::{
    current_oci_arch, parse_image_ref, pull_oci_image, OciImageConfig, OciImageRef, PulledOciImage,
};
pub use types::*;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::Held;
use anyhow::{bail, ensure, Context, Result};
use sha2::{Digest, Sha256};

use crate::capabilities::current_capabilities;
use crate::cri::bundle::{
    build_container_oci_spec, build_sandbox_oci_spec, is_host_network, labels_match,
    write_oci_bundle,
};
use crate::protocol::{TaskRpcResult, RUNTIME_TYPE, ZAP_UNIX_TRANSPORT, ZAP_WIRE_PROTOCOL};
use crate::runtime::{CreateParams, ExecParams, RuntimeManager, StdioSpec, TaskState, TaskStatus};

fn now_unix_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as i64
}

struct CriSandboxRecord {
    _active: Arc<()>,
    cancel: Arc<AtomicBool>,
    id: String,
    metadata: CriPodSandboxMetadata,
    state: CriPodSandboxState,
    created_at: i64,
    labels: BTreeMap<String, String>,
    annotations: BTreeMap<String, String>,
    runtime_handler: String,
    log_directory: String,
    network: CriPodSandboxNetworkStatus,
    netns_path: Option<String>,
    cni_attachment: Arc<Mutex<Option<CniAttachment>>>,
    bundle_dir: PathBuf,
    resolv_conf_path: Option<PathBuf>,
}

// A new sandbox for the same named Pod must not overlap its previous writer.
type Workload = (String, String, String); // namespace, Pod, container

struct CriContainerRecord {
    _active: Arc<()>,
    workload: Workload,
    id: String,
    pod_sandbox_id: String,
    metadata: CriContainerMetadata,
    image: CriImageSpec,
    image_ref: String,
    state: CriContainerState,
    created_at: i64,
    started_at: i64,
    finished_at: i64,
    exit_code: i32,
    reason: String,
    message: String,
    labels: BTreeMap<String, String>,
    annotations: BTreeMap<String, String>,
    mounts: Vec<CriMount>,
    log_path: String,
    bundle_dir: PathBuf,
    overlay_dir: Option<PathBuf>,
}

#[derive(Default)]
struct CriState {
    sandboxes: BTreeMap<String, CriSandboxRecord>,
    containers: BTreeMap<String, CriContainerRecord>,
    owners: BTreeMap<Workload, String>,
    /// Per-pod-UID cancellation flags flipped on `StopPodSandbox`/`RemovePodSandbox`
    /// so in-flight `PullImage` RPCs for terminating pods abort immediately.
    pod_cancels: BTreeMap<String, Arc<AtomicBool>>,
}

impl CriState {
    fn release(&mut self, key: &Workload, id: &str) {
        if self.owners.get(key).is_some_and(|owner| owner == id) {
            self.owners.remove(key);
        }
    }

    fn forget(&mut self, id: &str) {
        if let Some(c) = self.containers.remove(id) {
            self.release(&c.workload, id);
        }
    }
}

/// Thread-safe native ZAP CRI service backed by [`RuntimeManager`], [`ImageStore`], and [`CniManager`].
pub struct CriService {
    runtime: Arc<RuntimeManager>,
    cri_dir: PathBuf,
    images: ImageStore,
    cni: CniManager,
    state: Mutex<CriState>,
    seq: AtomicU64,
}

impl CriService {
    /// Create a CRI service storing synthesized OCI bundles and local images under `state_dir/cri`.
    pub fn new(runtime: Arc<RuntimeManager>, state_dir: PathBuf) -> Self {
        let cri_dir = state_dir.join("cri");
        let cni = CniManager::from_env(&cri_dir);
        Self::with_cni(runtime, state_dir, cni)
    }

    /// Create a CRI service with an explicit [`CniManager`] (useful for deterministic tests).
    pub fn with_cni(runtime: Arc<RuntimeManager>, state_dir: PathBuf, cni: CniManager) -> Self {
        let cri_dir = state_dir.join("cri");
        let images = ImageStore::open(cri_dir.join("images"));
        Self {
            runtime,
            cri_dir,
            images,
            cni,
            state: Mutex::new(CriState::default()),
            seq: AtomicU64::new(1),
        }
    }

    /// Release what gone processes left attached, on a thread of its own so no
    /// plugin holds up the caller. Safe beside new sandboxes: an address stays
    /// leased until its `DEL`, and a live sandbox's record is locked.
    pub fn reclaim(&self) -> std::thread::JoinHandle<()> {
        let cni = self.cni.clone();
        let admission = self.runtime.admit();
        std::thread::spawn(move || {
            if let Ok(_active) = admission {
                cni.reclaim();
            }
        })
    }

    /// Borrow the underlying persistent OCI [`ImageStore`].
    pub fn images(&self) -> &ImageStore {
        &self.images
    }

    /// Return the synthesized OCI bundle directory for a tracked container, if present.
    pub fn container_bundle_dir(&self, container_id: &str) -> Option<PathBuf> {
        self.state
            .held()
            .containers
            .get(container_id)
            .map(|c| c.bundle_dir.clone())
    }

    fn next_id(&self, prefix: &str, seed: &str) -> String {
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        let mut h = Sha256::new();
        h.update(prefix.as_bytes());
        h.update(b":");
        h.update(seed.as_bytes());
        h.update(b":");
        h.update(n.to_be_bytes());
        h.update(now_unix_ns().to_be_bytes());
        let hex = format!("{:x}", h.finalize());
        format!("{prefix}-{}", &hex[..24])
    }

    pub fn version(&self, _api_version: &str) -> Result<TaskRpcResult> {
        Ok(TaskRpcResult::CriVersion(CriVersionResult {
            version: CRI_API_VERSION.into(),
            runtime_name: RUNTIME_TYPE.into(),
            runtime_version: env!("CARGO_PKG_VERSION").into(),
            runtime_api_version: CRI_RUNTIME_API_VERSION.into(),
        }))
    }

    pub fn status(&self, verbose: bool) -> Result<TaskRpcResult> {
        let ready = !self.runtime.is_shutdown();
        let conditions = vec![
            CriRuntimeCondition {
                condition_type: "RuntimeReady".into(),
                status: ready,
                reason: if ready {
                    String::new()
                } else {
                    "Shutdown".into()
                },
                message: String::new(),
            },
            CriRuntimeCondition {
                condition_type: "NetworkReady".into(),
                status: ready,
                reason: String::new(),
                message: String::new(),
            },
        ];
        let mut info = BTreeMap::new();
        if verbose {
            let caps = current_capabilities();
            let (sandboxes, containers) = {
                let st = self.state.held();
                (st.sandboxes.len(), st.containers.len())
            };
            info.insert("runtime".into(), RUNTIME_TYPE.into());
            info.insert("protocol".into(), ZAP_WIRE_PROTOCOL.into());
            info.insert("reopen_container_log".into(), "v1".into());
            info.insert("transport".into(), ZAP_UNIX_TRANSPORT.into());
            info.insert("vmm_backend".into(), caps.vmm_backend.to_string());
            info.insert("arch".into(), caps.arch);
            info.insert("version".into(), env!("CARGO_PKG_VERSION").into());
            info.insert("sandboxes".into(), sandboxes.to_string());
            info.insert("containers".into(), containers.to_string());
            info.insert("images".into(), self.images.count().to_string());
        }
        Ok(TaskRpcResult::CriStatus(CriStatusResult {
            conditions,
            info,
        }))
    }

    pub fn run_pod_sandbox(
        &self,
        config: CriPodSandboxConfig,
        runtime_handler: String,
    ) -> Result<TaskRpcResult> {
        let name = if config.metadata.name.is_empty() {
            "pod".to_string()
        } else {
            config.metadata.name.clone()
        };
        let ns = if config.metadata.namespace.is_empty() {
            "default".to_string()
        } else {
            config.metadata.namespace.clone()
        };
        let sandbox_id = self.next_id("sb", &format!("{ns}/{name}/{}", config.metadata.uid));
        let bundle_dir = self.cri_dir.join("bundles").join(&sandbox_id);

        // Acquire before ADD, keep until Remove has released the namespace,
        // including the window after the last task has left RuntimeManager.
        let active = self.runtime.admit()?;
        let host_network = is_host_network(&config);
        let cni_attachment = self
            .cni
            .setup_sandbox(&sandbox_id, &name, &ns, host_network)
            .inspect_err(|_| {
                if self.cni.pending(&sandbox_id) {
                    self.runtime.cleanup_failed();
                }
            })?;
        let rollback = || -> Result<()> {
            if let Some(ref att) = cni_attachment {
                self.cni
                    .teardown_sandbox(att)
                    .inspect_err(|_| self.runtime.cleanup_failed())?;
            }
            Ok(())
        };
        let network = cni_attachment
            .as_ref()
            .map(|a| a.network.clone())
            .unwrap_or_default();
        let netns_override = cni_attachment
            .as_ref()
            .filter(|a| a.netns.is_approved_host_netns())
            .map(|a| a.netns.path.display().to_string());

        let spec = build_sandbox_oci_spec(&name, &ns, &config, netns_override.clone());
        if let Err(err) = write_oci_bundle(&bundle_dir, &spec) {
            rollback()?;
            return Err(err);
        }

        let resolv_conf_path = if let Some(dns) = config.dns_config.as_ref() {
            if let Some(content) = format_resolv_conf(dns) {
                let p = bundle_dir.join("resolv.conf");
                if let Err(err) = std::fs::write(&p, content) {
                    let _ = std::fs::remove_dir_all(&bundle_dir);
                    rollback()?;
                    return Err(err.into());
                }
                crate::cri::layers::set_file_0644(&p);
                Some(p)
            } else {
                None
            }
        } else {
            None
        };

        if let Err(err) = self
            .runtime
            .create_for_pod(
                CreateParams {
                    id: sandbox_id.clone(),
                    bundle: bundle_dir.clone(),
                    stdio: StdioSpec::default(),
                    restore_snapshot_dir: None,
                    restore_checkpoint_path: None,
                    sealing_key: None,
                },
                config.linux.as_ref().map(|linux| {
                    (config.metadata.uid.as_str(), linux.cgroup_parent.as_str())
                }),
            )
            .and_then(|_| self.runtime.start(&sandbox_id, ""))
        {
            self.runtime
                .stop_cri(&sandbox_id, true)
                .inspect_err(|_| self.runtime.cleanup_failed())?;
            let _ = std::fs::remove_dir_all(&bundle_dir);
            rollback()?;
            return Err(err);
        }

        let handler = if runtime_handler.is_empty() {
            RUNTIME_TYPE.to_string()
        } else {
            runtime_handler
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let pod_uid = config.metadata.uid.clone();
        let record = CriSandboxRecord {
            _active: active,
            cancel: Arc::clone(&cancel),
            id: sandbox_id.clone(),
            metadata: config.metadata,
            state: CriPodSandboxState::SandboxReady,
            created_at: now_unix_ns(),
            labels: config.labels,
            annotations: config.annotations,
            runtime_handler: handler,
            log_directory: config.log_directory,
            network,
            netns_path: netns_override,
            cni_attachment: Arc::new(Mutex::new(cni_attachment)),
            bundle_dir,
            resolv_conf_path,
        };
        let mut st = self.state.held();
        st.sandboxes.insert(sandbox_id.clone(), record);
        if !pod_uid.is_empty() {
            st.pod_cancels.insert(pod_uid, cancel);
        }

        Ok(TaskRpcResult::CriRunPodSandbox(CriRunPodSandboxResult {
            pod_sandbox_id: sandbox_id,
        }))
    }

    // Kubelet can issue Stop and Remove concurrently. Serialize DEL only for
    // this sandbox, keeping the attachment for the next request on failure.
    fn release_network(&self, slot: &Mutex<Option<CniAttachment>>) -> Result<()> {
        let mut slot = slot.held();
        if let Some(att) = slot.as_ref() {
            self.cni.teardown_sandbox(att)?;
            *slot = None;
        }
        Ok(())
    }

    pub fn stop_pod_sandbox(&self, pod_sandbox_id: &str) -> Result<TaskRpcResult> {
        ensure!(
            !pod_sandbox_id.is_empty(),
            "pod_sandbox_id must not be empty"
        );
        let _stopping = self.runtime.admit()?;
        let child_ids: Vec<String> = {
            let mut st = self.state.held();
            let Some(sb) = st.sandboxes.get_mut(pod_sandbox_id) else {
                bail!("sandbox '{pod_sandbox_id}' not found");
            };
            sb.state = CriPodSandboxState::SandboxNotready;
            sb.cancel.store(true, Ordering::Release);
            st.containers
                .values()
                .filter(|c| c.pod_sandbox_id == pod_sandbox_id)
                .map(|c| c.id.clone())
                .collect()
        };

        for cid in &child_ids {
            self.runtime.stop_cri(cid, false)?;
        }
        self.runtime.stop_cri(pod_sandbox_id, false)?;

        let now = now_unix_ns();
        let cni_to_teardown = {
            let mut st = self.state.held();
            for cid in &child_ids {
                if let Some(c) = st.containers.get_mut(cid) {
                    if c.state != CriContainerState::ContainerExited {
                        c.state = CriContainerState::ContainerExited;
                        c.finished_at = now;
                        c.reason = "SandboxStopped".into();
                    }
                }
            }
            st.sandboxes
                .get(pod_sandbox_id)
                .map(|sb| Arc::clone(&sb.cni_attachment))
        };

        if let Some(slot) = cni_to_teardown {
            self.release_network(&slot)?;
        }
        Ok(TaskRpcResult::Empty)
    }

    pub fn remove_pod_sandbox(&self, pod_sandbox_id: &str) -> Result<TaskRpcResult> {
        ensure!(
            !pod_sandbox_id.is_empty(),
            "pod_sandbox_id must not be empty"
        );
        let _removing = self.runtime.admit()?;
        let (child_ids, sb_bundle, cni_to_teardown) = {
            let mut st = self.state.held();
            let Some(sb) = st.sandboxes.get_mut(pod_sandbox_id) else {
                return Ok(TaskRpcResult::Empty);
            };
            sb.state = CriPodSandboxState::SandboxNotready;
            sb.cancel.store(true, Ordering::Release);
            let att = Arc::clone(&sb.cni_attachment);
            let bundle = sb.bundle_dir.clone();
            let children: Vec<(String, PathBuf, Option<PathBuf>)> = st
                .containers
                .values()
                .filter(|c| c.pod_sandbox_id == pod_sandbox_id)
                .map(|c| (c.id.clone(), c.bundle_dir.clone(), c.overlay_dir.clone()))
                .collect();
            (children, bundle, att)
        };

        for (cid, bundle, overlay_dir) in &child_ids {
            self.runtime.stop_cri(cid, true)?;
            cleanup_bundle_rootfs(bundle, overlay_dir.as_deref())?;
        }
        self.runtime.stop_cri(pod_sandbox_id, true)?;
        cleanup_bundle_rootfs(&sb_bundle, None)?;

        self.release_network(&cni_to_teardown)?;

        let mut st = self.state.held();
        for (cid, _, _) in &child_ids {
            st.forget(cid);
        }
        let removed_uid = st.sandboxes.remove(pod_sandbox_id).and_then(|sb| {
            st.pod_cancels
                .get(&sb.metadata.uid)
                .is_some_and(|c| Arc::ptr_eq(c, &sb.cancel))
                .then_some(sb.metadata.uid)
        });
        if let Some(uid) = removed_uid {
            st.pod_cancels.remove(&uid);
        }
        Ok(TaskRpcResult::Empty)
    }

    pub fn pod_sandbox_status(&self, pod_sandbox_id: &str, verbose: bool) -> Result<TaskRpcResult> {
        ensure!(
            !pod_sandbox_id.is_empty(),
            "pod_sandbox_id must not be empty"
        );
        let live_state = self.runtime.state(pod_sandbox_id, "").ok();
        let mut st = self.state.held();
        let sb = st
            .sandboxes
            .get_mut(pod_sandbox_id)
            .ok_or_else(|| anyhow::anyhow!("sandbox '{pod_sandbox_id}' not found"))?;
        if let Some(ref ts) = live_state {
            // Once a sandbox transitions to SandboxNotready (e.g. StopPodSandbox),
            // never resurrect it to SandboxReady on a concurrent stale runtime poll.
            if ts.status != TaskStatus::Running {
                sb.state = CriPodSandboxState::SandboxNotready;
            }
        }
        let status = CriPodSandboxStatus {
            id: sb.id.clone(),
            metadata: sb.metadata.clone(),
            state: sb.state,
            created_at: sb.created_at,
            network: sb.network.clone(),
            labels: sb.labels.clone(),
            annotations: sb.annotations.clone(),
            runtime_handler: sb.runtime_handler.clone(),
        };
        let mut info = BTreeMap::new();
        if verbose {
            info.insert("runtime".into(), RUNTIME_TYPE.into());
            info.insert("protocol".into(), ZAP_WIRE_PROTOCOL.into());
            if let Some(ts) = live_state {
                info.insert("pid".into(), ts.pid.to_string());
            }
        }
        Ok(TaskRpcResult::CriPodSandboxStatus(
            CriPodSandboxStatusResult { status, info },
        ))
    }

    pub fn list_pod_sandbox(&self, filter: Option<CriPodSandboxFilter>) -> Result<TaskRpcResult> {
        let st = self.state.held();
        let items = st
            .sandboxes
            .values()
            .filter(|sb| match &filter {
                None => true,
                Some(f) => {
                    if !f.id.is_empty() && sb.id != f.id {
                        return false;
                    }
                    if let Some(state) = f.state {
                        if sb.state != state {
                            return false;
                        }
                    }
                    labels_match(&sb.labels, &f.label_selector)
                }
            })
            .map(|sb| CriPodSandbox {
                id: sb.id.clone(),
                metadata: sb.metadata.clone(),
                state: sb.state,
                created_at: sb.created_at,
                labels: sb.labels.clone(),
                annotations: sb.annotations.clone(),
                runtime_handler: sb.runtime_handler.clone(),
            })
            .collect();
        Ok(TaskRpcResult::CriListPodSandbox(CriListPodSandboxResult {
            items,
        }))
    }

    pub fn create_container(
        &self,
        pod_sandbox_id: String,
        mut config: CriContainerConfig,
        sandbox_config: Option<CriPodSandboxConfig>,
    ) -> Result<TaskRpcResult> {
        ensure!(
            !pod_sandbox_id.is_empty(),
            "pod_sandbox_id must not be empty"
        );
        let active = self.runtime.admit()?;
        let (
            sb_uid,
            sb_namespace,
            sb_annotations,
            sb_log_dir,
            sb_resolv_conf,
            sb_netns_path,
            workload,
        ) = {
            let st = self.state.held();
            let sb = st
                .sandboxes
                .get(&pod_sandbox_id)
                .ok_or_else(|| anyhow::anyhow!("parent sandbox '{pod_sandbox_id}' not found"))?;
            ensure!(
                sb.state == CriPodSandboxState::SandboxReady,
                "parent sandbox '{pod_sandbox_id}' is not ready"
            );
            (
                sb.metadata.uid.clone(),
                sb.metadata.namespace.clone(),
                sb.annotations.clone(),
                sb.log_directory.clone(),
                sb.resolv_conf_path.clone(),
                sb.netns_path.clone(),
                (
                    sb.metadata.namespace.clone(),
                    sb.metadata.name.clone(),
                    config.metadata.name.clone(),
                ),
            )
        };
        if let Some(resolv_path) = sb_resolv_conf {
            if !config
                .mounts
                .iter()
                .any(|m| m.container_path == "/etc/resolv.conf")
            {
                config.mounts.push(CriMount {
                    container_path: "/etc/resolv.conf".into(),
                    host_path: resolv_path.display().to_string(),
                    readonly: true,
                });
            }
        }
        let effective_uid = sandbox_config
            .as_ref()
            .map(|sc| sc.metadata.uid.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(sb_uid.as_str());
        let effective_log_dir = sandbox_config
            .as_ref()
            .map(|sc| sc.log_directory.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(sb_log_dir.as_str());

        let full_log_path = if config.log_path.is_empty() {
            String::new()
        } else {
            let root = std::path::Path::new(&sb_log_dir);
            let log = std::path::Path::new(&config.log_path);
            ensure!(
                root.is_absolute()
                    && root == std::path::Path::new(effective_log_dir)
                    && log
                        .components()
                        .all(|p| matches!(p, std::path::Component::Normal(_))),
                "CRI log must be relative to the owning sandbox log directory"
            );
            root.join(log).display().to_string()
        };

        let image_ref = self.images.resolve_ref(&config.image.image);
        let image_cfg = self
            .images
            .image_config(&config.image.image)
            .or_else(|| self.images.image_config(&image_ref));
        let image_rootfs = self
            .images
            .rootfs_dir(&config.image.image)
            .or_else(|| self.images.rootfs_dir(&image_ref));
        let display_ref = {
            let trimmed = config.image.image.trim();
            if trimmed.is_empty() {
                "<empty>"
            } else {
                trimmed
            }
        };
        let Some(src_rootfs) = image_rootfs else {
            bail!("image rootfs missing on disk for {display_ref}; re-pull required");
        };

        let cname = if config.metadata.name.is_empty() {
            "container".to_string()
        } else {
            config.metadata.name.clone()
        };
        let container_id = self.next_id("ctr", &format!("{pod_sandbox_id}/{cname}"));
        let bundle_dir = self.cri_dir.join("bundles").join(&container_id);
        let has_cni = sb_netns_path.is_some();
        let mut spec = build_container_oci_spec(
            &pod_sandbox_id,
            (!effective_uid.is_empty()).then_some(effective_uid),
            &cname,
            &config,
            image_cfg.as_ref(),
            sb_netns_path,
        );
        let effective_namespace = sandbox_config
            .as_ref()
            .map(|sc| sc.metadata.namespace.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(sb_namespace.as_str());
        if !effective_namespace.is_empty() {
            spec.annotations
                .entry(crate::oci::CRI_SANDBOX_NAMESPACE.into())
                .or_insert_with(|| effective_namespace.to_string());
        }
        for key in [crate::oci::VFS_CACHE, crate::oci::VFS_SHARED_CACHE] {
            if !spec.annotations.contains_key(key) {
                if let Some(val) = sandbox_config
                    .as_ref()
                    .and_then(|sc| sc.annotations.get(key))
                    .or_else(|| sb_annotations.get(key))
                {
                    spec.annotations.insert(key.into(), val.clone());
                }
            }
        }
        if let Some(process) = &spec.process {
            crate::checks::check_sandbox(
                &process.args, &sb_uid, effective_uid, has_cni, &sb_log_dir, effective_log_dir, &config.log_path,
            )?;
        }
        write_oci_bundle(&bundle_dir, &spec)?;

        let overlay_dir = match materialize_rootfs(&src_rootfs, &bundle_dir.join("rootfs"), &container_id) {
            Ok(ovl) => ovl,
            Err(err) => {
                let _ = std::fs::remove_dir_all(&bundle_dir);
                return Err(err);
            }
        };

        if let Err(err) = self.runtime.create(CreateParams {
            id: container_id.clone(),
            bundle: bundle_dir.clone(),
            stdio: StdioSpec {
                stdout: full_log_path.clone(),
                stderr: full_log_path.clone(),
                stdin: String::new(),
                terminal: config.tty,
                cri_log_format: !full_log_path.is_empty(),
            },
            restore_snapshot_dir: None,
            restore_checkpoint_path: None,
            sealing_key: None,
        }) {
            cleanup_bundle_rootfs(&bundle_dir, overlay_dir.as_deref())
                .inspect_err(|_| self.runtime.cleanup_failed())?;
            return Err(err);
        }

        let record = CriContainerRecord {
            _active: active,
            workload,
            id: container_id.clone(),
            pod_sandbox_id,
            metadata: config.metadata,
            image: config.image,
            image_ref,
            state: CriContainerState::ContainerCreated,
            created_at: now_unix_ns(),
            started_at: 0,
            finished_at: 0,
            exit_code: 0,
            reason: String::new(),
            message: String::new(),
            labels: config.labels,
            annotations: config.annotations,
            mounts: config.mounts,
            log_path: full_log_path,
            bundle_dir,
            overlay_dir,
        };
        self.state
            .held()
            .containers
            .insert(container_id.clone(), record);

        Ok(TaskRpcResult::CriCreateContainer(
            CriCreateContainerResult { container_id },
        ))
    }

    pub fn start_container(&self, container_id: &str) -> Result<TaskRpcResult> {
        ensure!(!container_id.is_empty(), "container_id must not be empty");
        let workload = {
            let mut st = self.state.held();
            let c = st
                .containers
                .get(container_id)
                .context("container not found")?;
            ensure!(
                c.state == CriContainerState::ContainerCreated,
                "container has already started"
            );
            let sb = st
                .sandboxes
                .get(&c.pod_sandbox_id)
                .context("sandbox not found")?;
            ensure!(
                sb.state == CriPodSandboxState::SandboxReady,
                "sandbox not ready"
            );
            let workload = c.workload.clone();
            if let Some(owner) = st.owners.get(&workload) {
                self.runtime.ensure_exited(owner)?;
            }
            st.owners.insert(workload.clone(), container_id.to_owned());
            workload
        };
        if let Err(err) = self.runtime.start(container_id, "") {
            let mut st = self.state.held();
            if self.runtime.never_started(container_id) {
                st.release(&workload, container_id);
            }
            return Err(err);
        }
        let mut st = self.state.held();
        if let Some(c) = st.containers.get_mut(container_id) {
            if c.state == CriContainerState::ContainerCreated {
                c.state = CriContainerState::ContainerRunning;
            }
            c.started_at = now_unix_ns();
        }
        Ok(TaskRpcResult::Empty)
    }

    pub fn reopen_container_log(&self, container_id: &str) -> Result<TaskRpcResult> {
        {
            let st = self.state.held();
            let c = st
                .containers
                .get(container_id)
                .context("CRI container not found")?;
            ensure!(
                c.state == CriContainerState::ContainerRunning,
                "container not running"
            );
            ensure!(!c.log_path.is_empty(), "no CRI log configured");
        }
        self.runtime.reopen_container_log(container_id)?;
        Ok(TaskRpcResult::Empty)
    }

    pub fn stop_container(&self, container_id: &str, timeout: i64) -> Result<TaskRpcResult> {
        ensure!(!container_id.is_empty(), "container_id must not be empty");
        let _stopping = self.runtime.admit()?;
        {
            let st = self.state.held();
            ensure!(
                st.containers.contains_key(container_id),
                "container '{container_id}' not found"
            );
        }
        let grace = std::time::Duration::from_secs(timeout.clamp(0, 30) as u64);
        let live = self.runtime.stop_workload(container_id, grace)?;
        if let Some(c) = self.state.held().containers.get_mut(container_id) {
            sync_container_live_state(c, &live);
        }
        Ok(TaskRpcResult::Empty)
    }

    pub fn remove_container(&self, container_id: &str) -> Result<TaskRpcResult> {
        ensure!(!container_id.is_empty(), "container_id must not be empty");
        let _removing = self.runtime.admit()?;
        let (bundle, overlay_dir) = {
            let st = self.state.held();
            let Some(c) = st.containers.get(container_id) else {
                return Ok(TaskRpcResult::Empty);
            };
            (c.bundle_dir.clone(), c.overlay_dir.clone())
        };
        self.runtime.stop_cri(container_id, true)?;
        cleanup_bundle_rootfs(&bundle, overlay_dir.as_deref())?;
        self.state.held().forget(container_id);
        Ok(TaskRpcResult::Empty)
    }

    pub fn list_containers(&self, filter: Option<CriContainerFilter>) -> Result<TaskRpcResult> {
        let ids: Vec<String> = {
            let st = self.state.held();
            st.containers.keys().cloned().collect()
        };
        let live_states: Vec<(String, TaskState)> = ids
            .into_iter()
            .filter_map(|id| self.runtime.state(&id, "").ok().map(|ts| (id, ts)))
            .collect();

        let mut st = self.state.held();
        for (id, ts) in live_states {
            if let Some(c) = st.containers.get_mut(&id) {
                sync_container_live_state(c, &ts);
            }
        }
        let containers = st
            .containers
            .values()
            .filter(|c| match &filter {
                None => true,
                Some(f) => {
                    if !f.id.is_empty() && c.id != f.id {
                        return false;
                    }
                    if !f.pod_sandbox_id.is_empty() && c.pod_sandbox_id != f.pod_sandbox_id {
                        return false;
                    }
                    if let Some(state) = f.state {
                        if c.state != state {
                            return false;
                        }
                    }
                    labels_match(&c.labels, &f.label_selector)
                }
            })
            .map(|c| CriContainer {
                id: c.id.clone(),
                pod_sandbox_id: c.pod_sandbox_id.clone(),
                metadata: c.metadata.clone(),
                image: c.image.clone(),
                image_ref: c.image_ref.clone(),
                state: c.state,
                created_at: c.created_at,
                labels: c.labels.clone(),
                annotations: c.annotations.clone(),
            })
            .collect();
        Ok(TaskRpcResult::CriListContainers(CriListContainersResult {
            containers,
        }))
    }

    pub fn container_status(&self, container_id: &str, verbose: bool) -> Result<TaskRpcResult> {
        ensure!(!container_id.is_empty(), "container_id must not be empty");
        let live = self.runtime.state(container_id, "").ok();
        let mut st = self.state.held();
        let c = st
            .containers
            .get_mut(container_id)
            .ok_or_else(|| anyhow::anyhow!("container '{container_id}' not found"))?;
        if let Some(ref ts) = live {
            sync_container_live_state(c, ts);
        }
        let status = CriContainerStatus {
            id: c.id.clone(),
            metadata: c.metadata.clone(),
            state: c.state,
            created_at: c.created_at,
            started_at: c.started_at,
            finished_at: c.finished_at,
            exit_code: c.exit_code,
            image: c.image.clone(),
            image_ref: c.image_ref.clone(),
            reason: c.reason.clone(),
            message: c.message.clone(),
            labels: c.labels.clone(),
            annotations: c.annotations.clone(),
            mounts: c.mounts.clone(),
            log_path: c.log_path.clone(),
        };
        let mut info = BTreeMap::new();
        if verbose {
            info.insert("runtime".into(), RUNTIME_TYPE.into());
            info.insert("sandbox_id".into(), c.pod_sandbox_id.clone());
            drop(st);
            if let Some(ts) = live {
                info.insert("pid".into(), ts.pid.to_string());
                if let Some((usage, time)) = self.runtime.process_memory(container_id, ts.pid) {
                    info.insert("processRssBytes".into(), usage.rss.to_string());
                    info.insert("processPssBytes".into(), usage.pss.to_string());
                    info.insert("processCount".into(), usage.processes.to_string());
                    info.insert("processSampleUnixNs".into(), time.to_string());
                }
            }
        }
        Ok(TaskRpcResult::CriContainerStatus(
            CriContainerStatusResult { status, info },
        ))
    }

    pub fn exec_sync(
        &self,
        container_id: &str,
        cmd: Vec<String>,
        timeout: i64,
    ) -> Result<TaskRpcResult> {
        ensure!(!container_id.is_empty(), "container_id must not be empty");
        ensure!(!cmd.is_empty(), "exec command must not be empty");
        ensure!(timeout >= 0, "negative exec timeout");
        let deadline = if timeout == 0 {
            None
        } else {
            // Preserve the runtime's existing 60s upper bound.
            Some(std::time::Instant::now() + std::time::Duration::from_secs(timeout.min(60) as u64))
        };
        let live = self.runtime.state(container_id, "").ok();
        {
            let mut st = self.state.held();
            let c = st
                .containers
                .get_mut(container_id)
                .ok_or_else(|| anyhow::anyhow!("container '{container_id}' not found"))?;
            if let Some(ref ts) = live {
                sync_container_live_state(c, ts);
            }
            ensure!(
                c.state == CriContainerState::ContainerRunning,
                "cannot exec in container '{container_id}' in state {:?}",
                c.state
            );
        }

        let exec_id = self.next_id("exec", container_id);
        let exec_dir = self.cri_dir.join("exec");
        std::fs::create_dir_all(&exec_dir)?;
        let stdout_path = exec_dir.join(format!("{exec_id}.stdout"));
        let stderr_path = exec_dir.join(format!("{exec_id}.stderr"));

        self.runtime.exec(ExecParams {
            container_id: container_id.to_string(),
            exec_id: exec_id.clone(),
            args: cmd,
            env: std::collections::HashMap::new(),
            cwd: None,
            stdio: StdioSpec {
                stdin: String::new(),
                stdout: stdout_path.display().to_string(),
                stderr: stderr_path.display().to_string(),
                terminal: false,
                cri_log_format: false,
            },
        })?;
        if let Err(err) = self.runtime.start_inner(container_id, &exec_id, deadline) {
            let _ = self.runtime.delete(container_id, &exec_id);
            let _ = std::fs::remove_file(&stdout_path);
            let _ = std::fs::remove_file(&stderr_path);
            return Err(err);
        }

        let exit_code = match self.runtime.wait(container_id, &exec_id) {
            Ok(outcome) => {
                let _ = self.runtime.delete(container_id, &exec_id);
                outcome.exit_status as i32
            }
            Err(err) => {
                let _ = self.runtime.kill(container_id, &exec_id, 15, false);
                let _ = self.runtime.delete(container_id, &exec_id);
                let _ = std::fs::remove_file(&stdout_path);
                let _ = std::fs::remove_file(&stderr_path);
                // Without a completed wait there is no command exit status.
                // Return an RPC error so probes cannot mistake this for success.
                return Err(err);
            }
        };

        let stdout = std::fs::read(&stdout_path).unwrap_or_default();
        let stderr = std::fs::read(&stderr_path).unwrap_or_default();
        let _ = std::fs::remove_file(&stdout_path);
        let _ = std::fs::remove_file(&stderr_path);

        Ok(TaskRpcResult::CriExecSync(CriExecSyncResult {
            stdout,
            stderr,
            exit_code,
        }))
    }

    pub fn list_images(&self, filter: Option<CriImageFilter>) -> Result<TaskRpcResult> {
        Ok(TaskRpcResult::CriListImages(self.images.list(filter)?))
    }

    pub fn image_status(&self, image: CriImageSpec, verbose: bool) -> Result<TaskRpcResult> {
        Ok(TaskRpcResult::CriImageStatus(
            self.images.status(image, verbose)?,
        ))
    }

    pub fn pull_image(
        &self,
        image: CriImageSpec,
        auth: Option<CriAuthConfig>,
        sandbox_config: Option<CriPodSandboxConfig>,
    ) -> Result<TaskRpcResult> {
        static NO_CANCEL: AtomicBool = AtomicBool::new(false);
        self.pull_image_cancellable(image, auth, sandbox_config, &NO_CANCEL)
    }

    pub(crate) fn pull_image_cancellable(
        &self,
        image: CriImageSpec,
        auth: Option<CriAuthConfig>,
        sandbox_config: Option<CriPodSandboxConfig>,
        conn_cancel: &AtomicBool,
    ) -> Result<TaskRpcResult> {
        let active = self.runtime.admit()?;
        let sb_cancel = sandbox_config
            .as_ref()
            .map(|sc| sc.metadata.uid.as_str())
            .filter(|uid| !uid.is_empty())
            .and_then(|uid| self.state.held().pod_cancels.get(uid).cloned());
        let is_cancelled = || {
            conn_cancel.load(Ordering::Acquire)
                || self.runtime.is_shutdown()
                || sb_cancel
                    .as_ref()
                    .is_some_and(|c| c.load(Ordering::Acquire))
        };
        Ok(TaskRpcResult::CriPullImage(self.images.pull_with_cancel(
            image,
            auth,
            sandbox_config,
            Some(active),
            &is_cancelled,
        )?))
    }

    pub fn remove_image(&self, image: CriImageSpec) -> Result<TaskRpcResult> {
        let _active = self.runtime.admit()?;
        self.images.remove(image)?;
        Ok(TaskRpcResult::Empty)
    }

    pub fn image_fs_info(&self) -> Result<TaskRpcResult> {
        Ok(TaskRpcResult::CriImageFsInfo(self.images.fs_info()?))
    }
}

fn format_resolv_conf(dns: &CriDnsConfig) -> Option<String> {
    let mut out = String::new();
    if !dns.searches.is_empty() {
        out.push_str("search ");
        out.push_str(&dns.searches.join(" "));
        out.push('\n');
    }
    for server in &dns.servers {
        let s = server.trim();
        if !s.is_empty() {
            out.push_str("nameserver ");
            out.push_str(s);
            out.push('\n');
        }
    }
    if !dns.options.is_empty() {
        out.push_str("options ");
        out.push_str(&dns.options.join(" "));
        out.push('\n');
    }
    (!out.is_empty()).then_some(out)
}

fn sync_container_live_state(c: &mut CriContainerRecord, ts: &TaskState) {
    c.state = match ts.status {
        TaskStatus::Created => CriContainerState::ContainerCreated,
        TaskStatus::Running | TaskStatus::Paused | TaskStatus::Pausing => {
            CriContainerState::ContainerRunning
        }
        TaskStatus::Stopped => CriContainerState::ContainerExited,
        TaskStatus::Unknown => CriContainerState::ContainerUnknown,
    };
    if ts.status == TaskStatus::Stopped {
        c.exit_code = ts.exit_status as i32;
        if c.finished_at == 0 {
            c.finished_at = if ts.exited_at_unix_ns > 0 {
                ts.exited_at_unix_ns as i64
            } else {
                now_unix_ns()
            };
        }
        if c.reason.is_empty() {
            c.reason = if c.exit_code == 0 {
                "Completed".into()
            } else {
                "Error".into()
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::{RuntimeConfig, RuntimeManager};

    #[test]
    fn image_mutations_require_a_live_owner() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = Arc::new(RuntimeManager::simulated(RuntimeConfig {
            digest_cache_path: None,
            ..Default::default()
        }));
        let svc = CriService::new(Arc::clone(&rt), tmp.path().into());
        let image = CriImageSpec {
            image: "oci-local://handoff:1".into(),
            ..Default::default()
        };
        svc.pull_image(image.clone(), None, None).unwrap();
        let active = rt.admit().unwrap();
        assert!(rt.shutdown(false).is_err());
        drop(active);
        rt.shutdown(false).unwrap();
        assert!(svc.remove_image(image.clone()).is_err());
        assert!(svc.pull_image(image.clone(), None, None).is_err());
        let TaskRpcResult::CriImageStatus(status) = svc.image_status(image, false).unwrap() else {
            panic!("expected image status");
        };
        assert!(status.image.is_some());
    }

    #[cfg(unix)]
    #[test]
    fn remove_retries_failed_stop_without_releasing_twice() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let plugin = dir.join("mock");
        fs::write(
            &plugin,
            r#"#!/bin/sh
set -eu
cat >/dev/null
cd "$(dirname "$0")"
if [ "$CNI_COMMAND" = ADD ]; then
    echo "$CNI_CONTAINERID" >lease
elif [ ! -e retry ]; then
    touch retry
    exit 1
elif [ ! -e retry-remove ]; then
    touch retry-remove
    exit 1
else
    test -z "$CNI_NETNS"
    test "$(cat lease)" = "$CNI_CONTAINERID"
    rm lease
fi
"#,
        )
        .unwrap();
        fs::set_permissions(&plugin, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(
            dir.join("10-test.conf"),
            r#"{"name":"test","cniVersion":"1.0.0","type":"mock"}"#,
        )
        .unwrap();
        let rt = Arc::new(RuntimeManager::simulated(RuntimeConfig {
            digest_cache_path: None,
            ..Default::default()
        }));
        let cni = CniManager::new(
            dir.into(),
            vec![dir.into()],
            dir.join("netns"),
            dir.join("records"),
        );
        let svc = CriService::with_cni(rt, dir.into(), cni);
        let result = svc
            .run_pod_sandbox(CriPodSandboxConfig::default(), "hanzo-vm".into())
            .unwrap();
        let TaskRpcResult::CriRunPodSandbox(sb) = result else {
            panic!("expected a sandbox");
        };
        let id = &sb.pod_sandbox_id;
        assert!(svc.stop_pod_sandbox(id).is_err());
        assert!(svc.remove_pod_sandbox(id).is_err());
        assert!(dir.join("lease").exists());
        assert!(svc.runtime.state(id, "").is_err());
        assert!(svc.runtime.shutdown(false).is_err());
        assert!(!svc.runtime.is_shutdown());
        svc.remove_pod_sandbox(id).unwrap();
        assert!(!dir.join("lease").exists());
        svc.remove_pod_sandbox(id).unwrap();
        svc.runtime.shutdown(false).unwrap();
        assert!(svc.runtime.clean_shutdown());
    }

    #[test]
    fn run_pod_sandbox_writes_resolv_conf_and_injects_ro_mount() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = Arc::new(RuntimeManager::simulated(RuntimeConfig {
            digest_cache_path: None,
            ..Default::default()
        }));
        let cni = CniManager::new(
            tmp.path().join("no-cni"),
            vec![],
            tmp.path().join("netns"),
            tmp.path().join("records"),
        );
        let svc = CriService::with_cni(rt, tmp.path().to_path_buf(), cni);
        svc.pull_image(
            CriImageSpec {
                image: "oci-local://busybox:1.36".into(),
                annotations: BTreeMap::new(),
            },
            None,
            None,
        )
        .unwrap();

        let sb_res = svc
            .run_pod_sandbox(
                CriPodSandboxConfig {
                    metadata: CriPodSandboxMetadata {
                        name: "dns-pod".into(),
                        uid: "uid-123".into(),
                        namespace: "hanzo".into(),
                        attempt: 0,
                    },
                    dns_config: Some(CriDnsConfig {
                        servers: vec!["10.43.0.10".into(), "1.1.1.1".into()],
                        searches: vec!["hanzo.svc.cluster.local".into(), "cluster.local".into()],
                        options: vec!["ndots:5".into()],
                    }),
                    ..Default::default()
                },
                "hanzo-vm".into(),
            )
            .unwrap();
        let sb_id = match sb_res {
            TaskRpcResult::CriRunPodSandbox(r) => r.pod_sandbox_id,
            other => panic!("unexpected result: {other:?}"),
        };
        let expected_resolv = tmp
            .path()
            .join("cri/bundles")
            .join(&sb_id)
            .join("resolv.conf");
        assert_eq!(
            std::fs::read_to_string(&expected_resolv).unwrap(),
            "search hanzo.svc.cluster.local cluster.local\nnameserver 10.43.0.10\nnameserver 1.1.1.1\noptions ndots:5\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&expected_resolv)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(mode, 0o644, "expected resolv.conf 0644, got {mode:#o}");
        }

        let ctr_res = svc
            .create_container(
                sb_id.clone(),
                CriContainerConfig {
                    metadata: CriContainerMetadata {
                        name: "app".into(),
                        attempt: 0,
                    },
                    image: CriImageSpec {
                        image: "busybox:1.36".into(),
                        annotations: BTreeMap::new(),
                    },
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        let ctr_id = match ctr_res {
            TaskRpcResult::CriCreateContainer(r) => r.container_id,
            other => panic!("unexpected result: {other:?}"),
        };
        let st_res = svc.container_status(&ctr_id, false).unwrap();
        let mounts = match st_res {
            TaskRpcResult::CriContainerStatus(r) => r.status.mounts,
            other => panic!("unexpected result: {other:?}"),
        };
        let resolv_mount = mounts
            .iter()
            .find(|m| m.container_path == "/etc/resolv.conf")
            .expect("expected injected /etc/resolv.conf mount");
        assert_eq!(
            resolv_mount.host_path,
            expected_resolv.display().to_string()
        );
        assert!(resolv_mount.readonly);

        // Explicit /etc/resolv.conf mount must not be duplicated or overridden.
        let explicit_host = tmp.path().join("custom-resolv.conf");
        std::fs::write(&explicit_host, "nameserver 9.9.9.9\n").unwrap();
        let ctr2_res = svc
            .create_container(
                sb_id,
                CriContainerConfig {
                    metadata: CriContainerMetadata {
                        name: "app2".into(),
                        attempt: 0,
                    },
                    image: CriImageSpec {
                        image: "busybox:1.36".into(),
                        annotations: BTreeMap::new(),
                    },
                    mounts: vec![CriMount {
                        container_path: "/etc/resolv.conf".into(),
                        host_path: explicit_host.display().to_string(),
                        readonly: true,
                    }],
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        let ctr2_id = match ctr2_res {
            TaskRpcResult::CriCreateContainer(r) => r.container_id,
            other => panic!("unexpected result: {other:?}"),
        };
        let st2_res = svc.container_status(&ctr2_id, false).unwrap();
        let mounts2 = match st2_res {
            TaskRpcResult::CriContainerStatus(r) => r.status.mounts,
            other => panic!("unexpected result: {other:?}"),
        };
        let resolv_mounts2: Vec<_> = mounts2
            .iter()
            .filter(|m| m.container_path == "/etc/resolv.conf")
            .collect();
        assert_eq!(resolv_mounts2.len(), 1);
        assert_eq!(
            resolv_mounts2[0].host_path,
            explicit_host.display().to_string()
        );
    }

    #[cfg(unix)]
    #[test]
    fn slow_cni_teardown_never_blocks_inventory_or_resurrects_sandbox() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::time::{Duration, Instant};

        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let started_flag = dir.join("del-started");
        let release_flag = dir.join("del-release");
        let plugin = dir.join("mock");
        fs::write(
            &plugin,
            format!(
                r#"#!/bin/sh
set -eu
cat >/dev/null
if [ "$CNI_COMMAND" = DEL ]; then
    touch "{started}"
    while [ ! -e "{release}" ]; do
        sleep 0.02
    done
fi
"#,
                started = started_flag.display(),
                release = release_flag.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&plugin, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(
            dir.join("10-test.conf"),
            r#"{"name":"test","cniVersion":"1.0.0","type":"mock"}"#,
        )
        .unwrap();

        let rt = Arc::new(RuntimeManager::simulated(RuntimeConfig {
            digest_cache_path: None,
            ..Default::default()
        }));
        let cni = CniManager::new(
            dir.into(),
            vec![dir.into()],
            dir.join("netns"),
            dir.join("records"),
        );
        let svc = Arc::new(CriService::with_cni(rt, dir.into(), cni));
        let TaskRpcResult::CriRunPodSandbox(sb) = svc
            .run_pod_sandbox(CriPodSandboxConfig::default(), "hanzo-vm".into())
            .unwrap()
        else {
            panic!("expected sandbox result");
        };
        let sb_id = sb.pod_sandbox_id;

        // Start a slow StopPodSandbox that holds the per-sandbox CNI lock in DEL.
        let svc_stop = Arc::clone(&svc);
        let id_stop = sb_id.clone();
        let stop_thread = std::thread::spawn(move || svc_stop.stop_pod_sandbox(&id_stop));

        let wait_start = Instant::now();
        while !started_flag.exists() {
            assert!(
                wait_start.elapsed() < Duration::from_secs(5),
                "mock CNI DEL never started"
            );
            std::thread::sleep(Duration::from_millis(10));
        }

        // Global CRI inventory, verbose status, pod status, and racing CreateContainer
        // must all return immediately without blocking on the slow CNI DEL lock.
        let t0 = Instant::now();
        assert!(svc.status(true).is_ok());
        assert!(svc.list_pod_sandbox(None).is_ok());
        let TaskRpcResult::CriPodSandboxStatus(ps) =
            svc.pod_sandbox_status(&sb_id, false).unwrap()
        else {
            panic!("expected sandbox status");
        };
        assert_eq!(ps.status.state, CriPodSandboxState::SandboxNotready);
        assert!(
            svc.create_container(sb_id.clone(), CriContainerConfig::default(), None)
                .is_err()
        );
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "CRI inventory/create stalled behind CNI DEL: {:?}",
            t0.elapsed()
        );

        fs::write(&release_flag, b"go").unwrap();
        stop_thread.join().unwrap().unwrap();
    }

    #[test]
    fn create_container_fails_closed_when_rootfs_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = Arc::new(RuntimeManager::simulated(RuntimeConfig {
            digest_cache_path: None,
            ..Default::default()
        }));
        let cni = CniManager::new(
            tmp.path().join("no-cni"),
            vec![],
            tmp.path().join("netns"),
            tmp.path().join("records"),
        );
        let svc = CriService::with_cni(rt, tmp.path().to_path_buf(), cni);
        let TaskRpcResult::CriRunPodSandbox(sb) = svc
            .run_pod_sandbox(CriPodSandboxConfig::default(), "hanzo-vm".into())
            .unwrap()
        else {
            panic!("expected sandbox result");
        };
        let sb_id = sb.pod_sandbox_id;

        // 1. Un-pulled image fails closed without creating a container bundle.
        let err = svc
            .create_container(
                sb_id.clone(),
                CriContainerConfig {
                    metadata: CriContainerMetadata {
                        name: "missing".into(),
                        attempt: 0,
                    },
                    image: CriImageSpec {
                        image: "oci.hanzo.ai/hanzoai/runner:1.0.2".into(),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                None,
            )
            .unwrap_err();
        assert!(
            err.to_string().contains(
                "image rootfs missing on disk for oci.hanzo.ai/hanzoai/runner:1.0.2; re-pull required"
            ),
            "unexpected error: {err}"
        );
        let bundle_count = std::fs::read_dir(tmp.path().join("cri/bundles"))
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with("ctr-"))
            .count();
        assert_eq!(bundle_count, 0);

        // 2. Pulled image whose rootfs was removed from disk also fails closed and self-heals on ImageStatus + PullImage.
        let image_spec = CriImageSpec {
            image: "oci-local://ghost-ctr:1".into(),
            ..Default::default()
        };
        let TaskRpcResult::CriPullImage(pulled) =
            svc.pull_image(image_spec.clone(), None, None).unwrap()
        else {
            panic!("expected pull result");
        };
        let rootfs = svc.images.rootfs_dir(&pulled.image_ref).unwrap();
        std::fs::remove_dir_all(&rootfs).unwrap();

        let err = svc
            .create_container(
                sb_id.clone(),
                CriContainerConfig {
                    metadata: CriContainerMetadata {
                        name: "ghost".into(),
                        attempt: 0,
                    },
                    image: CriImageSpec {
                        image: "ghost-ctr:1".into(),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                None,
            )
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("image rootfs missing on disk for ghost-ctr:1; re-pull required"),
            "unexpected error: {err}"
        );

        let TaskRpcResult::CriImageStatus(st) = svc
            .image_status(
                CriImageSpec {
                    image: "ghost-ctr:1".into(),
                    ..Default::default()
                },
                false,
            )
            .unwrap()
        else {
            panic!("expected image status result");
        };
        assert!(st.image.is_none());

        svc.pull_image(image_spec, None, None).unwrap();
        assert!(
            svc.create_container(
                sb_id,
                CriContainerConfig {
                    metadata: CriContainerMetadata {
                        name: "recovered".into(),
                        attempt: 0,
                    },
                    image: CriImageSpec {
                        image: "ghost-ctr:1".into(),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                None,
            )
            .is_ok()
        );
    }

    #[test]
    fn stopped_sandbox_or_closed_connection_cancels_pull_immediately() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = Arc::new(RuntimeManager::simulated(RuntimeConfig {
            digest_cache_path: None,
            ..Default::default()
        }));
        let cni = CniManager::new(
            tmp.path().join("no-cni"),
            vec![],
            tmp.path().join("netns"),
            tmp.path().join("records"),
        );
        let svc = CriService::with_cni(rt, tmp.path().to_path_buf(), cni);
        let sb_cfg = CriPodSandboxConfig {
            metadata: CriPodSandboxMetadata {
                name: "ci-runner-1".into(),
                uid: "pod-uid-ci-1".into(),
                namespace: "hanzo-ci".into(),
                attempt: 0,
            },
            ..Default::default()
        };
        let TaskRpcResult::CriRunPodSandbox(sb) =
            svc.run_pod_sandbox(sb_cfg.clone(), "hanzo-vm".into()).unwrap()
        else {
            panic!("expected sandbox result");
        };

        // Connection-level cancellation rejects pull immediately.
        let closed = AtomicBool::new(true);
        let err = svc
            .pull_image_cancellable(
                CriImageSpec {
                    image: "oci.hanzo.ai/hanzoai/runner:1.0.8".into(),
                    ..Default::default()
                },
                None,
                Some(sb_cfg.clone()),
                &closed,
            )
            .unwrap_err();
        assert!(err.to_string().contains("cancelled"), "got: {err}");

        // Stopping the pod sandbox marks its pod UID cancelled so pulls abort immediately.
        svc.stop_pod_sandbox(&sb.pod_sandbox_id).unwrap();
        let open = AtomicBool::new(false);
        let err = svc
            .pull_image_cancellable(
                CriImageSpec {
                    image: "oci.hanzo.ai/hanzoai/runner:1.0.8".into(),
                    ..Default::default()
                },
                None,
                Some(sb_cfg),
                &open,
            )
            .unwrap_err();
        assert!(err.to_string().contains("cancelled"), "got: {err}");

        // Removing the sandbox cleans up its pod_cancels entry.
        svc.remove_pod_sandbox(&sb.pod_sandbox_id).unwrap();
        assert!(svc.state.lock().unwrap().pod_cancels.is_empty());
    }
}
