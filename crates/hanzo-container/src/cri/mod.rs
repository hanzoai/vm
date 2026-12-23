//! Native binary ZAP CRI (`RuntimeService` + `ImageService`) for `hanzo-vm`.
//!
//! Backs all 19 core Kubelet CRI operations over `ZAP\x01` binary frames (`zap+unix://` /
//! `zap+tcp://`) directly against [`RuntimeManager`], [`ImageStore`], and [`CniManager`],
//! with zero `ttrpc`, zero `protobuf`, and zero `containerd`.

mod bundle;
pub mod cni;
pub mod images;
pub mod layers;
pub mod oci;
mod registry;
pub mod types;

pub use cni::{CniAttachment, CniConfig, CniManager, ManagedNetns};
pub use images::{normalize_image_ref, ImageStore, OCI_LOCAL_SCHEME};
pub use layers::{copy_rootfs_dir, unpack_oci_layer};
pub use oci::{
    current_oci_arch, parse_image_ref, pull_oci_image, OciImageConfig, OciImageRef, PulledOciImage,
};
pub use types::*;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, ensure, Result};
use sha2::{Digest, Sha256};

use crate::capabilities::current_capabilities;
use crate::cri::bundle::{
    build_container_oci_spec, build_sandbox_oci_spec, is_host_network, labels_match,
    write_oci_bundle,
};
use crate::protocol::{TaskRpcResult, RUNTIME_TYPE, ZAP_UNIX_TRANSPORT, ZAP_WIRE_PROTOCOL};
use crate::runtime::{CreateParams, ExecParams, RuntimeManager, StdioSpec, TaskStatus};

fn now_unix_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as i64
}

struct CriSandboxRecord {
    id: String,
    metadata: CriPodSandboxMetadata,
    state: CriPodSandboxState,
    created_at: i64,
    labels: BTreeMap<String, String>,
    annotations: BTreeMap<String, String>,
    runtime_handler: String,
    network: CriPodSandboxNetworkStatus,
    cni_attachment: Option<CniAttachment>,
    bundle_dir: PathBuf,
}

struct CriContainerRecord {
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
}

#[derive(Default)]
struct CriState {
    sandboxes: BTreeMap<String, CriSandboxRecord>,
    containers: BTreeMap<String, CriContainerRecord>,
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

    /// Borrow the underlying persistent OCI [`ImageStore`].
    pub fn images(&self) -> &ImageStore {
        &self.images
    }

    /// Return the synthesized OCI bundle directory for a tracked container, if present.
    pub fn container_bundle_dir(&self, container_id: &str) -> Option<PathBuf> {
        self.state
            .lock()
            .unwrap()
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
                reason: if ready { String::new() } else { "Shutdown".into() },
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
            let st = self.state.lock().unwrap();
            info.insert("runtime".into(), RUNTIME_TYPE.into());
            info.insert("protocol".into(), ZAP_WIRE_PROTOCOL.into());
            info.insert("transport".into(), ZAP_UNIX_TRANSPORT.into());
            info.insert("vmm_backend".into(), caps.vmm_backend.to_string());
            info.insert("arch".into(), caps.arch);
            info.insert("version".into(), env!("CARGO_PKG_VERSION").into());
            info.insert("sandboxes".into(), st.sandboxes.len().to_string());
            info.insert("containers".into(), st.containers.len().to_string());
            info.insert("images".into(), self.images.count().to_string());
        }
        Ok(TaskRpcResult::CriStatus(CriStatusResult { conditions, info }))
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

        let host_network = is_host_network(&config);
        let cni_attachment = self.cni.setup_sandbox(&sandbox_id, &name, &ns, host_network)?;
        let network = cni_attachment
            .as_ref()
            .map(|a| a.network.clone())
            .unwrap_or_default();
        let netns_override = cni_attachment
            .as_ref()
            .filter(|a| a.netns.is_approved_host_netns())
            .map(|a| a.netns.path.display().to_string());

        let spec = build_sandbox_oci_spec(&name, &ns, &config, netns_override);
        if let Err(err) = write_oci_bundle(&bundle_dir, &spec) {
            if let Some(ref att) = cni_attachment {
                let _ = self.cni.teardown_sandbox(att);
            }
            return Err(err);
        }

        if let Err(err) = self
            .runtime
            .create(CreateParams {
                id: sandbox_id.clone(),
                bundle: bundle_dir.clone(),
                stdio: StdioSpec::default(),
                restore_snapshot_dir: None,
                restore_checkpoint_path: None,
                sealing_key: None,
            })
            .and_then(|_| self.runtime.start(&sandbox_id, ""))
        {
            let _ = self.runtime.kill(&sandbox_id, "", 9, true);
            let _ = self.runtime.delete(&sandbox_id, "");
            let _ = std::fs::remove_dir_all(&bundle_dir);
            if let Some(ref att) = cni_attachment {
                let _ = self.cni.teardown_sandbox(att);
            }
            return Err(err);
        }

        let handler = if runtime_handler.is_empty() {
            RUNTIME_TYPE.to_string()
        } else {
            runtime_handler
        };
        let record = CriSandboxRecord {
            id: sandbox_id.clone(),
            metadata: config.metadata,
            state: CriPodSandboxState::SandboxReady,
            created_at: now_unix_ns(),
            labels: config.labels,
            annotations: config.annotations,
            runtime_handler: handler,
            network,
            cni_attachment,
            bundle_dir,
        };
        self.state
            .lock()
            .unwrap()
            .sandboxes
            .insert(sandbox_id.clone(), record);

        Ok(TaskRpcResult::CriRunPodSandbox(CriRunPodSandboxResult {
            pod_sandbox_id: sandbox_id,
        }))
    }

    pub fn stop_pod_sandbox(&self, pod_sandbox_id: &str) -> Result<TaskRpcResult> {
        ensure!(!pod_sandbox_id.is_empty(), "pod_sandbox_id must not be empty");
        let child_ids: Vec<String> = {
            let st = self.state.lock().unwrap();
            if !st.sandboxes.contains_key(pod_sandbox_id) {
                bail!("sandbox '{pod_sandbox_id}' not found");
            }
            st.containers
                .values()
                .filter(|c| c.pod_sandbox_id == pod_sandbox_id)
                .map(|c| c.id.clone())
                .collect()
        };

        for cid in &child_ids {
            let _ = self.runtime.kill(cid, "", 9, true);
        }
        let _ = self.runtime.kill(pod_sandbox_id, "", 9, true);

        let now = now_unix_ns();
        let cni_to_teardown = {
            let mut st = self.state.lock().unwrap();
            for cid in &child_ids {
                if let Some(c) = st.containers.get_mut(cid) {
                    if c.state != CriContainerState::ContainerExited {
                        c.state = CriContainerState::ContainerExited;
                        c.finished_at = now;
                        c.reason = "SandboxStopped".into();
                    }
                }
            }
            st.sandboxes.get_mut(pod_sandbox_id).and_then(|sb| {
                sb.state = CriPodSandboxState::SandboxNotready;
                sb.cni_attachment.take()
            })
        };

        if let Some(att) = cni_to_teardown {
            if let Err(err) = self.cni.teardown_sandbox(&att) {
                tracing::warn!(sandbox_id = pod_sandbox_id, error = %err, "CNI DEL failed on stop_pod_sandbox");
            }
        }
        Ok(TaskRpcResult::Empty)
    }

    pub fn remove_pod_sandbox(&self, pod_sandbox_id: &str) -> Result<TaskRpcResult> {
        ensure!(!pod_sandbox_id.is_empty(), "pod_sandbox_id must not be empty");
        let (child_ids, sb_bundle, cni_to_teardown) = {
            let mut st = self.state.lock().unwrap();
            let Some(sb) = st.sandboxes.get_mut(pod_sandbox_id) else {
                return Ok(TaskRpcResult::Empty);
            };
            let att = sb.cni_attachment.take();
            let bundle = sb.bundle_dir.clone();
            let children: Vec<(String, PathBuf)> = st
                .containers
                .values()
                .filter(|c| c.pod_sandbox_id == pod_sandbox_id)
                .map(|c| (c.id.clone(), c.bundle_dir.clone()))
                .collect();
            (children, bundle, att)
        };

        for (cid, bundle) in &child_ids {
            let _ = self.runtime.kill(cid, "", 9, true);
            let _ = self.runtime.delete(cid, "");
            let _ = std::fs::remove_dir_all(bundle);
        }
        let _ = self.runtime.kill(pod_sandbox_id, "", 9, true);
        let _ = self.runtime.delete(pod_sandbox_id, "");
        let _ = std::fs::remove_dir_all(&sb_bundle);

        if let Some(att) = cni_to_teardown {
            if let Err(err) = self.cni.teardown_sandbox(&att) {
                tracing::warn!(sandbox_id = pod_sandbox_id, error = %err, "CNI DEL failed on remove_pod_sandbox");
            }
        }

        let mut st = self.state.lock().unwrap();
        for (cid, _) in &child_ids {
            st.containers.remove(cid);
        }
        st.sandboxes.remove(pod_sandbox_id);
        Ok(TaskRpcResult::Empty)
    }

    pub fn pod_sandbox_status(
        &self,
        pod_sandbox_id: &str,
        verbose: bool,
    ) -> Result<TaskRpcResult> {
        ensure!(!pod_sandbox_id.is_empty(), "pod_sandbox_id must not be empty");
        let live_state = self.runtime.state(pod_sandbox_id, "").ok();
        let mut st = self.state.lock().unwrap();
        let sb = st
            .sandboxes
            .get_mut(pod_sandbox_id)
            .ok_or_else(|| anyhow::anyhow!("sandbox '{pod_sandbox_id}' not found"))?;
        if let Some(ref ts) = live_state {
            sb.state = match ts.status {
                TaskStatus::Running => CriPodSandboxState::SandboxReady,
                _ => CriPodSandboxState::SandboxNotready,
            };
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

    pub fn list_pod_sandbox(
        &self,
        filter: Option<CriPodSandboxFilter>,
    ) -> Result<TaskRpcResult> {
        let st = self.state.lock().unwrap();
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
        config: CriContainerConfig,
        _sandbox_config: Option<CriPodSandboxConfig>,
    ) -> Result<TaskRpcResult> {
        ensure!(!pod_sandbox_id.is_empty(), "pod_sandbox_id must not be empty");
        {
            let st = self.state.lock().unwrap();
            ensure!(
                st.sandboxes.contains_key(&pod_sandbox_id),
                "parent sandbox '{pod_sandbox_id}' not found"
            );
        }
        let image_ref = self.images.resolve_ref(&config.image.image);
        let image_cfg = self
            .images
            .image_config(&config.image.image)
            .or_else(|| self.images.image_config(&image_ref));
        let image_rootfs = self
            .images
            .rootfs_dir(&config.image.image)
            .or_else(|| self.images.rootfs_dir(&image_ref));

        let cname = if config.metadata.name.is_empty() {
            "container".to_string()
        } else {
            config.metadata.name.clone()
        };
        let container_id = self.next_id("ctr", &format!("{pod_sandbox_id}/{cname}"));
        let bundle_dir = self.cri_dir.join("bundles").join(&container_id);
        let spec = build_container_oci_spec(&pod_sandbox_id, &cname, &config, image_cfg.as_ref());
        write_oci_bundle(&bundle_dir, &spec)?;

        if let Some(src_rootfs) = image_rootfs {
            if let Err(err) = copy_rootfs_dir(&src_rootfs, &bundle_dir.join("rootfs")) {
                let _ = std::fs::remove_dir_all(&bundle_dir);
                return Err(err);
            }
        }

        if let Err(err) = self.runtime.create(CreateParams {
            id: container_id.clone(),
            bundle: bundle_dir.clone(),
            stdio: StdioSpec {
                stdout: config.log_path.clone(),
                stderr: config.log_path.clone(),
                stdin: String::new(),
                terminal: config.tty,
            },
            restore_snapshot_dir: None,
            restore_checkpoint_path: None,
            sealing_key: None,
        }) {
            let _ = std::fs::remove_dir_all(&bundle_dir);
            return Err(err);
        }

        let record = CriContainerRecord {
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
            log_path: config.log_path,
            bundle_dir,
        };
        self.state
            .lock()
            .unwrap()
            .containers
            .insert(container_id.clone(), record);

        Ok(TaskRpcResult::CriCreateContainer(
            CriCreateContainerResult { container_id },
        ))
    }

    pub fn start_container(&self, container_id: &str) -> Result<TaskRpcResult> {
        ensure!(!container_id.is_empty(), "container_id must not be empty");
        {
            let st = self.state.lock().unwrap();
            ensure!(
                st.containers.contains_key(container_id),
                "container '{container_id}' not found"
            );
        }
        self.runtime.start(container_id, "")?;
        let mut st = self.state.lock().unwrap();
        if let Some(c) = st.containers.get_mut(container_id) {
            c.state = CriContainerState::ContainerRunning;
            c.started_at = now_unix_ns();
        }
        Ok(TaskRpcResult::Empty)
    }

    pub fn stop_container(&self, container_id: &str, timeout: i64) -> Result<TaskRpcResult> {
        ensure!(!container_id.is_empty(), "container_id must not be empty");
        {
            let st = self.state.lock().unwrap();
            ensure!(
                st.containers.contains_key(container_id),
                "container '{container_id}' not found"
            );
        }
        let sig = if timeout > 0 { 15 } else { 9 };
        let _ = self.runtime.kill(container_id, "", sig, true);
        let live = self.runtime.state(container_id, "").ok();
        let mut st = self.state.lock().unwrap();
        if let Some(c) = st.containers.get_mut(container_id) {
            c.state = CriContainerState::ContainerExited;
            c.finished_at = now_unix_ns();
            if let Some(ts) = live {
                c.exit_code = ts.exit_status as i32;
            }
            if c.reason.is_empty() {
                c.reason = "Completed".into();
            }
        }
        Ok(TaskRpcResult::Empty)
    }

    pub fn remove_container(&self, container_id: &str) -> Result<TaskRpcResult> {
        ensure!(!container_id.is_empty(), "container_id must not be empty");
        let bundle = {
            let st = self.state.lock().unwrap();
            let Some(c) = st.containers.get(container_id) else {
                return Ok(TaskRpcResult::Empty);
            };
            c.bundle_dir.clone()
        };
        let _ = self.runtime.kill(container_id, "", 9, true);
        let _ = self.runtime.delete(container_id, "");
        let _ = std::fs::remove_dir_all(&bundle);
        self.state.lock().unwrap().containers.remove(container_id);
        Ok(TaskRpcResult::Empty)
    }

    pub fn list_containers(
        &self,
        filter: Option<CriContainerFilter>,
    ) -> Result<TaskRpcResult> {
        let st = self.state.lock().unwrap();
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

    pub fn container_status(
        &self,
        container_id: &str,
        verbose: bool,
    ) -> Result<TaskRpcResult> {
        ensure!(!container_id.is_empty(), "container_id must not be empty");
        let live = self.runtime.state(container_id, "").ok();
        let mut st = self.state.lock().unwrap();
        let c = st
            .containers
            .get_mut(container_id)
            .ok_or_else(|| anyhow::anyhow!("container '{container_id}' not found"))?;
        if let Some(ref ts) = live {
            c.state = match ts.status {
                TaskStatus::Created => CriContainerState::ContainerCreated,
                TaskStatus::Running | TaskStatus::Paused | TaskStatus::Pausing => {
                    CriContainerState::ContainerRunning
                }
                TaskStatus::Stopped => CriContainerState::ContainerExited,
                TaskStatus::Unknown => CriContainerState::ContainerUnknown,
            };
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
            if let Some(ts) = live {
                info.insert("pid".into(), ts.pid.to_string());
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
        _timeout: i64,
    ) -> Result<TaskRpcResult> {
        ensure!(!container_id.is_empty(), "container_id must not be empty");
        ensure!(!cmd.is_empty(), "exec command must not be empty");
        {
            let st = self.state.lock().unwrap();
            let c = st
                .containers
                .get(container_id)
                .ok_or_else(|| anyhow::anyhow!("container '{container_id}' not found"))?;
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
            },
        })?;
        self.runtime.start(container_id, &exec_id)?;

        let exit_code = match self.runtime.wait(container_id, &exec_id) {
            Ok(outcome) => {
                let _ = self.runtime.delete(container_id, &exec_id);
                outcome.exit_status as i32
            }
            Err(_) => {
                let _ = self.runtime.kill(container_id, &exec_id, 15, false);
                let _ = self.runtime.delete(container_id, &exec_id);
                0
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
        Ok(TaskRpcResult::CriPullImage(
            self.images.pull(image, auth, sandbox_config)?,
        ))
    }

    pub fn remove_image(&self, image: CriImageSpec) -> Result<TaskRpcResult> {
        self.images.remove(image)?;
        Ok(TaskRpcResult::Empty)
    }

    pub fn image_fs_info(&self) -> Result<TaskRpcResult> {
        Ok(TaskRpcResult::CriImageFsInfo(self.images.fs_info()?))
    }
}
