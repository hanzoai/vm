//! Native binary ZAP CRI (`RuntimeService` + `ImageService`) for `hanzo-vm`.
//!
//! Backs all 19 core Kubelet CRI operations over `ZAP\x01` binary frames (`zap+unix://` /
//! `zap+tcp://`) directly against [`RuntimeManager`] and [`ImageStore`], with zero
//! `ttrpc`, zero `protobuf`, and zero `containerd`.

pub mod images;
pub mod types;

pub use images::{normalize_image_ref, ImageStore};
pub use types::*;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, ensure, Context, Result};
use sha2::{Digest, Sha256};

use crate::capabilities::current_capabilities;
use crate::oci::{
    OciCpu, OciLinux, OciMemory, OciMount, OciNamespace, OciProcess, OciResources, OciRoot,
    OciSpec, CRI_CONTAINER_NAME, CRI_CONTAINER_TYPE, CRI_IMAGE_NAME, CRI_SANDBOX_ID,
    CRI_SANDBOX_NAME, CRI_SANDBOX_NAMESPACE,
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

/// Thread-safe native ZAP CRI service backed by [`RuntimeManager`] and [`ImageStore`].
pub struct CriService {
    runtime: Arc<RuntimeManager>,
    cri_dir: PathBuf,
    images: ImageStore,
    state: Mutex<CriState>,
    seq: AtomicU64,
}

impl CriService {
    /// Create a CRI service storing synthesized OCI bundles and local images under `state_dir/cri`.
    pub fn new(runtime: Arc<RuntimeManager>, state_dir: PathBuf) -> Self {
        let cri_dir = state_dir.join("cri");
        let images = ImageStore::open(cri_dir.join("images"));
        Self {
            runtime,
            cri_dir,
            images,
            state: Mutex::new(CriState::default()),
            seq: AtomicU64::new(1),
        }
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

        let spec = build_sandbox_oci_spec(&name, &ns, &config);
        write_oci_bundle(&bundle_dir, &spec)?;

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
            network: CriPodSandboxNetworkStatus::default(),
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
        if let Some(sb) = st.sandboxes.get_mut(pod_sandbox_id) {
            sb.state = CriPodSandboxState::SandboxNotready;
        }
        Ok(TaskRpcResult::Empty)
    }

    pub fn remove_pod_sandbox(&self, pod_sandbox_id: &str) -> Result<TaskRpcResult> {
        ensure!(!pod_sandbox_id.is_empty(), "pod_sandbox_id must not be empty");
        let (child_ids, sb_bundle) = {
            let st = self.state.lock().unwrap();
            let Some(sb) = st.sandboxes.get(pod_sandbox_id) else {
                return Ok(TaskRpcResult::Empty);
            };
            let children: Vec<(String, PathBuf)> = st
                .containers
                .values()
                .filter(|c| c.pod_sandbox_id == pod_sandbox_id)
                .map(|c| (c.id.clone(), c.bundle_dir.clone()))
                .collect();
            (children, sb.bundle_dir.clone())
        };

        for (cid, bundle) in &child_ids {
            let _ = self.runtime.kill(cid, "", 9, true);
            let _ = self.runtime.delete(cid, "");
            let _ = std::fs::remove_dir_all(bundle);
        }
        let _ = self.runtime.kill(pod_sandbox_id, "", 9, true);
        let _ = self.runtime.delete(pod_sandbox_id, "");
        let _ = std::fs::remove_dir_all(&sb_bundle);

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
        let cname = if config.metadata.name.is_empty() {
            "container".to_string()
        } else {
            config.metadata.name.clone()
        };
        let container_id = self.next_id("ctr", &format!("{pod_sandbox_id}/{cname}"));
        let bundle_dir = self.cri_dir.join("bundles").join(&container_id);
        let spec = build_container_oci_spec(&pod_sandbox_id, &cname, &config);
        write_oci_bundle(&bundle_dir, &spec)?;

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

// ---------------------------------------------------------------------------
// Helpers: OCI bundle synthesis and label matching
// ---------------------------------------------------------------------------

fn build_sandbox_oci_spec(name: &str, namespace: &str, config: &CriPodSandboxConfig) -> OciSpec {
    let mut annotations = config.annotations.clone();
    annotations.insert(CRI_CONTAINER_TYPE.into(), "sandbox".into());
    annotations.insert(CRI_SANDBOX_NAME.into(), name.into());
    annotations.insert(CRI_SANDBOX_NAMESPACE.into(), namespace.into());

    let net_path = config
        .linux
        .as_ref()
        .map(|l| l.net_namespace.trim())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let resources = config
        .linux
        .as_ref()
        .and_then(|l| l.resources.as_ref())
        .and_then(to_oci_resources);

    OciSpec {
        oci_version: "1.1.0".into(),
        hostname: Some(if config.hostname.is_empty() {
            name.to_string()
        } else {
            config.hostname.clone()
        }),
        root: Some(OciRoot {
            path: "rootfs".into(),
            readonly: true,
        }),
        process: Some(OciProcess {
            args: vec!["/pause".into()],
            cwd: "/".into(),
            no_new_privileges: true,
            ..Default::default()
        }),
        linux: Some(OciLinux {
            namespaces: vec![
                OciNamespace {
                    ns_type: "pid".into(),
                    path: None,
                },
                OciNamespace {
                    ns_type: "ipc".into(),
                    path: None,
                },
                OciNamespace {
                    ns_type: "network".into(),
                    path: net_path,
                },
            ],
            resources,
            ..Default::default()
        }),
        annotations,
        ..Default::default()
    }
}

fn build_container_oci_spec(
    pod_sandbox_id: &str,
    container_name: &str,
    config: &CriContainerConfig,
) -> OciSpec {
    let mut annotations = config.annotations.clone();
    annotations.insert(CRI_CONTAINER_TYPE.into(), "container".into());
    annotations.insert(CRI_SANDBOX_ID.into(), pod_sandbox_id.into());
    annotations.insert(CRI_CONTAINER_NAME.into(), container_name.into());
    if !config.image.image.is_empty() {
        annotations.insert(CRI_IMAGE_NAME.into(), config.image.image.clone());
    }

    let mut args = config.command.clone();
    args.extend(config.args.iter().cloned());
    if args.is_empty() {
        args.push("/bin/sh".into());
    }
    let env: Vec<String> = config
        .envs
        .iter()
        .map(|kv| format!("{}={}", kv.key, kv.value))
        .collect();
    let cwd = if config.working_dir.is_empty() {
        "/".to_string()
    } else {
        config.working_dir.clone()
    };
    let mounts: Vec<OciMount> = config
        .mounts
        .iter()
        .map(|m| OciMount {
            destination: m.container_path.clone(),
            mount_type: "bind".into(),
            source: m.host_path.clone(),
            options: vec![if m.readonly { "ro".into() } else { "rw".into() }],
        })
        .collect();
    let resources = config
        .linux
        .as_ref()
        .and_then(|l| l.resources.as_ref())
        .and_then(to_oci_resources);

    OciSpec {
        oci_version: "1.1.0".into(),
        root: Some(OciRoot {
            path: "rootfs".into(),
            readonly: false,
        }),
        process: Some(OciProcess {
            terminal: config.tty,
            args,
            env,
            cwd,
            no_new_privileges: true,
            ..Default::default()
        }),
        mounts,
        linux: Some(OciLinux {
            namespaces: vec![
                OciNamespace {
                    ns_type: "pid".into(),
                    path: None,
                },
                OciNamespace {
                    ns_type: "ipc".into(),
                    path: None,
                },
            ],
            resources,
            ..Default::default()
        }),
        annotations,
        ..Default::default()
    }
}

fn to_oci_resources(res: &CriLinuxResources) -> Option<OciResources> {
    let cpu = if res.cpu_quota > 0 || res.cpu_period > 0 || res.cpu_shares > 0 {
        Some(OciCpu {
            quota: (res.cpu_quota > 0).then_some(res.cpu_quota),
            period: (res.cpu_period > 0).then_some(res.cpu_period as u64),
            shares: (res.cpu_shares > 0).then_some(res.cpu_shares as u64),
            ..Default::default()
        })
    } else {
        None
    };
    let memory = (res.memory_limit_in_bytes > 0).then_some(OciMemory {
        limit: Some(res.memory_limit_in_bytes),
        ..Default::default()
    });
    if cpu.is_none() && memory.is_none() {
        None
    } else {
        Some(OciResources { cpu, memory })
    }
}

fn write_oci_bundle(bundle_dir: &Path, spec: &OciSpec) -> Result<()> {
    std::fs::create_dir_all(bundle_dir.join("rootfs"))
        .with_context(|| format!("creating OCI bundle {}", bundle_dir.display()))?;
    let raw = serde_json::to_vec_pretty(spec).context("serializing OCI spec")?;
    std::fs::write(bundle_dir.join("config.json"), raw)
        .with_context(|| format!("writing OCI config.json in {}", bundle_dir.display()))?;
    Ok(())
}

fn labels_match(labels: &BTreeMap<String, String>, selector: &BTreeMap<String, String>) -> bool {
    selector.iter().all(|(k, v)| labels.get(k) == Some(v))
}
