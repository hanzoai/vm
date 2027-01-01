//! Real CNI plugin networking (`ADD` / `DEL`) and Linux netns lifecycle for `hanzo-vm` CRI.
//!
//! Zero `containerd`, zero `unsafe`. Supports standard CNI `.conflist` and `.conf` configs
//! in `/etc/cni/net.d` (or `HANZO_CNI_CONF_DIR`) and CNI plugin binaries in `/opt/cni/bin`
//! (or `HANZO_CNI_BIN_DIR`), piping `prevResult` through chained plugins and executing
//! reverse-order `DEL` on sandbox stop/remove.
//!
//! Each attachment is recorded beside host-local's leases, and its record stays
//! locked while the owning process lives. An unlocked record belongs to a process
//! that is gone: the next start releases it (CNI spec 1.0, `DEL` is idempotent).
//! A plugin that outlives its time limit is killed and its call fails.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use std::sync::{mpsc, Arc};
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cri::types::CriPodSandboxNetworkStatus;
use crate::linux_process::send_posix_signal;

/// Default CNI configuration directory.
pub const DEFAULT_CNI_CONF_DIR: &str = "/etc/cni/net.d";
/// Fallback CNI configuration directories used by k3s when `DEFAULT_CNI_CONF_DIR` is absent.
pub const K3S_CNI_CONF_DIRS: &[&str] = &[
    "/var/lib/rancher/k3s/agent/etc/cni/net.d",
    "/var/lib/hanzo/k3s/agent/etc/cni/net.d",
];
/// Default CNI plugin binary directory.
pub const DEFAULT_CNI_BIN_DIR: &str = "/opt/cni/bin";
/// Fallback CNI plugin binary directories used by k3s.
pub const K3S_CNI_BIN_DIRS: &[&str] = &[
    "/var/lib/rancher/k3s/data/current/bin",
    "/var/lib/rancher/k3s/agent/bin",
];
/// Default Linux named network namespace directory.
pub const DEFAULT_NETNS_DIR: &str = "/var/run/netns";
/// Attachment records. Beside host-local's leases (`/var/lib/cni/networks`), so
/// a record lasts exactly as long as the address it stands for.
pub const DEFAULT_CNI_RECORD_DIR: &str = "/var/lib/cni/hanzo";
/// How long one plugin call may run.
const PLUGIN_TIMEOUT: Duration = Duration::from_secs(60);
/// Default container network interface name.
pub const DEFAULT_CNI_IFNAME: &str = "eth0";

/// Parsed CNI network configuration (`.conflist` or single-plugin `.conf`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CniConfig {
    pub cni_version: String,
    pub name: String,
    pub source_path: PathBuf,
    pub plugins: Vec<Value>,
}

/// Managed network namespace handle for a Pod sandbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedNetns {
    pub name: String,
    pub path: PathBuf,
    pub managed_by_ip: bool,
}

impl ManagedNetns {
    /// True if `path` resides inside a standard host CNI netns directory accepted by `netns.rs`.
    pub fn is_approved_host_netns(&self) -> bool {
        let s = self.path.to_string_lossy();
        s.starts_with("/var/run/netns/")
            || s.starts_with("/run/netns/")
            || s.starts_with("/run/cni/")
            || s.starts_with("/var/run/cni/")
    }
}

/// Record lock held while the attachment's owner lives.
///
/// Explicitly unlocks on drop so a short-lived `fork()..execve()` child in
/// another thread cannot keep the BSD `flock` alive past owner drop.
#[derive(Debug)]
struct AttachmentLock(fs::File);

impl Drop for AttachmentLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Active CNI attachment stored on a sandbox record for reverse-order `DEL` teardown.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CniAttachment {
    pub sandbox_id: String,
    pub pod_name: String,
    pub pod_namespace: String,
    pub config: CniConfig,
    pub netns: ManagedNetns,
    pub network: CriPodSandboxNetworkStatus,
    pub last_result: Option<Value>,
    /// Lock on this attachment's record, released when the owner is gone.
    #[serde(skip)]
    lock: Option<Arc<AttachmentLock>>,
}

/// CNI plugin executor and netns manager.
#[derive(Debug, Clone)]
pub struct CniManager {
    conf_dir: PathBuf,
    bin_dirs: Vec<PathBuf>,
    preferred_netns_dir: PathBuf,
    fallback_netns_dir: PathBuf,
    records: PathBuf,
    timeout: Duration,
}

impl CniManager {
    /// Zero-config CNI manager reading `HANZO_CNI_CONF_DIR` / `HANZO_CNI_BIN_DIR`
    /// with standard Kubernetes defaults (`/etc/cni/net.d`, `/opt/cni/bin`) and
    /// k3s fallback paths when defaults are absent.
    pub fn from_env(state_dir: &Path) -> Self {
        let conf_dir = std::env::var("HANZO_CNI_CONF_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let primary = PathBuf::from(DEFAULT_CNI_CONF_DIR);
                if has_cni_conf_files(&primary) {
                    return primary;
                }
                for candidate in K3S_CNI_CONF_DIRS {
                    let p = PathBuf::from(candidate);
                    if has_cni_conf_files(&p) {
                        return p;
                    }
                }
                primary
            });
        let bin_dirs = match std::env::var("HANZO_CNI_BIN_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
        {
            Some(bin_raw) => bin_raw
                .split(':')
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .collect(),
            None => {
                let mut dirs = vec![PathBuf::from(DEFAULT_CNI_BIN_DIR)];
                for candidate in K3S_CNI_BIN_DIRS {
                    dirs.push(PathBuf::from(candidate));
                }
                dirs
            }
        };
        Self {
            conf_dir,
            bin_dirs,
            preferred_netns_dir: PathBuf::from(DEFAULT_NETNS_DIR),
            fallback_netns_dir: state_dir.join("netns"),
            records: PathBuf::from(DEFAULT_CNI_RECORD_DIR),
            timeout: PLUGIN_TIMEOUT,
        }
    }

    /// Explicit constructor for deterministic tests and custom deployments.
    pub fn new(
        conf_dir: PathBuf,
        bin_dirs: Vec<PathBuf>,
        netns_dir: PathBuf,
        records: PathBuf,
    ) -> Self {
        Self {
            conf_dir,
            bin_dirs,
            preferred_netns_dir: netns_dir.clone(),
            fallback_netns_dir: netns_dir,
            records,
            timeout: PLUGIN_TIMEOUT,
        }
    }

    /// Discover the lexicographically first `.conflist`, `.conf`, or `.json` CNI config.
    pub fn load_config(&self) -> Result<Option<CniConfig>> {
        if !self.conf_dir.is_dir() {
            tracing::debug!(
                conf_dir = %self.conf_dir.display(),
                "CNI config dir not present; skipping CNI network setup"
            );
            return Ok(None);
        }

        let mut candidates: Vec<PathBuf> = fs::read_dir(&self.conf_dir)
            .with_context(|| format!("reading CNI conf dir {}", self.conf_dir.display()))?
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && matches!(
                        p.extension().and_then(|e| e.to_str()),
                        Some("conflist" | "conf" | "json")
                    )
            })
            .collect();
        candidates.sort();

        let Some(path) = candidates.into_iter().next() else {
            tracing::debug!(
                conf_dir = %self.conf_dir.display(),
                "no CNI .conflist/.conf files found; skipping CNI network setup"
            );
            return Ok(None);
        };

        let raw =
            fs::read(&path).with_context(|| format!("reading CNI config {}", path.display()))?;
        let val: Value = serde_json::from_slice(&raw)
            .with_context(|| format!("parsing CNI config {}", path.display()))?;
        let obj = val.as_object().ok_or_else(|| {
            anyhow::anyhow!("CNI config {} must be a JSON object", path.display())
        })?;

        let cni_version = obj
            .get("cniVersion")
            .and_then(Value::as_str)
            .unwrap_or("1.0.0")
            .to_string();
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("hanzo-cni")
            .to_string();

        let plugins = if let Some(arr) = obj.get("plugins").and_then(Value::as_array) {
            ensure!(
                !arr.is_empty(),
                "CNI conflist {} has empty plugins array",
                path.display()
            );
            arr.clone()
        } else {
            ensure!(
                obj.get("type").and_then(Value::as_str).is_some(),
                "CNI conf {} missing 'type' field",
                path.display()
            );
            vec![val]
        };

        Ok(Some(CniConfig {
            cni_version,
            name,
            source_path: path,
            plugins,
        }))
    }

    /// Create a dedicated netns and run CNI `ADD` sequentially for all plugins.
    ///
    /// Returns `Ok(None)` when `host_network` is true or when no CNI config exists.
    pub fn setup_sandbox(
        &self,
        sandbox_id: &str,
        pod_name: &str,
        pod_namespace: &str,
        host_network: bool,
    ) -> Result<Option<CniAttachment>> {
        if host_network {
            tracing::debug!(sandbox_id, "host_network=true; skipping CNI ADD");
            return Ok(None);
        }
        let Some(config) = self.load_config()? else {
            return Ok(None);
        };

        let netns = create_netns(
            sandbox_id,
            &self.preferred_netns_dir,
            &self.fallback_netns_dir,
        )?;
        let cni_args = format_cni_args(sandbox_id, pod_name, pod_namespace);

        let mut attachment = CniAttachment {
            sandbox_id: sandbox_id.to_string(),
            pod_name: pod_name.to_string(),
            pod_namespace: pod_namespace.to_string(),
            config,
            netns,
            network: Default::default(),
            last_result: None,
            lock: None,
        };
        // Recorded before the first ADD, so no address is ever held unrecorded.
        if let Err(err) = self.record(&mut attachment) {
            remove_netns(&attachment.netns)?;
            return Err(err);
        }

        // ADD may reserve an address before exiting unsuccessfully or emitting
        // invalid JSON. DEL must cover the attempted plugin, not later plugins.
        for idx in 0..attachment.config.plugins.len() {
            let plugin = &attachment.config.plugins[idx];
            let result = (|| -> Result<()> {
                let plugin_type = plugin_type_name(plugin)?;
                let payload = build_plugin_stdin(
                    &attachment.config,
                    plugin,
                    attachment.last_result.as_ref(),
                )?;
                let stdout = self.exec_plugin(
                    "ADD",
                    &plugin_type,
                    sandbox_id,
                    &attachment.netns.path,
                    &cni_args,
                    &payload,
                )?;
                if !stdout.trim().is_empty() {
                    attachment.last_result =
                        Some(serde_json::from_str(&stdout).with_context(|| {
                            format!("parsing CNI ADD JSON result from plugin '{plugin_type}'")
                        })?);
                }
                Ok(())
            })();
            if let Err(err) = result {
                attachment.config.plugins.truncate(idx + 1);
                if let Err(cleanup) = self.teardown_sandbox(&attachment) {
                    return Err(err.context(format!("CNI rollback failed: {cleanup}")));
                }
                return Err(err);
            }
        }
        if let Some(result) = &attachment.last_result {
            attachment.network = extract_network_status(result);
            if let Err(err) = self.record(&mut attachment) {
                if let Err(cleanup) = self.teardown_sandbox(&attachment) {
                    return Err(err.context(format!("CNI rollback failed: {cleanup}")));
                }
                return Err(err);
            }
        }
        Ok(Some(attachment))
    }

    /// Run CNI `DEL` in reverse plugin order and remove the sandbox netns.
    pub fn teardown_sandbox(&self, attachment: &CniAttachment) -> Result<()> {
        let cni_args = format_cni_args(
            &attachment.sandbox_id,
            &attachment.pod_name,
            &attachment.pod_namespace,
        );
        let mut errors: Vec<String> = Vec::new();
        for plugin in attachment.config.plugins.iter().rev() {
            match plugin_type_name(plugin).and_then(|pt| {
                let payload = build_plugin_stdin(
                    &attachment.config,
                    plugin,
                    attachment.last_result.as_ref(),
                )?;
                self.exec_plugin(
                    "DEL",
                    &pt,
                    &attachment.sandbox_id,
                    &attachment.netns.path,
                    &cni_args,
                    &payload,
                )
            }) {
                Ok(_) => {}
                Err(err) => errors.push(err.to_string()),
            }
        }
        remove_netns(&attachment.netns)?;
        if !errors.is_empty() {
            bail!("CNI DEL errors: {}", errors.join("; "));
        }
        match fs::remove_file(self.record_path(&attachment.sandbox_id)) {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                Err(err).context("removing CNI attachment record")
            }
            _ => Ok(()),
        }
    }

    /// Release every recorded attachment whose owner is gone. A failure keeps
    /// the record for the next start and does not stop the others.
    pub fn reclaim(&self) {
        let entries = match fs::read_dir(&self.records) {
            Ok(entries) => entries,
            Err(err) => {
                if err.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(dir = %self.records.display(), error = %err, "cannot read CNI records");
                }
                return;
            }
        };
        for path in entries.flatten().map(|e| e.path()) {
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Err(err) = self.release(&path) {
                tracing::warn!(record = %path.display(), error = %format!("{err:#}"), "CNI release failed; record kept");
            }
        }
    }

    fn release(&self, path: &Path) -> Result<()> {
        let mut file = fs::File::open(path)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => return Ok(()),
            Err(fs::TryLockError::Error(err)) => return Err(err.into()),
        }
        // The owner may have replaced the record between open and lock.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if fs::metadata(path)?.ino() != file.metadata()?.ino() {
                return Ok(());
            }
        }
        let mut raw = Vec::new();
        file.read_to_end(&mut raw)?;
        let attachment: CniAttachment = serde_json::from_slice(&raw)?;
        evict(&attachment.netns)?;
        self.teardown_sandbox(&attachment)
    }

    /// Only this failed ADD's paths matter. Other runtimes share the CNI directory.
    pub(super) fn pending(&self, sandbox_id: &str) -> bool {
        self.record_path(sandbox_id).try_exists().unwrap_or(true)
            || self
                .preferred_netns_dir
                .join(sanitize_netns_name(sandbox_id))
                .try_exists()
                .unwrap_or(true)
    }

    fn record_path(&self, sandbox_id: &str) -> PathBuf {
        self.records.join(format!("{sandbox_id}.json"))
    }

    /// Atomically write the attachment's record and hold its lock.
    fn record(&self, attachment: &mut CniAttachment) -> Result<()> {
        let path = self.record_path(&attachment.sandbox_id);
        let tmp = path.with_extension("tmp");
        let raw = serde_json::to_vec(attachment)?;
        let write = || -> std::io::Result<fs::File> {
            fs::create_dir_all(&self.records)?;
            let mut file = fs::File::create(&tmp)?;
            file.lock()?;
            file.write_all(&raw)?;
            file.sync_all()?;
            fs::rename(&tmp, &path)?;
            #[cfg(unix)]
            fs::File::open(&self.records)?.sync_all()?;
            Ok(file)
        };
        let file =
            write().with_context(|| format!("recording CNI attachment {}", path.display()))?;
        attachment.lock = Some(Arc::new(AttachmentLock(file)));
        Ok(())
    }

    fn resolve_plugin_bin(&self, plugin_type: &str) -> Result<PathBuf> {
        ensure!(
            !plugin_type.is_empty()
                && !plugin_type.contains('/')
                && !plugin_type.contains('\\')
                && !plugin_type.contains(".."),
            "invalid CNI plugin type '{plugin_type}'"
        );
        for dir in &self.bin_dirs {
            let candidate = dir.join(plugin_type);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
        bail!(
            "CNI plugin '{}' not found in CNI_PATH ({})",
            plugin_type,
            self.cni_path_env()
        );
    }

    fn cni_path_env(&self) -> String {
        self.bin_dirs
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(":")
    }

    fn exec_plugin(
        &self,
        command: &str,
        plugin_type: &str,
        sandbox_id: &str,
        netns_path: &Path,
        cni_args: &str,
        stdin_json: &[u8],
    ) -> Result<String> {
        let bin = self.resolve_plugin_bin(plugin_type)?;
        let netns_path = if command == "DEL" && !netns_path.exists() {
            Path::new("")
        } else {
            netns_path
        };
        let mut child = Command::new(&bin)
            .env("CNI_COMMAND", command)
            .env("CNI_CONTAINERID", sandbox_id)
            .env("CNI_NETNS", netns_path)
            .env("CNI_IFNAME", DEFAULT_CNI_IFNAME)
            .env("CNI_PATH", self.cni_path_env())
            .env("CNI_ARGS", cni_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("spawning CNI plugin {}", bin.display()))?;

        let pid = child.id();
        let stdin = child.stdin.take();
        let payload = stdin_json.to_vec();
        let (done, wait) = mpsc::channel();
        std::thread::spawn(move || {
            let wrote = stdin.map_or(Ok(()), |mut pipe| pipe.write_all(&payload));
            let _ = done.send(child.wait_with_output().and_then(|out| wrote.map(|()| out)));
        });
        let output = match wait.recv_timeout(self.timeout) {
            Ok(output) => {
                output.with_context(|| format!("waiting for CNI plugin {}", bin.display()))?
            }
            Err(_) => {
                send_posix_signal(pid, 9);
                // Wait for the reap. A process that escaped the kill can hold the pipes.
                let _ = wait.recv_timeout(self.timeout);
                bail!(
                    "CNI plugin '{plugin_type}' ({command}) killed after {:?}",
                    self.timeout
                );
            }
        };

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        if !output.status.success() {
            bail!(
                "CNI plugin '{}' ({command}) exited with {}: stdout='{}' stderr='{}'",
                plugin_type,
                output.status,
                stdout.trim(),
                stderr.trim()
            );
        }
        Ok(stdout)
    }
}

fn format_cni_args(sandbox_id: &str, pod_name: &str, pod_namespace: &str) -> String {
    format!(
        "IgnoreUnknown=1;K8S_POD_NAME={pod_name};K8S_POD_NAMESPACE={pod_namespace};K8S_POD_INFRA_CONTAINER_ID={sandbox_id}"
    )
}

fn plugin_type_name(plugin: &Value) -> Result<String> {
    plugin
        .get("type")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .ok_or_else(|| anyhow::anyhow!("CNI plugin config missing string 'type'"))
}

fn build_plugin_stdin(
    config: &CniConfig,
    plugin: &Value,
    prev_result: Option<&Value>,
) -> Result<Vec<u8>> {
    let mut obj = plugin
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("CNI plugin entry must be a JSON object"))?
        .clone();
    obj.entry("cniVersion".to_string())
        .or_insert_with(|| Value::String(config.cni_version.clone()));
    obj.entry("name".to_string())
        .or_insert_with(|| Value::String(config.name.clone()));
    if let Some(prev) = prev_result {
        obj.insert("prevResult".to_string(), prev.clone());
    }
    Ok(serde_json::to_vec(&Value::Object(obj))?)
}

/// Extract IPv4/IPv6 Pod IPs from CNI v1.0.0 (`ips[].address`) or v0.3/v0.4 (`ip4.ip`, `ip6.ip`).
pub fn extract_network_status(result: &Value) -> CriPodSandboxNetworkStatus {
    let mut ips: Vec<String> = Vec::new();
    let mut push_ip = |raw: &str| {
        let addr = raw.split('/').next().unwrap_or(raw).trim();
        if !addr.is_empty() && !ips.iter().any(|existing| existing == addr) {
            ips.push(addr.to_string());
        }
    };

    if let Some(arr) = result.get("ips").and_then(Value::as_array) {
        for item in arr {
            if let Some(addr) = item.get("address").and_then(Value::as_str) {
                push_ip(addr);
            }
        }
    }
    if let Some(ip4) = result
        .get("ip4")
        .and_then(|v| v.get("ip"))
        .and_then(Value::as_str)
    {
        push_ip(ip4);
    }
    if let Some(ip6) = result
        .get("ip6")
        .and_then(|v| v.get("ip"))
        .and_then(Value::as_str)
    {
        push_ip(ip6);
    }

    let ip = ips.first().cloned().unwrap_or_default();
    let additional_ips = if ips.len() > 1 {
        ips[1..].to_vec()
    } else {
        Vec::new()
    };
    CriPodSandboxNetworkStatus { ip, additional_ips }
}

fn sanitize_netns_name(sandbox_id: &str) -> String {
    let clean: String = sandbox_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(40)
        .collect();
    if clean.is_empty() {
        "hanzo-sandbox".to_string()
    } else {
        format!("hanzo-{clean}")
    }
}

fn has_cni_conf_files(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|e| {
        let p = e.path();
        p.is_file()
            && matches!(
                p.extension().and_then(|ext| ext.to_str()),
                Some("conflist" | "conf" | "json")
            )
    })
}

fn create_netns(
    sandbox_id: &str,
    preferred_dir: &Path,
    _fallback_dir: &Path,
) -> Result<ManagedNetns> {
    let name = sanitize_netns_name(sandbox_id);

    #[cfg(target_os = "linux")]
    if preferred_dir == Path::new("/var/run/netns") || preferred_dir == Path::new("/run/netns") {
        let output = Command::new("ip")
            .args(["netns", "add", &name])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .with_context(|| format!("running 'ip netns add {name}' for sandbox '{sandbox_id}'"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!(
                "failed to create network namespace '{name}' for sandbox '{sandbox_id}' (exit {}): {}",
                output.status,
                stderr.trim()
            );
        }
        let path = preferred_dir.join(&name);
        ensure!(
            path.exists(),
            "ip netns add '{name}' succeeded but '{}' does not exist",
            path.display()
        );
        match Command::new("ip")
            .args(["netns", "exec", &name, "ip", "link", "set", "lo", "up"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
        {
            Ok(lo_out) if !lo_out.status.success() => {
                let stderr = String::from_utf8_lossy(&lo_out.stderr);
                tracing::warn!(
                    sandbox_id = %sandbox_id,
                    netns = %name,
                    stderr = %stderr.trim(),
                    "failed to bring up loopback interface in sandbox netns"
                );
            }
            Err(err) => {
                tracing::warn!(
                    sandbox_id = %sandbox_id,
                    netns = %name,
                    error = %err,
                    "failed to run ip link set lo up in sandbox netns"
                );
            }
            Ok(_) => {}
        }
        match Command::new("ip")
            .args([
                "netns",
                "exec",
                &name,
                "sh",
                "-c",
                "printf '0\\n' > /proc/sys/net/ipv4/ip_unprivileged_port_start",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
        {
            Ok(sys_out) if !sys_out.status.success() => {
                let stderr = String::from_utf8_lossy(&sys_out.stderr);
                tracing::warn!(
                    sandbox_id = %sandbox_id,
                    netns = %name,
                    stderr = %stderr.trim(),
                    "failed to set net.ipv4.ip_unprivileged_port_start=0 in sandbox netns"
                );
            }
            Err(err) => {
                tracing::warn!(
                    sandbox_id = %sandbox_id,
                    netns = %name,
                    error = %err,
                    "failed to configure ip_unprivileged_port_start in sandbox netns"
                );
            }
            Ok(_) => {}
        }
        return Ok(ManagedNetns {
            name,
            path,
            managed_by_ip: true,
        });
    }

    #[cfg(not(target_os = "linux"))]
    let target_dir = if preferred_dir == Path::new("/var/run/netns")
        || preferred_dir == Path::new("/run/netns")
    {
        _fallback_dir
    } else {
        preferred_dir
    };
    #[cfg(target_os = "linux")]
    let target_dir = preferred_dir;
    fs::create_dir_all(target_dir)
        .with_context(|| format!("creating netns dir {}", target_dir.display()))?;
    let path = target_dir.join(&name);
    fs::write(&path, b"").with_context(|| format!("creating netns handle {}", path.display()))?;
    Ok(ManagedNetns {
        name,
        path,
        managed_by_ip: false,
    })
}

/// Kill what still runs in a gone owner's netns. Containers outlive the runtime
/// process, and none may keep an address that is about to be released.
fn evict(netns: &ManagedNetns) -> Result<()> {
    if !netns.managed_by_ip || !netns.path.exists() {
        return Ok(());
    }
    for _ in 0..100 {
        let output = Command::new("ip")
            .args(["netns", "pids", &netns.name])
            .output()
            .with_context(|| format!("running 'ip netns pids {}'", netns.name))?;
        ensure!(
            output.status.success(),
            "'ip netns pids {}' failed: {}",
            netns.name,
            String::from_utf8_lossy(&output.stderr).trim()
        );
        let pids: Vec<u32> = String::from_utf8_lossy(&output.stdout)
            .split_whitespace()
            .filter_map(|pid| pid.parse().ok())
            .collect();
        if pids.is_empty() {
            return Ok(());
        }
        for pid in pids {
            send_posix_signal(pid, 9);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    bail!("processes remain in netns '{}'", netns.name)
}

fn remove_netns(netns: &ManagedNetns) -> Result<()> {
    if !netns.path.try_exists()? {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    if netns.managed_by_ip {
        let status = Command::new("ip")
            .args(["netns", "del", &netns.name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        ensure!(
            status.success(),
            "failed to remove network namespace {}",
            netns.name
        );
        return Ok(());
    }
    fs::remove_file(&netns.path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn degrades_gracefully_when_cni_conf_dir_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = CniManager::new(
            tmp.path().join("no-such-cni-dir"),
            vec![tmp.path().join("bin")],
            tmp.path().join("netns"),
            tmp.path().join("records"),
        );
        let att = mgr
            .setup_sandbox("sb-1", "pod-a", "default", false)
            .unwrap();
        assert!(att.is_none());
    }

    #[test]
    fn skips_cni_when_host_network_true() {
        let tmp = tempfile::tempdir().unwrap();
        let conf_dir = tmp.path().join("net.d");
        fs::create_dir_all(&conf_dir).unwrap();
        fs::write(
            conf_dir.join("10-test.conf"),
            r#"{"cniVersion":"1.0.0","name":"test","type":"missing-plugin"}"#,
        )
        .unwrap();
        let mgr = CniManager::new(
            conf_dir,
            vec![tmp.path().join("bin")],
            tmp.path().join("netns"),
            tmp.path().join("records"),
        );
        let att = mgr
            .setup_sandbox("sb-host", "pod-h", "default", true)
            .unwrap();
        assert!(att.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn failed_add_releases_only_attempted_plugins_in_reverse_order() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let trace = dir.join("trace");
        for name in ["first", "second", "unused"] {
            let bin = dir.join(name);
            fs::write(
                &bin,
                r#"#!/bin/sh
set -eu
cat >/dev/null
cd "$(dirname "$0")"
echo "${0##*/}:$CNI_COMMAND" >>trace
if [ "$CNI_COMMAND" = ADD ] && [ "${0##*/}" = second ]; then
    if [ -e fail ]; then exit 1; fi
    echo malformed
fi
"#,
            )
            .unwrap();
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::write(
            dir.join("10-test.conflist"),
            r#"{"name":"test","cniVersion":"1.0.0","plugins":[{"type":"first"},{"type":"second"},{"type":"unused"}]}"#,
        )
        .unwrap();
        let netns = dir.join("netns");
        let mgr = CniManager::new(
            dir.into(),
            vec![dir.into()],
            netns.clone(),
            dir.join("records"),
        );
        for failed in [false, true] {
            if failed {
                fs::write(dir.join("fail"), "").unwrap();
            }
            fs::write(&trace, "").unwrap();
            assert!(mgr.setup_sandbox("sb-1", "web", "ns", false).is_err());
            assert_eq!(
                fs::read_to_string(&trace).unwrap(),
                "first:ADD\nsecond:ADD\nsecond:DEL\nfirst:DEL\n"
            );
            assert!(!netns.join(sanitize_netns_name("sb-1")).exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn executes_chained_cni_add_and_reverse_del_and_parses_v1_ips() {
        let tmp = tempfile::tempdir().unwrap();
        let conf_dir = tmp.path().join("net.d");
        let bin_dir = tmp.path().join("bin");
        let netns_dir = tmp.path().join("netns");
        let trace_log = tmp.path().join("cni-trace.log");
        fs::create_dir_all(&conf_dir).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();

        let p1 = bin_dir.join("mock-bridge");
        fs::write(
            &p1,
            format!(
                "#!/bin/sh\nset -e\ncat > /dev/null\necho \"mock-bridge:$CNI_COMMAND:$CNI_IFNAME\" >> \"{}\"\nif [ \"$CNI_COMMAND\" = \"ADD\" ]; then\n  printf '{{\"cniVersion\":\"1.0.0\",\"ips\":[{{\"address\":\"10.42.0.17/24\",\"gateway\":\"10.42.0.1\"}},{{\"address\":\"fd00::17/64\"}}]}}'\nfi\n",
                trace_log.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&p1, fs::Permissions::from_mode(0o755)).unwrap();

        let p2 = bin_dir.join("mock-portmap");
        fs::write(
            &p2,
            format!(
                "#!/bin/sh\nset -e\nBODY=$(cat)\necho \"mock-portmap:$CNI_COMMAND:$CNI_IFNAME\" >> \"{}\"\nif [ \"$CNI_COMMAND\" = \"ADD\" ]; then\n  echo \"$BODY\" | grep -q '\"prevResult\"'\n  printf '{{\"cniVersion\":\"1.0.0\",\"ips\":[{{\"address\":\"10.42.0.17/24\",\"gateway\":\"10.42.0.1\"}},{{\"address\":\"fd00::17/64\"}}]}}'\nfi\n",
                trace_log.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&p2, fs::Permissions::from_mode(0o755)).unwrap();

        fs::write(
            conf_dir.join("10-hanzo.conflist"),
            serde_json::to_vec(&serde_json::json!({
                "cniVersion": "1.0.0",
                "name": "hanzo-podnet",
                "plugins": [
                    { "type": "mock-bridge", "bridge": "cni0" },
                    { "type": "mock-portmap", "capabilities": { "portMappings": true } }
                ]
            }))
            .unwrap(),
        )
        .unwrap();

        let mgr = CniManager::new(
            conf_dir,
            vec![bin_dir],
            netns_dir,
            tmp.path().join("records"),
        );
        let att = mgr
            .setup_sandbox("sb-cni-123", "web-0", "default", false)
            .unwrap()
            .expect("CNI attachment must be created");

        assert_eq!(att.network.ip, "10.42.0.17");
        assert_eq!(att.network.additional_ips, vec!["fd00::17"]);
        assert!(att.netns.path.exists());

        mgr.teardown_sandbox(&att).unwrap();
        assert!(
            !att.netns.path.exists(),
            "netns must be removed on teardown"
        );

        let lines: Vec<String> = fs::read_to_string(&trace_log)
            .unwrap()
            .lines()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            lines,
            vec![
                "mock-bridge:ADD:eth0",
                "mock-portmap:ADD:eth0",
                "mock-portmap:DEL:eth0",
                "mock-bridge:DEL:eth0",
            ]
        );
    }

    /// A plugin that leases one file per sandbox and refuses `DEL` while `fail` exists.
    #[cfg(unix)]
    fn leasing(dir: &Path) -> CniManager {
        let bin = dir.join("lease");
        fs::write(
            &bin,
            r#"#!/bin/sh
set -eu
cat >/dev/null
cd "$(dirname "$0")"
if [ "$CNI_COMMAND" = ADD ]; then
    ls records/"$CNI_CONTAINERID".json >/dev/null
    echo >"held-$CNI_CONTAINERID"
else
    if [ -e "hang-$CNI_CONTAINERID" ]; then sleep 600; fi
    test ! -e "fail-$CNI_CONTAINERID"
    rm -f "held-$CNI_CONTAINERID"
fi
"#,
        )
        .unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(
            dir.join("10-test.conf"),
            r#"{"name":"test","cniVersion":"1.0.0","type":"lease"}"#,
        )
        .unwrap();
        CniManager::new(
            dir.into(),
            vec![dir.into()],
            dir.join("netns"),
            dir.join("records"),
        )
    }

    #[cfg(unix)]
    fn start(dir: &Path, cni: CniManager) -> crate::cri::CriService {
        let runtime = crate::runtime::RuntimeManager::simulated(crate::runtime::RuntimeConfig {
            digest_cache_path: None,
            ..Default::default()
        });
        crate::cri::CriService::with_cni(Arc::new(runtime), dir.into(), cni)
    }

    /// Start a runtime and see its reclaim through.
    #[cfg(unix)]
    fn restart(dir: &Path) {
        start(dir, leasing(dir)).reclaim().join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn hung_plugin_does_not_stop_startup_and_the_record_is_retried() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        drop(
            leasing(dir)
                .setup_sandbox("sb-1", "web", "ns", false)
                .unwrap(),
        );
        fs::write(dir.join("hang-sb-1"), "").unwrap();
        let live_cni = leasing(dir);
        let mut reclaim_cni = live_cni.clone();
        reclaim_cni.timeout = Duration::from_secs(6);

        let began = std::time::Instant::now();
        let service = start(dir, reclaim_cni.clone());
        let reclaim = service.reclaim();
        let new = live_cni.setup_sandbox("sb-2", "web", "ns", false).unwrap();
        assert!(
            began.elapsed() < reclaim_cni.timeout,
            "startup waited on a plugin"
        );
        assert!(new.is_some());

        reclaim.join().unwrap();
        assert!(began.elapsed() < Duration::from_secs(30));
        assert!(dir.join("held-sb-1").exists());
        assert!(dir.join("records/sb-1.json").exists());
        assert!(
            dir.join("held-sb-2").exists(),
            "a live owner keeps its address"
        );

        fs::remove_file(dir.join("hang-sb-1")).unwrap();
        restart(dir);
        assert!(!dir.join("held-sb-1").exists());
        assert!(!dir.join("records/sb-1.json").exists());
    }

    #[cfg(unix)]
    #[test]
    fn drop_unlocks_record_even_when_open_file_description_was_cloned() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let att = leasing(dir)
            .setup_sandbox("sb-1", "web", "ns", false)
            .unwrap()
            .unwrap();
        // Mirrors a concurrent thread's fork()..execve() holding the duplicated OFD.
        let duplicated_ofd = att.lock.as_ref().unwrap().0.try_clone().unwrap();

        restart(dir);
        assert!(
            dir.join("held-sb-1").exists(),
            "a live owner keeps its address"
        );

        drop(att);
        restart(dir);
        assert!(!dir.join("held-sb-1").exists());
        assert!(!dir.join("records/sb-1.json").exists());
        drop(duplicated_ofd);
    }

    #[cfg(unix)]
    #[test]
    fn start_releases_attachments_of_a_gone_owner_only() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let att = leasing(dir)
            .setup_sandbox("sb-1", "web", "ns", false)
            .unwrap();

        restart(dir);
        assert!(
            dir.join("held-sb-1").exists(),
            "a live owner keeps its address"
        );

        drop(att);
        restart(dir);
        assert!(!dir.join("held-sb-1").exists());
        assert!(!dir.join("records/sb-1.json").exists());
    }

    #[cfg(unix)]
    #[test]
    fn failed_release_keeps_the_record_and_the_next_start_retries() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let mgr = leasing(dir);
        for id in ["sb-1", "sb-2"] {
            drop(mgr.setup_sandbox(id, "web", "ns", false).unwrap());
        }
        fs::write(dir.join("fail-sb-1"), "").unwrap();
        fs::write(dir.join("records/bad.json"), "{").unwrap();

        restart(dir);
        assert!(dir.join("held-sb-1").exists());
        assert!(dir.join("records/sb-1.json").exists());
        assert!(!dir.join("held-sb-2").exists());
        assert!(!dir.join("records/sb-2.json").exists());

        fs::remove_file(dir.join("fail-sb-1")).unwrap();
        restart(dir);
        assert!(!dir.join("held-sb-1").exists());
        assert!(!dir.join("records/sb-1.json").exists());
    }

    #[cfg(unix)]
    #[test]
    fn teardown_leaves_no_record() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = leasing(tmp.path());
        let att = mgr
            .setup_sandbox("sb-1", "web", "ns", false)
            .unwrap()
            .unwrap();
        assert!(tmp.path().join("records/sb-1.json").exists());
        mgr.teardown_sandbox(&att).unwrap();
        assert_eq!(fs::read_dir(tmp.path().join("records")).unwrap().count(), 0);
    }
}
