//! Windows VirtualMachine backend.
//!
//! Checks Windows Hypervisor Platform (`WinHvPlatform.dll`) + WSL2 KVM and
//! drives `cloud-hypervisor` inside WSL2 with fast ext4 disk staging, a local
//! loopback TCP bridge for hybrid vsock (`CONNECT <port>\n` -> `OK <n>\n`), and
//! a raw L2 TAP-to-UDP bridge into `vm-proxy` on Windows when `--allow-net` is
//! active. All Sandbox, measurement, port-forwarding, proxy MITM, checkpoint,
//! and JSON-RPC `--stdio` logic runs natively in `hanzo-vm.exe` on Windows.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use crossbeam_channel::{bounded, Receiver, Sender};

use crate::configuration::{ConfigData, VirtualMachineConfiguration};
use crate::error::{Result, VzError};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

static VM_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmState {
    Stopped = 0,
    Running = 1,
    Paused = 2,
    Error = 3,
    Unknown = -1,
}

struct BridgeProcess {
    child: Child,
    stdin: Option<ChildStdin>,
    stopped_rx: Receiver<()>,
}

pub struct VirtualMachine {
    config: ConfigData,
    bridge: Mutex<Option<BridgeProcess>>,
    vsock_port: AtomicU16,
    state_tx: Sender<VmState>,
    state_rx: Receiver<VmState>,
    running: Arc<AtomicBool>,
    id: u64,
}

/// Convert a Windows path (`C:\Users\z\...` or `\\?\C:\...`) into a WSL `/mnt/<drive>/...` path.
pub(crate) fn win_path_to_wsl(p: &str) -> String {
    let stripped = p.strip_prefix(r"\\?\").unwrap_or(p);
    let norm = stripped.replace('\\', "/");
    let bytes = norm.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let rest = norm[2..].trim_start_matches('/');
        if rest.is_empty() {
            format!("/mnt/{drive}")
        } else {
            format!("/mnt/{drive}/{rest}")
        }
    } else {
        norm
    }
}

/// Check Windows Hypervisor Platform (`WinHvPlatform.dll`) hypervisor presence.
#[cfg(windows)]
fn whpx_present() -> bool {
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    unsafe {
        let name: Vec<u16> = "WinHvPlatform.dll\0".encode_utf16().collect();
        let module = LoadLibraryW(name.as_ptr());
        if module.is_null() {
            return false;
        }
        let proc = GetProcAddress(module, b"WHvGetCapability\0".as_ptr());
        let Some(func_ptr) = proc else {
            return false;
        };
        type WhvGetCapabilityFn = unsafe extern "system" fn(u32, *mut u32, u32, *mut u32) -> i32;
        let get_cap: WhvGetCapabilityFn = std::mem::transmute(func_ptr);
        let mut present: u32 = 0;
        let mut written: u32 = 0;
        let hr = get_cap(0, &mut present, 4, &mut written);
        hr == 0 && present != 0
    }
}

#[cfg(not(windows))]
fn whpx_present() -> bool {
    false
}

fn find_wsl_exe() -> Option<std::path::PathBuf> {
    if let Ok(sysroot) = std::env::var("SystemRoot") {
        let p = Path::new(&sysroot).join("System32").join("wsl.exe");
        if p.is_file() {
            return Some(p);
        }
    }
    let fallback = Path::new(r"C:\Windows\System32\wsl.exe");
    if fallback.is_file() {
        return Some(fallback.to_path_buf());
    }
    None
}

fn new_wsl_command(wsl: &Path) -> Command {
    let mut cmd = Command::new(wsl);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

static WSL_BASE_READY: OnceLock<std::result::Result<(), String>> = OnceLock::new();

fn ensure_wsl_prereqs(wsl: &Path, need_virtiofsd: bool) -> Result<()> {
    let base = WSL_BASE_READY.get_or_init(|| {
        let script = r#"set -e
if [ ! -e /dev/kvm ]; then
  echo "WSL2 /dev/kvm is missing — enable nestedVirtualization=true in .wslconfig" >&2
  exit 1
fi
chmod 666 /dev/kvm || true
if ! command -v python3 >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3
fi
CH_BIN=""
for p in /usr/local/bin/cloud-hypervisor /root/.local/bin/cloud-hypervisor /home/*/.local/bin/cloud-hypervisor; do
  if [ -x "$p" ]; then CH_BIN="$p"; break; fi
done
if [ -z "$CH_BIN" ] && ! command -v cloud-hypervisor >/dev/null 2>&1; then
  mkdir -p /usr/local/bin
  curl -fsSLo /usr/local/bin/cloud-hypervisor https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/v53.0/cloud-hypervisor-static
  chmod 755 /usr/local/bin/cloud-hypervisor
fi
"#;
        let mut child = new_wsl_command(wsl)
            .args(["-u", "root", "bash"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to launch wsl.exe: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(script.as_bytes());
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("waiting for wsl bootstrap: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "WSL2 hypervisor setup failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(())
    });

    if let Err(msg) = base {
        return Err(VzError::new(msg.clone()));
    }

    if need_virtiofsd {
        let fsd_script = r#"set -e
if [ ! -x /usr/libexec/virtiofsd ] && ! command -v virtiofsd >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq virtiofsd
fi
"#;
        let mut child = new_wsl_command(wsl)
            .args(["-u", "root", "bash"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| VzError::new(format!("failed to check virtiofsd in WSL2: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(fsd_script.as_bytes());
        }
        let out = child
            .wait_with_output()
            .map_err(|e| VzError::new(format!("waiting for virtiofsd check: {e}")))?;
        if !out.status.success() {
            return Err(VzError::new(format!(
                "failed to install virtiofsd in WSL2: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
    }

    Ok(())
}

const WSL_BRIDGE_PY: &str = r#"
import fcntl, hashlib, json, os, shutil, signal, socket, struct, subprocess, sys, threading, time

cfg = json.loads(sys.stdin.readline())
inst_id = cfg["inst_id"]
run_dir = f"/var/tmp/hanzo-vm-win/{inst_id}"
cache_dir = "/var/tmp/hanzo-vm-cache"
os.makedirs(run_dir, exist_ok=True)
os.makedirs(cache_dir, exist_ok=True)

def find_bin(names, extra):
    for p in extra:
        for cand in (sorted(__import__("glob").glob(p)) if "*" in p else [p]):
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
    for n in names:
        w = shutil.which(n)
        if w:
            return w
    return None

ch_bin = find_bin(["cloud-hypervisor"], [
    "/usr/local/bin/cloud-hypervisor",
    "/root/.local/bin/cloud-hypervisor",
    "/home/*/.local/bin/cloud-hypervisor",
])
if not ch_bin:
    sys.stderr.write("cloud-hypervisor binary not found in WSL2\n")
    sys.exit(1)

def stage_cached(wsl_src, tag):
    st = os.stat(wsl_src)
    key = hashlib.sha1(f"{wsl_src}:{st.st_size}:{st.st_mtime_ns}".encode()).hexdigest()[:16]
    cached = os.path.join(cache_dir, f"{tag}-{key}")
    if not os.path.exists(cached):
        tmp = f"{cached}.tmp.{os.getpid()}"
        subprocess.run(["cp", "--sparse=always", wsl_src, tmp], check=True)
        os.replace(tmp, cached)
    return cached

kernel_local = stage_cached(cfg["kernel_wsl"], "Image")
initrd_local = stage_cached(cfg["initrd_wsl"], "initrd") if cfg.get("initrd_wsl") else None

disk_local = None
disk_wsl = cfg.get("disk_wsl")
if disk_wsl:
    disk_local = os.path.join(run_dir, "rootfs.ext4")
    src_meta = cfg.get("disk_source")
    staged = False
    if src_meta and os.path.exists(src_meta["wsl_path"]):
        try:
            st = os.stat(src_meta["wsl_path"])
            if st.st_size == src_meta["size"]:
                base_cached = stage_cached(src_meta["wsl_path"], "rootfs")
                subprocess.run(["cp", "--sparse=always", base_cached, disk_local], check=True)
                target_sz = cfg["disk_size_bytes"]
                if target_sz > os.path.getsize(disk_local):
                    os.truncate(disk_local, target_sz)
                staged = True
        except Exception as e:
            sys.stderr.write(f"cache stage fallback: {e}\n")
    if not staged:
        subprocess.run(["cp", "--sparse=always", disk_wsl, disk_local], check=True)

fsd_procs = []
fs_Entries = []
if cfg["mounts"]:
    fsd_bin = find_bin(["virtiofsd"], ["/usr/libexec/virtiofsd", "/home/*/.local/bin/virtiofsd"])
    if not fsd_bin:
        sys.stderr.write("virtiofsd binary not found in WSL2\n")
        sys.exit(1)
    for m in cfg["mounts"]:
        tag = m["tag"]
        sock_p = os.path.join(run_dir, f"fs-{tag}.sock")
        log_f = open(os.path.join(run_dir, f"fs-{tag}.log"), "wb")
        p = subprocess.Popen(
            [fsd_bin, f"--socket-path={sock_p}", "--shared-dir", m["wsl_path"], "--cache", "auto", "--sandbox", "none"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=log_f
        )
        fsd_procs.append(p)
        deadline = time.monotonic() + 5.0
        while not os.path.exists(sock_p) and time.monotonic() < deadline:
            time.sleep(0.005)
        fs_Entries.append({"tag": tag, "socket": sock_p, "num_queues": 1, "queue_size": 1024})

tap_name = None
tap_fd = None
net_udp_port = cfg.get("network_udp_port")
if net_udp_port:
    TUNSETIFF = 0x400454ca
    IFF_TAP = 0x0002
    IFF_NO_PI = 0x1000
    tap_name = f"hvm{os.getpid() % 100000}"
    tap_fd = os.open("/dev/net/tun", os.O_RDWR)
    ifr = struct.pack("16sH", tap_name.encode(), IFF_TAP | IFF_NO_PI)
    fcntl.ioctl(tap_fd, TUNSETIFF, ifr)
    subprocess.run(["ip", "link", "set", tap_name, "up"], check=True)
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.bind(("127.0.0.1", 0))
    win_proxy_addr = ("127.0.0.1", int(net_udp_port))

    def tap_to_udp():
        while True:
            try:
                frame = os.read(tap_fd, 65536)
                if not frame:
                    break
                udp_sock.sendto(frame, win_proxy_addr)
            except Exception:
                break

    def udp_to_tap():
        while True:
            try:
                frame, _ = udp_sock.recvfrom(65536)
                if not frame:
                    break
                os.write(tap_fd, frame)
            except Exception:
                break

    threading.Thread(target=tap_to_udp, daemon=True).start()
    threading.Thread(target=udp_to_tap, daemon=True).start()

api_sock = os.path.join(run_dir, "ch-api.sock")
vsock_sock = os.path.join(run_dir, "vsock.sock")

ch_proc = subprocess.Popen(
    [ch_bin, "--api-socket", f"path={api_sock}"],
    stdin=subprocess.DEVNULL,
    stdout=sys.stderr if cfg.get("verbose_serial") else subprocess.DEVNULL,
    stderr=sys.stderr,
)

deadline = time.monotonic() + 5.0
while not os.path.exists(api_sock) and time.monotonic() < deadline:
    if ch_proc.poll() is not None:
        sys.stderr.write("cloud-hypervisor exited before API socket appeared\n")
        sys.exit(1)
    time.sleep(0.005)

def ch_put(ep, body_obj=None):
    body = json.dumps(body_obj).encode() if body_obj is not None else b""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10.0)
    s.connect(api_sock)
    req = f"PUT /api/v1/{ep} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body
    s.sendall(req)
    resp = b""
    while b"\r\n\r\n" not in resp:
        c = s.recv(4096)
        if not c:
            break
        resp += c
    s.close()
    head = resp.split(b"\r\n", 1)[0].decode("utf-8", "replace")
    parts = head.split()
    code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 500
    if not (200 <= code < 300):
        raise RuntimeError(f"{ep} HTTP {code}: {resp.decode('utf-8', 'replace')}")

vm_cfg = {
    "cpus": {"boot_vcpus": cfg["cpu_count"], "max_vcpus": cfg["cpu_count"]},
    "memory": {"size": cfg["memory_size"], "shared": True},
    "payload": {"kernel": kernel_local, "cmdline": cfg["command_line"]},
    "serial": {"mode": "Off"},
    "console": {"mode": "File", "file": "/proc/self/fd/1"} if cfg.get("verbose_serial") else {"mode": "Off"},
    "rng": {"src": "/dev/urandom"},
}
if initrd_local:
    vm_cfg["payload"]["initramfs"] = initrd_local
if disk_local:
    vm_cfg["disks"] = [{"path": disk_local, "readonly": cfg["disk_read_only"], "image_type": "Raw"}]
if cfg["has_socket"]:
    vm_cfg["vsock"] = {"cid": 3, "socket": vsock_sock}
if fs_Entries:
    vm_cfg["fs"] = fs_Entries
if tap_name:
    net_entry = {"tap": tap_name}
    if cfg.get("network_mac"):
        net_entry["mac"] = cfg["network_mac"]
    vm_cfg["net"] = [net_entry]

try:
    ch_put("vm.create", vm_cfg)
    ch_put("vm.boot")
except Exception as e:
    sys.stderr.write(f"cloud-hypervisor boot error: {e}\n")
    ch_proc.kill()
    sys.exit(1)

tcp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
tcp_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
tcp_srv.bind(("127.0.0.1", 0))
tcp_srv.listen(128)
bridge_port = tcp_srv.getsockname()[1]

def pipe_Half(src, dst, half_close_unix=False):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except Exception:
        pass
    try:
        dst.shutdown(socket.SHUT_WR)
    except Exception:
        pass

def handle_client(cli):
    try:
        cli.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        ux = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        ux.connect(vsock_sock)
    except Exception:
        cli.close()
        return
    t1 = threading.Thread(target=pipe_Half, args=(cli, ux), daemon=True)
    t2 = threading.Thread(target=pipe_Half, args=(ux, cli), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    cli.close()
    ux.close()

def accept_loop():
    while True:
        try:
            cli, _ = tcp_srv.accept()
            threading.Thread(target=handle_client, args=(cli,), daemon=True).start()
        except Exception:
            break

threading.Thread(target=accept_loop, daemon=True).start()

sys.stdout.write(f"HANZO_VM_READY {json.dumps({'port': bridge_port})}\n")
sys.stdout.flush()

stop_event = threading.Event()

def watch_stdin():
    try:
        for line in sys.stdin:
            cmd = line.strip()
            if cmd == "STOP":
                break
    except Exception:
        pass
    stop_event.set()

def watch_ch():
    ch_proc.wait()
    stop_event.set()

threading.Thread(target=watch_stdin, daemon=True).start()
threading.Thread(target=watch_ch, daemon=True).start()

stop_event.wait()

try:
    tcp_srv.close()
except Exception:
    pass

if ch_proc.poll() is None:
    try:
        ch_put("vm.shutdown")
        ch_put("vmm.shutdown")
    except Exception:
        pass
    try:
        ch_proc.wait(timeout=2.0)
    except Exception:
        ch_proc.kill()
        ch_proc.wait()

for p in fsd_procs:
    if p.poll() is None:
        p.kill()
        p.wait()

if tap_fd is not None:
    try:
        os.close(tap_fd)
    except Exception:
        pass
if tap_name:
    subprocess.run(["ip", "link", "del", tap_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

if disk_local and disk_wsl and cfg.get("sync_disk") and not cfg.get("disk_read_only"):
    if os.path.exists(disk_local):
        subprocess.run(["cp", "--sparse=always", disk_local, disk_wsl], check=False)
        sidecar = disk_wsl + ".source"
        if os.path.exists(sidecar):
            try:
                os.remove(sidecar)
            except Exception:
                pass

shutil.rmtree(run_dir, ignore_errors=True)
sys.stdout.write("HANZO_VM_STOPPED\n")
sys.stdout.flush()
"#;

impl VirtualMachine {
    pub fn new(config: &VirtualMachineConfiguration) -> Self {
        let inner = config.inner.borrow().clone();
        let (state_tx, state_rx) = bounded(1);
        let id = VM_SEQ.fetch_add(1, Ordering::Relaxed);
        VirtualMachine {
            config: inner,
            bridge: Mutex::new(None),
            vsock_port: AtomicU16::new(0),
            state_tx,
            state_rx,
            running: Arc::new(AtomicBool::new(false)),
            id,
        }
    }

    pub fn supported() -> bool {
        find_wsl_exe().is_some() && whpx_present()
    }

    pub fn start(&self) -> Result<()> {
        let wsl = find_wsl_exe().ok_or_else(|| {
            VzError::new("wsl.exe not found — install WSL2 (`wsl --install`) to run Linux microVMs on Windows")
        })?;
        ensure_wsl_prereqs(&wsl, !self.config.mounts.is_empty())?;

        let c = &self.config;
        let inst_id = format!("inst-{}-{}", std::process::id(), self.id);

        let mut disk_source = serde_json::Value::Null;
        let mut disk_size_bytes: u64 = 0;
        if let Some(ref disk_path) = c.disk_path {
            if let Ok(meta) = std::fs::metadata(disk_path) {
                disk_size_bytes = meta.len();
            }
            let sidecar = format!("{disk_path}.source");
            if let Ok(text) = std::fs::read_to_string(&sidecar) {
                let mut lines = text.lines();
                if let (Some(src_path), Some(sz_str)) = (lines.next(), lines.next()) {
                    if let Ok(sz) = sz_str.parse::<u64>() {
                        disk_source = serde_json::json!({
                            "wsl_path": win_path_to_wsl(src_path),
                            "size": sz,
                        });
                    }
                }
            }
        }

        let mounts: Vec<serde_json::Value> = c
            .mounts
            .iter()
            .map(|(tag, host_path, ro)| {
                serde_json::json!({
                    "tag": tag,
                    "wsl_path": win_path_to_wsl(host_path),
                    "read_only": ro,
                })
            })
            .collect();

        let mac_str = c.network_mac.map(|m| {
            format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                m[0], m[1], m[2], m[3], m[4], m[5]
            )
        });

        let payload = serde_json::json!({
            "inst_id": inst_id,
            "kernel_wsl": win_path_to_wsl(&c.kernel_path),
            "initrd_wsl": c.initrd_path.as_ref().map(|p| win_path_to_wsl(p)),
            "disk_wsl": c.disk_path.as_ref().map(|p| win_path_to_wsl(p)),
            "disk_source": disk_source,
            "disk_size_bytes": disk_size_bytes,
            "disk_read_only": c.disk_read_only,
            "sync_disk": c.sync_disk,
            "cpu_count": c.cpu_count,
            "memory_size": c.memory_size,
            "command_line": c.command_line,
            "has_socket": c.has_socket,
            "mounts": mounts,
            "network_udp_port": c.network_fd,
            "network_mac": mac_str,
            "verbose_serial": c.serial_write_fd.is_some(),
        });

        let mut child = new_wsl_command(&wsl)
            .args(["-u", "root", "python3", "-u", "-c", WSL_BRIDGE_PY])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| VzError::new(format!("failed to start WSL2 VM bridge: {e}")))?;

        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| VzError::new("missing WSL2 bridge stdin"))?;
        writeln!(stdin, "{payload}")
            .and_then(|_| stdin.flush())
            .map_err(|e| VzError::new(format!("sending config to WSL2 VM bridge: {e}")))?;

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| VzError::new("missing WSL2 bridge stdout"))?;
        let mut reader = BufReader::new(stdout);
        let mut ready_line = String::new();
        loop {
            ready_line.clear();
            let n = reader
                .read_line(&mut ready_line)
                .map_err(|e| VzError::new(format!("reading WSL2 VM bridge startup: {e}")))?;
            if n == 0 {
                let _ = child.wait();
                return Err(VzError::new(
                    "WSL2 VM bridge exited during startup — check output above",
                ));
            }
            if let Some(json_part) = ready_line.trim().strip_prefix("HANZO_VM_READY ") {
                let v: serde_json::Value = serde_json::from_str(json_part)
                    .map_err(|e| VzError::new(format!("invalid HANZO_VM_READY payload: {e}")))?;
                let port = v
                    .get("port")
                    .and_then(|p| p.as_u64())
                    .ok_or_else(|| VzError::new("missing bridge port"))? as u16;
                self.vsock_port.store(port, Ordering::Release);
                break;
            }
        }

        let (stopped_tx, stopped_rx) = bounded(1);
        let running = self.running.clone();
        let state_tx = self.state_tx.clone();
        running.store(true, Ordering::Release);
        let _ = state_tx.try_send(VmState::Running);

        std::thread::Builder::new()
            .name("hanzo-vm-win-monitor".into())
            .spawn(move || {
                let mut line = String::new();
                while let Ok(n) = reader.read_line(&mut line) {
                    if n == 0 {
                        break;
                    }
                    if line.trim() == "HANZO_VM_STOPPED" {
                        break;
                    }
                    line.clear();
                }
                running.store(false, Ordering::Release);
                let _ = state_tx.try_send(VmState::Stopped);
                let _ = stopped_tx.try_send(());
            })
            .map_err(|e| VzError::new(format!("spawn monitor thread: {e}")))?;

        *self.bridge.lock().unwrap() = Some(BridgeProcess {
            child,
            stdin: Some(stdin),
            stopped_rx,
        });

        Ok(())
    }

    pub fn stop(&self) -> Result<()> {
        let mut guard = self.bridge.lock().unwrap();
        if let Some(mut bp) = guard.take() {
            if let Some(mut stdin) = bp.stdin.take() {
                let _ = writeln!(stdin, "STOP");
                let _ = stdin.flush();
            }
            let _ = bp.stopped_rx.recv_timeout(Duration::from_secs(30));
            if bp.child.try_wait().ok().flatten().is_none() {
                let _ = bp.child.kill();
            }
            let _ = bp.child.wait();
        }
        self.running.store(false, Ordering::Release);
        let _ = self.state_tx.try_send(VmState::Stopped);
        Ok(())
    }

    pub fn state_channel(&self) -> Receiver<VmState> {
        self.state_rx.clone()
    }

    pub fn can_start(&self) -> bool {
        !self.running.load(Ordering::Acquire)
    }

    pub fn can_stop(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    pub fn can_request_stop(&self) -> bool {
        self.can_stop()
    }

    pub fn connect_to_vsock_port(&self, port: u32) -> Result<TcpStream> {
        let bridge_port = self.vsock_port.load(Ordering::Acquire);
        if bridge_port == 0 {
            return Err(VzError::new("vsock bridge is not running"));
        }
        let mut stream = TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], bridge_port)),
            Duration::from_secs(2),
        )
        .map_err(|e| VzError::new(format!("vsock bridge connect failed: {e}")))?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));

        stream
            .write_all(format!("CONNECT {port}\n").as_bytes())
            .map_err(|e| VzError::new(format!("vsock handshake send: {e}")))?;

        let mut line = Vec::with_capacity(16);
        let mut byte = [0u8; 1];
        loop {
            match stream.read(&mut byte) {
                Ok(1) => {
                    if byte[0] == b'\n' {
                        break;
                    }
                    line.push(byte[0]);
                    if line.len() > 32 {
                        return Err(VzError::new("vsock handshake: oversized response"));
                    }
                }
                Ok(_) => return Err(VzError::new("vsock connect refused (EOF)")),
                Err(e) => return Err(VzError::new(format!("vsock handshake read: {e}"))),
            }
        }
        if !line.starts_with(b"OK ") {
            return Err(VzError::new(format!(
                "vsock connect refused: {}",
                String::from_utf8_lossy(&line)
            )));
        }

        let _ = stream.set_read_timeout(None);
        Ok(stream)
    }

    pub fn state(&self) -> VmState {
        if self.running.load(Ordering::Acquire) {
            VmState::Running
        } else {
            VmState::Stopped
        }
    }
}

impl Drop for VirtualMachine {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_windows_paths_to_wsl() {
        assert_eq!(
            win_path_to_wsl(r"C:\Users\z\.hanzo\vm\Image"),
            "/mnt/c/Users/z/.hanzo/vm/Image"
        );
        assert_eq!(
            win_path_to_wsl(r"\\?\D:\work\project"),
            "/mnt/d/work/project"
        );
    }
}
