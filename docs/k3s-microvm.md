# k3s MicroVM Profile (`HANZO_VM_PROFILE=k3s`)

Moves bare-metal `k3s.service` on `dgx` into a dedicated `hanzo-vm` microVM so `hanzod` and `hanzo-engine` remain the only bare-metal host workloads.

Do not run this through `hanzo/node`'s `/v1/vm` (`daemon/src/vm_manager.rs`). `/v1/vm` serves single-owner user/org microVMs (max 4 vCPUs, 8 GiB RAM, 32 GiB disk, loopback ports `24000..=24255`). Run the system k3s VM as its own host-supervised `hanzo-vm` instance with a separate `HANZO_VM_HOME`.

## Image Build

Build off-host or on a cluster runner with a dedicated `HANZO_VM_HOME`:

```sh
cargo build -p vm-guest --target aarch64-unknown-linux-musl --release
export HANZO_VM_HOME=/data/hanzo-vm-k3s
export HANZO_VM_PROFILE=k3s
# Optional: stage pre-verified static binaries (no build-time downloads)
export K3S_BIN=/path/to/k3s
export K3S_SHA256=<64-hex-sha256>
export ZT_BIN=/path/to/zt
export ZT_SHA256=<64-hex-sha256>
./scripts/prepare-rootfs.sh --print-packages
./scripts/prepare-rootfs.sh
```

Packages added over `base` (`ca-certificates curl git iproute2 iptables nftables openssh-client jq less procps xz-utils libgomp1 libatomic1`):

- `conntrack`, `socat`, `ethtool`, `ipset`, `util-linux`, `mount`, `e2fsprogs`, `fuse-overlayfs`
- `rootfs.ext4.packages.tsv` records exact resolved Debian `trixie` versions.
- `systemd` is omitted: `initramfs` runs `exec switch_root /newroot /usr/bin/vm-guest`, so `vm-guest` is PID 1. `vm-guest` mounts `/proc`, `/sys`, `/dev`, `/dev/pts`, `/tmp`, `/dev/shm`, `/run` (`tmpfs`, `mode=0755`, `nosuid`/`nodev`), `/sys/fs/cgroup`, and `/sys/fs/bpf` (`bpf`, `nosuid`/`nodev`/`noexec`; logs a non-fatal warning if the kernel lacks `bpffs`). `/etc/machine-id` is seeded as an empty `0644` placeholder in `rootfs.ext4` and initialized by `vm-guest` at boot if missing/empty/invalid (non-fatal warning on read-only rootfs).
- `K3S_BIN` / `ZT_BIN` are optional; if either path or digest is passed, `prepare-rootfs.sh` fails closed unless both are set, valid 64-hex SHA-256, and match.
- `fuse-overlayfs` is included as a fallback; `kernel/vm_defconfig` and `kernel/vm_defconfig_x86` already build in `CONFIG_OVERLAY_FS=y` and `CONFIG_FUSE_FS=y`.

## Kernel Requirements (`kernel/vm_defconfig` & `kernel/vm_defconfig_x86`)

Both defconfigs target module-free Linux `6.12.17` (`scripts/build-kernel.sh`) and keep `CONFIG_VSOCKETS_LOOPBACK` unset.

Built in (`=y`):

- Cgroups v2 & controllers: `CGROUPS`, `CGROUP_CPUACCT`, `CGROUP_DEVICE`, `CGROUP_FREEZER`, `CGROUP_PIDS`, `CGROUP_SCHED`, `MEMCG`, `CPUSETS`, `PROC_PID_CPUSET`, `FAIR_GROUP_SCHED`, `CFS_BANDWIDTH`, `BLK_CGROUP`, `CGROUP_BPF`, `BPF`, `BPF_SYSCALL`
- Namespaces & runtime: `UTS_NS`, `IPC_NS`, `PID_NS`, `NET_NS`, `USER_NS`, `KEYS`, `SECCOMP`, `SECCOMP_FILTER`, `SYSVIPC`, `POSIX_MQUEUE`, `INOTIFY_USER`, `FHANDLE`
- Filesystems: `EXT4_FS`, `EXT4_FS_POSIX_ACL`, `OVERLAY_FS`, `FUSE_FS`, `TMPFS`, `TMPFS_POSIX_ACL`, `DEVTMPFS`, `DEVTMPFS_MOUNT`
- Networking: `VETH`, `VXLAN`, `BRIDGE`, `BRIDGE_NETFILTER`, `TUN`, `DUMMY`, `IP_ADVANCED_ROUTER`, `IP_MULTIPLE_TABLES`, `IP_ROUTE_MULTIPATH`, `IPV6_MULTIPLE_TABLES`, `NETFILTER`, `NETFILTER_CONNCOUNT`, `NETFILTER_NETLINK_LOG`, `NF_CONNTRACK`, `NF_CONNTRACK_EVENTS`, `NF_CT_NETLINK`, `NF_CONNTRACK_MARK`, `NF_LOG_{IPV4,IPV6,SYSLOG}`, `NF_NAT`, `NF_TABLES`, `NF_TABLES_INET`, `NF_TABLES_IPV4`, `NF_TABLES_IPV6`, `NF_TABLES_BRIDGE`, `NFT_BRIDGE_{META,REJECT}`, `NFT_CONNLIMIT`, `NFT_CT`, `NFT_HASH`, `NFT_LIMIT`, `NFT_LOG`, `NFT_MASQ`, `NFT_NAT`, `NFT_NUMGEN`, `NFT_QUOTA`, `NFT_REDIR`, `NFT_REJECT`, `NFT_REJECT_INET`, `NFT_COMPAT`, `IP_SET`, `IP_SET_HASH_IP`, `IP_SET_HASH_NET`, `IP_NF_{IPTABLES,FILTER,NAT,MANGLE,RAW,TARGET_MASQUERADE,TARGET_REDIRECT,TARGET_REJECT}`, `IP6_NF_{IPTABLES,FILTER,MANGLE,NAT,TARGET_MASQUERADE,TARGET_REJECT}`, `NETFILTER_XT_{CONNMARK,MARK,NAT,SET,TARGET_CONNMARK,MATCH_CONNMARK,TARGET_CT,TARGET_LOG,TARGET_MARK,MATCH_MARK,TARGET_MASQUERADE,TARGET_NFLOG,TARGET_REDIRECT,TARGET_TCPMSS,MATCH_ADDRTYPE,MATCH_BPF,MATCH_CGROUP,MATCH_COMMENT,MATCH_CONNBYTES,MATCH_CONNLIMIT,MATCH_CONNTRACK,MATCH_HASHLIMIT,MATCH_IPRANGE,MATCH_LENGTH,MATCH_LIMIT,MATCH_MAC,MATCH_MULTIPORT,MATCH_OWNER,MATCH_PKTTYPE,MATCH_RECENT,MATCH_STATE,MATCH_STATISTIC,MATCH_PHYSDEV,MATCH_TCPMSS}`, `NET_CLS`, `NET_CLS_CGROUP`, `NET_SCHED`, `NET_SCH_{FIFO,FQ,FQ_CODEL,MULTIQ}`

Confirm indirect selects in resolved `.config` on the next kernel build before canary:

- `CONFIG_NETFILTER_NETLINK` (promptless bool, auto-selected by `CONFIG_NF_TABLES` and `CONFIG_NF_CT_NETLINK`); `CONFIG_NF_CT_NETLINK=y` builds `nf_conntrack_netlink.o` (replacing the non-existent `CONFIG_NF_CONNTRACK_NETLINK` symbol), and `CONFIG_NFT_NAT=y` builds `nft_chain_nat.o` (`CONFIG_NFT_CHAIN_NAT` is not a Linux 6.12 Kconfig symbol).
- Explicitly excluded (not needed for k3s + `kube-router` `-j NFLOG` + ZeroTrust fabric): `IP_VS*`, `XFRM*` / `INET_ESP` / `NFT_XFRM`, legacy conntrack/NAT ALGs (FTP/SIP/H323/PPTP/AMANDA/IRC/NETBIOS_NS/SANE/SNMP/TFTP/GRE/L2TP), `MACVLAN`, `ARPTABLES`, `TPROXY`, `SYNPROXY`, `BLK_DEV_LOOP`, `VSOCKETS_LOOPBACK`.
- Optional depending on CNI/mode/workloads: `CONFIG_BLK_DEV_THROTTLING` (`io.max`), `CONFIG_NET_CLS_ACT`, `CONFIG_NET_CLS_BPF`, `CONFIG_NET_ACT_BPF`, `CONFIG_IPVLAN`, `CONFIG_VLAN_8021Q`, `CONFIG_INET_DIAG`, `CONFIG_NETLINK_DIAG`, `CONFIG_AUTOFS_FS`, `CONFIG_BINFMT_MISC`, `CONFIG_CRYPTO_SHA256`, `CONFIG_CRYPTO_AES`.
- `CONFIG_IP_NF_IPTABLES_LEGACY` is absent; `dgx` runs `iptables v1.8.10 (nf_tables)`.
- `CONFIG_NR_CPUS=16` on arm64 (`dgx` has 20 cores, leaving at least 4 cores for `hanzod` + `hanzo-engine`).

## Host / Guest Ports, Network & Runtime Prerequisites

Observed on `dgx` (`10.0.0.19`, `k3s v1.35.5+k3s1`, `zt v1.7.4`, `containerd://2.2.4-k3s1`):

| Component | Port / Path | Location |
| :--- | :--- | :--- |
| `hanzod` API / ZAP | `127.0.0.1:3690` | Host (stays bare-metal) |
| `hanzod` Quasar KV | `0.0.0.0:2379`, `0.0.0.0:2380` | Host (guarded by `hanzo-kine-guard.service`) |
| `zt` (`hanzo-git-ssh`) | `127.0.0.1:2224` | Host (or guest proxy via `vm-cli/src/zt.rs`; keep enrolled identity off guest disk unless guest runs its own `zt` node) |
| `k3s` apiserver / supervisor | `*:6443`, `127.0.0.1:6444` (`--lb-server-port 6445`) | Guest |
| `kubelet` | `*:10250` | Guest |
| flannel VXLAN | `udp/8472` | Guest |
| `hostNetwork` pods (`edge`, `git`, `s3-0`) | `git :2222`, `s3-0 :9000`, `edge` ingress | Guest (requires L2 tap reachability) |

- Stage 3 primitives (`--disk`, `--net-tap`, `--allow-absolute-mounts`, `--no-copy-rootfs`) are on `main` (`ec9ce59`). Graceful `--stop-timeout` / `--mount-root` remain on `feat/node-vm` (`13abb70`) if needed for cutover.
- Guest sysctls: `net.bridge.bridge-nf-call-iptables=1`, `net.ipv4.ip_forward=1`, and inotify limits matching host `/etc/sysctl.d/90-hanzo-k3s-inotify.conf`.
- Host guard services (`hanzo-kine-guard.service`, `hanzo-pod-cp-guard.service`, `hanzo-untrusted-cni-sync.sh`) stay active on the host to protect `:2379/:2380` and LAN control-plane endpoints.

## Storage & Cgroup v2 Floors

- `rootfs.ext4`: 4096 MiB sparse image (OS + `vm-guest` + optional pinned `k3s`/`zt`).
- `/var/lib/rancher/k3s` on `dgx` is `225M` (cluster state is external in Quasar KV at `http://127.0.0.1:2379,http://10.0.0.57:2379,http://10.0.0.235:2379`). Place `/var/lib/rancher/k3s` on a dedicated persistent ext4 disk (`--disk`) rather than growing `rootfs.ext4`.
- Persistent PVCs and `hostPath` volumes on `dgx` to attach/map before cutover:
  - `hanzo-block` PVCs: `s3-data-s3-0` (`500Gi`), `sql-data-sql-2` (`200Gi`), `datastore-data-datastore-0` (`100Gi`), `kv-data-kv-0` (`2Gi`)
  - `hostPath`: `/home/z/local-prod/{o11y-web,zt-data,zt-edge-data,git-data,git-github,pq-zap-tls}`, `/home/z/.local/bin/hanzo-git-lease`, `/data/archive/s3-backups`
- Note: `lux-mainnet/lux-safe-cgw` and `lux-mainnet/chain-tip` currently run under `containerd-shim-runsc-v1` (gVisor); either stage `runsc` in the guest image/disk or move them to `runc` inside the microVM.
- Host supervisor unit cgroup v2 floor (mirrors `/etc/systemd/system/k3s.service.d/{10-hanzo-infra-reserve.conf,60-budget.conf}`):

```ini
[Service]
Delegate=yes
CPUAccounting=yes
MemoryAccounting=yes
IOAccounting=yes
TasksAccounting=yes
CPUWeight=1000
IOWeight=1000
MemoryMin=2G
MemoryLow=1G
OOMScoreAdjust=-900
CPUQuota=
```

## Canary Cutover

1. **Build kernel & image off live `dgx`** (cluster runner). Verify resolved `.config` covers all required options and still omits `CONFIG_VSOCKETS_LOOPBACK`. Stage `Image`, `initramfs.cpio.gz`, `rootfs.ext4`, `rootfs.ext4.profile`, `rootfs.ext4.guest-auth`, and `rootfs.ext4.packages.tsv` in `/data/hanzo-vm-k3s`.
2. **Verify offline**: run `python3 -m unittest scripts/test_image_profiles.py` and `hanzo-vm measure` against `/data/hanzo-vm-k3s` (with `HANZO_VM_HOME=/data/hanzo-vm-k3s`).
3. **Isolated canary boot** (separate node name `dgx-vm-canary`, isolated local datastore, no live `:2379` yet, taint `NoSchedule`): verify `/proc/cgroups` / `/sys/fs/cgroup/cgroup.controllers` includes `cpuset cpu io memory pids`, `mount` shows `overlay`, `tmpfs` on `/run`, and `bpf` on `/sys/fs/bpf`, `k3s check-config` passes, `iptables --version` reports `nf_tables`, `conntrack -L` and `ipset list` succeed, `kubectl get nodes` reports `Ready`, and `SIGTERM` shuts down cleanly via `--stop-timeout`.
4. **Live cutover on `dgx`**:
   - Back up `/etc/rancher/k3s/{config.yaml,registries.yaml}`, `/etc/systemd/system/k3s.service.env`, and `/home/z/.kube/hanzo.yaml` (keep secrets in KMS/0600 paths, never git).
   - `kubectl cordon dgx` and drain non-daemonset workloads (verify `evo` + `van` maintain 2/3 Quasar quorum and healthy `cloud`, `dmz`, `sql`, `datastore`, `kv`, `s3`).
   - `systemctl stop k3s.service` on bare-metal `dgx` and confirm `:6443`, `:10250`, `udp/8472`, `:2222`, and `:9000` are free.
   - Start the supervised `hanzo-vm` k3s unit with `/etc/rancher/k3s/config.yaml` (`node-ip: 10.0.0.19`, `advertise-address: 10.0.0.19`, same TLS SANs and `--datastore-endpoint`), persistent `/var/lib/rancher/k3s` disk, and the PVC/`hostPath` attachments above.
   - Uncordon `dgx`; verify `kubectl get nodes`, `s3-0`, `sql-2`, `datastore-0`, `kv-0`, `cloud`, `dmz`, `edge`, `git`, `hanzo-dns`, `metrics-server`, and `lux-mainnet/*` are `1/1 Ready`. Confirm `hanzod` and `hanzo-engine` are the only bare-metal host workloads; only then `systemctl disable k3s.service`.

## Rollback

1. Stop the `hanzo-vm` k3s supervisor unit and wait for the VMM process group to exit (confirm attached disks are released and `:6443`, `:10250`, `udp/8472`, `:2222`, `:9000` are free).
2. Re-enable and start bare-metal k3s: `systemctl enable --now k3s.service`.
3. Verify `hanzo-pod-cp-guard.service` and `hanzo-kine-guard.service` are active and `dgx` rejoins quorum (`kubectl get nodes`, `kubectl uncordon dgx`).
4. Verify `s3-0`, `sql-2`, `datastore-0`, `kv-0`, `cloud`, `dmz`, `edge`, and `git` return `Ready`.

### ExecSync deadlines in Linux namespace workloads

For workloads sharing the guest kernel, a positive CRI ExecSync timeout
starts when the request is handled. Only this exec gets a separate process
group. The existing reaper uses a PID file descriptor when available, or
checks the owned child on older kernels, and terminates that group at the
deadline. The launcher requires util-linux `unshare --kill-child=KILL`
in the K3s image. Keep the 60-second runtime cap and allow up to one
additional second to confirm exit and finish draining both pipes. This
does not bound transport, filesystem, or kernel stalls.

A completed command reports the real exit status, including a fatal
signal. An unconfirmed exit remains an RPC error. Zero-timeout requests,
interactive sessions and main processes retain their existing behavior.
The separate native VMM path for workloads requesting their own kernel
still has its legacy wait. It needs guest-confirmed cancellation before
it can support the same shorter deadlines.

Run `cargo test --offline --locked -p hanzo-container --lib -- linux_process::timed_exec`
and the `cri_zap` Unix socket lifecycle test before qualification. On a
disposable K3s guest also verify a timed-out probe with descendants leaves
no process, open output pipe or exec record and cannot stop a neighboring
probe or main workload. Hold rollout without this guest-level check.
