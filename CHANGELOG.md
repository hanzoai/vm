# Changelog

## 2.2.3

- `run --net tap=IFACE,mac=...,ip=A.B.C.D/N,gw=...[,dns=...]` puts the guest on
  a pre-created TAP as its only NIC, with that MAC and address. The TAP is
  attached without privilege and never created. The guest is told on the kernel
  command line (`hanzo.net=`), so `measure` states it. Refused beside every
  proxy flag and `vm.json` setting. arm64 reads and writes the TAP; x86_64
  hands it to cloud-hypervisor by name.
- `run --attach PATH[:ro]` (repeatable) attaches extra disks after the root, in
  order, written in place. The arm64 block device now negotiates
  `VIRTIO_BLK_F_FLUSH` and serves flush with `fsync` (other request types it
  does not serve answer `UNSUPP`), so a guest's `fsync` reaches the file; this
  covers `--persist` disks too. The host `fsync`s persistent and attached disks
  after the VM stops.
- `run --stop-timeout SECS` (default 60): SIGTERM or SIGINT asks the command
  to finish, then stops the VM with its disks flushed. Exit 0 if the command
  finished in time with 0 or 143, 143 if it did not finish. The signals are
  taken by handlers that write to a pipe and block nothing, so no process the
  run starts inherits a mask. The guest's `sync` is waited for at most five
  minutes, and a run still going `--stop-timeout` plus a minute after the first
  signal is ended.
- A TAP guest is checked after boot: it must show the address and default
  route it was given, or the VM is stopped and the run fails. An image from
  before `hanzo.net` keeps the proxy's `10.0.0.2` otherwise. The NIC drops
  frames whose source MAC is not its own.
- Attached disks and a `--persist` root are `flock`ed for the life of the VM
  (exclusive when writable, shared when `:ro`); a second writer is refused. A
  writable block device is opened `O_EXCL`. A block device is attached at its
  real size, not size 0. The block and network devices bound every guest
  address, length and descriptor chain: a transfer past the disk, a chain that
  loops, a queue that is not a power of two and an oversize packet end that
  request or are dropped, never the VMM.
- `run --mount-root DIR` holds `--mount` host paths under `DIR` (absolute and
  canonical; `/` is allowed) instead of the current directory. Command line
  only: a `vm.json` that names `mount_root` is refused, and beside the flag so
  is one that names `mounts`, `allow_host_writes` or `attach`.
- `run --restore` refuses `--attach`, `--net` and `--persist`.
- A signal before the command is watched stops the VM and removes the instance
  directory. A closed or full stdout no longer ends the wait for the command's
  status. A command that exits with a status other than the one the stop
  asked for keeps it, even after a stop request. A command the guest reports
  killed by a signal exits 137, and a guest that goes away without a status
  255; neither was 0 before.
- A guest cannot resize a queue that is ready, and a device reset clears its
  queues.
- `hanzo-vm capabilities` adds `net_tap`, `attach`, `mount_root` and `stop_timeout`.

## 2.2.2

- Every cloud-hypervisor VM has its own guest CID. They all had CID 3. The
  address comes from the allocator `vm-linux` uses (`vm_proto::cid`); an
  exclusive lock on a per-address file in a directory private to the user is the
  claim, held until the VMM has been reaped. A snapshot keeps the address its
  guest was given at boot, so its restore holds that address and is refused
  while another guest holds it. Snapshots from before allocation held no
  address and hold none now. `exclusive_guest_cid` is true on every Linux
  backend; on cloud-hypervisor it covers one user's guests.
- Pause, resume, snapshot, state and restore are in the Rust SDK
  (`AsyncSandbox`) and the TypeScript SDK (`Sandbox`, `StartOptions.restore`).
  They are the stdio methods `hanzo-vm run --stdio` already served. `vm-linux`
  pauses but does not snapshot; the macOS backend does neither.
- CI runs the workspace on the Linux pools and every script test; the macOS
  checks are the `macos.yml` dispatch workflow.

## 2.0.3

`vm-measure` compiles off unix. Its file identity was unix-only, so the `hanzo`
CLI, which links it on every target it ships, failed to build for Windows from
the day it took the crate. Off unix the identity is length and modification
time.

## 2.0.2

Two things 2.0.1 got wrong, found within the hour of publishing it by running
`hanzo up` against a real cluster on a loaded machine.

- The first connection to a guest is bounded by a minute of WALL CLOCK, not by
  a thousand attempts (about nine seconds). A guest boots in a quarter of a
  second on an idle machine and takes longer than nine on one at a load average
  past a hundred, where the error then blamed the refusal it was still retrying
  rather than the wait that had run out.
- `run --stdio` stops when its stdin closes, instead of parking in a join. The
  threads narrating a spawned process sit on vsock reads that stopping the vm
  does not reliably wake, so a vm outlived the supervisor that had already let
  go of it — still holding the forwarded ports, so the next `hanzo up` could
  not bind them. EOF on stdin is the driver leaving; there is nobody left to
  narrate to.

`Sandbox::reach`, added in 2.0.1, is gone: `wait_ready` already was it.

## 2.0.1

Measured boot. A launch can now be stated as a number before it happens, and
that number is the one a confidential-computing platform would sign for.

- New crate `vm-measure`: an extend-only SHA-384 register over an ordered log
  of what a launch loaded, the fold Intel TDX applies to an RTMR. A file
  digest is a plain SHA-384, and paths are never hashed, so the same kernel
  and root image measure identically on every machine that holds them.
  Digests are remembered against each image's device, inode, length and
  mtime — a warm measurement is milliseconds against 19 s of re-reading.
- `hanzo-vm measure` prints the document for a launch without performing it,
  at the shape (`--cpus/--memory/--disk-size`) and image (`--from`) a boot
  would use. `--recompute` ignores remembered digests.
- `run --stdio` sends a `measurement` notification carrying the launch log
  before `ready`, and answers an `attest` method: 64 bytes in, the guest's
  platform status out.
- Wire: `ATTEST_REQ`/`ATTEST_RESP` (0x60/0x61). The request payload is the 64
  bytes themselves. The guest asks `/dev/sev-guest` or `/dev/tdx_guest` — a
  report has to come from inside the guest the platform protects — and
  answers `none` where there is neither. AMD EPYC with SEV-SNP or Intel Xeon
  with TDX, under a VMM that starts such guests, is what would exercise it;
  none of macOS/VZ, the arm64 KVM backend or cloud-hypervisor does yet.
- `vm::command_line` is the one place the kernel command line is decided, so
  a measurement states the same string the hypervisor is handed.
- `boot::plan` separates resolving a launch from performing one; a
  measurement is over the source images, taken before anything is cloned.

Two things found while proving the above on a loaded host:

- `run --stdio` says `ready` when the GUEST answers, not when the VMM
  started. The two are the same on an idle machine and seconds apart on a
  busy one, and a driver that believed the second spent its first request's
  whole connect budget discovering the difference — 10 s, then a failure.
- The guest mounts `/dev/shm`. Every Linux system has one, and containerd
  bind-mounts the host's into any pod sharing the host IPC namespace: with
  nothing there it refuses to start the sandbox at all, so `kubectl debug
  node/…` and every hostIPC pod failed on a k3s running in the guest.

## 2.0.0

`cargo install hanzo-vm` now installs this CLI. The `hanzo-vm` name on
crates.io previously carried an unrelated EVM (versions up to 1.1.22, since
renamed to `hanzo-evm`); 2.0.0 takes the name over for the microVM and jumps
past those versions. No code change from 0.1.3 beyond the version.

- The library package `vm` is published as `vm-core` (the `vm` name on
  crates.io belongs to someone else); its library target is still named
  `vm`, so `use vm::…` is unchanged.
- Every crate in the workspace and the TypeScript SDK move to 2.0.0
  together; the OS image tag the CLI downloads follows the crate version
  as before.

## 0.1.3

Boot-time release: `run -- true` medians drop from 0.41/0.41/0.71 s to
0.42/0.27/0.26 s (macOS VZ / Linux x86_64 cloud-hypervisor / Linux aarch64
KVM; the macOS median was 0.58 s re-measured on the same host before these
changes).

- Throwaway work disks clone to tmpfs on non-reflink filesystems (Linux):
  no writeback, page-free teardown, multi-second stall variance gone.
  Sparse clone falls back to pread/pwrite across filesystems (kernels
  >= 5.19 refuse cross-fs `copy_file_range`).
- Quiet exec runs boot without a serial console device or `console=` —
  the guest skips the device probe and console registration; dmesg still
  captures everything. `--verbose` now names the backend's real console,
  which makes kernel output visible on the KVM backend for the first time
  (PL011 `ttyAMA0`, not `hvc0`).
- KVM device threads (vsock irq, net rx) wake on an eventfd at reset
  instead of sleeping out a poll timeout — teardown loses its 0.5 s tail.
- cloud-hypervisor sockets move to a private per-pid dir cleaned on drop;
  they no longer collide when work disks share a tmpfs directory.
- x86_64 kernel: `CONFIG_X86_X2APIC` — cloud-hypervisor describes vCPUs as
  x2apic MADT entries, so guests booted with one CPU no matter how many
  were requested. Plus `CONFIG_DEFERRED_STRUCT_PAGE_INIT` (measured win on
  x86; a wash on arm64, left off there).
- x86_64 rootfs: ships the current vm-guest — the 0.1.2 image carried an
  older build that never configured eth0, so `--allow-net` had no network.

## 0.1.2

- Linux x86_64 backend (`crates/vm-ch`): drives cloud-hypervisor over its API
  socket, virtiofsd for mounts, an in-process vhost-user-net backend for
  `--allow-net`, and hybrid vsock. Guest assets build for the host arch
  (PVH vmlinux kernel, amd64 rootfs); OS tarballs are per-arch
  (`hanzo-vm-os-<tag>-<arch>.tar.gz`), so x86_64 hosts can cold-start from
  the release.
- Sparse-aware rootfs clone on Linux: `ioctl(FICLONE)` reflink where the
  filesystem supports it, else a SEEK_DATA/SEEK_HOLE + `copy_file_range`
  sparse copy — a plain copy of the 4 GB image materializes the holes.

## 0.1.0

First release of Hanzo VM.

- `hanzo-vm run` boots a microVM on Apple Virtualization.framework (macOS,
  Apple Silicon) or the experimental KVM backend (Linux arm64) and runs a
  command in it on a copy-on-write clone of the root image.
- VirtioFS mounts (read-only with a tmpfs overlay, or `:rw` with
  `--allow-host-writes`), vsock port forwarding, disk checkpoints, a host-side
  proxy with per-host network policy and secret substitution.
- Config in `vm.json`; data in `~/.hanzo/vm` (`HANZO_VM_HOME`).
- Rust SDK `vm-sdk`; TypeScript SDK `@hanzo/vm` over `hanzo-vm run --stdio`.
