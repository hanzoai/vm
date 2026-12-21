# Hanzo VM

[![Open in Hanzo](https://hanzo.app/badges/open-in-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/vm&ref=main&action=open) [![Edit with Hanzo](https://hanzo.app/badges/edit-with-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/vm&ref=main&action=edit)

Hanzo's microVM layer. `hanzo-vm` boots a small Linux guest on the host you are
on, runs a command in it, and throws the disk away when the command exits. The
guest gets a copy-on-write clone of the root image, so packages installed and
files written inside a run never touch the host or the next run.

## Vocabulary

- **vm** — a microVM booted on a host we control. This repository.
- **sandbox** — a hosted lease of a vm with policy (`/v1/sandbox` in Hanzo
  Cloud). Not a local noun; nothing here is called a sandbox.
- **machine** — a host (Visor).

## Backends

- **macOS** — Apple Virtualization.framework. Apple Silicon only, arm64 guests
  only, no Rosetta. macOS 14 or later.
- **Linux arm64** — KVM backend (`crates/vm-linux`), hosts with `/dev/kvm`.
- **Linux x86_64** — cloud-hypervisor backend (`crates/vm-ch`), hosts with
  `/dev/kvm` plus the `cloud-hypervisor` and `virtiofsd` binaries (see
  [Linux hosts](#linux-hosts)).

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/hanzoai/vm/main/install.sh | sh
```

or build from crates.io:

```sh
cargo install hanzo-vm
```

The installer puts `hanzo-vm` in `~/.local/bin` (cargo uses `~/.cargo/bin`).
The first `hanzo-vm run` downloads the
guest image (kernel, initramfs, root filesystem) from the matching GitHub
release into `~/.hanzo/vm`; set `HANZO_VM_HOME` to put it elsewhere.

## Offline coding image

The default image stays small. For a separate grading image, build the matching
Linux guest binary first using the target in `scripts/prepare-rootfs.sh`.
Select a new, empty output directory with `HANZO_VM_HOME`. Building the
image requires a Linux builder with the dependencies listed in the script.

```sh
export HANZO_VM_HOME="$PWD/guest-coding"
export HANZO_VM_PROFILE=coding
./scripts/prepare-rootfs.sh --print-packages
./scripts/prepare-rootfs.sh
hanzo-vm measure --cpus 1 --memory 1024 --disk-size 4096 --recompute
hanzo-vm run --cpus 1 --memory 1024 --disk-size 4096 -- python3 -IB -c 'import numpy, pytest, resource'
hanzo-vm run --cpus 1 --memory 1024 --disk-size 4096 -- tmux -V
```

The build installs Python, pytest, NumPy and tmux and checks the binaries
in the guest filesystem. It records package versions in
`rootfs.ext4.packages.tsv`. Preserve that file and the measured image digest
with each run. Package resolution can change between builds.

Leave networking and host mounts disabled for grading. Check the actual
guest with the same CPU, memory and disk settings before allocating model
time. An unsuccessful boot, missing dependency or missing verifier result
is an infrastructure error. A benchmark that specifies a different image
or dependency lock still requires its prescribed environment.

## Local disk checkpoints and S3

On macOS, set `HANZO_VM_STORAGE=cas` to enable chunk storage over NBD.
Both Linux backends currently reject NBD attachments and require direct
disk mode. The named disk option `--persist` and console mode also
require direct disks. Combining either with a CAS checkpoint or the
CAS backend fails before guest startup. The optional `HANZO_VM_S3_ENDPOINT` and
`HANZO_VM_S3_BUCKET` configure an archive for changed chunks.
`HANZO_VM_S3_WRITE_MODE=best-effort` is the default. With
`HANZO_VM_S3_WRITE_MODE=required`, direct disk mode is refused,
CAS startup requires an endpoint,
and a flush or checkpoint fails if an updated chunk lacks an archive
acknowledgement. Backing reads use the host page cache and write no
chunks. An aligned full-chunk overwrite skips the read of old data.

Keep the index, parent indexes and backing image locally. Even in
required mode the archive contains only chunks. It does not publish a
portable checkpoint or capture RAM or device state.

## Portable encrypted S3 suspend and fenced second-host restore

To publish a portable, AES-256-GCM encrypted checkpoint (or full x86_64
Cloud Hypervisor memory+device+disk suspend) to native S3 with Quasar
fencing and generation certification, set `HANZO_VM_S3_ENDPOINT`,
`HANZO_VM_S3_BUCKET`, S3 credentials, and `HANZO_VM_SEAL_KEY` (plus
optional `HANZO_VM_QUASAR_ENDPOINT` to use an external Quasar service
instead of native S3 `If-None-Match: *` fencing):

```sh
# Push a portable disk-only checkpoint (certified in Quasar)
hanzo-vm checkpoint push myenv --owner org1 --json

# Push a full live memory+device+disk snapshot captured on x86_64
hanzo-vm checkpoint push myenv --owner org1 --disk ~/.hanzo/vm/disks/myenv.ext4 --snapshot-dir /tmp/snap --json

# Pull on a second host: fences the previous writer at round+1, verifies bindings & lineage
hanzo-vm checkpoint pull myenv --owner org1 --json
hanzo-vm run --from myenv -- uname -a

# Full-suspend restore on a compatible x86_64 second host
hanzo-vm checkpoint pull myenv --owner org1 --restore-dir /tmp/restored-snap --json
hanzo-vm run --restore /tmp/restored-snap -- uname -a
```

Dirty chunks upload with bounded concurrency (`HANZO_VM_S3_CONCURRENCY`,
default `8`) without holding global write locks across remote I/O. The
sealed manifest is published last after all chunks are acknowledged, and
the generation is certified in Quasar only after manifest publication.
Disk-only checkpoints and full memory+device suspends are explicitly
labeled in both manifest metadata and CLI output.

## Linux hosts

Both Linux backends need read/write access to `/dev/kvm` (membership in the
`kvm` group, or an ACL).

arm64 connects to the guest through the host's vhost-vsock device; grant
access once with:

```sh
sudo setfacl -m u:$USER:rw /dev/vhost-vsock
```

Each arm64 guest claims its own vsock address from the kernel before it boots,
keeps it across device resets, and is dialed only while its device is active.
A guest that cannot claim one fails to start; no client is ever connected to
another guest.

`/dev/vsock` is open to every user, so the address alone proves nothing. Each
run draws a random 256-bit token, hands it to the guest on its kernel command
line, and presents it as the first frame of every connection on both guest
ports (exec and port forward). The guest serves nobody who does not, and a
guest that does not acknowledge the token is refused. The token lives only in
the `hanzo-vm` process and the guest. It is not part of the measured command
line, and a snapshot of guest memory carries it.

The guest serves only the host (vsock CID 2). A process inside the guest can
read the token from `/proc/cmdline`, so a peer from any other CID is closed at
accept, and the guest kernel is built without the vsock loopback transport:
`scripts/build-kernel.sh` fails on a config that enables it, and
`scripts/prepare-rootfs.sh` refuses to stamp an image around a kernel that has
it, a kept one included.
Connections that have not yet shown the token are capped at 64 per port and
get 250 ms in all; past the cap the guest cuts loose the oldest of them for the
newest, so the newest is never the one refused, and the host retries a
connection the guest dropped for up to 10 seconds. Every host user arrives as
CID 2, so one that connects faster than the host can answer still slows the
run's own connections down, but cannot shut them out, crash the guest or read
from it. Telling host users apart needs a per-guest socket in a private
directory, as x86_64 has.

The token travels on the kernel command line, which the kernel echoes to the
console unless the guest boots `quiet`. Guests boot `quiet` at a fixed
`loglevel=4`; only `--verbose` prints the command line, on your own terminal,
and it hides the token. On x86_64 the VMM is started with only its API socket
and receives the machine, token included, over that socket in the run
directory, so the token is on no process's argument list. A snapshot's
`config.json` holds the same command line, so a snapshot directory is created
0700 and its files 0600. A restored guest is given a fresh token over the first
connection (the snapshot's own is valid for that one connection only), and a
snapshot taken from it records the fresh one. A portable checkpoint is restored
only if its `config.json` names the placeholder disk and vsock paths that
`checkpoint push` writes; any other path is refused.

A guest from before authentication answers every host user until it is
stopped, and the host only notices after it has booted. So the host boots a
disk only if a `<disk>.guest-auth` file beside it names the guest generation
this binary expects: the release image ships one for `rootfs.ext4`, and a
persistent disk or checkpoint made from a stamped image is stamped with it.
Anything older is refused before it boots; create it again. An image you built
yourself needs the stamp written by `scripts/prepare-rootfs.sh`. A checkpoint
pulled from the portable store carries no stamp, because the store does not
record which guest the disk holds: it is refused too, until you write
`hanzo-vm-guest-auth/2` to `checkpoints/NAME.ext4.guest-auth` having checked
that the image it was made from is this generation. A memory snapshot restored
with `--restore` is refused when its `config.json` carries no run token.

`hanzo-vm capabilities` prints `exclusive_guest_cid` (Linux: each guest has a
vsock address no other guest has; the kernel grants it on arm64, a lock held
until the guest stops grants it on x86_64 among one user's guests, and a memory snapshot keeps the
address it was taken with, so its restore is refused while another guest holds
it), `guest_auth` (every backend: the token, the acknowledgement, and the stamp
above), `guest_image`, the guest generation it boots, `net_tap` and
`attach` (Linux: `--net` and `--attach` below), `mount_root`
(`--mount-root`, every host) and `stop_timeout` (`--stop-timeout`, Unix). To check two
concurrent guests on a dedicated arm64 KVM worker with staged guest assets:

```sh
python3 scripts/test-arm64-isolation.py target/release/hanzo-vm /path/to/Image /path/to/rootfs.ext4
```

It opens two guests with no mounts, forwards or network, and checks distinct
boot IDs, private markers at one path, the first guest still answering after
the second exits, and instance cleanup.

While a guest runs, `python3 scripts/probe-guest-auth.py CID` run as a user that
does not hold its token checks that neither port answers a peer without it. A
live guest's CID is the peer address `ss -H -A vsock` shows for a running
request.

x86_64 drives release binaries of cloud-hypervisor (verified with v53.0) and
virtiofsd (verified with 1.10.0), looked up on `PATH` and in `~/.local/bin`:

```sh
curl -fsSLo ~/.local/bin/cloud-hypervisor \
  https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/v53.0/cloud-hypervisor-static
chmod +x ~/.local/bin/cloud-hypervisor
sudo apt install virtiofsd   # Debian/Ubuntu; installs /usr/libexec/virtiofsd
install -m 755 /usr/libexec/virtiofsd ~/.local/bin/virtiofsd
```

## Usage

```sh
# Interactive shell
hanzo-vm run

# Run a command
hanzo-vm run -- echo hello

# With network access to the public internet (never the host, its LAN, or
# cloud metadata)
hanzo-vm run --allow-net

# Restrict to specific hosts
hanzo-vm run --allow-net --allow-host api.openai.com --allow-host registry.npmjs.org

# Use a specific DNS resolver
hanzo-vm run --allow-net --dns-resolver 1.1.1.1 -- curl https://example.com

# Custom resources
hanzo-vm run --cpus 4 --memory 4096 --disk-size 8192 -- make -j4
```

### Directory mounts

Host directories are shared into the guest over VirtioFS. A mount is read-only
by default; guest writes land in a tmpfs overlay that disappears with the vm.
Append `:rw` to write through to the host, which also needs
`--allow-host-writes`. Only paths under the current directory can be mounted.
`--mount-root DIR` names another directory to hold them in, and `/` to mount
any absolute path (see below).

```sh
# Read-only: the write stays in the overlay
hanzo-vm run --mount ./src:/workspace -- touch /workspace/test.txt
ls ./src/test.txt   # not found

# Read-write: the write reaches the host
hanzo-vm run --allow-host-writes --mount ./src:/workspace:rw -- touch /workspace/test.txt
ls ./src/test.txt   # found

# Several mounts
hanzo-vm run --mount ./src:/workspace --mount ./data:/data -- sh
```

Mounts can also be listed in `vm.json` (see [Config file](#config-file)).

`--mount-root DIR` replaces the current directory as the one every mount's host
path must lie under, so a run started from `/` or from elsewhere can mount
absolute paths. `DIR` is absolute and already canonical: a relative path, a
symlink, or a path with `..` is refused, and `/` is allowed here and nowhere
else. Mounting `/` itself stays refused, a writable mount still needs
`--allow-host-writes`, and a wider root widens what a guest can read of the
host, so name the narrowest one. Only the command line sets it: a `vm.json`
that names `mount_root` is refused, and beside `--mount-root` so is one that
names `mounts`, `allow_host_writes` or `attach`.

```sh
hanzo-vm run --mount-root /var/lib --mount /var/lib/rancher:/var/lib/rancher -- sh
```

### Port forwarding

Host ports are forwarded to guest ports over vsock, so this works without
`--allow-net` and without a network device in the guest.

```sh
# Install python3 into a checkpoint, then serve from it
hanzo-vm checkpoint create py --allow-net -- apt-get install -y python3
hanzo-vm run --from py -p 8080:8000 -- python3 -m http.server 8000

# From the host, in another terminal
curl http://127.0.0.1:8080/

# Several ports
hanzo-vm run -p 8080:80 -p 8443:443 -- nginx
```

Port forwards can also be listed in `vm.json`.

### A network of its own

`--net` puts the guest on a TAP interface as its only NIC, on whatever LAN the
TAP is bridged to, with the address you give it. Create the TAP once, as root,
owned by the user that runs the VM, and bring it up (bridge it, route it, as
the LAN needs); attaching it takes no privilege and `hanzo-vm` never creates
or configures host networking:

```sh
sudo ip tuntap add dev hvtap0 mode tap user "$USER"
sudo ip link set hvtap0 master br0 up

hanzo-vm run --net tap=hvtap0,mac=02:00:00:00:00:10,ip=10.1.2.10/24,gw=10.1.2.1,dns=10.1.2.2 -- ip addr
```

`tap`, `mac`, `ip` and `gw` are required; `dns` is optional. The MAC is the
guest NIC's and must be unicast. The guest is told its configuration on the
kernel command line as `hanzo.net=ADDR/PREFIX,GATEWAY[,DNS]` (so `hanzo-vm
measure` states it), brings `eth0` up, adds the address and a default route
(with a host route to the gateway first when it is outside the subnet) and
writes `/etc/resolv.conf` when `dns` is given. A guest that is given
`hanzo.net` never takes the proxy's `10.0.0.2` address.

A guest image from before `hanzo.net` ignores it and keeps `10.0.0.2`, which on
a LAN is an address nobody gave it. So after boot `hanzo-vm` asks the guest
for its `eth0` address and default route; one that does not show the address
and gateway it was given is stopped and the run fails, before any command
runs. Boot an image that reads `hanzo.net` (or recreate the persistent disk
from one).

On arm64 the NIC drops any frame whose Ethernet source MAC is not its own,
and that is all it checks: not ARP, not the IP source. On x86_64
cloud-hypervisor checks nothing. So a guest can claim another IP on the LAN,
and on x86_64 another MAC, and anything the bridge shares with other machines
must be held to the TAP's MAC and IP there: nftables `bridge` rules (or
`ebtables`) on the TAP's port that accept only the MAC and address given here.

A TAP guest is not behind the filtering proxy, so `--net` cannot be combined
with `--allow-net`, `--zt` and the other `--zt-*` flags, `--secret`,
`--allow-host`, `--dns-resolver` or `--expose-host`, nor with `allow_net`,
`secrets`, `network`, `expose_host` or `zero_trust` in `vm.json`: the run is
refused before anything starts. Port forwards and mounts still work. Linux
only. On arm64 the VMM reads and writes the TAP itself; on x86_64 the TAP is
handed to cloud-hypervisor by name, which opens it.

### Attached disks

`--attach PATH` gives the guest an extra disk after the root disk: `/dev/vdb`,
then `/dev/vdc`, in the order the flags are given (flags first, then `attach`
in `vm.json`). `PATH:ro` attaches it read-only. The path is a regular file or a
block device the user can open; it is written in place, never copy-on-write,
never discarded and never deleted. A missing path, a directory, the same disk
twice (by any link) and the disk the VM boots from (`--rootfs`, `--from`,
`--persist`) are refused.

Each attached disk, and a `--persist` root, is held with `flock` for as long as
the VM runs: exclusively when the guest can write it, shared when it is `:ro`.
A second `hanzo-vm` that would write it, or attach it beside a writer, is
refused before anything starts, because two guests on one ext4 corrupt it. The
lock is advisory and binds `hanzo-vm`s, not other programs; a block device the
guest can write is also opened `O_EXCL`, which the kernel refuses while it is
mounted. The guest sees a block device at its real size. Two first runs of one
new `--persist NAME` at once race to create its disk: at most one proceeds and
the other fails, so make the first run alone.

```sh
truncate -s 10G data.img && mke2fs -F -t ext4 data.img
hanzo-vm run --attach data.img --attach /dev/vg0/logs:ro -- \
  sh -c 'mount /dev/vdb /mnt && echo ok > /mnt/x && sync'
```

Disks are durable. The guest sees a write-back cache with flush support:
every guest flush (`fsync`, `sync`, unmount) reaches the file as an `fsync`
on arm64 (`VIRTIO_BLK_F_FLUSH`) and on x86_64 through cloud-hypervisor, which
serves flush the same way; a run with a writable attached disk or a
`--persist` disk makes the guest `sync` before the VM stops, and the host
`fsync`s those files after it has. On arm64 the `fsync` is made while the VMM
holds its device bus, so a slow disk stalls the guest's other virtio devices
for the length of the flush; that is the price of a flush that is simple and
ordered.

### Stopping

A run with no terminal on stdin, and `--stdio`, stops on SIGTERM or SIGINT:
the command gets SIGTERM (its whole process group), `--stop-timeout SECS`
(default 60) to finish, and then the VM is stopped with its disks flushed as
above. A second signal ends the wait early. The exit status is 0 when the
command ended within the timeout after being asked to with 0 or 143, its own
status if it ended with another, 143 when it did not end, and the command's own
status when nobody asked. A command the guest reports killed by a signal
(including one the kernel killed for memory) exits 137, never 0, and a guest
that goes away without reporting a status exits 255. A write to a closed or
full stdout loses output and nothing else: the status still comes. The
guest's `sync` before the VM stops is waited for at most five minutes, and a
run still going `--stop-timeout` plus a minute after the first signal is ended
by the signal itself. The signals are taken by handlers that block nothing, so
the VMM and every other process started keeps the default action. A signal that
arrives while the VM boots, before the command is watched, stops the VM and
removes the run's instance directory, then ends the process as it always did;
one that arrives while the VM is being started still ends the process at once.
In `--stdio` mode the signal is handled between requests, since an `exec`
request holds the loop until it returns, and it is sent to every spawned
process.

`--restore DIR` brings back the devices its snapshot was taken with, so
`--attach`, `--net` and `--persist` are refused beside it, and `vm.json` is not
read.

Under systemd the default `KillMode=control-group` also signals
cloud-hypervisor and the file servers, which have no graceful stop: use
`KillMode=mixed` and a `TimeoutStopSec` longer than `--stop-timeout` plus a
minute.

### Checkpoints

A checkpoint saves the disk after a command so later runs start from it.

```sh
# Build an environment and save it
hanzo-vm checkpoint create myenv --allow-net -- sh -c 'apt-get install -y python3 gcc'

# Run from it; changes made during the run are discarded
hanzo-vm run --from myenv -- python3 script.py

# Branch from an existing checkpoint
hanzo-vm checkpoint create myenv2 --from myenv --allow-net -- sh -c 'pip install numpy'

# List and delete
hanzo-vm checkpoint list
hanzo-vm checkpoint delete myenv
```

### Boot benchmark

Run this on a Linux host with read/write access to `/dev/kvm` or on Apple
Silicon macOS. Install Python 3 and `/usr/bin/time` (GNU time on Linux).
A source build also needs CMake, a C/C++ compiler, and libclang with its headers.

```sh
cargo build --release --locked
cargo test --locked
python3 scripts/benchmark-boot.py --binary ./target/release/hanzo-vm --warmups 10 --runs 100 --pause-resume-runs 20 > boot.csv
```

The harness records each lifecycle mode separately so disk-backed reboots are
never conflated with live memory restore:

- `cold`: fresh cold-boot from the base rootfs image.
- `disk_checkpoint_reboot`: fresh cold-boot from a saved `--from` disk checkpoint (verified by a rootfs marker file).
- `memory_snapshot_restore`: live memory+device snapshot restore via `hanzo-vm run --restore <dir>` (supported on Linux x86_64 Cloud Hypervisor; explicitly reported as `unavailable` elsewhere).
- `in_place_pause_resume`: live VM `pause` -> `resume` -> `exec` latency over `--stdio` JSON-RPC (when `--pause-resume-runs > 0`).

Raw per-iteration samples go to stdout as CSV (`guest_ready_ms`, `command_done_ms`,
`stop_reclaim_ms`, `wall_ms`, `peak_child_rss_bytes`). Per-mode `p50`/`p95`/`p99`,
failed run counts, and host metadata go to stderr (and optionally `--json-out`).
The harness unit tests run without `/dev/kvm`:

```sh
python3 -m unittest scripts/test_benchmark_boot.py
```

### Measurement

`hanzo-vm measure` states what a boot would be — the kernel, the command line
the kernel is given, the root image and the machine's shape — as SHA-384
digests folded into one extend-only register:

```text
e_i     = SHA-384( name_i ‖ 0x00 ‖ SHA-384(content_i) )
R_0     = 0…0                                   (48 zero bytes)
R_{i+1} = SHA-384( R_i ‖ e_i )
```

```sh
hanzo-vm measure                      # the base image
hanzo-vm measure --from k3s --cpus 4  # a checkpoint, at the shape it will boot
hanzo-vm measure --recompute          # read the images again, ignoring cached digests
```

Only content is hashed; the path a file was read from is printed for the
reader and never enters a digest, so the same assets measure identically on
every machine that holds them. A file digest is an ordinary SHA-384 — `shasum
-a 384 ~/.hanzo/vm/Image` prints the `kernel` event's digest. Digests are
remembered against each image's device, inode, length and mtime, so a boot
measures in milliseconds instead of re-reading gigabytes; `--recompute` skips
the cache.

The fold is the rule Intel TDX applies to a runtime measurement register
(`RTMR := SHA-384(RTMR ‖ 48 bytes)`), and SHA-384 is the digest both TDX
registers and the AMD SEV-SNP launch measurement use.

`run --stdio` reports the launch register as a `measurement` notification
before it says `ready`, so a driver measures what it received rather than
what it asked for, and can extend a second register with whatever it then
deploys. `SHA-512(launch ‖ workload)` — the `bind` field — is 64 bytes, the
width of the caller field in both a SEV-SNP attestation report and a TDX
TDREPORT; the `attest` method sends those bytes into the guest, which asks
`/dev/sev-guest` or `/dev/tdx_guest` for a report over them. On hardware
without either device the answer is `"platform": "none"`, which is what all
three machines this was built on answer.

### Secrets

A secret never enters the guest. The guest sees a random placeholder in the
named environment variable; the host-side proxy substitutes the real value only
on HTTPS requests to the listed hosts.

```sh
hanzo-vm run --allow-net --secret API_KEY=OPENAI_API_KEY@api.openai.com -- curl https://api.openai.com/v1/models

hanzo-vm run --allow-net \
  --secret API_KEY=OPENAI_API_KEY@api.openai.com \
  --secret GH_TOKEN=GITHUB_TOKEN@api.github.com \
  -- sh
```

Format: `NAME=ENV_VAR@host1,host2`. `NAME` is the variable the guest sees,
`ENV_VAR` is the host variable holding the real value, and the hosts are where
the proxy substitutes it. A secret in `vm.json` can instead name a `command`
that mints the value and is re-run as it expires; see
[docs/rfcs/0002-refreshable-secrets.md](docs/rfcs/0002-refreshable-secrets.md).

### Config file

`hanzo-vm` reads `vm.json` from the current directory, or the file given by
`--config`. Every field is optional and flags take precedence.

```json
{
  "cpus": 4,
  "memory": 4096,
  "disk_size": 8192,
  "allow_net": true,
  "ports": ["8080:80"],
  "mounts": ["./src:/workspace", "./data:/data"],
  "command": ["python", "script.py"],
  "secrets": {
    "API_KEY": {
      "from": "OPENAI_API_KEY",
      "hosts": ["api.openai.com"]
    }
  },
  "network": {
    "allow": ["api.openai.com", "registry.npmjs.org"]
  }
}
```

`net` and `attach` take the same strings as their flags (`"net":
"tap=hvtap0,mac=...,ip=...,gw=..."`, `"attach": ["data.img", "/dev/vg0/logs:ro"]`).

`network.allow` restricts which hosts the guest can reach; omit it to allow the
public internet. Loopback, private and link-local ranges (including the cloud
metadata address) and the host's own addresses are reachable only when an entry
names them: an IPv4 address, or a domain written out in full, which may then
resolve to one. A wildcard entry never opens them.

An entry opens every port of the addresses it covers; entries carry no port.
The host's own addresses are the ones on its interfaces. A public address that
reaches the host by NAT (an elastic IP, a port forward on a router) is on no
interface, so no check on the host can tell it from the internet: a guest can
dial it and reach the host's services that listen on all addresses. On such a
host give the guest an allowlist, which admits only the addresses of the names
it lists, or bind those services to a private address.

## SDK

`crates/vm-sdk` is the async Rust API over the same vm. `packages/sdk` is the
TypeScript package `@hanzo/vm`, which drives the `hanzo-vm` binary in
`--stdio` mode; see [packages/sdk/README.md](packages/sdk/README.md).

## Building from source

```sh
just build       # guest (aarch64 musl) + CLI + ad-hoc codesign
just install     # release CLI to ~/.local/bin/hanzo-vm
```

The guest image is built by `scripts/prepare-rootfs.sh` (kernel via
`scripts/build-kernel.sh`); it runs natively on arm64 and x86_64 Linux hosts
(building the guest needs `musl-tools` for the musl target) and inside Docker
on macOS. CI publishes the image with every release.

## Changelog

See [CHANGELOG.md](CHANGELOG.md).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
