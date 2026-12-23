#!/bin/bash
# Builds the guest image into the data dir: Image (kernel), initramfs.cpio.gz,
# rootfs.ext4 (Debian, with the guest binary at /usr/bin/vm-guest).
#
# Runs natively on an arm64 Linux host. Needs: debootstrap, e2fsprogs
# (mke2fs -d), busybox-static, pax-utils (lddtree), cpio, and for the kernel
# build-essential bc flex bison libelf-dev libssl-dev curl xz-utils. debootstrap
# needs root; sudo is used when not already root. On macOS the script re-runs
# itself inside a Debian arm64 container, so only Docker is needed there.
set -euo pipefail

DEBIAN_RELEASE="trixie"
DATA_DIR="${HANZO_VM_HOME:-$HOME/.hanzo/vm}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(dirname "$SCRIPT_DIR")"
# Matches the CLI's default --disk-size so the per-run clone is never
# extended (extending an APFS clone costs ~0.5s at truncate and ~0.7s at
# delete). The image is sparse; unwritten space costs nothing on disk.
ROOTFS_SIZE_MB=4096

# Packages are installed only at image build time. The offline grading guest
# should not fetch tools or change the normal VM distribution.
PROFILE="${HANZO_VM_PROFILE:-base}"
packages=(ca-certificates curl git iproute2 iptables nftables
          openssh-client jq less procps xz-utils libgomp1 libatomic1)
case "$PROFILE" in
    base) ;;
    coding) packages+=(python3 python3-pytest python3-numpy tmux) ;;
    k3s) packages+=(conntrack socat ethtool ipset util-linux mount e2fsprogs fuse-overlayfs) ;;
    *) echo "ERROR: unknown HANZO_VM_PROFILE" >&2; exit 2 ;;
esac
if [ "${1:-}" = "--print-packages" ]; then
    printf '%s\n' "${packages[@]}"
    exit 0
fi
if [ "$PROFILE" != base ] && [ -z "${HANZO_VM_HOME:-}" ]; then
    echo "ERROR: select a separate HANZO_VM_HOME for the ${PROFILE} image" >&2
    exit 2
fi
if [ -f "${DATA_DIR}/rootfs.ext4" ]; then
    # Old unlabelled images are base images. Never silently reuse the wrong set.
    cached=base
    if [ -f "${DATA_DIR}/rootfs.ext4.profile" ]; then
        cached=$(cat "${DATA_DIR}/rootfs.ext4.profile")
    fi
    if [ "$PROFILE" != "$cached" ]; then
        echo "ERROR: cached rootfs profile differs. Use a different HANZO_VM_HOME." >&2
        exit 2
    fi
fi

# Verify optional caller-supplied static binaries before running debootstrap.
# Nothing is downloaded at build time; any binary passed in must carry a
# matching 64-hex SHA-256 digest.
verify_pinned_bin() {
    local bin_var="$1" sha_var="$2"
    local bin="${!bin_var:-}" sha="${!sha_var:-}"
    if [ -z "$bin" ] && [ -z "$sha" ]; then
        return 0
    fi
    if [ -z "$bin" ] || [ -z "$sha" ]; then
        echo "ERROR: set both ${bin_var} and ${sha_var}" >&2
        exit 2
    fi
    if ! [[ "$sha" =~ ^[0-9a-fA-F]{64}$ ]]; then
        echo "ERROR: ${sha_var} must be a 64-hex SHA-256 digest" >&2
        exit 2
    fi
    if [ ! -f "$bin" ]; then
        echo "ERROR: ${bin_var} not found at ${bin}" >&2
        exit 2
    fi
    if ! printf '%s  %s\n' "$sha" "$bin" | sha256sum -c --status -; then
        echo "ERROR: SHA-256 mismatch for ${bin}" >&2
        exit 2
    fi
}
if [ "$PROFILE" = k3s ]; then
    verify_pinned_bin K3S_BIN K3S_SHA256
    verify_pinned_bin ZT_BIN ZT_SHA256
fi

# The guest image is built for the host architecture (macOS builds arm64
# in a container below).
case "$(uname -m)" in
    x86_64) GUEST_TARGET="x86_64-unknown-linux-musl"; DEB_ARCH="amd64" ;;
    *)      GUEST_TARGET="aarch64-unknown-linux-musl"; DEB_ARCH="arm64" ;;
esac
GUEST_BINARY="${REPO_DIR}/target/${GUEST_TARGET}/release/vm-guest"

if [ ! -f "$GUEST_BINARY" ]; then
    echo "ERROR: guest binary not found at ${GUEST_BINARY}"
    echo "       Run: cargo build -p vm-guest --target ${GUEST_TARGET} --release"
    exit 1
fi

mkdir -p "$DATA_DIR"

if [ "$(uname)" = "Darwin" ]; then
    command -v docker >/dev/null || { echo "ERROR: Docker is required on macOS"; exit 1; }
    exec docker run --rm --platform linux/arm64/v8 \
        -v "${REPO_DIR}:/src:ro" -v "${DATA_DIR}:/out" -e HANZO_VM_HOME=/out -e HANZO_VM_PROFILE="$PROFILE" \
        "debian:${DEBIAN_RELEASE}-slim" /src/scripts/prepare-rootfs.sh
fi

SUDO=""
[ "$(id -u)" = 0 ] || SUDO=sudo

for tool in debootstrap mke2fs busybox lddtree cpio gcc bc flex bison curl xz; do
    if ! command -v "$tool" >/dev/null; then
        $SUDO apt-get update -qq
        $SUDO apt-get install -y -qq debootstrap e2fsprogs busybox-static pax-utils cpio \
            build-essential bc flex bison libelf-dev libssl-dev curl xz-utils ca-certificates
        break
    fi
done

if [ -f "${DATA_DIR}/Image" ]; then
    echo "==> Kernel already present."
else
    "${SCRIPT_DIR}/build-kernel.sh"
fi

# Whatever kernel this is, built just now or kept from before, it must lack the
# vsock loopback transport (see build-kernel.sh): the rootfs below is stamped
# as safe to boot, and the stamp must not vouch for a kernel that is not.
if grep -aqE 'vsock[-_]loopback' "${DATA_DIR}/Image"; then
    echo "ERROR: ${DATA_DIR}/Image has the vsock loopback transport; delete it and run again"
    exit 1
fi

WORK="$(mktemp -d)"
trap '$SUDO rm -rf "$WORK"' EXIT

if [ -f "${DATA_DIR}/initramfs.cpio.gz" ]; then
    echo "==> Initramfs already present."
else
    echo "==> Building initramfs..."
    IR="${WORK}/initramfs"
    mkdir -p "$IR"/bin "$IR"/etc "$IR"/proc "$IR"/dev "$IR"/newroot
    cp "$(command -v busybox)" "$IR/bin/busybox"
    for cmd in sh mount umount switch_root cp chmod echo ifconfig route cat; do
        ln -sf busybox "$IR/bin/$cmd"
    done
    lddtree -l /usr/sbin/e2fsck /usr/sbin/resize2fs | sort -u | cpio --quiet -pmdL "$IR"
    install -m 755 "$GUEST_BINARY" "$IR/bin/vm-guest"
    cat > "$IR/init" <<'INIT'
#!/bin/sh
mount -t proc none /proc
mount -t devtmpfs none /dev
/usr/sbin/e2fsck -p /dev/vda > /dev/null 2>&1 || true
/usr/sbin/resize2fs /dev/vda > /dev/null 2>&1 || true
mount -t ext4 /dev/vda /newroot
cp /bin/vm-guest /newroot/usr/bin/vm-guest
chmod 755 /newroot/usr/bin/vm-guest
INIT
    if [ "$PROFILE" != k3s ]; then
        cat >> "$IR/init" <<'INIT_NET'
if ifconfig eth0 up 2>/dev/null; then
    ifconfig eth0 10.0.0.2 netmask 255.255.255.0 up
    route add default gw 10.0.0.1
    echo "nameserver 10.0.0.1" > /newroot/etc/resolv.conf
fi
INIT_NET
    fi
    cat >> "$IR/init" <<'INIT_TAIL'
umount /proc
exec switch_root /newroot /usr/bin/vm-guest
INIT_TAIL
    chmod 755 "$IR/init"
    (cd "$IR" && find . | cpio -o -H newc 2>/dev/null | gzip > "${DATA_DIR}/initramfs.cpio.gz")
    echo "    Initramfs created: $(du -h "${DATA_DIR}/initramfs.cpio.gz" | cut -f1)"
fi

if [ -f "${DATA_DIR}/rootfs.ext4" ]; then
    echo "==> Rootfs already present."
else
    echo "==> Building Debian ${DEBIAN_RELEASE} rootfs (${ROOTFS_SIZE_MB}MB)..."
    ROOT="${WORK}/rootfs"
    $SUDO debootstrap --arch="$DEB_ARCH" --variant=minbase "$DEBIAN_RELEASE" "$ROOT" http://deb.debian.org/debian

    $SUDO mkdir -p "${ROOT}/etc/dpkg/dpkg.cfg.d"
    cat <<'DPKG' | $SUDO tee "${ROOT}/etc/dpkg/dpkg.cfg.d/01-nodoc" > /dev/null
path-exclude /usr/share/doc/*
path-exclude /usr/share/man/*
path-exclude /usr/share/info/*
path-exclude /usr/share/locale/*
path-include /usr/share/locale/en*
DPKG

    $SUDO env DEBIAN_FRONTEND=noninteractive LC_ALL=C TMPDIR=/tmp chroot "$ROOT" apt-get update -qq
    $SUDO env DEBIAN_FRONTEND=noninteractive LC_ALL=C TMPDIR=/tmp chroot "$ROOT" apt-get install -y -qq --no-install-recommends \
        "${packages[@]}" > /dev/null
    if [ "$PROFILE" = coding ]; then
        $SUDO chroot "$ROOT" /usr/bin/python3 -IB -c 'import numpy, pytest, resource, sys; assert sys.version_info.major == 3'
        $SUDO chroot "$ROOT" /usr/bin/tmux -V
        $SUDO chroot "$ROOT" /usr/bin/timeout 5 /bin/bash -c 'command -v git >/dev/null'
        $SUDO chroot "$ROOT" /usr/bin/dpkg-query -W -f='${binary:Package}\t${Version}\n' \
            | LC_ALL=C sort > "${DATA_DIR}/rootfs.ext4.packages.tsv"
    fi
    if [ "$PROFILE" = k3s ]; then
        $SUDO chroot "$ROOT" /usr/bin/env PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
            sh -c 'for c in iptables nft conntrack socat ethtool ipset mount e2fsck fuse-overlayfs; do command -v "$c" >/dev/null; done'
        $SUDO mkdir -p "${ROOT}/etc/rancher/k3s" "${ROOT}/var/lib/rancher/k3s" \
            "${ROOT}/var/lib/kubelet" "${ROOT}/etc/cni/net.d" "${ROOT}/opt/cni/bin" \
            "${ROOT}/sys/fs/bpf" "${ROOT}/var/lib/hanzo-zt"
        if [ -n "${K3S_BIN:-}" ]; then
            $SUDO install -m 755 "$K3S_BIN" "${ROOT}/usr/local/bin/k3s"
        fi
        if [ -n "${ZT_BIN:-}" ]; then
            $SUDO install -m 755 "$ZT_BIN" "${ROOT}/usr/local/bin/zt"
        fi
        $SUDO chroot "$ROOT" /usr/bin/dpkg-query -W -f='${binary:Package}\t${Version}\n' \
            | LC_ALL=C sort > "${DATA_DIR}/rootfs.ext4.packages.tsv"
    fi
    $SUDO rm -rf "${ROOT}/usr/share/doc/"* "${ROOT}/usr/share/man/"* "${ROOT}/usr/share/info/"*
    $SUDO find "${ROOT}/usr/share/locale" -mindepth 1 -maxdepth 1 ! -name "en*" -exec rm -rf {} + 2>/dev/null || true
    $SUDO chroot "$ROOT" apt-get clean
    $SUDO rm -rf "${ROOT}/var/lib/apt/lists/"*

    # The host boots only an image stamped as holding a guest that checks the
    # run token. The stamp is the generation the guest binary carries
    # (vm_proto::auth::GUEST_AUTH); a binary without it gets no image.
    GUEST_AUTH="hanzo-vm-guest-auth/2"
    if ! grep -aqF "$GUEST_AUTH" "$GUEST_BINARY"; then
        echo "ERROR: ${GUEST_BINARY} does not carry ${GUEST_AUTH}; rebuild vm-guest from this tree"
        exit 1
    fi

    $SUDO install -m 755 "$GUEST_BINARY" "${ROOT}/usr/bin/vm-guest"
    if [ "$PROFILE" = k3s ]; then
        ZT_BINARY="${HANZO_ZT_BINARY:-}"
        if [ -n "$ZT_BINARY" ]; then
            [ -f "$ZT_BINARY" ] || { echo "ERROR: HANZO_ZT_BINARY not found: $ZT_BINARY" >&2; exit 1; }
            $SUDO install -m 755 "$ZT_BINARY" "${ROOT}/usr/local/bin/zt"
        fi
        K3S_BINARY="${HANZO_K3S_BINARY:-}"
        if [ -n "$K3S_BINARY" ]; then
            [ -f "$K3S_BINARY" ] || { echo "ERROR: HANZO_K3S_BINARY not found: $K3S_BINARY" >&2; exit 1; }
            $SUDO install -m 755 "$K3S_BINARY" "${ROOT}/usr/local/bin/k3s"
            for link in kubectl crictl ctr; do
                $SUDO ln -sf k3s "${ROOT}/usr/local/bin/${link}"
            done
        fi
    fi
    $SUDO mkdir -p "${ROOT}/proc" "${ROOT}/sys" "${ROOT}/dev" "${ROOT}/tmp" "${ROOT}/run"
    echo "hanzo-vm" | $SUDO tee "${ROOT}/etc/hostname" > /dev/null
    printf '127.0.0.1\tlocalhost\n127.0.1.1\thanzo-vm\n::1\tlocalhost ip6-localhost ip6-loopback\n' | $SUDO tee "${ROOT}/etc/hosts" > /dev/null
    echo "nameserver 8.8.8.8" | $SUDO tee "${ROOT}/etc/resolv.conf" > /dev/null

    truncate -s "${ROOTFS_SIZE_MB}M" "${DATA_DIR}/rootfs.ext4"
    $SUDO mke2fs -q -F -t ext4 -E lazy_itable_init=0 -d "$ROOT" "${DATA_DIR}/rootfs.ext4"
    echo "    Rootfs created: $(du -h "${DATA_DIR}/rootfs.ext4" | cut -f1)"
    printf '%s\n' "$PROFILE" > "${DATA_DIR}/rootfs.ext4.profile"
    echo "$GUEST_AUTH" > "${DATA_DIR}/rootfs.ext4.guest-auth"
fi

echo ""
echo "==> Done!"
echo "    Kernel:     ${DATA_DIR}/Image"
echo "    Initramfs:  ${DATA_DIR}/initramfs.cpio.gz"
echo "    Rootfs:     ${DATA_DIR}/rootfs.ext4"
