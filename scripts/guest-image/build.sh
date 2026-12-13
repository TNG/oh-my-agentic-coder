#!/usr/bin/env bash
# Builds the guest bundle for omac's microvm runtime (experimental, macOS on
# Apple silicon) into $OMAC_MICROVM_IMAGE, default
# ~/.local/share/omac/microvm:
#
#   Image           Linux kernel, uncompressed arm64, vsock and 9P built in
#   rootfs.img      Debian root disk: Docker, git, Node.js, sudo, OpenCode
#   initramfs.cpio  this checkout's omac, built for Linux, as /init
#   BUNDLE          versions of the above
#
# The kernel and the root disk are built in Docker (Docker Desktop must be
# running). The initramfs must match the omac on the Mac, so rebuild it
# after every change to omac:
#
#   scripts/guest-image/build.sh                   # everything (~15 min the first time)
#   scripts/guest-image/build.sh --initramfs-only  # seconds
#
# KERNEL_SERIES (6.12) selects the kernel series, whose newest release is
# built. OPENCODE_VERSION defaults to the version of the OpenCode on this
# Mac. Run from the repository root.
set -euo pipefail

die() { echo "guest-image: $*" >&2; exit 1; }

[[ "$(uname -s)" == Darwin && "$(uname -m)" == arm64 ]] || die "Apple silicon Mac only"
[[ -f go.mod && -d internal/microvm ]] || die "run from the repository root"

MODE=all
case "${1:-}" in
  "") ;;
  --initramfs-only) MODE=initramfs ;;
  *) die "usage: build.sh [--initramfs-only]" ;;
esac

OUT="${OMAC_MICROVM_IMAGE:-${XDG_DATA_HOME:-$HOME/.local/share}/omac/microvm}"
KERNEL_SERIES="${KERNEL_SERIES:-6.12}"
if [[ -z "${OPENCODE_VERSION:-}" ]] && command -v opencode >/dev/null; then
  OPENCODE_VERSION="$(opencode --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
fi
OPENCODE_VERSION="${OPENCODE_VERSION:-latest}"
mkdir -p "$OUT"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

build_initramfs() {
  echo "guest-image: initramfs (omac for Linux)"
  GOOS=linux GOARCH=arm64 CGO_ENABLED=0 GOFLAGS=-buildvcs=false go build -o "$WORK/omac" ./cmd/omac
  GOFLAGS=-buildvcs=false go run ./scripts/guest-image/mkinitramfs -init "$WORK/omac" -o "$OUT/initramfs.cpio.tmp"
  mv "$OUT/initramfs.cpio.tmp" "$OUT/initramfs.cpio"
}

require_docker() {
  command -v docker >/dev/null || die "docker not found"
  docker info >/dev/null 2>&1 || die "Docker is not running; start Docker Desktop first"
}

# Every option the guest needs is built in and checked after olddefconfig:
# an option whose dependency is a module silently becomes a module too, and
# the guest has no modules.
build_kernel() {
  require_docker
  echo "guest-image: kernel (newest Linux $KERNEL_SERIES)"
  docker run --rm --platform linux/arm64 -v "$WORK:/out" -e SERIES="$KERNEL_SERIES" \
    -e DEBIAN_FRONTEND=noninteractive debian:trixie bash -euc '
apt-get update -qq
apt-get install -y -qq build-essential bc bison flex libssl-dev libelf-dev curl xz-utils python3 >/dev/null
cd /tmp
KV=$(curl -fsSL https://cdn.kernel.org/pub/linux/kernel/v6.x/ \
  | grep -o "linux-$SERIES\.[0-9]*\.tar\.xz" | sed "s/^linux-//; s/\.tar\.xz$//" | sort -V | tail -1)
[ -n "$KV" ] || { echo "no release of Linux $SERIES found" >&2; exit 1; }
curl -fsSL "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-$KV.tar.xz" | tar xJ
cd "linux-$KV"
make -s defconfig
REQUIRED="
  VIRTIO VIRTIO_PCI VIRTIO_MMIO VIRTIO_CONSOLE VIRTIO_BLK VIRTIO_BALLOON HW_RANDOM_VIRTIO
  VSOCKETS VIRTIO_VSOCKETS VIRTIO_VSOCKETS_COMMON
  NET_9P NET_9P_FD 9P_FS 9P_FS_POSIX_ACL FUSE_FS
  DEVTMPFS DEVTMPFS_MOUNT TMPFS BLK_DEV_INITRD EXT4_FS OVERLAY_FS
  IPV6 NAMESPACES UTS_NS IPC_NS PID_NS NET_NS USER_NS
  CGROUPS MEMCG CGROUP_PIDS CGROUP_DEVICE CGROUP_FREEZER CGROUP_SCHED CPUSETS
  SECCOMP SECCOMP_FILTER KEYS POSIX_MQUEUE
  VETH LLC STP BRIDGE NETFILTER
"
for o in $REQUIRED; do scripts/config --enable "$o"; done
make -s olddefconfig
missing=""
for o in $REQUIRED; do
  grep -q "^CONFIG_$o=y" .config || missing="$missing $o"
done
[ -z "$missing" ] || { echo "not built in:$missing" >&2; exit 1; }
make -s -j"$(nproc)" Image
cp arch/arm64/boot/Image /out/Image
cp .config /out/Image.config
echo "$KV" >/out/kernel-version
'
  mv "$WORK/Image" "$OUT/Image"
  mv "$WORK/Image.config" "$OUT/Image.config"
  cp "$WORK/kernel-version" "$OUT/.kernel-version"
}

build_rootfs() {
  require_docker
  case "$OPENCODE_VERSION" in
    1.*) opencode_pkg="opencode-ai@$OPENCODE_VERSION" ;;
    *) opencode_pkg="@opencode/cli@$OPENCODE_VERSION" ;;
  esac
  echo "guest-image: root disk (Debian, $opencode_pkg)"
  local tag=omac-microvm-rootfs
  docker build --platform linux/arm64 --build-arg "OPENCODE_PACKAGE=$opencode_pkg" -t "$tag" - <<'EOF'
FROM debian:trixie
ARG OPENCODE_PACKAGE
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends \
      ca-certificates curl git sudo bash less procps iproute2 e2fsprogs \
      openssh-client netcat-openbsd nodejs npm \
      docker.io docker-cli iptables \
 && rm -rf /var/lib/apt/lists/* \
 && npm install -g --no-fund --no-audit "${OPENCODE_PACKAGE}" \
 && opencode --version
EOF
  local cid
  cid="$(docker create --platform linux/arm64 "$tag")"
  docker export "$cid" | docker run --rm -i --platform linux/arm64 -v "$WORK:/out" \
    -e DEBIAN_FRONTEND=noninteractive debian:trixie bash -euc '
apt-get update -qq && apt-get install -y -qq e2fsprogs >/dev/null
mkdir /r && tar -x -C /r
rm -f /r/.dockerenv
printf "127.0.0.1 localhost omac\n::1 localhost\n" >/r/etc/hosts
echo omac >/r/etc/hostname
mkfs.ext4 -q -d /r -L root /out/rootfs.img 16G
'
  docker rm -f "$cid" >/dev/null
  mv "$WORK/rootfs.img" "$OUT/rootfs.img"
  echo "$opencode_pkg" >"$OUT/.rootfs-packages"
}

if [[ "$MODE" == all ]]; then
  build_kernel
  build_rootfs
fi
build_initramfs

{
  echo "kernel: Linux $(cat "$OUT/.kernel-version" 2>/dev/null || echo '?')"
  echo "root disk: Debian trixie, $(cat "$OUT/.rootfs-packages" 2>/dev/null || echo '?')"
  echo "initramfs: omac $(git describe --always --dirty 2>/dev/null || echo '?'), built $(date -u +%FT%TZ)"
} >"$OUT/BUNDLE"
echo "guest-image: done; bundle in $OUT"
cat "$OUT/BUNDLE"
