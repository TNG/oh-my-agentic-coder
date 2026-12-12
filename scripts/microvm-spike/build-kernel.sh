#!/usr/bin/env bash
# Builds an uncompressed arm64 Linux kernel for the microVM spike in a
# Docker container: arm64 defconfig, plus everything the spike needs built
# in (virtio console, vsock, 9P with the fd transport, FUSE) and what
# Docker inside the guest will need later. Only the Image target is built,
# so drivers that defconfig makes modules are skipped. Disabling MODULES
# instead would turn every one of them into built-in code.
#
# Every option the guest needs is listed in REQUIRED and checked after
# olddefconfig: an option whose dependency is a module (IPv6 in arm64's
# defconfig, for example) is silently turned into a module too, and the
# guest has no modules.
#
#   scripts/microvm-spike/build-kernel.sh   # writes $KERNEL (lib.sh)
set -euo pipefail

source scripts/microvm-spike/lib.sh
OUT="$SPIKE_CACHE/kernel-build"

command -v docker >/dev/null || { echo "build-kernel: docker not found" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "build-kernel: Docker is not running; start Docker Desktop first" >&2; exit 1; }
mkdir -p "$OUT"

echo "build-kernel: building Linux $KERNEL_VERSION in Docker (takes a while the first time)"
docker run --rm --platform linux/arm64 -v "$OUT:/out" -e KV="$KERNEL_VERSION" -e NAME="$KERNEL_NAME" \
  -e DEBIAN_FRONTEND=noninteractive debian:trixie bash -euc '
apt-get update -qq
apt-get install -y -qq build-essential bc bison flex libssl-dev libelf-dev curl xz-utils python3 >/dev/null
cd /tmp
case "$KV" in
  *.*.*) ;;
  *)
    # A series: take its newest release; 6.12.0 lacks the stable fixes,
    # including netfs read fixes the 9P client relies on.
    KV=$(curl -fsSL https://cdn.kernel.org/pub/linux/kernel/v6.x/ \
      | grep -o "linux-$KV\.[0-9]*\.tar\.xz" | sed "s/^linux-//; s/\.tar\.xz$//" | sort -V | tail -1)
    [ -n "$KV" ] || { echo "build-kernel: no release found" >&2; exit 1; }
    ;;
esac
echo "build-kernel: Linux $KV"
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
  grep -q "^CONFIG_$o=y" .config || missing="$missing $o($(grep "^CONFIG_$o=\|^# CONFIG_$o " .config | head -1))"
done
[ -z "$missing" ] || { echo "build-kernel: not built in:$missing" >&2; exit 1; }
make -s -j"$(nproc)" Image
cp arch/arm64/boot/Image "/out/$NAME"
cp .config "/out/$NAME.config"
echo "$KV" >"/out/$NAME.version"
'
cp "$OUT/$KERNEL_NAME" "$KERNEL"
echo "build-kernel: wrote $KERNEL (Linux $(cat "$OUT/$KERNEL_NAME.version"))"
