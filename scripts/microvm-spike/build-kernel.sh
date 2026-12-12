#!/usr/bin/env bash
# Builds an uncompressed arm64 Linux kernel for the microVM spike in a
# Docker container: arm64 defconfig, plus everything the spike needs built
# in (virtio console, vsock, 9P with the fd transport, FUSE) and what
# Docker inside the guest will need later. Only the Image target is built,
# so drivers that defconfig makes modules are skipped. Disabling MODULES
# instead would turn every one of them into built-in code.
#
#   scripts/microvm-spike/build-kernel.sh   # writes $SPIKE_CACHE/Image-omac-<version>
set -euo pipefail

KERNEL_VERSION="${KERNEL_VERSION:-6.12}"
SPIKE_CACHE="${SPIKE_CACHE:-$HOME/.cache/omac-microvm-spike}"
OUT="$SPIKE_CACHE/kernel-build"

command -v docker >/dev/null || { echo "build-kernel: docker not found" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "build-kernel: Docker is not running; start Docker Desktop first" >&2; exit 1; }
mkdir -p "$OUT"

echo "build-kernel: building Linux $KERNEL_VERSION in Docker (takes a while the first time)"
docker run --rm --platform linux/arm64 -v "$OUT:/out" -e KV="$KERNEL_VERSION" \
  -e DEBIAN_FRONTEND=noninteractive debian:trixie bash -euc '
apt-get update -qq
apt-get install -y -qq build-essential bc bison flex libssl-dev libelf-dev curl xz-utils python3 >/dev/null
cd /tmp
curl -fsSL "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-$KV.tar.xz" | tar xJ
cd "linux-$KV"
make -s defconfig
for o in \
  VIRTIO VIRTIO_PCI VIRTIO_MMIO VIRTIO_CONSOLE VIRTIO_BLK VIRTIO_BALLOON HW_RANDOM_VIRTIO \
  VSOCKETS VIRTIO_VSOCKETS VIRTIO_VSOCKETS_COMMON \
  NET_9P NET_9P_FD NET_9P_VIRTIO 9P_FS 9P_FS_POSIX_ACL FUSE_FS VIRTIO_FS \
  DEVTMPFS DEVTMPFS_MOUNT TMPFS BLK_DEV_INITRD EXT4_FS OVERLAY_FS \
  NAMESPACES UTS_NS IPC_NS PID_NS NET_NS USER_NS CGROUPS MEMCG CGROUP_PIDS CGROUP_DEVICE CPUSETS \
  SECCOMP SECCOMP_FILTER VETH BRIDGE BRIDGE_NETFILTER NETFILTER NETFILTER_ADVANCED \
  NF_CONNTRACK NF_NAT NF_TABLES NFT_COMPAT NFT_NAT NFT_MASQ NFT_CT \
  NETFILTER_XT_MATCH_ADDRTYPE NETFILTER_XT_MATCH_CONNTRACK NETFILTER_XT_TARGET_MASQUERADE \
  IP_NF_IPTABLES IP_NF_FILTER IP_NF_NAT IP_NF_TARGET_MASQUERADE; do
  scripts/config --enable "$o"
done
make -s olddefconfig
missing=""
for o in VIRTIO_CONSOLE VIRTIO_PCI VIRTIO_VSOCKETS NET_9P_FD 9P_FS FUSE_FS DEVTMPFS BLK_DEV_INITRD; do
  grep -q "^CONFIG_$o=y" .config || missing="$missing $o"
done
[ -z "$missing" ] || { echo "build-kernel: not built in:$missing" >&2; exit 1; }
make -s -j"$(nproc)" Image
cp arch/arm64/boot/Image "/out/Image-omac-$KV"
cp .config "/out/config-omac-$KV"
'
cp "$OUT/Image-omac-$KERNEL_VERSION" "$SPIKE_CACHE/Image-omac-$KERNEL_VERSION"
echo "build-kernel: wrote $SPIKE_CACHE/Image-omac-$KERNEL_VERSION"
