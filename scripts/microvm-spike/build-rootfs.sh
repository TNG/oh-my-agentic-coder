#!/usr/bin/env bash
# Builds the Debian root disk for the "real work" spike in Docker: git,
# Node.js and npm, Docker Engine, an SSH client and a few tools, written
# into a sparse ext4 image. Each spike run boots an APFS clone of it.
#
#   scripts/microvm-spike/build-rootfs.sh   # writes $SPIKE_CACHE/rootfs-v$ROOTFS_VERSION.img
#
# Raise ROOTFS_VERSION (here and in realwork.sh) when the package list
# changes, so existing caches are rebuilt.
set -euo pipefail

SPIKE_CACHE="${SPIKE_CACHE:-$HOME/.cache/omac-microvm-spike}"
OUT="$SPIKE_CACHE/rootfs-build"
IMAGE_TAG="omac-microvm-spike-rootfs"
ROOTFS_VERSION=2

command -v docker >/dev/null || { echo "build-rootfs: docker not found" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "build-rootfs: Docker is not running; start Docker Desktop first" >&2; exit 1; }
mkdir -p "$OUT"

echo "build-rootfs: building the Debian image"
docker build --platform linux/arm64 -t "$IMAGE_TAG" - <<'EOF'
FROM debian:trixie
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends \
      ca-certificates curl git nodejs npm docker.io docker-cli iptables \
      openssh-client netcat-openbsd iproute2 procps \
 && rm -rf /var/lib/apt/lists/*
EOF

echo "build-rootfs: writing the ext4 image"
cid="$(docker create --platform linux/arm64 "$IMAGE_TAG")"
trap 'docker rm -f "$cid" >/dev/null 2>&1 || true' EXIT
docker export "$cid" | docker run --rm -i --platform linux/arm64 -v "$OUT:/out" \
  -e DEBIAN_FRONTEND=noninteractive debian:trixie bash -euc '
apt-get update -qq && apt-get install -y -qq e2fsprogs >/dev/null
mkdir /r && tar -x -C /r
rm -f /r/.dockerenv
mkdir -p /r/work
rm -f /out/rootfs.img
mkfs.ext4 -q -d /r -L root /out/rootfs.img 8G
'
mv "$OUT/rootfs.img" "$SPIKE_CACHE/rootfs-v$ROOTFS_VERSION.img"
echo "build-rootfs: wrote $SPIKE_CACHE/rootfs-v$ROOTFS_VERSION.img"
