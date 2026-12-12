#!/usr/bin/env bash
# Builds the Debian root disk for the "real work" spike in Docker: git,
# Node.js and npm, Docker Engine, OpenCode ($OPENCODE_VERSION, lib.sh), an
# SSH client and a few tools, written
# into a sparse ext4 image. Each spike run boots an APFS clone of it.
#
#   scripts/microvm-spike/build-rootfs.sh   # writes $ROOTFS (lib.sh)
set -euo pipefail

source scripts/microvm-spike/lib.sh
OUT="$SPIKE_CACHE/rootfs-build"
IMAGE_TAG="omac-microvm-spike-rootfs"

command -v docker >/dev/null || { echo "build-rootfs: docker not found" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "build-rootfs: Docker is not running; start Docker Desktop first" >&2; exit 1; }
mkdir -p "$OUT"

echo "build-rootfs: building the Debian image"
docker build --platform linux/arm64 --build-arg "OPENCODE_VERSION=$OPENCODE_VERSION" -t "$IMAGE_TAG" - <<'EOF'
FROM debian:trixie
ARG OPENCODE_VERSION
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends \
      ca-certificates curl git nodejs npm docker.io docker-cli iptables \
      openssh-client netcat-openbsd iproute2 procps \
 && rm -rf /var/lib/apt/lists/* \
 && npm install -g --no-fund --no-audit "opencode-ai@${OPENCODE_VERSION}" \
 && opencode --version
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
mv "$OUT/rootfs.img" "$ROOTFS"
echo "build-rootfs: wrote $ROOTFS"
