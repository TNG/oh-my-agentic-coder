#!/usr/bin/env bash
# Prepares a release of the microvm guest image (kernel and root disk) and
# pins it in this checkout:
#
#   scripts/guest-image/publish.sh microvm-image-1
#
# 1. builds the kernel and root disk with build.sh into a fresh folder,
# 2. compresses the root disk,
# 3. writes internal/microvm/image/manifest.json with the files' SHA-256
#    hashes and their download URL on the GitHub release of that name,
# 4. prints the command that creates the release with the files.
#
# Commit the manifest; omac builds from then on download this image with
# `omac setup --microvm` and refuse any file whose hash differs. The
# initramfs is not part of it: release builds embed omac's Linux build
# and write the initramfs on the Mac.
set -euo pipefail

die() { echo "publish: $*" >&2; exit 1; }
[[ $# -eq 1 && "$1" =~ ^[a-z0-9][a-z0-9.-]*$ ]] || die "usage: publish.sh <release-name, e.g. microvm-image-1>"
[[ -f go.mod && -d internal/microvm ]] || die "run from the repository root"
VERSION="$1"
REPO="${REPO:-TNG/oh-my-agentic-coder}"
OUT="${OUT:-$PWD/dist/microvm-image/$VERSION}"
mkdir -p "$OUT"

OMAC_MICROVM_IMAGE="$OUT/build" scripts/guest-image/build.sh
cp "$OUT/build/Image" "$OUT/Image"
echo "publish: compressing the root disk (this reads the whole sparse image)"
gzip -c -6 "$OUT/build/rootfs.img" >"$OUT/rootfs.img.gz"

entry() { # name download
  local f="$OUT/$2"
  printf '    {"name": "%s", "download": "%s", "sha256": "%s", "size": %s}' \
    "$1" "$2" "$(shasum -a 256 "$f" | cut -d' ' -f1)" "$(stat -f %z "$f")"
}
{
  echo "{"
  echo "  \"version\": \"$VERSION\","
  echo "  \"base_url\": \"https://github.com/$REPO/releases/download/$VERSION\","
  echo "  \"files\": ["
  entry Image Image; echo ","
  entry rootfs.img rootfs.img.gz; echo
  echo "  ]"
  echo "}"
} >internal/microvm/image/manifest.json

GOFLAGS=-buildvcs=false go test ./internal/microvm/image >/dev/null || die "the new manifest does not pass internal/microvm/image's tests"
echo "publish: wrote internal/microvm/image/manifest.json"
echo "publish: create the release, then commit the manifest:"
echo "  gh release create $VERSION --repo $REPO --title \"microVM image $VERSION\" --notes-file $OUT/build/BUNDLE \\"
echo "    $OUT/Image $OUT/rootfs.img.gz"
