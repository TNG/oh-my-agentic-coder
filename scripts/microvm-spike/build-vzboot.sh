#!/usr/bin/env bash
# Builds two otherwise identical vzboot binaries into <outdir>, both
# signed ad hoc with the virtualization entitlement:
#
#   vzboot-stock    with github.com/Code-Hex/vz/v3 as released
#   vzboot-patched  with one line changed in that library: it receives a
#                   copy (dup) of the descriptor of each guest vsock
#                   connection instead of the descriptor itself
#
# The library wraps the descriptor of every VZVirtioSocketConnection and
# closes it, but the connection object owns that descriptor and closes it
# again when it is released. Under connection churn the second close hits
# a reused number. vfkit is built on the same library.
#
#   scripts/microvm-spike/build-vzboot.sh <outdir>
set -euo pipefail

OUT="${1:?usage: build-vzboot.sh <outdir>}"
SRC="$(cd "$(dirname "$0")/vzboot" && pwd)"
mkdir -p "$OUT"
export GOFLAGS=-buildvcs=false CGO_ENABLED=1

(cd "$SRC" && go mod download github.com/Code-Hex/vz/v3)
VZ_DIR="$(cd "$SRC" && go list -m -f '{{.Dir}}' github.com/Code-Hex/vz/v3)"

rm -rf "$OUT/vz-patched" "$OUT/vzboot-src"
cp -R "$VZ_DIR" "$OUT/vz-patched"
chmod -R u+w "$OUT/vz-patched"
perl -pi -e 's/ret\.fileDescriptor = \[\(VZVirtioSocketConnection \*\)connection fileDescriptor\];/ret.fileDescriptor = dup([(VZVirtioSocketConnection *)connection fileDescriptor]);/' \
  "$OUT/vz-patched/virtualization_11.m"
grep -q 'fileDescriptor = dup(' "$OUT/vz-patched/virtualization_11.m" \
  || { echo "build-vzboot: patch did not apply" >&2; exit 1; }

cp -R "$SRC" "$OUT/vzboot-src"
ROOT="$(cd "$SRC/../../.." && pwd)"
(cd "$OUT/vzboot-src" && go mod edit -replace "github.com/Code-Hex/vz/v3=$OUT/vz-patched" \
  -replace "github.com/TNG/oh-my-agentic-coder=$ROOT")

(cd "$SRC" && go build -o "$OUT/vzboot-stock" .)
(cd "$OUT/vzboot-src" && go build -o "$OUT/vzboot-patched" .)
for b in vzboot-stock vzboot-patched; do
  codesign --entitlements "$SRC/vz.entitlements" -s - -f "$OUT/$b" 2>/dev/null
done
echo "build-vzboot: wrote $OUT/vzboot-stock and $OUT/vzboot-patched"
