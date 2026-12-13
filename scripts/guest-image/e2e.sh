#!/usr/bin/env bash
# End-to-end check of omac's microvm runtime on this Mac. Needs the guest
# bundle (scripts/guest-image/build.sh) and vfkit (brew install vfkit).
# Runs outside any sandbox, from the repository root:
#
#   scripts/guest-image/e2e.sh
#
# Each check prints "ok" or "FAIL"; the exit code is the number of failures.
set -uo pipefail

die() { echo "e2e: $*" >&2; exit 100; }
[[ -f go.mod && -d internal/microvm ]] || die "run from the repository root"
command -v vfkit >/dev/null || die "vfkit not found; brew install vfkit"

WORK="$(mktemp -d /tmp/omac-e2e-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
# Keep the test's cache disks out of the real data folder.
export OMAC_MICROVM_IMAGE="${OMAC_MICROVM_IMAGE:-${XDG_DATA_HOME:-$HOME/.local/share}/omac/microvm}"
export XDG_DATA_HOME="$WORK/data"
CACHE="$WORK/cache"
mkdir -p "$CACHE"
OMAC="$WORK/omac"
GOFLAGS=-buildvcs=false go build -o "$OMAC" ./cmd/omac || die "build failed"
scripts/guest-image/build.sh --initramfs-only >/dev/null || die "initramfs build failed"

PROJECT="$WORK/project"
SECRET="$WORK/outside"
mkdir -p "$PROJECT" "$SECRET"
echo hello >"$PROJECT/in.txt"
echo secret >"$SECRET/s.txt"

failures=0
# check NAME SNIPPET runs SNIPPET in this shell.
check() {
  if eval "$2"; then echo "ok    $1"; else echo "FAIL  $1"; failures=$((failures + 1)); fi
}

# Each run gets a persistent tool cache, as omac start passes one.
vm() {
  (cd "$PROJECT" && OMAC_CACHE_DIR="$CACHE" OMAC_CACHE_MODE=persistent \
    "$OMAC" sandbox run --runtime microvm --profile default --allow "$CACHE" -- "$@") </dev/null
}

check "the harness runs in Linux" '[[ "$(vm uname -s)" == Linux ]]'
check "the exit code is passed on" 'vm sh -c "exit 7"; [[ $? == 7 ]]'
check "the workdir is readable" 'vm grep -q hello "$PROJECT/in.txt"'
check "writes reach the host" 'vm sh -c "echo from-vm >$PROJECT/out.txt" && grep -q from-vm "$PROJECT/out.txt"'
check "a folder outside the grants is not visible" '! vm cat "$SECRET/s.txt" 2>/dev/null'
check "runs as the host user" '[[ "$(vm id -u)" == "$(id -u)" ]]'
check "HTTPS works through omac's proxy (approve example.com)" \
  'vm curl -fsS -o /dev/null --max-time 60 https://example.com'
check "there is no direct network route" \
  '! vm env -u HTTPS_PROXY -u https_proxy -u HTTP_PROXY -u http_proxy curl -fsS -o /dev/null --max-time 5 https://example.com'
# GitHub answers an unknown key with "Permission denied (publickey)": that
# proves ssh reached it through the proxy. Other output is shown.
check "SSH reaches GitHub through the proxy (approve github.com)" \
  'out="$(vm ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -T git@github.com 2>&1)";
   [[ "$out" == *"Permission denied"* || "$out" == *"successfully authenticated"* ]] || { echo "$out"; false; }'
check "sudo works inside the VM" 'vm sudo -n true'
check "the tool cache survives the session on the cache disk, not on the Mac" \
  'vm sh -c "echo kept >\$OMAC_CACHE_DIR/marker" && [[ "$(vm sh -c "cat \$OMAC_CACHE_DIR/marker")" == kept ]] && [[ ! -e "$CACHE/marker" ]]'
check "a file edited on the host is seen in the VM" \
  'vm sh -c "cat $PROJECT/in.txt; sleep 5; cat $PROJECT/in.txt" >"$WORK/seen" &
   for _ in $(seq 120); do grep -q hello "$WORK/seen" 2>/dev/null && break; sleep 0.5; done
   echo changed >"$PROJECT/in.txt"; wait; [[ "$(tail -1 "$WORK/seen")" == changed ]]'
if command -v opencode >/dev/null; then
  check "the Mac's OpenCode version is installed in the VM on first use (approve registry.npmjs.org)" \
    'want="$(opencode --version | grep -oE "[0-9]+\.[0-9]+\.[0-9]+" | head -1)"; got="$(vm opencode --version)"; [[ "$got" == *"$want"* ]] || { echo "VM: $got, Mac: $want"; false; }'
fi
if [[ "${SKIP_DOCKER:-}" != 1 ]]; then
  check "Docker runs a container (approve the registry hosts)" 'vm sudo docker run --rm busybox true'
fi

echo
echo "$failures failure(s)"
exit "$failures"
