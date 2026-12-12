#!/usr/bin/env bash
# MicroVM spike with real work (tasks 1.7, 1.8 and the real-workload part
# of 1.11). Run on the macOS host, outside omac, from the repository root:
#
#   scripts/microvm-spike/realwork.sh
#
# Boots a Debian guest (no network device) on an APFS clone of the root
# disk, with a copy of this repository served by omac's file server, and
# times git, npm, Docker and SSH there and on the Mac. Prints a result
# block to paste back.
set -euo pipefail

CACHE="${CACHE:-mmap}"
# vzboot (patched): runs the VM in-process with the descriptor fix from
# build-vzboot.sh. vfkit: carries the double-close bug (churn.sh).
RUNNER="${RUNNER:-vzboot}"
# PROXY_MUX=1 (default): all proxy connections as streams in one vsock
# connection (vzboot only). PROXY_MUX=0: one vsock connection each, which
# makes Apple's Virtualization service crash under npm (README).
PROXY_MUX="${PROXY_MUX:-1}"
# FS_DEBUG=1: the file server logs unexpected 9P errors with their request.
[[ "${FS_DEBUG:-}" == 1 ]] && export OMAC_FS_DEBUG=1
[[ "$RUNNER" == vfkit ]] && PROXY_MUX=0

die() { echo "realwork: $*" >&2; exit 1; }
now_ms() { perl -MTime::HiRes=time -e 'printf "%d", time*1000'; }

[[ "$(uname -s)" == Darwin && "$(uname -m)" == arm64 ]] || die "Apple silicon Mac only"
[[ -f go.mod && -d internal/microvm ]] || die "run from the repository root"
command -v vfkit >/dev/null || die "vfkit not found; install it with: brew install vfkit"

source scripts/microvm-spike/lib.sh
ensure_kernel
ensure_rootfs

D="$(mktemp -d /tmp/omac-real.XXXXXX)"
echo "realwork: working in $D"
cleanup() {
  for p in "${VM_PID:-}" "${FS_PID:-}" "${PROXY_PID:-}"; do
    [[ -n "$p" ]] && kill "$p" 2>/dev/null || true
  done
}
trap cleanup EXIT

export GOFLAGS=-buildvcs=false
go build -o "$D/omac" ./cmd/omac
go build -o "$D/hostbench" ./scripts/microvm-spike/hostbench
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o "$D/guestinit" ./scripts/microvm-spike/guestinit
go run ./scripts/microvm-spike/mkinitramfs -init "$D/guestinit" -o "$D/initramfs.cpio"
[[ "$RUNNER" == vzboot ]] && scripts/microvm-spike/build-vzboot.sh "$D" >/dev/null

W="$D/work"
mkdir -p "$W"
git clone --quiet --no-hardlinks "$PWD" "$W/repo"
cp scripts/microvm-spike/realwork-guest.sh "$W/spike-realwork.sh"
# VARIANT runs one part of npm's work instead of the full script (bisect.sh).
VARIANT="${VARIANT:-}"
[[ -n "$VARIANT" ]] && printf '%s' "$VARIANT" >"$W/spike-variant"
# COHERENCE=0 skips the check that changes a file on the host while the
# guest has it cached (with CACHE=loose it crashes the guest kernel).
[[ "${COHERENCE:-1}" == 0 ]] && : >"$W/spike-no-coherence"

RESULTS="$D/results.txt"
: >"$RESULTS"

# APFS clone: each run starts from the untouched root disk (design D3).
s=$(now_ms); cp -c "$ROOTFS" "$D/root.img"; e=$(now_ms)
echo "== root disk clone: $((e - s)) ms ($(du -h "$ROOTFS" | cut -f1) used of $(ls -lh "$ROOTFS" | awk '{print $5}'))" >>"$RESULTS"

FS_FLAGS=()
[[ "$RUNNER" == vzboot ]] && FS_FLAGS=(--receive-fds)
"$D/omac" --workdir "$W" sandbox fs-listen ${FS_FLAGS[@]+"${FS_FLAGS[@]}"} --socket "$D/fs.sock" --export "ws=$W:rw" 2>"$D/fs-listen.log" &
FS_PID=$!
"$D/hostbench" proxy "$D/proxy.sock" "$D/proxy.log" 2>"$D/proxy-err.log" &
PROXY_PID=$!
for _ in $(seq 50); do [[ -S "$D/fs.sock" && -S "$D/proxy.sock" ]] && break; sleep 0.1; done
[[ -S "$D/fs.sock" && -S "$D/proxy.sock" ]] || die "file server or proxy did not start"

# vfkit holds two descriptors per guest connection to the proxy, and npm
# opens many at once. With macOS's default limit of 256 open files, vfkit
# runs out and Virtualization.framework stops the VM ("hypervisor
# virtualization error").
ulimit -n 65536 2>/dev/null || ulimit -n "$(ulimit -Hn)" 2>/dev/null || true
PROXY_DESC="one vsock connection per proxy connection"
[[ "$PROXY_MUX" == 1 ]] && PROXY_DESC="all proxy connections in one vsock connection"
echo "== runner: $RUNNER, proxy: $PROXY_DESC, open-file limit: $(ulimit -n)" >>"$RESULTS"

echo "realwork: booting the guest (several minutes: npm and Docker downloads)"
LOG="$D/console.log"
# Coherence check: once the guest has read coherence.txt, change it here.
(
  for _ in $(seq 1500); do grep -q 'SPIKE coherence-ready' "$LOG" 2>/dev/null && break; sleep 0.2; done
  printf 'changed on the Mac\n' >"$W/repo/coherence.txt"
  printf 'created on the Mac\n' >"$W/repo/coherence-new.txt"
) &
s=$(now_ms)
CMDLINE="console=hvc0 $GUEST_CMDLINE omac.cache=$CACHE omac.mode=realwork omac.time=$(date +%s)"
[[ "$PROXY_MUX" == 1 ]] && CMDLINE="$CMDLINE omac.proxymux=1"
if [[ "$RUNNER" == vzboot ]]; then
  "$D/vzboot-patched" -kernel "$KERNEL" -initrd "$D/initramfs.cpio" -cmdline "$CMDLINE" \
    -console "$LOG" -disk "$D/root.img" -fd-socket "$D/fs.sock" -proxy-socket "$D/proxy.sock" \
    -ping=false -cpus 4 -memory 4096 -timeout 25m \
    >"$D/vfkit.log" 2>&1 &
else
  vfkit --cpus 4 --memory 4096 \
    --bootloader "linux,kernel=$KERNEL,initrd=$D/initramfs.cpio,cmdline=\"$CMDLINE\"" \
    --device "virtio-serial,logFilePath=$LOG" \
    --device virtio-rng \
    --device "virtio-blk,path=$D/root.img" \
    --device "virtio-vsock,port=1024,socketURL=$D/fs.sock" \
    --device "virtio-vsock,port=1030,socketURL=$D/proxy.sock" \
    >"$D/vfkit.log" 2>&1 &
fi
VM_PID=$!
# Record the most files vfkit has open at once.
(
  max=0
  while kill -0 "$VM_PID" 2>/dev/null; do
    n=$(lsof -p "$VM_PID" 2>/dev/null | wc -l | tr -d ' ')
    if (( n > max )); then max=$n; echo "$max" >"$D/vfkit-max-files"; fi
    sleep 1
  done
) &
deadline=$((SECONDS + 1500))
while kill -0 "$VM_PID" 2>/dev/null && (( SECONDS < deadline )); do
  grep -q 'Kernel panic - not syncing' "$LOG" 2>/dev/null && break
  sleep 1
done
kill "$VM_PID" 2>/dev/null || true
wait "$VM_PID" 2>/dev/null || true
VM_PID=""
e=$(now_ms)

{
  echo "== guest (cache=$CACHE), wall time $(( (e - s) / 1000 )) s, runner open files at most $(cat "$D/vfkit-max-files" 2>/dev/null || echo '?')"
  grep 'SPIKE ' "$LOG" || { echo "no SPIKE lines; console:"; tail -40 "$LOG"; }
  grep -iE 'error|panic|stopped' "$D/vfkit.log" | sed 's/^/runner: /' || true
  grep -v 'SPIKE ' "$LOG" | grep -iE 'panic|oops|crng init|Out of memory' | sed 's/^/kernel: /' || true
  if ! grep -q 'SPIKE realwork-done' "$LOG"; then
    python3 scripts/microvm-spike/crash-summary.py "$(( s / 1000 ))"
    # Apple's virtualization service logs why it stopped the VM.
    echo "== macOS log, Virtualization (last 5 minutes)"
    log show --last 5m --style compact \
      --predicate 'process CONTAINS "Virtualization" OR subsystem CONTAINS "Virtualization"' 2>/dev/null \
      | grep -iE 'error|fault|exception|fail|stop|crash|abort|unhandled' | tail -40 || true
  fi
  echo "== proxy: destinations"
  awk '{ if ($1 == "CONNECT") print $1, $2; else print $1, $2, $3 }' "$D/proxy.log" | sed 's/:$//' | sort | uniq -c | sort -rn | head -20
  echo "== fs-listen log (first 80 lines)"
  head -80 "$D/fs-listen.log" | sed 's/^/  /' 
} >>"$RESULTS"

# --- The same work on the Mac, in a separate copy of the project.
[[ -n "$VARIANT" ]] || {
  echo "== host (same work, no VM)"
  H="$D/hostrepo"
  git clone --quiet --no-hardlinks "$PWD" "$H"
  cd "$H"
  s=$(now_ms); git status --porcelain >/dev/null; e=$(now_ms); echo "git-status-host-1: $((e - s)) ms"
  s=$(now_ms); git status --porcelain >/dev/null; e=$(now_ms); echo "git-status-host-2: $((e - s)) ms"
  if command -v npm >/dev/null; then
    cd internal/plugin
    export npm_config_cache="$D/npm-cache" npm_config_fund=false npm_config_audit=false npm_config_update_notifier=false
    npm ci --ignore-scripts >/dev/null 2>&1 && rm -rf node_modules || true
    s=$(now_ms); rc=0; npm ci --ignore-scripts --offline >/dev/null 2>&1 || rc=$?; e=$(now_ms)
    echo "npm-ci-host-offline: $((e - s)) ms, exit $rc"
    s=$(now_ms); rm -rf node_modules; e=$(now_ms); echo "rm-node-modules-host: $((e - s)) ms"
  else
    echo "npm not installed on the host; skipped"
  fi
} >>"$RESULTS" 2>&1

echo
echo "================ paste everything below ================"
cat "$RESULTS"
echo "================ end ================"
echo "realwork: logs kept in $D"
