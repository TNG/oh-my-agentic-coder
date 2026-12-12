#!/usr/bin/env bash
# MicroVM spike (openspec/changes/microvm-sandbox-macos, tasks §1).
# Run on the macOS host, outside omac, from the repository root:
#
#   scripts/microvm-spike/run.sh
#
# Prints a result block to paste back. See README.md next to this file.
set -euo pipefail

CACHE_MODES="${CACHE_MODES:-mmap loose}"
SPIKE_CACHE="${SPIKE_CACHE:-$HOME/.cache/omac-microvm-spike}"
mkdir -p "$SPIKE_CACHE"
# See realwork.sh: no SME in guests under Apple's hypervisor.
GUEST_CMDLINE="${GUEST_CMDLINE:-arm64.nosme}"

die() { echo "spike: $*" >&2; exit 1; }

[[ "$(uname -s)" == Darwin ]] || die "macOS only"
[[ "$(uname -m)" == arm64 ]] || die "Apple silicon only for this spike"
[[ -f go.mod && -d internal/microvm ]] || die "run from the repository root"
command -v go >/dev/null || die "go not found"
if ! command -v vfkit >/dev/null; then
  die "vfkit not found; install it with: brew install vfkit"
fi

# Short base path: Unix socket paths must stay below 104 bytes.
D="$(mktemp -d /tmp/omac-spike.XXXXXX)"
echo "spike: working in $D"
cleanup() {
  [[ -n "${ECHO_PID:-}" ]] && kill "$ECHO_PID" 2>/dev/null || true
  [[ -n "${FS_PID:-}" ]] && kill "$FS_PID" 2>/dev/null || true
  [[ -n "${VM_PID:-}" ]] && kill "$VM_PID" 2>/dev/null || true
}
trap cleanup EXIT

# --- Kernel: our own build with vsock and 9P (fd transport) built in.
# Override with KERNEL=/path/to/uncompressed/Image.
KERNEL_VERSION="${KERNEL_VERSION:-6.12}"
KERNEL="${KERNEL:-$SPIKE_CACHE/Image-omac-$KERNEL_VERSION}"
if [[ ! -f "$KERNEL" ]]; then
  SPIKE_CACHE="$SPIKE_CACHE" KERNEL_VERSION="$KERNEL_VERSION" scripts/microvm-spike/build-kernel.sh
fi
echo "spike: kernel $KERNEL"

# --- Build host and guest programs.
export GOFLAGS=-buildvcs=false
go build -o "$D/omac" ./cmd/omac
go build -o "$D/hostbench" ./scripts/microvm-spike/hostbench
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o "$D/guestinit" ./scripts/microvm-spike/guestinit
go run ./scripts/microvm-spike/mkinitramfs -init "$D/guestinit" -o "$D/initramfs.cpio"
# vzboot runs the VM in-process; it needs cgo and the virtualization
# entitlement (an ad-hoc signature is enough on this Mac).
(cd scripts/microvm-spike/vzboot && CGO_ENABLED=1 go build -o "$D/vzboot" .)
codesign --entitlements scripts/microvm-spike/vzboot/vz.entitlements -s - -f "$D/vzboot" 2>/dev/null

# --- Fixture project.
W="$D/work"
mkdir -p "$W/sub"
printf 'package main\n' >"$W/main.go"
printf 'TOKEN=secret\n' >"$W/.env"
printf 'TOKEN=deep\n' >"$W/sub/.env"
ln -s "$HOME/.ssh" "$W/keys"

RESULTS="$D/results.txt"
: >"$RESULTS"

# --- Baselines without a VM (task 1.11): the host disk, and omac's file
# server reached by a 9P client on the host.
{
  echo "== baselines without a VM"
  "$D/hostbench" fs "$D/hostnative" 2>&1
  "$D/omac" --workdir "$W" sandbox fs-listen --socket "$D/fs9p.sock" --export "ws=$W:rw" \
    2>"$D/fs-listen-host9p.log" &
  FS_PID=$!
  for _ in $(seq 50); do [[ -S "$D/fs9p.sock" ]] && break; sleep 0.1; done
  "$D/hostbench" 9p "$D/fs9p.sock" ws 2>&1 || cat "$D/fs-listen-host9p.log"
  kill "$FS_PID" 2>/dev/null || true
  wait "$FS_PID" 2>/dev/null || true
  FS_PID=""
} >>"$RESULTS"

# Echo server for the guest's vsock round-trip measurement (port 1025).
"$D/hostbench" echo "$D/echo.sock" 2>/dev/null &
ECHO_PID=$!

# Extra vfkit arguments and kernel command line for one boot_vm call.
VM_EXTRA=()
CMDLINE_EXTRA=""

# boot_vm <label> <cache-mode> [wrapper...]
boot_vm() {
  local label="$1" cache="$2"; shift 2
  local log="$D/console-$label.log"
  rm -f "$D/fs.sock" "$D/ping.sock" "$log"

  "$D/omac" --workdir "$W" sandbox fs-listen --socket "$D/fs.sock" --export "ws=$W:rw" \
    2>"$D/fs-listen-$label.log" &
  FS_PID=$!
  for _ in $(seq 50); do [[ -S "$D/fs.sock" ]] && break; sleep 0.1; done
  [[ -S "$D/fs.sock" ]] || { cat "$D/fs-listen-$label.log"; die "fs-listen did not start"; }

  local start; start=$(date +%s)
  ${@+"$@"} vfkit --cpus 2 --memory 2048 \
    --bootloader "linux,kernel=$KERNEL,initrd=$D/initramfs.cpio,cmdline=\"console=hvc0 $GUEST_CMDLINE omac.cache=$cache$CMDLINE_EXTRA\"" \
    --device "virtio-serial,logFilePath=$log" \
    --device virtio-rng \
    --device "virtio-vsock,port=1024,socketURL=$D/fs.sock" \
    --device "virtio-vsock,port=1025,socketURL=$D/echo.sock" \
    --device "virtio-vsock,port=2000,socketURL=$D/ping.sock,connect" \
    ${VM_EXTRA[@]+"${VM_EXTRA[@]}"} \
    >"$D/vfkit-$label.log" 2>&1 &
  VM_PID=$!

  # vsock port 1024 uses vfkit's default (the guest connects, fs-listen
  # listens); port 2000 is "connect" (vfkit creates ping.sock and
  # forwards to the guest listener). Retry the ping until it is answered.
  local reply="" deadline=$((SECONDS + 120))
  while kill -0 "$VM_PID" 2>/dev/null && (( SECONDS < deadline )); do
    if [[ "$reply" != pong* && -S "$D/ping.sock" ]]; then
      reply="$(printf 'ping\n' | nc -U -w 2 "$D/ping.sock" 2>/dev/null || true)"
    fi
    sleep 0.5
  done
  kill "$VM_PID" 2>/dev/null || true
  wait "$VM_PID" 2>/dev/null || true
  local took=$(( $(date +%s) - start ))
  kill "$FS_PID" 2>/dev/null || true
  wait "$FS_PID" 2>/dev/null || true
  FS_PID="" VM_PID=""

  {
    echo "== run: $label (cache=$cache), wall time ${took}s"
    grep 'SPIKE ' "$log" 2>/dev/null || { echo "no SPIKE lines; vfkit log:"; tail -20 "$D/vfkit-$label.log"; echo "console:"; tail -40 "$log" 2>/dev/null; }
    grep -v 'SPIKE ' "$log" 2>/dev/null | grep -iE '9pnet|9p:|vsock' | sed 's/^/kernel: /' || true
    echo "host ping reply: ${reply:-<none>}"
    echo "fs-listen log:"; sed 's/^/  /' "$D/fs-listen-$label.log"
  } >>"$RESULTS"
}

for mode in $CACHE_MODES; do
  boot_vm "plain-$mode" "$mode"
done

# Task 1.5: vfkit under Seatbelt, no network, no reads below $HOME except
# the spike cache. Probes whether Virtualization.framework needs more.
SB="$D/vfkit.sb"
cat >"$SB" <<EOF
(version 1)
(allow default)
(deny network-outbound (remote ip))
(deny network-inbound (local ip))
(deny file-read* (subpath "$HOME"))
(allow file-read* (subpath "$SPIKE_CACHE"))
(deny file-write* (subpath "$HOME"))
EOF
boot_vm "vfkit-under-seatbelt" mmap sandbox-exec -f "$SB"

# Task 1.11: the same guest without vfkit. vzboot runs the VM itself and
# passes each file-server connection to fs-listen as a descriptor, so no
# process relays file-server bytes.
boot_vz() {
  local label="$1" cache="$2"
  local log="$D/console-$label.log"
  rm -f "$D/fds.sock" "$log"
  "$D/omac" --workdir "$W" sandbox fs-listen --receive-fds --socket "$D/fds.sock" --export "ws=$W:rw" \
    2>"$D/fs-listen-$label.log" &
  FS_PID=$!
  for _ in $(seq 50); do [[ -S "$D/fds.sock" ]] && break; sleep 0.1; done
  local start; start=$(date +%s)
  "$D/vzboot" -kernel "$KERNEL" -initrd "$D/initramfs.cpio" -cmdline "console=hvc0 $GUEST_CMDLINE omac.cache=$cache" \
    -console "$log" -fd-socket "$D/fds.sock" >"$D/vzboot-$label.log" 2>&1 || true
  local took=$(( $(date +%s) - start ))
  kill "$FS_PID" 2>/dev/null || true
  wait "$FS_PID" 2>/dev/null || true
  FS_PID=""
  {
    echo "== run: $label (cache=$cache), wall time ${took}s"
    grep 'SPIKE ' "$log" 2>/dev/null || { echo "no SPIKE lines; console:"; tail -40 "$log" 2>/dev/null; }
    grep -v 'SPIKE ' "$log" 2>/dev/null | grep -iE '9pnet|9p:|vsock' | sed 's/^/kernel: /' || true
    cat "$D/vzboot-$label.log"
    echo "fs-listen log:"; sed 's/^/  /' "$D/fs-listen-$label.log"
  } >>"$RESULTS"
}
boot_vz "vz-direct-mmap" mmap
boot_vz "vz-direct-loose" loose

# Task 1.11: Apple's virtio-fs share of the same folder, as a speed
# reference only. It cannot hide .env, so the product does not use it.
VM_EXTRA=(--device "virtio-fs,sharedDir=$W,mountTag=bench")
CMDLINE_EXTRA=" omac.virtiofs=bench"
boot_vm "virtiofs-reference" loose
VM_EXTRA=()
CMDLINE_EXTRA=""

# Task 1.6: APFS clone of a 2 GiB disk image.
{
  echo "== APFS clone"
  mkfile 2g "$D/disk.img"
  s=$(perl -MTime::HiRes=time -e 'print time')
  cp -c "$D/disk.img" "$D/clone.img"
  e=$(perl -MTime::HiRes=time -e 'print time')
  echo "clone time: $(perl -e "printf '%.3f', $e - $s") s"
  echo "free space before/after differs by: see df below"
  df -h "$D" | tail -1
  rm -f "$D/disk.img" "$D/clone.img"
} >>"$RESULTS" 2>&1

{
  echo "== host"
  sw_vers | tr '\n' ' '; echo
  echo "vfkit: $(vfkit --version 2>&1 | head -1)"
  echo "kernel: $KERNEL"
  echo "file left by the guest: $(cat "$W/from-guest.txt" 2>/dev/null || echo '<missing>') (owner $(stat -f '%Su' "$W/from-guest.txt" 2>/dev/null || echo '?'))"
} >>"$RESULTS"

echo
echo "================ paste everything below ================"
cat "$RESULTS"
echo "================ end ================"
echo "spike: logs kept in $D"
