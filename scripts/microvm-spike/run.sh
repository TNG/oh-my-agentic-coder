#!/usr/bin/env bash
# MicroVM spike (openspec/changes/microvm-sandbox-macos, tasks §1).
# Run on the macOS host, outside omac, from the repository root:
#
#   scripts/microvm-spike/run.sh
#
# Prints a result block to paste back. See README.md next to this file.
set -euo pipefail

KATA_VERSION="${KATA_VERSION:-3.17.0}"
CACHE_MODES="${CACHE_MODES:-mmap loose}"
SPIKE_CACHE="${SPIKE_CACHE:-$HOME/.cache/omac-microvm-spike}"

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
  [[ -n "${FS_PID:-}" ]] && kill "$FS_PID" 2>/dev/null || true
  [[ -n "${VM_PID:-}" ]] && kill "$VM_PID" 2>/dev/null || true
}
trap cleanup EXIT

# --- Kernel: Kata Containers' guest kernel (vsock, 9P built in), as
# used by Apple's containerization project. Override with KERNEL=...
mkdir -p "$SPIKE_CACHE"
KERNEL="${KERNEL:-$SPIKE_CACHE/vmlinux-kata-$KATA_VERSION}"
if [[ ! -f "$KERNEL" ]]; then
  tarball="$SPIKE_CACHE/kata-static-$KATA_VERSION-arm64.tar.xz"
  if [[ ! -f "$tarball" ]]; then
    echo "spike: downloading Kata $KATA_VERSION (large, one time)"
    curl -fL -o "$tarball.part" \
      "https://github.com/kata-containers/kata-containers/releases/download/$KATA_VERSION/kata-static-$KATA_VERSION-arm64.tar.xz"
    mv "$tarball.part" "$tarball"
  fi
  x="$SPIKE_CACHE/kata-extract"
  rm -rf "$x" && mkdir -p "$x"
  tar -xJf "$tarball" -C "$x" './opt/kata/share/kata-containers/vmlinux*'
  real="$(cd "$x/opt/kata/share/kata-containers" && readlink vmlinux.container || echo vmlinux.container)"
  cp "$x/opt/kata/share/kata-containers/$real" "$KERNEL"
  rm -rf "$x"
fi
echo "spike: kernel $KERNEL"

# --- Build host and guest programs.
export GOFLAGS=-buildvcs=false
go build -o "$D/omac" ./cmd/omac
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o "$D/guestinit" ./scripts/microvm-spike/guestinit
go run ./scripts/microvm-spike/mkinitramfs -init "$D/guestinit" -o "$D/initramfs.cpio"

# --- Fixture project.
W="$D/work"
mkdir -p "$W/sub"
printf 'package main\n' >"$W/main.go"
printf 'TOKEN=secret\n' >"$W/.env"
printf 'TOKEN=deep\n' >"$W/sub/.env"
ln -s "$HOME/.ssh" "$W/keys"

RESULTS="$D/results.txt"
: >"$RESULTS"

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
    --bootloader "linux,kernel=$KERNEL,initrd=$D/initramfs.cpio,cmdline=\"console=hvc0 omac.cache=$cache\"" \
    --device "virtio-serial,logFilePath=$log" \
    --device "virtio-vsock,port=1024,socketURL=$D/fs.sock" \
    --device "virtio-vsock,port=2000,socketURL=$D/ping.sock,listen" \
    >"$D/vfkit-$label.log" 2>&1 &
  VM_PID=$!

  for _ in $(seq 300); do
    [[ -S "$D/ping.sock" ]] && grep -q 'SPIKE 9p-mount' "$log" 2>/dev/null && break
    kill -0 "$VM_PID" 2>/dev/null || break
    sleep 0.1
  done
  local reply=""
  if [[ -S "$D/ping.sock" ]]; then
    reply="$(printf 'ping\n' | nc -U -w 5 "$D/ping.sock" 2>&1 || true)"
  fi

  for _ in $(seq 120); do kill -0 "$VM_PID" 2>/dev/null || break; sleep 1; done
  kill "$VM_PID" 2>/dev/null || true
  wait "$VM_PID" 2>/dev/null || true
  local took=$(( $(date +%s) - start ))
  kill "$FS_PID" 2>/dev/null || true
  wait "$FS_PID" 2>/dev/null || true
  FS_PID="" VM_PID=""

  {
    echo "== run: $label (cache=$cache), wall time ${took}s"
    grep 'SPIKE ' "$log" 2>/dev/null || { echo "no SPIKE lines; vfkit log:"; tail -20 "$D/vfkit-$label.log"; echo "console:"; tail -40 "$log" 2>/dev/null; }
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
