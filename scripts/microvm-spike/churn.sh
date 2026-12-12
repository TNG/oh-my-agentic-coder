#!/usr/bin/env bash
# Reproducer for the VM stopping with "hypervisor virtualization error"
# under many short vsock connections (npm through the proxy). Boots the
# same guest with three runners; the guest opens and closes 2000
# connections to an echo port, 16 at a time:
#
#   vfkit           built on github.com/Code-Hex/vz/v3
#   vzboot-stock    the same library as released
#   vzboot-patched  one line changed: the library gets a dup of each
#                   connection's descriptor (see build-vzboot.sh)
#
#   scripts/microvm-spike/churn.sh
set -euo pipefail

SPIKE_CACHE="${SPIKE_CACHE:-$HOME/.cache/omac-microvm-spike}"
KERNEL_VERSION="${KERNEL_VERSION:-6.12}"
KERNEL="${KERNEL:-$SPIKE_CACHE/Image-omac-$KERNEL_VERSION}"
GUEST_CMDLINE="${GUEST_CMDLINE:-arm64.nosme}"
die() { echo "churn: $*" >&2; exit 1; }

[[ -f go.mod && -d internal/microvm ]] || die "run from the repository root"
command -v vfkit >/dev/null || die "vfkit not found; install it with: brew install vfkit"
[[ -f "$KERNEL" ]] || die "no kernel at $KERNEL; run scripts/microvm-spike/build-kernel.sh"

D="$(mktemp -d /tmp/omac-churn.XXXXXX)"
echo "churn: working in $D"
ECHO_PID=""
trap '[[ -n "$ECHO_PID" ]] && kill "$ECHO_PID" 2>/dev/null || true' EXIT

# The echo server holds one descriptor per open connection; macOS starts
# processes with a limit of 256.
ulimit -n 65536 2>/dev/null || ulimit -n "$(ulimit -Hn)" 2>/dev/null || true
export GOFLAGS=-buildvcs=false
go build -o "$D/hostbench" ./scripts/microvm-spike/hostbench
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o "$D/guestinit" ./scripts/microvm-spike/guestinit
go run ./scripts/microvm-spike/mkinitramfs -init "$D/guestinit" -o "$D/initramfs.cpio"
scripts/microvm-spike/build-vzboot.sh "$D" >/dev/null

"$D/hostbench" echo "$D/echo.sock" 2>/dev/null &
ECHO_PID=$!
# MODE=churn (default): many short connections. MODE=load: data streamed
# both ways with growing parallelism. MODE=disk: parallel writes and reads
# on a scratch disk. MODE=mix: disk and load at the same time.
# MODE=hostclose: the host side ends connections first (vzboot only).
# CPUS and MEMORY default to realwork.sh's VM size.
MODE="${MODE:-churn}"
CPUS="${CPUS:-4}"
MEMORY="${MEMORY:-4096}"
truncate -s 8g "$D/scratch.img"
CMDLINE="console=hvc0 $GUEST_CMDLINE omac.mode=$MODE"
RESULTS="$D/results.txt"
: >"$RESULTS"
STARTED=$(date +%s)

report() {
  local label="$1" log="$2" runner_log="$3"
  {
    echo "== $label"
    grep 'SPIKE vsock-\|SPIKE disk-\|SPIKE host-\|SPIKE guest-\|SPIKE small-\|SPIKE idle-\|SPIKE done' "$log" 2>/dev/null || echo "no result lines"
    if ! grep -q 'SPIKE done' "$log" 2>/dev/null; then
      echo "VM stopped before the guest finished"
      python3 scripts/microvm-spike/crash-summary.py "$STARTED"
    fi
    grep -iE 'error|panic' "$runner_log" 2>/dev/null | grep -v 'level=info' | sed 's/^/runner: /' | head -5 || true
  } >>"$RESULTS"
}

# RUNNERS selects which runners to use, for example RUNNERS=vzboot-patched.
RUNNERS="${RUNNERS:-vfkit vzboot-stock vzboot-patched}"
timeout_s=180
for runner in $RUNNERS; do
  echo "churn: $runner"
  case "$runner" in
    vfkit)
      vfkit --cpus "$CPUS" --memory "$MEMORY" \
        --bootloader "linux,kernel=$KERNEL,initrd=$D/initramfs.cpio,cmdline=\"$CMDLINE\"" \
        --device "virtio-serial,logFilePath=$D/console-vfkit.log" \
        --device virtio-rng \
        --device "virtio-blk,path=$D/scratch.img" \
        --device "virtio-vsock,port=1025,socketURL=$D/echo.sock" \
        >"$D/runner-vfkit.log" 2>&1 &
      pid=$!
      for _ in $(seq "$timeout_s"); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
      kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true
      ;;
    vzboot-stock|vzboot-patched)
      "$D/$runner" -kernel "$KERNEL" -initrd "$D/initramfs.cpio" -cmdline "$CMDLINE" \
        -console "$D/console-$runner.log" -ping=false -cpus "$CPUS" -memory "$MEMORY" \
        -disk "$D/scratch.img" -timeout "${timeout_s}s" \
        >"$D/runner-$runner.log" 2>&1 || true
      ;;
    *) die "unknown runner $runner" ;;
  esac
  report "$runner" "$D/console-$runner.log" "$D/runner-$runner.log"
done

echo
echo "================ paste everything below ================"
cat "$RESULTS"
echo "================ end ================"
echo "churn: logs kept in $D"
