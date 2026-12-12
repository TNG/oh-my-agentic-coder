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
# both ways with growing parallelism.
MODE="${MODE:-churn}"
CMDLINE="console=hvc0 $GUEST_CMDLINE omac.mode=$MODE"
RESULTS="$D/results.txt"
: >"$RESULTS"

report() {
  local label="$1" log="$2" runner_log="$3"
  {
    echo "== $label"
    grep 'SPIKE vsock-\|SPIKE done' "$log" 2>/dev/null || echo "no result lines"
    grep -iE 'error|panic' "$runner_log" 2>/dev/null | grep -v 'level=info' | sed 's/^/runner: /' | head -5 || true
  } >>"$RESULTS"
}

echo "churn: vfkit"
timeout_s=120
vfkit --cpus 2 --memory 1024 \
  --bootloader "linux,kernel=$KERNEL,initrd=$D/initramfs.cpio,cmdline=\"$CMDLINE\"" \
  --device "virtio-serial,logFilePath=$D/console-vfkit.log" \
  --device virtio-rng \
  --device "virtio-vsock,port=1025,socketURL=$D/echo.sock" \
  >"$D/runner-vfkit.log" 2>&1 &
pid=$!
for _ in $(seq "$timeout_s"); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true
report vfkit "$D/console-vfkit.log" "$D/runner-vfkit.log"

for variant in stock patched; do
  echo "churn: vzboot-$variant"
  "$D/vzboot-$variant" -kernel "$KERNEL" -initrd "$D/initramfs.cpio" -cmdline "$CMDLINE" \
    -console "$D/console-$variant.log" -ping=false -memory 1024 -timeout "${timeout_s}s" \
    >"$D/runner-$variant.log" 2>&1 || true
  report "vzboot-$variant" "$D/console-$variant.log" "$D/runner-$variant.log"
done

echo
echo "================ paste everything below ================"
cat "$RESULTS"
echo "================ end ================"
echo "churn: logs kept in $D"
