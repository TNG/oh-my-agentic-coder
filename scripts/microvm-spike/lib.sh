# Shared settings for the microVM spike scripts; sourced, not run.
#
# Raise KERNEL_CONFIG_VERSION when build-kernel.sh's configuration changes
# and ROOTFS_VERSION when build-rootfs.sh's package list changes: the new
# file name makes every script rebuild the cached image.

SPIKE_CACHE="${SPIKE_CACHE:-$HOME/.cache/omac-microvm-spike}"
mkdir -p "$SPIKE_CACHE"

# A series (6.12) builds its newest release; a full version (6.12.3) that one.
KERNEL_VERSION="${KERNEL_VERSION:-6.12}"
KERNEL_CONFIG_VERSION=3
KERNEL_NAME="Image-omac-$KERNEL_VERSION-c$KERNEL_CONFIG_VERSION"
# KERNEL=/path/to/uncompressed/Image boots another kernel.
KERNEL="${KERNEL:-$SPIKE_CACHE/$KERNEL_NAME}"

# OpenCode in the guest matches the host's version (opencode.sh).
if [[ -z "${OPENCODE_VERSION:-}" ]] && command -v opencode >/dev/null; then
  OPENCODE_VERSION="$(opencode --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
fi
OPENCODE_VERSION="${OPENCODE_VERSION:-latest}"

ROOTFS_VERSION=3
ROOTFS="$SPIKE_CACHE/rootfs-v$ROOTFS_VERSION-opencode-$OPENCODE_VERSION.img"

# Apple's hypervisor does not support SME in guests. Turned out not to be
# the cause of the crash (README), but harmless; GUEST_CMDLINE= removes it.
GUEST_CMDLINE="${GUEST_CMDLINE-arm64.nosme}"
# A guest kernel panic is detected on the console by the runners (vzboot,
# realwork.sh), which stop the VM. panic=-1 would not help: Apple's
# hypervisor restarts the guest on reboot.

ensure_kernel() {
  [[ -f "$KERNEL" ]] || scripts/microvm-spike/build-kernel.sh
}

ensure_rootfs() {
  [[ -f "$ROOTFS" ]] || scripts/microvm-spike/build-rootfs.sh
}
