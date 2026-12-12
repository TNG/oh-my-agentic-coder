#!/usr/bin/env bash
# OpenCode inside the microVM spike guest. Run on the macOS host, outside
# omac, from the repository root:
#
#   scripts/microvm-spike/opencode.sh
#
# Boots the Debian guest with a clone of this repository, served by omac's
# file server at the same path as on the Mac, and starts `opencode serve`
# there. You then use it from a second terminal with
# `opencode --server ...`; the agent's tools run in the VM. Press Enter in
# this terminal to stop the VM; the script then shows what the agent
# changed and where it connected to.
set -euo pipefail

die() { echo "opencode-spike: $*" >&2; exit 1; }

[[ "$(uname -s)" == Darwin && "$(uname -m)" == arm64 ]] || die "Apple silicon Mac only"
[[ -f go.mod && -d internal/microvm ]] || die "run from the repository root"
command -v opencode >/dev/null || die "opencode not found on this Mac"

source scripts/microvm-spike/lib.sh
[[ "$OPENCODE_VERSION" != latest ]] || die "could not read the host's OpenCode version"
ensure_kernel
ensure_rootfs

PORT=4596
MEMORY="${MEMORY:-6144}"
D="$(mktemp -d /tmp/omac-oc.XXXXXX)"
D="$(cd "$D" && pwd -P)" # /private/tmp/...: the path the Mac's OpenCode resolves
W="$D/work"
echo "opencode-spike: working in $D"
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
scripts/microvm-spike/build-vzboot.sh "$D" >/dev/null

mkdir -p "$W"
git clone --quiet --no-hardlinks "$PWD" "$W/repo"
cp scripts/microvm-spike/opencode-guest.sh "$W/spike-opencode.sh"

# The guest copies these and deletes them from the shared folder.
STAGE="$W/.spike-opencode"
mkdir -m 700 "$STAGE"
# The whole configuration folder: plugins and relative paths in
# opencode.json need it. Without backups and node_modules, which OpenCode
# reinstalls through the proxy, and without service.json (the host's
# OpenCode background service), which omac's default profile denies.
if [[ -d "$HOME/.config/opencode" ]]; then
  tar -C "$HOME/.config" -cf - --exclude node_modules --exclude '*.bak' --exclude service.json opencode \
    | tar -C "$STAGE" -xf -
fi
# Without plugins by default (KEEP_PLUGINS=1 keeps them): plugins may need
# files only the Mac has. Providers that exist only through a plugin are
# disabled, and a default model on one of them is dropped, so OpenCode
# picks another (or MODEL=provider/model sets it).
if [[ "${KEEP_PLUGINS:-}" != 1 && -f "$STAGE/opencode/opencode.json" ]]; then
  rm -rf "$STAGE/opencode/plugins" "$STAGE/opencode/plugin"
  MODEL="${MODEL:-}" python3 - "$STAGE/opencode/opencode.json" <<'PY'
import json, os, sys
path = sys.argv[1]
cfg = json.load(open(path))
cfg.pop("plugin", None)
cfg.pop("plugins", None)
providers = cfg.get("provider") or {}
plugin_only = [name for name, p in providers.items()
               if not (p.get("options") or {}).get("baseURL") and not p.get("npm")
               and name not in ("anthropic", "openai", "openrouter")]
for name in plugin_only:
    providers.pop(name, None)
disabled = cfg.setdefault("disabled_providers", [])
disabled += [n for n in plugin_only if n not in disabled]
for key in ("model", "small_model"):
    if str(cfg.get(key, "")).split("/")[0] in plugin_only:
        cfg.pop(key)
if os.environ.get("MODEL"):
    cfg["model"] = os.environ["MODEL"]
json.dump(cfg, open(path, "w"), indent=2)
print("opencode-spike: VM config without plugins; disabled", ", ".join(plugin_only) or "nothing",
      "; model:", cfg.get("model", "OpenCode's default"))
PY
fi
[[ -f "$HOME/.local/share/opencode/auth.json" ]] && cp "$HOME/.local/share/opencode/auth.json" "$STAGE/"
PASSWORD="$(openssl rand -hex 16)"
printf '%s' "$PASSWORD" >"$STAGE/password"

cp -c "$ROOTFS" "$D/root.img"
ulimit -n 65536 2>/dev/null || ulimit -n "$(ulimit -Hn)" 2>/dev/null || true

"$D/omac" --workdir "$W" sandbox fs-listen --receive-fds --socket "$D/fs.sock" --export "ws=$W:rw" 2>"$D/fs-listen.log" &
FS_PID=$!
"$D/hostbench" proxy "$D/proxy.sock" "$D/proxy.log" 2>"$D/proxy-err.log" &
PROXY_PID=$!
for _ in $(seq 50); do [[ -S "$D/fs.sock" && -S "$D/proxy.sock" ]] && break; sleep 0.1; done

LOG="$D/console.log"
CMDLINE="console=hvc0 $GUEST_CMDLINE omac.cache=mmap omac.mode=realwork omac.time=$(date +%s)"
CMDLINE="$CMDLINE omac.proxymux=1 omac.workpath=$W omac.script=spike-opencode.sh omac.timeout=480 omac.forward=$PORT"
"$D/vzboot-patched" -kernel "$KERNEL" -initrd "$D/initramfs.cpio" -cmdline "$CMDLINE" \
  -console "$LOG" -disk "$D/root.img" -fd-socket "$D/fs.sock" -proxy-socket "$D/proxy.sock" \
  -forward "$PORT" -ping=false -cpus 4 -memory "$MEMORY" -timeout 8h \
  >"$D/vzboot.log" 2>&1 &
VM_PID=$!

echo "opencode-spike: booting the VM and starting OpenCode $OPENCODE_VERSION in it"
for _ in $(seq 600); do
  grep -q 'SPIKE opencode-ready' "$LOG" 2>/dev/null && break
  kill -0 "$VM_PID" 2>/dev/null || break
  sleep 0.2
done
grep 'SPIKE ' "$LOG" 2>/dev/null || true
grep -q 'SPIKE opencode-ready: listening' "$LOG" 2>/dev/null || {
  cat "$D/vzboot.log"
  die "OpenCode did not start in the VM; logs in $D"
}

cat <<EOF

================================================================
OpenCode runs in the VM. In a second terminal, run:

  OPENCODE_SERVER_PASSWORD=$PASSWORD opencode --server http://127.0.0.1:$PORT "$W/repo"

If it reports 401 or asks for a password, use instead:

  opencode --server http://opencode:$PASSWORD@127.0.0.1:$PORT "$W/repo"

The project is a fresh clone of this repository at $W/repo; changes the
agent makes stay there. Press Enter here to stop the VM.
================================================================
EOF
read -r _

touch "$W/.spike-stop"
for _ in $(seq 30); do kill -0 "$VM_PID" 2>/dev/null || break; sleep 1; done
kill "$VM_PID" 2>/dev/null || true
wait "$VM_PID" 2>/dev/null || true
VM_PID=""

echo
echo "================ paste everything below ================"
grep 'SPIKE ' "$LOG" || true
grep -v 'SPIKE ' "$LOG" | grep -iE 'panic|oops' | sed 's/^/kernel: /' || true
grep -iE 'error|panic' "$D/vzboot.log" | sed 's/^/runner: /' || true
echo "== proxy: destinations"
awk '{ if ($1 == "CONNECT") print $1, $2; else print $1, $2, $3 }' "$D/proxy.log" | sed 's/:$//' | sort | uniq -c | sort -rn | head -20
echo "== changes the agent made in $W/repo"
git -C "$W/repo" status --short | head -30
echo "== file server errors (first 20 lines)"
grep -v 'serving' "$D/fs-listen.log" | head -20 || true
echo "================ end ================"
echo "opencode-spike: logs and the project kept in $D"
