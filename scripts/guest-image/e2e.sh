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

vm() {
  (cd "$PROJECT" && "$OMAC" sandbox run --runtime microvm --profile default -- "$@") </dev/null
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
check "SSH tunnels through the proxy (approve github.com)" \
  '[[ "$(vm sh -c "echo | omac guest connect github.com 22 | head -c 7")" == SSH-2.0 ]]'
check "sudo works inside the VM" 'vm sudo -n true'
check "a file edited on the host is seen in the VM" \
  'vm sh -c "cat $PROJECT/in.txt; sleep 5; cat $PROJECT/in.txt" >"$WORK/seen" &
   for _ in $(seq 120); do grep -q hello "$WORK/seen" 2>/dev/null && break; sleep 0.5; done
   echo changed >"$PROJECT/in.txt"; wait; [[ "$(tail -1 "$WORK/seen")" == changed ]]'
if [[ "${SKIP_DOCKER:-}" != 1 ]]; then
  check "Docker runs a container (approve the registry hosts)" 'vm sudo docker run --rm busybox true'
fi

echo
echo "$failures failure(s)"
exit "$failures"
