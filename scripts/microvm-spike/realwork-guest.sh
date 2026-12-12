#!/bin/bash
# Runs inside the spike guest's Debian system (copied to /work by
# realwork.sh). Prints "SPIKE <key>: <value>" lines. /work is the project
# folder served over 9P by omac's file server; /root is the VM's own disk.
set -u

export http_proxy=http://127.0.0.1:3128
export https_proxy=$http_proxy HTTP_PROXY=$http_proxy HTTPS_PROXY=$http_proxy
export no_proxy=localhost,127.0.0.1 NO_PROXY=localhost,127.0.0.1
export npm_config_cache=/root/.npm npm_config_fund=false npm_config_audit=false npm_config_update_notifier=false

r() { echo "SPIKE $1: $2"; }
# step marks what is running, so a stopped VM can be attributed to a step.
step() { echo "SPIKE step: $1"; }

# timed <key> <command...>: runs the command, reports seconds and exit code,
# and on failure the last lines of its output.
timed() {
  local key="$1"; shift
  local start end rc
  start=$(date +%s%N)
  "$@" >/tmp/out 2>&1
  rc=$?
  end=$(date +%s%N)
  r "$key" "$(( (end - start) / 1000000 )) ms, exit $rc"
  if [[ $rc -ne 0 ]]; then
    tail -5 /tmp/out | sed "s/^/SPIKE $key-output: /"
    # npm names its debug log; its error lines hold the reason.
    local npmlog
    npmlog=$(grep -o '/root/.npm/_logs/[^ ]*-debug-0.log' /tmp/out | tail -1)
    if [[ -n "$npmlog" && -f "$npmlog" ]]; then
      grep -E ' (error|verbose stack)' "$npmlog" | head -12 | sed "s/^/SPIKE $key-npmlog: /"
    fi
  fi
  return $rc
}

r clock "$(date -u +%FT%TZ)"
r interfaces "$(ip -br link | awk '{print $1}' | paste -sd, -)"

# The only way out is the proxy: a direct connection, even to an IP
# address (no DNS needed), has no route.
if curl --noproxy '*' -sS -m 5 -o /dev/null https://1.1.1.1 2>/tmp/out; then
  r direct-internet "FAIL reachable without proxy"
else
  r direct-internet "ok unreachable ($(head -c 80 /tmp/out))"
fi
timed https-via-proxy curl -sS -m 20 -o /dev/null https://example.com

# VARIANT (written by bisect.sh) runs one part of npm's work on its own,
# to find which part makes Apple's Virtualization service crash.
VARIANT=$(cat /work/spike-variant 2>/dev/null || true)
if [[ -n "$VARIANT" ]]; then
  export LOCK=/work/repo/internal/plugin/package-lock.json
  urls() { grep -o '"resolved": "[^"]*"' "$LOCK" | cut -d'"' -f4; }
  step "variant $VARIANT"
  case "$VARIANT" in
    node-cpu)
      timed node-cpu node -e '
const { Worker } = require("worker_threads");
const code = `
const crypto = require("crypto"), zlib = require("zlib");
const end = Date.now() + 15000; let n = 0;
while (Date.now() < end) {
  const b = crypto.randomBytes(1 << 16);
  zlib.gzipSync(b);
  crypto.createHash("sha256").update(b).digest();
  JSON.parse(JSON.stringify({ a: [...b.slice(0, 256)] }));
  n++;
}
require("worker_threads").parentPort.postMessage(n);`;
let total = 0, done = 0;
for (let i = 0; i < 4; i++) {
  new Worker(code, { eval: true }).on("message", (m) => {
    total += m;
    if (++done === 4) console.log(total + " rounds");
  });
}'
      ;;
    curl-parallel)
      r urls "$(urls | wc -l) package files"
      timed curl-parallel sh -c "$(declare -f urls); urls | xargs -P 16 -n 1 curl -sS -o /dev/null"
      ;;
    curl-to-disk)
      mkdir -p /root/dl
      timed curl-to-disk sh -c "$(declare -f urls); cd /root/dl && urls | xargs -P 16 -n 1 curl -sS -O"
      r downloaded "$(ls /root/dl | wc -l) files, $(du -sh /root/dl | cut -f1)"
      ;;
    fsync-files)
      # npm's cache writes each file, flushes it to disk (fsync) and
      # renames it into place. 8 processes x 500 files on the VM's disk.
      mkdir -p /root/fs
      timed fsync-files bash -c '
        for w in 1 2 3 4 5 6 7 8; do
          node -e "
            const fs = require(\"fs\");
            const buf = Buffer.alloc(8192, 7);
            for (let i = 0; i < 500; i++) {
              const tmp = \"/root/fs/w$w-\" + i + \".tmp\";
              const fd = fs.openSync(tmp, \"w\");
              fs.writeSync(fd, buf);
              fs.fsyncSync(fd);
              fs.closeSync(fd);
              fs.renameSync(tmp, \"/root/fs/w$w-\" + i);
            }" &
        done
        wait'
      r fsync-files-written "$(ls /root/fs | wc -l) files"
      ;;
    npm-tmpfs|npm-offline-disk)
      # Network and npm without the VM's disk: everything on tmpfs.
      cp -a /work/repo/internal/plugin /tmp/p && cd /tmp/p
      timed npm-tmpfs npm ci --ignore-scripts --cache /tmp/npm-cache
      if [[ "$VARIANT" == npm-offline-disk ]]; then
        # Disk and npm without network: the same install offline onto the
        # VM's disk, from a copy of the cache.
        step npm-offline-disk
        cp -a /tmp/npm-cache /root/npm-cache
        cp -a /work/repo/internal/plugin /root/p && cd /root/p
        timed npm-offline-disk npm ci --ignore-scripts --offline --cache /root/npm-cache
      fi
      ;;
    npm-1socket|npm-default)
      cp -a /work/repo/internal/plugin /root/p && cd /root/p
      extra=()
      [[ "$VARIANT" == npm-1socket ]] && extra=(--maxsockets=1)
      timed "$VARIANT" npm ci --ignore-scripts "${extra[@]}"
      ;;
    *) r variant "FAIL unknown variant $VARIANT" ;;
  esac
  r realwork-done "ok"
  exit 0
fi

git config --global --add safe.directory '*'

# --- Coherence: does the guest see changes made on the Mac? realwork.sh
# watches for coherence-ready, then changes coherence.txt and creates
# coherence-new.txt in the shared folder.
step coherence
if [[ -f /work/spike-no-coherence ]]; then
  r coherence "skipped (COHERENCE=0)"
else
  printf 'written by the guest\n' >/work/repo/coherence.txt
  cat /work/repo/coherence.txt >/dev/null
  ls /work/repo >/dev/null
  r coherence-ready "waiting 5 s for the Mac to change the file"
  sleep 5
  r coherence-changed-file "guest reads: $(cat /work/repo/coherence.txt)"
  if [[ -f /work/repo/coherence-new.txt ]]; then
    r coherence-new-file "visible"
  else
    r coherence-new-file "not visible"
  fi
  rm -f /work/repo/coherence.txt /work/repo/coherence-new.txt
fi

# --- git on the shared project and on the VM disk
step git
cd /work/repo || { r git "FAIL no /work/repo"; exit 1; }
r repo-files "$(git ls-files | wc -l) tracked files"
timed git-status-9p-cold git status --porcelain
timed git-status-9p-warm git status --porcelain
timed copy-repo-9p-to-disk cp -a /work/repo /root/repo
cd /root/repo
timed git-status-disk-cold git status --porcelain
timed git-status-disk-warm git status --porcelain

# --- npm, split so that each step has one kind of load: first an online
# install onto the VM's disk (proxy traffic, no 9P), then an offline
# install onto the shared folder (9P, no network), then the same offline
# install onto the VM's disk as the reference.
step npm-online-disk
cd /root/repo/internal/plugin
timed npm-ci-disk-online npm ci --ignore-scripts
r node-modules-files "$(find node_modules -type f | wc -l) files"
rm -rf node_modules
step npm-offline-9p
cd /work/repo/internal/plugin
timed npm-ci-9p-offline npm ci --ignore-scripts --offline
timed rm-node-modules-9p rm -rf node_modules
step npm-offline-disk
cd /root/repo/internal/plugin
timed npm-ci-disk-offline npm ci --ignore-scripts --offline
timed rm-node-modules-disk rm -rf node_modules

step ssh
# --- SSH through the proxy (task 1.8). Without a key GitHub answers
# "Permission denied (publickey)", which proves the connection worked.
mkdir -p /root/.ssh
ssh -o ProxyCommand='nc -X connect -x 127.0.0.1:3128 %h %p' -o BatchMode=yes \
  -o StrictHostKeyChecking=accept-new -o ConnectTimeout=20 -T git@github.com >/tmp/out 2>&1
if grep -qE 'Permission denied \(publickey\)|successfully authenticated' /tmp/out; then
  r ssh-via-proxy "ok reached github.com:22 ($(grep -oE 'Permission denied \(publickey\)|successfully authenticated' /tmp/out | head -1))"
else
  r ssh-via-proxy "FAIL $(tail -2 /tmp/out | tr '\n' ' ')"
fi

# --- Docker (task 1.7). The VM has no network device, so Docker needs no
# NAT: containers reach the proxy at the bridge address. iptables off.
step docker
r docker-cli "$(command -v docker || echo missing)"
mkdir -p /etc/docker
cat >/etc/docker/daemon.json <<JSON
{
  "iptables": false,
  "ip6tables": false,
  "proxies": {
    "http-proxy": "$http_proxy",
    "https-proxy": "$https_proxy",
    "no-proxy": "localhost,127.0.0.1"
  }
}
JSON
start=$(date +%s%N)
dockerd >/tmp/dockerd.log 2>&1 &
for _ in $(seq 60); do docker info >/dev/null 2>&1 && break; sleep 0.5; done
if docker info >/dev/null 2>&1; then
  r dockerd-start "ok $(( ($(date +%s%N) - start) / 1000000 )) ms, storage $(docker info --format '{{.Driver}}')"
else
  r dockerd-start "FAIL"
  grep -iE 'error|fail|warn' /tmp/dockerd.log | tail -8 | sed 's/^/SPIKE dockerd-log: /'
fi
timed docker-pull docker pull -q alpine:3.20
timed docker-run docker run --rm alpine:3.20 echo hello
# Containers reach the proxy at the bridge address. Docker's client
# configuration hands the proxy settings to every container, as the
# product would. BusyBox wget sends only http:// through a proxy.
mkdir -p /root/.docker
cat >/root/.docker/config.json <<JSON
{"proxies": {"default": {
  "httpProxy": "http://172.17.0.1:3128",
  "httpsProxy": "http://172.17.0.1:3128",
  "noProxy": "localhost,127.0.0.1"
}}}
JSON
r container-proxy-env "$(docker run --rm alpine:3.20 sh -c 'echo "$HTTPS_PROXY"' 2>&1)"
out=$(docker run --rm alpine:3.20 wget -qO- http://example.com 2>&1 | head -c 2000)
if grep -q "Example Domain" <<<"$out"; then
  r container-via-proxy "ok"
else
  r container-via-proxy "FAIL $(head -c 120 <<<"$out")"
fi
out=$(docker run --rm alpine:3.20 sh -c 'unset HTTP_PROXY http_proxy; wget -qO- -T 5 http://93.184.215.14' 2>&1 | head -c 200)
if grep -q "Example Domain" <<<"$out"; then
  r container-direct "FAIL reachable without proxy"
else
  r container-direct "ok unreachable ($(head -c 80 <<<"$out"))"
fi
r container-bind-9p "$(docker run --rm -v /work/repo:/src:ro alpine:3.20 sh -c 'ls /src | wc -l' 2>&1) entries"

r realwork-done "ok"
