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

git config --global --add safe.directory '*'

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

# --- Docker (task 1.7)
step docker
mkdir -p /etc/docker
start=$(date +%s%N)
dockerd >/tmp/dockerd.log 2>&1 &
for _ in $(seq 60); do docker info >/dev/null 2>&1 && break; sleep 0.5; done
if docker info >/dev/null 2>&1; then
  r dockerd-start "ok $(( ($(date +%s%N) - start) / 1000000 )) ms, storage $(docker info --format '{{.Driver}}')"
else
  r dockerd-start "FAIL"
  tail -8 /tmp/dockerd.log | sed 's/^/SPIKE dockerd-log: /'
  # Retry without the bridge network to tell kernel netfilter gaps apart
  # from other problems.
  pkill dockerd; sleep 1
  dockerd --iptables=false --bridge=none >/tmp/dockerd.log 2>&1 &
  for _ in $(seq 60); do docker info >/dev/null 2>&1 && break; sleep 0.5; done
  docker info >/dev/null 2>&1 && r dockerd-start-no-bridge "ok" || r dockerd-start-no-bridge "FAIL"
fi
timed docker-pull docker pull -q alpine:3.20
timed docker-run docker run --rm alpine:3.20 echo hello
out=$(docker run --rm -e https_proxy=http://172.17.0.1:3128 alpine:3.20 wget -qO- https://example.com 2>&1 | head -c 2000)
if grep -q "Example Domain" <<<"$out"; then
  r container-via-proxy "ok"
else
  r container-via-proxy "FAIL $(head -c 120 <<<"$out")"
fi
r container-bind-9p "$(docker run --rm -v /work/repo:/src:ro alpine:3.20 sh -c 'ls /src | wc -l' 2>&1) entries"

r realwork-done "ok"
