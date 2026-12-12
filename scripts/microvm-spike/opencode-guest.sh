#!/bin/bash
# Runs inside the spike guest (copied next to the project by opencode.sh).
# $WORK is the shared folder, mounted at the same path as on the Mac.
# Starts Docker and `opencode serve` in $WORK/repo, then waits until the
# Mac creates $WORK/.spike-stop.
set -u

export http_proxy=http://127.0.0.1:3128
export https_proxy=$http_proxy HTTP_PROXY=$http_proxy HTTPS_PROXY=$http_proxy
export no_proxy=localhost,127.0.0.1 NO_PROXY=localhost,127.0.0.1
PORT=4596

r() { echo "SPIKE $1: $2"; }

# OpenCode configuration and login, staged by opencode.sh. Removed from
# the shared folder once copied.
STAGE="$WORK/.spike-opencode"
mkdir -p /root/.config/opencode /root/.local/share/opencode
[[ -d "$STAGE/opencode" ]] && cp -a "$STAGE/opencode/." /root/.config/opencode/
if [[ -f "$STAGE/auth.json" ]]; then
  cp "$STAGE/auth.json" /root/.local/share/opencode/auth.json
  chmod 600 /root/.local/share/opencode/auth.json
fi
PASSWORD="$(cat "$STAGE/password")"
rm -rf "$STAGE"
r opencode-config "$(ls /root/.config/opencode /root/.local/share/opencode | tr '\n' ' ')"

git config --global --add safe.directory '*'

# Docker for the agent: no NAT (no network device), proxy for the daemon
# and for containers.
mkdir -p /etc/docker /root/.docker
cat >/etc/docker/daemon.json <<JSON
{"iptables": false, "ip6tables": false,
 "proxies": {"http-proxy": "$http_proxy", "https-proxy": "$https_proxy", "no-proxy": "localhost,127.0.0.1"}}
JSON
cat >/root/.docker/config.json <<JSON
{"proxies": {"default": {"httpProxy": "http://172.17.0.1:3128", "httpsProxy": "http://172.17.0.1:3128", "noProxy": "localhost,127.0.0.1"}}}
JSON
dockerd >/root/dockerd.log 2>&1 &
for _ in $(seq 60); do docker info >/dev/null 2>&1 && break; sleep 0.5; done
docker info >/dev/null 2>&1 && r docker "ok" || r docker "FAIL (see /root/dockerd.log)"

cd "$WORK/repo" || { r opencode "FAIL no $WORK/repo"; exit 1; }
r opencode-version "$(opencode --version 2>&1 | head -1)"
OPENCODE_SERVER_PASSWORD="$PASSWORD" opencode serve --hostname 127.0.0.1 --port "$PORT" \
  >/root/opencode-serve.log 2>&1 &
pid=$!
ready=""
for _ in $(seq 150); do
  if curl -s -o /dev/null -u "opencode:$PASSWORD" "http://127.0.0.1:$PORT/"; then ready=1; break; fi
  kill -0 "$pid" 2>/dev/null || break
  sleep 0.2
done
if [[ -n "$ready" ]]; then
  r opencode-ready "listening on guest port $PORT in $WORK/repo"
else
  r opencode-ready "FAIL"
  tail -20 /root/opencode-serve.log | sed 's/^/SPIKE opencode-log: /'
fi

while [[ ! -f "$WORK/.spike-stop" ]] && kill -0 "$pid" 2>/dev/null; do sleep 1; done
kill "$pid" 2>/dev/null
sleep 1
grep -iE 'error|fatal' /root/opencode-serve.log | tail -10 | sed 's/^/SPIKE opencode-errors: /'
r realwork-done "ok"
