#!/usr/bin/env bash
# Runs parts of npm's work one at a time, each in a fresh VM, to find which
# part makes Apple's Virtualization service crash (see README). Prints the
# function names of the previous crash first.
#
#   scripts/microvm-spike/bisect.sh
#   VARIANTS="node-cpu npm-default" scripts/microvm-spike/bisect.sh
set -uo pipefail

VARIANTS="${VARIANTS:-fsync-files npm-tmpfs npm-offline-disk}"
# Earlier round, all known now: node-cpu curl-parallel curl-to-disk survive,
# npm-1socket and npm-default crash.

echo "================ paste everything below ================"
echo "== previous crash"
python3 scripts/microvm-spike/crash-summary.py 0
for v in $VARIANTS; do
  echo "== variant: $v"
  VARIANT="$v" scripts/microvm-spike/realwork.sh 2>&1 \
    | sed -n '/paste everything below/,/================ end/p' \
    | grep -v '================' \
    | grep -vE '^SPIKE (start|kernel|uptime|interfaces|mode|9p-mount|clock|direct-internet):'
done
echo "================ end ================"
