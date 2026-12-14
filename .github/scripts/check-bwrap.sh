#!/usr/bin/env bash
# Fail the step if bwrap cannot create a sandbox on this GitHub-hosted runner,
# so jobs whose tests fall back or skip without a sandbox stop here instead.
#
# The runners use Ubuntu 26.04, whose own AppArmor profile for bwrap
# (/etc/apparmor.d/bwrap-userns-restrict) allows the user namespaces bwrap
# needs, as on a user's machine (docs/getting-started/quick-start.md).
set -euo pipefail

bwrap --version
echo "kernel.apparmor_restrict_unprivileged_userns=$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo n/a)"
if ! bwrap --ro-bind / / -- /bin/true; then
  sudo dmesg | grep -i apparmor | tail -n 20 || true
  echo "::error::bwrap cannot create a sandbox"
  exit 1
fi
echo "bwrap can create a sandbox"
