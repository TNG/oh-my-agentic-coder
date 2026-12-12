# Draft: Feedback Assistant report

Area: Virtualization framework. Attach the `.ips` crash reports of
`com.apple.Virtualization.VirtualMachine` from
`~/Library/Logs/DiagnosticReports/` (several from 2026-12-12).

---

**Title:** com.apple.Virtualization.VirtualMachine crashes (EXC_BREAKPOINT)
when a Linux guest opens many virtio-vsock connections to a host listener

**Environment:** macOS 26.5.2 (25F84), Apple M5 Pro. Linux guest, kernel
6.12 (arm64 defconfig plus virtio-vsock), booted with `VZLinuxBootLoader`.
Devices: virtio console, virtio-vsock, virtio entropy, virtio-blk. No
network device.

**What happens:** the guest runs `npm ci` (about 300 package downloads).
Each of npm's HTTPS connections goes to an HTTP proxy on the host: a relay
in the guest opens one vsock connection per proxy connection to a port the
host listens on with `VZVirtioSocketListener`; the host side copies each
accepted `VZVirtioSocketConnection` to a local proxy. After 2 to 4 seconds
and about 100 to 200 connections, the `com.apple.Virtualization
.VirtualMachine` service process stops with `EXC_BREAKPOINT` (SIGTRAP); the
VM goes to `VZVirtualMachineStateError` (vfkit reports "hypervisor
virtualization error"). The crashing thread runs in a dispatch source
handler; the fault is always at the same offset, `+0x3a75f8` in
`com.apple.Virtualization.VirtualMachine`, called from `+0x3a7860`,
`+0x1e9f84`, `+0x277a28`. The unified log has one `<private>` error line
from the service just before launchd reports the crash.

**Reproducibility:** every run so far, with two different host
applications: vfkit 0.6.4 (built on github.com/Code-Hex/vz v3.8.0) and our
own runner on the same library, with and without a change that hands the
library a `dup` of each connection's file descriptor.

**What does not crash:** the same downloads with `curl`, 16 in parallel
(303 vsock connections); 2000 short vsock connections; 128 parallel
connections streaming 256 MiB; the host or the guest closing connections
first; slow readers on either side; idle connections; heavy virtio-blk
load. And `npm ci` itself, when all of its proxy connections are carried
as streams in one long-lived vsock connection instead of one vsock
connection each.

**Expected:** the service keeps running; at worst, single vsock
connections fail.

**Steps to reproduce:** the spike scripts in our repository reproduce it
in about a minute on an Apple silicon Mac with Docker Desktop and vfkit
installed: `scripts/microvm-spike/build-kernel.sh`,
`scripts/microvm-spike/build-rootfs.sh`, then
`PROXY_MUX=0 VARIANTS=npm-tmpfs scripts/microvm-spike/bisect.sh`. We can
provide them as an archive.
