# Tasks: microvm-sandbox-macos

Several pull requests. Section 0 gates everything; section 1 can start in
parallel because it changes no code in the repo. Each later section is one
reviewable PR behind the opt-in runtime, so `builtin` users see nothing until
the docs PR.

**Status (spike branch `feat/microvm-sandbox`):** spike done and recorded
(design "Spike results"). Issue and ADR 0003 drafted; ADR 0003 lists the
decisions for the architecture meeting. Open spike items: 1.5 (vfkit's
minimal Seatbelt profile), 1.9 (the other harnesses), 1.12 (Apple report),
1.14 (a real agent task, blocked by model access). Items marked *(spike)*
exist as spike code that still needs review.

## 0. Decision

- [ ] 0.1 File the feature issue (problem, not solution: Docker, daemons,
  root and Linux-only tooling are blocked under Seatbelt)
- [x] 0.2 *(draft, status proposed)* Write ADR 0003 "MicroVM as a sandbox backend in omac's core",
  amending ADR 0002 for this case and adopting its VM security requirements
- [ ] 0.3 Architecture meeting accepts ADR 0003. If rejected, stop and rework
  the proposal as a VM skill under ADR 0002
- [ ] 0.4 Decide the guest base distribution (design, Open Questions)

## 1. Spike (macOS, by hand, no repo code)

`scripts/microvm-spike/run.sh` covers 1.1 to 1.6 in one host run (1.5 as a
first probe only). 1.7 to 1.9 need a full root filesystem and come after.

- [x] 1.1 Boot an arm64 Linux kernel + initrd with `vfkit`, no network
  device, no virtio-fs; record time to a shell. Result (macOS 26.5.2, vfkit
  0.6.4): init runs 0.05 s after kernel start; only `lo` exists
- [x] 1.2 vsock in both directions through vfkit's Unix-socket mapping; check
  that the guest cannot reach a vsock port the host did not configure.
  Result: both directions work (vfkit's default mode is guest to host, the
  `connect` mode host to guest); an unconfigured port is refused
  (ECONNRESET)
- [x] 1.3 9P over vsock: a Go 9P server on the host, guest mounts with
  `trans=fd` on a vsock stream. Needs our own kernel: the Kata kernel lacks
  `CONFIG_NET_9P_FD`. Result with `scripts/microvm-spike/build-kernel.sh`
  (Linux 6.12, M-series Mac), 1000 files of 1 KiB and one 64 MiB file:

  | | create | stat | read | 64 MiB write | 64 MiB read |
  |---|---|---|---|---|---|
  | 9P, `cache=mmap` | 810 ms | 462 ms | 843 ms | 99 ms | 110 ms |
  | 9P, `cache=loose` | 606 ms | 1 ms | 391 ms | 106 ms | 110 ms |
  | guest tmpfs | 3 ms | 0 ms | 2 ms | 17 ms | 8 ms |

  Large files run at about 600 MB/s. Small-file work costs about 0.4 to
  0.8 ms per operation, so a tree of 50,000 files adds tens of seconds.
  Open: a host-native and a virtio-fs baseline (to see how much is 9P
  itself), and whether that latency can be reduced (1.11)
- [x] 1.4 *(`TestIntegrationSeatbeltAloneDeniesProtectedFiles` passes on
  macOS 26.5.2; in the guest, `.env`, `.ENV` and `sub/.env` are denied with
  EACCES, the symlink to `~/.ssh` is not followed, files the guest writes
  belong to the host user)* Run that 9P server under the SBPL the `builtin` generator produces
  for a sample profile; check that a protected file in the export fails with
  `EACCES` in the guest
- [ ] 1.5 *(probe passed: the VM boots and behaves the same with vfkit
  under a profile denying IP networking and all reads below `$HOME` except
  the kernel cache; the minimal allow list is still open)* Run `vfkit` under `sandbox-exec` with no user-file access; record
  the mach services and paths Virtualization.framework needs (design D9)
- [x] 1.6 APFS clone of a 2 GB image: time and disk usage. Result: 7 ms
- [x] 1.7 *(first `realwork.sh` run, M5 Pro, `cache=mmap`: the VM was
  stopped by the hypervisor during `npm ci` ("hypervisor virtualization
  error"); likely SME, which Apple's hypervisor does not support in guests;
  `arm64.nosme` did not help; the second run points to vfkit running out of
open files (macOS's default limit is 256, `npm ci` opened 184 proxy
connections, vfkit holds two descriptors each, and vfkit logged a failed
dial right before the stop). A third run with a limit of 65,536 crashed the same way while vfkit held
at most 16 files, so the limit was not the cause. A double close of
vsock connection descriptors in `Code-Hex/vz` is ruled out too: unpatched
and patched `vzboot` both survive 2000 short connections, and the patched
one still stops during `npm ci` (runner at most 13 files). The split run
crashed in the network-only step (`npm ci` onto the VM's disk through the
proxy; no 9P), and launchd logged that Apple's
`com.apple.Virtualization.VirtualMachine` service process crashed. `MODE=load
churn.sh` (2 vCPUs, 1 GiB, no disk) streamed 256 MiB each way over 1 to
128 parallel vsock connections at 600 to 830 MiB/s without a crash under
`vzboot`, so vsock load alone is not the trigger. Disk load (16 writers,
about 4 GB/s) and disk plus vsock load together do not crash it either.
The crash report: `EXC_BREAKPOINT` (a Swift runtime check failing on
purpose) in the service's code, called from a dispatch source handler,
i.e. on an event of a descriptor such as a vsock connection's socket.
Every passing test had the guest close connections first; through the
proxy the host side often closes first. `MODE=hostclose
churn.sh`: the VM survives the host closing first in three ways (after
reading, after writing, half-close). It also survives the guest
closing while the host still writes, small messages back and forth, and
connections kept idle for 5 s. Slow readers on either side
(flow control) do not crash it either. `bisect.sh`: Node CPU load, 303
parallel downloads with curl, and the same written to disk all survive;
`npm ci` crashes even with one connection at a time, always at the same
address in the service (`atos` finds no names: the binary is stripped).
npm's disk pattern (4000 small files, each flushed with fsync and
renamed) survives; `npm ci` entirely in memory crashes, so the trigger is
npm's network traffic, which reaches the host as one vsock connection per
proxy connection (161 within 2 s before the crash). With `PROXY_MUX=1`
(all proxy connections as streams in one long-lived vsock connection) both
npm runs finish: 298 downloads, `npm ci` 7.0 s in memory and 8.8 s onto
the VM's disk, no crash. Design D5 now requires one multiplexed vsock
connection per service; `realwork.sh` uses it by default.

  First full `realwork.sh` run (116 s, no crash), 845-file repository and
  `npm ci` for `internal/plugin` (29,873 files):

  | | shared folder (9P, `mmap`) | VM disk | Mac |
  |---|---|---|---|
  | `git status`, first / second | 1.7 s / 0.8 s | 41 ms / 1 ms | 55 ms / 16 ms |
  | `npm ci` offline | 16.5 s | 2.8 s | 2.4 s |
  | `rm -rf node_modules` | 13.6 s | 0.14 s | 2.4 s |
  | `npm ci` online | | 7.8 s | |

  `dockerd` did not start: Debian 13 ships the `docker` command in
  `docker-cli`, which was missing, and creating iptables' `nat` table
  failed because the kernel has those parts as modules that are never
  loaded. The VM needs no NAT (no network device; containers reach the
  proxy at the bridge address), so Docker runs with `"iptables": false`.
  Second run (root disk v2 with `docker-cli`, iptables off): `dockerd`
  failed to create the bridge, which the kernel had as a module because
  IPv6 was one. Kernel config v2 builds IPv6, the bridge and Docker's
  other needs in and checks each option after `olddefconfig`. In the same
  run the host proxy timed out connecting to Cloudflare 597 times (a host
  network problem; npm retried and took 108 s instead of 8 s) virtio-rng fixed the slow first TLS connection (2.1 s instead
of 14.9 s). Results up to the crash
  for the 834-file repository: `git status` 2.4 s cold and 1.0 s warm on
  the shared folder, 54 ms on the Mac, 40 ms and 1 ms on the VM's disk;
  copying the repository from the shared folder to the VM's disk 5.4 s;
  the first HTTPS request 14.9 s, because the kernel's random generator
  needed 15 s to start without an entropy device)* `dockerd` in the guest pulling through the proxy over vsock; a
  container reaching the proxy via the bridge gateway
  Third run (kernel config v2): `dockerd` starts in 1.5 s (overlay2),
  `docker pull alpine` through the proxy 3.1 s (Docker Hub hosts only),
  `docker run` 0.5 s, a container mounting the shared folder works. The
  container proxy check used BusyBox wget, which does not proxy https://;
  next run checks http:// through the proxy, the proxy settings Docker's
  client configuration hands to containers, and that a container cannot
  get out directly. Fourth run (`cache=loose`): all three pass.
- [x] 1.8 `ssh -o ProxyCommand=...` through an HTTP `CONNECT` tunnel over
  vsock to `github.com:22`. Result (`realwork.sh`, `nc -X connect` as
  ProxyCommand): connection established, GitHub answers "Permission denied
  (publickey)" as expected without a key
- [ ] 1.9 For each harness (opencode, claude-code, codex, copilot, pi,
  codewhale): Linux install source and command, where it stores its login on
  Linux, and whether it starts with `HOME` set to a macOS-style path. This
  fills the recipes and guest-only paths (design D7)
- [x] 1.13 9P with `cache=loose`: `git status` on the shared folder
  drops to 1.0 s cold and 0.1 s warm (from 1.8 s and 0.8 s with `mmap`;
  52 ms on the Mac), copying the repository to 2.0 s (from 5.5 s). But
  `npm ci` in the shared folder fails at once, and a container mounting
  it gets EBADF on `ls`; with `mmap` both work. Cause (found with
  `FS_DEBUG=1`): `hugelgupf/p9` gives an xattr walk's new fid the same
  `File` as the original fid and closes it when the new fid is clunked;
  Linux's 9P client lists xattrs often with `cache=loose`, so folder
  nodes got closed under the guest. Fixed by answering EOPNOTSUPP to
  `ListXattrs` (test: `TestFolderUsableAfterXattrRequests`); upstream
  issue draft in `scripts/microvm-spike/p9-issue.md`.
  Coherence check with `loose`: after the Mac shortened a file the guest
  had read, the guest kept the old size, and reading it made Linux 6.12.0's
  netfs read retry recurse until the kernel stack overflowed (panic). So
  `loose` does not notice edits made on the Mac and is unsafe for folders
  the user edits there. With the newest 6.12 release (6.12.121) the
  same panic happens, so `loose` is ruled out for folders the user edits on
  the Mac. With the xattr fix, everything else works with `loose`: `git
  status` 0.09 s warm, `npm ci` in the shared folder 10.8 s (17.8 s with
  `mmap`, 2.3 s on the Mac), the container bind mount lists the folder.
  `panic=-1` made Apple's hypervisor restart the guest, so the runners
  now watch the console for a kernel panic and stop the VM. With `mmap`
  the guest sees the changed file and the new file at once, no crash, and
  every other check passes
- [ ] 1.14 OpenCode in the VM on a real task (`opencode.sh`): `opencode
  serve` in the guest, the Mac's OpenCode connected with `--server`
  through a forwarded port; record how it feels and what breaks.
  *(First runs: OpenCode 2.4.1 (`@opencode/cli`; `opencode-ai` has only
  1.x) starts in the guest with the host's configuration and Docker; the
  Mac's terminal UI connects through 127.0.0.1:4596 and prompts reach the
  providers through the proxy. Model access blocked the real task: the
  default provider (`trustedtokens`) gets its key through the
  `@tngtech/opencode-skainet` plugin, which keeps its login under
  `~/.local/share` and `~/.local/state` on the Mac, so it fails in the VM
  ("virtual key is required"); OpenRouter lacked credits. The product has
  to decide how plugin logins reach the guest, next to the Keychain
  question in D7.)*
- [ ] 1.12 Report the Virtualization service crash to Apple (Feedback
  Assistant): draft in `scripts/microvm-spike/apple-feedback.md`, attach the
  `.ips` crash reports
- [x] 1.10 *(design: "Spike results")* Write results into the design; if 1.1, 1.2, 1.3 or 1.4 fail,
  return to the proposal
- [x] 1.11 *(remaining: a cache middle ground, design Open Question 2)* File-access latency. First full measurement (M-series Mac,
  macOS 26.5.2), per file with one worker:

  | | Mac disk | virtio-fs (reference) | 9P `loose` | 9P `mmap` |
  |---|---|---|---|---|
  | create | 0.04 ms | 0.25 ms | 0.61 ms | 0.82 ms |
  | stat | 0.002 ms | 0.03 ms | 0.001 ms | 0.49 ms |
  | read | 0.01 ms | 0.13 ms | 0.41 ms | 0.93 ms |
  | list 1000 entries | 0.4 ms | 1.1 ms | 7 ms | 286 ms |

  - One vsock round trip (guest, VZ, vfkit's relay, Unix socket) costs
    55 µs. The confined file server adds about 30 µs per request (host-side
    9P client: 0.12 ms per create, 0.06 ms per stat, 0.09 ms per read).
    A guest file operation takes several 9P requests, so it costs a few
    hundred microseconds.
  - Eight workers on one connection: reads 7 times faster, creates in one
    folder only 2 times (virtio-fs: 1.7 times). One connection per export
    is enough.
  - 9P with `cache=loose` is 2.4 to 3 times slower than virtio-fs for
    create and read, and faster for stat and listing.
  - The slow listing with `cache=mmap` was a server bug: Rreaddir carried
    QID types instead of Linux `d_type` values, so the guest had to stat
    every entry, and Go's `os.ReadDir` failed on a folder holding a denied
    file. Fixed; the guest now checks that listing such a folder works.

  Next: rerun after the fix; then decide the cache mode per export
  (`loose` for read-only exports; `mmap` for read-write ones, where the
  user edits the same files on the host), and whether removing vfkit's
  relay hop with in-process Virtualization.framework bindings (design D1)
  is worth the code signing.

  Second measurement, after the `d_type` fix and with `vzboot` (guest run
  in-process through Virtualization.framework, file-server connections
  passed as descriptors, no relay), per file with one worker:

  | | vfkit, `mmap` | in-process, `mmap` | vfkit, `loose` | in-process, `loose` | virtio-fs |
  |---|---|---|---|---|---|
  | vsock round trip | 59 µs | 40 µs | 54 µs | 41 µs | |
  | create | 0.81 ms | 0.65 ms | 0.61 ms | 0.55 ms | 0.28 ms |
  | stat | 0.50 ms | 0.43 ms | 0.001 ms | 0.001 ms | 0.03 ms |
  | read | 0.92 ms | 0.80 ms | 0.41 ms | 0.42 ms | 0.13 ms |
  | list 1000 entries | 7.7 ms | 7.5 ms | 7.4 ms | 11.3 ms | 1.1 ms |

  - The `d_type` fix works: listing with `mmap` went from 286 ms to 8 ms,
    and listing a folder that holds `.env` succeeds.
  - Running the VM in-process cuts the round trip by about a third and
    small-file operations by 10 to 20 % with `mmap`, less with `loose`.
    9P stays 2 to 3 times slower than virtio-fs for create and read. The
    remaining cost is the number of 9P requests per guest operation times
    about 40 µs transport plus about 30 µs in the confined server.
  - Conclusion so far: the in-process VM is a real but modest gain, not
    worth cgo and a code-signed omac on its own. Keep vfkit (design D1) and
    record the in-process runner as a later optimization. The larger lever
    is the request count per operation (next: count requests per guest
    operation in the server)

## 2. Guest image (`scripts/guest-image/`, CI)

- [x] 2.1 *(build.sh: kernel, initramfs with omac as /init, Debian root disk; package versions not pinned yet)* Reproducible build script: kernel with 9P and vsock, initrd, root
  filesystem with Docker Engine, OpenSSH client, git, curl, Node.js LTS, sudo,
  CA certificates
- [ ] 2.2 CI job builds arm64 and x86-64, publishes release assets, prints
  SHA-256
- [x] 2.3 *(internal/microvm/image/manifest.json, embedded; written by scripts/guest-image/publish.sh; arm64 only so far; the Linux omac is embedded in the macOS release build instead, which avoids a hash cycle)* Hashes compiled into omac per architecture; a test fails when the
  embedded hash and the build manifest disagree
- [x] 2.4 *(under ~/.cache/omac/microvm/images/<manifest id>)* Download, verify, cache under `~/.cache/omac/microvm/images/<sha>`;
  mismatch is a hard error

## 3. File server (`internal/microvm/fsserver`, `omac sandbox fs-server`)

- [x] 3.1 9P2000.L server over a stream: one export per grant, with the
  grant's access level, including single-file exports (a synthetic folder
  holding the file, opened once without following symlinks) and write-only
  exports (no reads, listings or readlink)
- [x] 3.2 *(spike)* Path resolution with fd-relative calls and `O_NOFOLLOW` /
  `O_NOFOLLOW_ANY`; symlinks returned unresolved; `..` never leaves an export
- [x] 3.3 *(spike)* Checks against resolved grants, protected paths, protected names,
  `filesystem.deny` and `override_deny`, sharing the resolution code with
  `builtin`; `EACCES` and an audit event on denial
- [x] 3.4 *(spike)* Launch the server under the SBPL from the existing generator for the
  same profile and flags; refuse to serve if applying it fails
- [ ] 3.5 Fuzz target for the 9P message decoder

## 4. Guest agent (`omac guest`, Linux build)

- [x] 4.1 *(exports mounted at host paths; the user takes the host user name, uid and gid; no cache disk yet)* Init helper: mounts each export at its host path, cache disk at
  `/var/cache/omac`, creates user `agent` with host uid/gid, `sudo`, `docker`
  group
- [x] 4.2 *(a "control" stream with JSON messages on the multiplexed session connection)* Control channel (JSON lines): env and argv in, exit code out, resize
  and stop in
- [x] 4.3 *(all but the serve port; services are named streams on one connection)* Relays to vsock for proxy, facade (TCP and Unix socket),
  `open_port`; listeners for `listen_port` and the serve port; proxy listener
  on the Docker bridge gateway
- [x] 4.4 `omac guest connect <host> <port>` and the SSH client config with
  `ProxyCommand` (omac copied into the root disk at `/usr/local/bin/omac`)
- [x] 4.5 Docker daemon and client proxy config
- [x] 4.6 *(npm install --prefix under /var/cache/omac/harness/<package@version>, as root, through the proxy; progress shown on the Mac; the guest-only paths are bind-mounted from /var/cache/omac/guest-only)* Harness install from its recipe onto the cache disk, version pinned
  to the host version; guest-only login paths bind-mounted from the cache disk
- [x] 4.7 PTY for the harness, power-off after exit

## 5. Host runner (`internal/microvm`, wired into `omac sandbox run`)

- [x] 5.1 *(vfkit only, no interface yet; `host.Run`)* `Hypervisor` interface and `vfkit` implementation; the VM config
  builder has no way to add a network device or virtio-fs
- [x] 5.2 Launcher profile `microvm` (`internal/config/launcher.go`) and the
  global-only `sandbox.microvm` config block (image, cpus, memory_mib, vfkit,
  cache_disk_gib, cache_conflict) with validation; `OMAC_MICROVM_*`
  variables override per run
- [x] 5.3 Grant → export mapping (union of grants as under Seatbelt; files
  and write-only grants included); launcher plumbing grants (facade socket
  and its folder, tool cache folder) not exported; error for `env-only`
- [x] 5.4 Per-service vsock endpoints with fixed host targets; refuse and audit
  unknown services
- [x] 5.5 Proxy: CONNECT reaches ports 443 and 80, the `allow_tcp_connect`
  ports and the new `network.tunnel_ports`, in both runtimes; other ports
  are refused before the host check (no dialog) and audited with source
  `port`; hard denies stay
- [x] 5.6 Root disk clone, cache disk create/attach/lock (flock, inherited by
  vfkit), cleanup on every exit path, owner file per session and stale-VM
  cleanup at the next launch
- [x] 5.7 *(deny-by-default profile; it booted every VM of the 15-check e2e run on
  macOS 26.5.2; on failure omac prints the sandbox's refusals from the system
  log, and OMAC_MICROVM_VFKIT_SANDBOX=compat falls back to the spike's shape)* Generated Seatbelt profile for `vfkit` (from spike 1.5)
- [x] 5.8 Terminal raw mode, byte relay, SIGWINCH, signal handling, exit code
- [x] 5.9 *(checked by hand 2026-12-19: `omac serve opencode --sandbox microvm --for-opencode-desktop` lists the folder in OpenCode Desktop, chats run in the VM, and stopping serve removes the entry)* Serve mode: harness port forward (server ports also get
  `--listen-port` for microvm launches; listen ports belong to the guest);
  OpenCode Desktop entry unchanged
- [x] 5.10 *(the `sandbox/denied` answers already hold in the VM: a path outside the grants is not mounted there either)* Sandbox briefing variant and `sandbox/denied` answers for this
  runtime
- [x] 5.11 Audit events `microvm.start`, `microvm.stop`,
  `microvm.vsock_refused`, `microvm.file_denied` (reported by the confined
  file server on its stderr, deduplicated and capped)

## 6. Harnesses (`internal/config/harness.go`)

- [x] 6.1 *(npm packages as pinned in internal/e2e; OpenCode picks opencode-ai for 1.x and @opencode/cli for 2.x; only OpenCode has run in a VM so far)* Linux install recipe for all six harnesses (from spike 1.9)
- [x] 6.2 *(Claude Code: ~/.claude/.credentials.json, the Keychain login on macOS; the other harnesses keep logins in files that work on both sides, so they are shared)* Guest-only login paths per harness
- [x] 6.3 Clear error for a harness whose recipe fails, naming it

## 7. Diagnostics

- [x] 7.1 *(image complete, initramfs not older than omac, vfkit installed)* `omac doctor` checks from design D11
- [x] 7.2 *(downloads and verifies the image; harnesses install on first use, see 6.x)* `omac setup --microvm`: download the image and install the
  harnesses ahead of the first session

## 8. Tests

- [x] 8.1 Unit: grant → export mapping table, including single-file and
  write-only grants, and the `env-only` error
- [x] 8.2 Unit, file server: `.env`, `*.key`, `~/.ssh`, `filesystem.deny`
  names in nested folders are denied; `override_deny` lifts them; `..` and
  symlink escapes fail; a symlink swapped in during a request does not escape
- [ ] 8.3 Parity test: for a fixture tree and profile, the set of readable and
  writable paths is the same under `builtin` and through the file server.
  Guards against the two runtimes drifting apart
- [x] 8.4 *(host session tests: guest streams carry service names; unknown ones are refused and reported)* Unit: vsock port table; no API takes a host address from the guest
  except the proxy's `CONNECT`
- [x] 8.5 *(for both runtimes, not only microVM sessions)* Unit, proxy: `CONNECT host:22` allowed only when 22 is in
  `allow_tcp_connect` and only for microVM sessions; metadata hosts denied
- [ ] 8.6 *(cache disk conflict handling done; no image download yet, so no hash check)* Unit: image hash verification and cache disk conflict handling
- [x] 8.7 Guard: a test that fails if the VM config ever contains a network
  device or a virtio-fs share
- [x] 8.8 *(scripts/guest-image/e2e.sh, run by hand on an M5 Pro with macOS 26.5.2 on 2026-12-13: all checks pass, now 15, including Docker through the proxy, SSH to GitHub, the cache disk across sessions, host edits seen in the guest, installing the Mac's OpenCode version on first use, and vfkit under the strict Seatbelt profile; not yet automated)* Integration, macOS: boot, `id`, `sudo true`,
  `docker run hello-world` through a test proxy, exit code propagation, root
  disk removed afterwards
- [ ] 8.9 Integration: as root in the guest, `ip link` shows only `lo`; UDP to
  `1.1.1.1:53` fails; an unlisted host port is unreachable; reading a
  protected file in the workdir fails with `EACCES`
- [ ] 8.10 *(by hand: ssh to github.com through the ProxyCommand works in e2e.sh; no test server or port check yet)* Integration: `ssh` through the `ProxyCommand` to a test SSH server
  on an `allow_tcp_connect` port works; on another port it fails
- [ ] 8.11 E2E (model-free, like `TestOpenCodeShellCallDoesNotStall`):
  `omac serve opencode` with `microvm`, `POST /api/shell` with `echo hi`, and
  a facade call from inside the guest
- [ ] 8.12 *(by hand, 2026-12-19: `omac start opencode --sandbox microvm` works end to end on macOS 26.5.2: OpenCode 2.4.1 installed on first use, the agent briefed as in a VM, models through the proxy with shared logins, sudo/apt/Docker, edits seen both ways, resize, Ctrl-C and exit, cached on the second start; other harnesses not yet run)* E2E smoke per harness: `omac start <harness>` with `microvm`
  reaches the harness's ready state (version output or equivalent)

## 9. Docs

- [x] 9.1 *(in docs/advanced/microvm.md, linked from configuration.md; no config block yet)* `docs/configuration.md`: `microvm` runtime and `microvm:` block
- [ ] 9.2 `docs/security.md`: threat model and comparison table from the
  design, the file server's two layers, `allow_tcp_connect` tunnels, the D9
  result
- [x] 9.3 *(image missing, kernel panic, unsupported profile settings)* `docs/troubleshooting.md`: missing `vfkit`, cache disk in use, slow
  file access, logging in to a harness inside the VM, SSH keys need
  `override_deny`
- [ ] 9.4 ADR index and README documentation list link ADR 0003
