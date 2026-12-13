# Design: MicroVM sandbox runtime for macOS

## Context

The `builtin` runtime (see `openspec/changes/native-sandbox/design.md`) runs
the harness as a host process under a generated Seatbelt profile. A
supervisor outside the sandbox owns the filtering proxy, the approval prompt
and the facade. The launcher template mechanism (`internal/config/launcher.go`)
already lets omac pick between runtimes (`builtin`, `nono`,
`no-sandbox-debug`).

The `microvm` runtime keeps the supervisor and everything it owns. Only the
"sandboxed child" changes: instead of `sandbox-exec ... <harness>`, the
supervisor boots a Linux VM and the harness runs inside it.

```
omac start / omac serve  (host, unsandboxed supervisor)
 ├── facade (skills)                 127.0.0.1:<facade>, $TMPDIR/omac/<sock>
 ├── filtering proxy + prompt        127.0.0.1:<proxy>
 ├── audit trail
 └── microVM runner
      ├── omac file server   under Seatbelt with the builtin profile (D4)
      ├── vfkit              under Seatbelt, no access to user files (D9)
      │    ├── virtio-blk    = root disk (APFS clone, deleted at exit)
      │    │                   + cache disk (persistent)
      │    ├── virtio-vsock  = the ONLY host<->guest channel
      │    └── (no network device, no virtio-fs)
      └── vsock endpoints on the host, one per service:
           control | tty | files | proxy | facade-tcp | facade-unix
           | open_port N | listen_port N
                                   │
guest (Linux, microVM)             ▼
 └── omac guest (init helper → agent)
      ├── mounts each grant from the file server (9P) at its host path
      ├── 127.0.0.1:<proxy>  → vsock → host proxy
      ├── 127.0.0.1:<facade> and $OMAC_SOCKET → vsock → host facade
      ├── ssh ProxyCommand → host proxy (allow_tcp_connect, D6)
      ├── dockerd (configured with the proxy)
      └── harness in a PTY, user "agent" (host uid), passwordless sudo
```

Terms used below: **vsock** is a socket type that connects only a VM and its
host, with no IP network involved; **9P** is a simple network file protocol
that the Linux kernel can mount; an **APFS clone** is a copy-on-write file
copy that is instant and uses no extra disk until either side changes.

## Goals / Non-Goals

**Goals**

- Inside the guest the agent can do anything a root user on a Linux machine
  can: Docker, daemons, any port, package installs, kernel features available
  in the guest kernel.
- Everything that leaves the guest is mediated on the host with the same
  policy and UX as `builtin`: profile grants including protected paths,
  domain filtering and prompt, `allow_tcp_connect`, facade, audit trail.
- No guest-side control counts as a security boundary. The guest is treated as
  fully attacker-controlled (ADR 0002: "a firewall inside the guest that root
  can switch off does not count").
- All supported harnesses work: opencode, claude-code, codex, copilot, pi,
  codewhale.
- `omac start` and `omac serve` (including OpenCode Desktop) work unchanged.
- Session start under ~3 s on Apple silicon once image and harness are cached.

**Non-Goals**

- Linux and Windows hosts; one VM shared by several sessions; snapshots;
  learn mode; GPU; Rosetta x86-64 guests.

## Decisions

### D0: Built into omac, recorded in ADR 0003

The runtime ships inside omac as a built-in launcher profile `microvm`:

```
{{self}} sandbox run --runtime microvm --profile default ... -- {{inner_cmd}} {{inner_args}}
```

It reuses the supervisor, profile parsing, protected-path set, SBPL generator,
proxy, prompt and audit code directly, and every flag the launcher already
injects (`--allow`, `--open-port`, `--allow-unix-dir`, `--allow-env`) keeps
its meaning.

This needs ADR 0003, accepted in the architecture meeting, because ADR 0002
excludes VM lifecycle from the core. ADR 0003's argument: ADR 0002 is about
running *builds* on a VM while the agent stays in Seatbelt. Here the VM is the
agent's sandbox, selected like any other runtime, and the facade stays the
only interface for acting outside it. ADR 0002's security requirements for VM
skills (no host mounts beyond grants, no Docker socket, no forwarded
credentials, network limits enforced outside the guest, one VM per session)
are adopted here as requirements.

Rejected: a separate `omac-microvm` binary wired in as a custom launcher
template. Same result with more moving parts: it would have to import or copy
the proxy, prompt and profile code and stay flag-compatible with the launcher.

### D1: Hypervisor: Virtualization.framework through `vfkit`

| Option | Fit | Problem |
|---|---|---|
| **vfkit** (CLI for Virtualization.framework, used by Podman machine and CRC) | vsock to Unix sockets, no network device, direct Linux kernel boot, signed Homebrew binary | external dependency |
| Go bindings (`Code-Hex/vz`) in omac | no extra binary | needs cgo and the `com.apple.security.virtualization` entitlement, so every omac build must be code-signed |
| libkrun / krunkit | very fast boot | default networking (TSI) hands guest sockets to the host and would bypass the proxy unless carefully disabled |
| Lima | mature | full-size VMs, SSH and a NIC by default |
| Apple `container` | per-container microVMs | macOS 26+ only, always attaches vmnet networking |

The runner depends on a small interface (`Boot(spec) (VM, error)`,
`VM.Wait`, `VM.Stop`), so a later switch to in-process bindings stays
contained. Minimum macOS: 13 (Ventura). Guest architecture = host
architecture.

**Reopened by the spike.** vfkit leaked vsock connections under churn
(its relay did not close the host side when the guest closed). Running the
VM in omac's own process (`scripts/microvm-spike/vzboot`, on
`Code-Hex/vz`) cut the vsock round trip from 55 to 40 µs and passes guest
connections to the file server as descriptors, without a relay; it needs
cgo and a code-signed omac with the `com.apple.security.virtualization`
entitlement, and the library hides connection descriptors (the spike reads
them through reflection). Both runners hit Apple's Virtualization service
crash in the same way (D5). Decision for the meeting.

### D2: Guest image

- Contents: Linux kernel (with 9P and vsock), initrd, a read-only root
  filesystem (Debian slim, see Open Questions), `omac guest`, Docker Engine,
  OpenSSH client, `git`, `curl`, Node.js LTS (most harnesses install through
  npm), CA certificates, `sudo`, `bash`. Language toolchains are *not* baked
  in; the agent installs them (root is available) onto the cache disk (D3).
- Built reproducibly in CI from `scripts/guest-image/`, published as a release
  asset per omac version and architecture.
- The kernel is built by omac, not taken from another project: 9P over vsock
  needs `CONFIG_NET_9P_FD`, which prebuilt VM kernels such as Kata's leave
  out (spike, tasks §1.3).
- The kernel is a current stable release, not a series' first release:
  the 9P client relies on the kernel's netfs layer, and 6.12.0 crashed
  (stack overflow in netfs read retries) when a cached file had shrunk on
  the host; 6.12.121 still does with `loose` caching. The runner watches
  the guest console for a kernel panic and stops the VM: Apple's
  hypervisor restarts a guest that reboots, so `panic=-1` is not enough.
- The kernel configuration is explicit and has no loadable modules: the
  guest image ships none, so anything a stock configuration builds as a
  module is missing. The build checks every required option after
  resolving dependencies, because an option whose dependency is a module
  silently becomes a module too (the spike lost iptables' `nat` table, and
  the network bridge because IPv6 was a module).
- Docker in the guest runs with `"iptables": false`: without a network
  device there is no NAT to set up, and containers reach the proxy at the
  bridge address.
- The VM gets a virtio-rng device; without one the guest kernel's random
  generator needs about 15 s, and every TLS connection waits for it
  (spike).
- omac compiles in the image's SHA-256. On first use it downloads the image
  into `~/.cache/omac/microvm/images/<sha256>/`, verifies the hash, and
  refuses to boot on mismatch. Users without network access can place the
  file there by hand; the hash still decides.

### D3: Disks and lifecycle

- **One VM per session.** Never shared.
- **Root disk:** a session-private APFS clone of the base image under the
  session temp folder, deleted on every exit path.
- **Cache disk:** a persistent sparse ext4 image per cache scope (reusing
  `cache.scope`: `workdir`, `config`, `global`), mounted at `/var/cache/omac`.
  Holds the Linux harness installs (D7), the harness logins kept in the guest
  (D7), package caches via the same `*_CACHE` variables as today, and Docker's
  data root. Only one running VM may attach a given cache disk; a second
  session with the same scope gets an error naming the other session, or a
  fresh temporary disk if `microvm.cache_conflict: temporary`.
- **VM stops under real load:** see D5. With one vsock connection per
  proxy connection, `npm ci` made Apple's Virtualization service crash
  (Swift runtime check in a dispatch source handler); with all proxy
  connections in one multiplexed vsock connection it finishes. Ruled out on
  the way: SME, the open-file limit, a descriptor double close in
  `Code-Hex/vz`, disk load and fsync. To be reported to Apple.
- **Shutdown:** the guest agent reports the harness exit code over the
  control channel and powers off; the runner force-stops after 10 s. On
  SIGINT/SIGTERM the runner asks the guest to stop the harness, then stops the
  VM. A PID file per session lets the next launch clean up after a crash.

### D4: Filesystem: omac's own filtering file server

The agent must see the same files as under `builtin`, including the rule that
protected files (`.env`, `*.key`, `~/.ssh`, keychains, `filesystem.deny`)
stay unreadable inside granted folders. Apple's virtio-fs shares whole
folders and cannot hide single files, and hiding them with mounts inside the
guest does not count. So omac serves the files itself and virtio-fs is not
used.

**Protocol.** 9P2000.L over vsock. The guest kernel's 9P client mounts it
with `trans=fd` on a vsock stream that `omac guest` opens; the host side is a
Go 9P server built on an existing library (candidate: `github.com/hugelgupf/p9`,
derived from gVisor's). Fallback if the spike fails: SFTP served with
`github.com/pkg/sftp` and mounted with `sshfs -o passive` in the guest.

**Two layers of enforcement, same policy as `builtin`:**

1. The file server runs as a separate process
   (`omac sandbox fs-server`, hidden) under Seatbelt with the **same SBPL the
   `builtin` runtime would generate** for this profile, from the same
   generator. Whatever the server does, the kernel denies exactly what it
   denies today. Parity comes from sharing code, not from re-implementing
   rules.
2. The server itself checks every request against the resolved grants and
   protected names before touching the disk, and returns `EACCES` like
   Seatbelt does. Layer 2 gives clean error codes and audit entries; layer 1
   is the guarantee.

**Path handling.** One 9P export per grant, mounted in the guest at the same
absolute path. The server resolves every path component itself with
`O_NOFOLLOW` and fd-relative calls (`openat`, `O_NOFOLLOW_ANY` on macOS 11+),
so a request can never leave the export through `..` or a symlink, including
races where the guest swaps a folder for a symlink. Symlinks are returned to
the guest as symlinks and resolved in the guest, where `/Users/me/.ssh`
does not exist.

**Grant mapping:**

| Grant | Guest |
|---|---|
| workdir (`readwrite`/`read`) | export at the same path, rw or ro |
| `filesystem.allow` / `read` / `write` | export with that access; write-only is enforced by the server |
| single-file grants (e.g. `--allow-file`) | single-file export bind-mounted at the file's path |
| `allow_unix_dir` | rw export; host Unix sockets do not cross it (documented) |
| harness config home | rw export at the same path, minus the guest-only login files (D7) |
| system baseline (`/System`, Homebrew, dyld) | not exported; the guest has its own system |
| tool cache | replaced by the cache disk (D3) |

Grants the launcher injects for its own plumbing are not exported but
replaced: the facade socket by the vsock relay (D5), the OpenCode PTY socket
folder by a guest-local folder, the session temp folder by guest `/tmp`.

Same absolute paths matter: harness session files, OpenCode Desktop and
`omac continue` refer to the workdir by its host path. Files the agent creates
are owned by the host user, because the server runs as that user.

**Caching.** Mount with `cache=mmap` first (coherent with host-side edits,
supports `mmap`); measure in the spike against `cache=loose` and choose per
access level (ro exports can cache more).

### D5: Host↔guest channels

vsock is the only channel. Each service has its own vsock port, fixed by the
runner. The host side of each port connects to exactly one host target chosen
by the runner; **the guest never supplies a host address**. The one service
that carries a guest-chosen destination is the proxy, whose job is to filter
it (D6). A connection on an unknown vsock port is refused and audited.

| Service | Direction | Host target |
|---|---|---|
| control (JSON lines: start, env, exit code, resize, stop) | guest→host | runner |
| tty (raw PTY stream) | guest→host | runner's terminal |
| files (one stream per mount) | guest→host | file server |
| proxy | guest→host | `127.0.0.1:<proxy>` |
| facade TCP / Unix | guest→host | facade |
| `open_port N` | guest→host | `127.0.0.1:N` |
| `listen_port N`, harness serve port | host→guest | host listens on `127.0.0.1:N`, forwards to guest `127.0.0.1:N` |

Example: the agent runs
`curl -H "X-Omac-Facade-Token: $OMAC_FACADE_TOKEN" $OMAC_BASE/...`; the
request goes to guest `127.0.0.1:<facade>`, over vsock, and the host runner
connects it to the facade, which checks the token and approvals as usual.

**One long-lived vsock connection per service.** The guest opens each
service's vsock connection once, at start, and carries every individual
connection (each proxied HTTPS connection, each facade request, each
forwarded port connection) as a stream inside it. It never opens one vsock
connection per request. In the spike, `npm ci` with one vsock connection
per proxy connection made Apple's `com.apple.Virtualization.VirtualMachine`
service crash on an internal Swift check every time (macOS 26.5.2, M5
Pro); the same work over one multiplexed connection finished, as 9P over
its single connection always did. The multiplexer frames are a stream ID,
a type (open, data, close) and a length; streams need flow control in the
product, unlike the spike's `scripts/microvm-spike/mux`, so one slow reader
cannot hold up the others. The trigger inside Apple's service is not known
exactly: synthetic patterns (2000 short connections, 128 parallel streams,
host or guest closing first, slow readers, idle connections) do not
reproduce it; the cut-down npm runs do.

### D6: Network

- The VM has **no network device**, enforced by the VM configuration on the
  host. UDP, ICMP and raw sockets have no route out.
- Outbound HTTP(S) uses the existing proxy through the vsock relay.
  `HTTP_PROXY`/`HTTPS_PROXY` (with the session token) and `NO_PROXY` are set
  for the harness and in Docker's daemon and client config. Filtering,
  hard-denied metadata hosts, the prompt, `*.pages.json` and network audit are
  unchanged, because they live on the host.
- The guest has no DNS resolver; proxy clients send hostnames in `CONNECT`,
  which the host proxy resolves and pins as today.
- Containers reach the proxy through a relay listener on the Docker bridge
  gateway (`172.17.0.1`), which `omac guest` binds in addition to loopback.
- `network.mode: blocked`: no proxy service is exposed. `network.mode: open`:
  still proxy-only (no NIC); the proxy allows all non-metadata hosts.

**`allow_tcp_connect` through the proxy.** Under `builtin`, a port in
`allow_tcp_connect` (for example 22) lets the agent open a direct TCP
connection to *any* host on that port. In the VM the same grant is offered
through the proxy:

- The proxy, for a microVM session, accepts `CONNECT host:N` when `N` is in
  `allow_tcp_connect`, with the same meaning as today: any host, no prompt,
  metadata and link-local addresses still hard-denied. Every such tunnel is
  recorded in the audit trail with host and port, which `builtin` cannot do
  today. `CONNECT` to other non-HTTP(S) ports stays refused.
- `omac guest connect <host> <port>` opens such a tunnel over the proxy and
  relays stdin/stdout, like `nc`.
- The guest's `/etc/ssh/ssh_config` sets
  `ProxyCommand omac guest connect %h %p` for all hosts, so `ssh` and
  `git@github.com:...` work without user setup. Other tools can use the same
  command (for example `psql` via a `ProxyCommand`-capable wrapper or
  `socat`).
- SSH keys: none are forwarded (ADR 0002: no forwarded credentials). `~/.ssh`
  stays protected as today; a key the user wants to use must be granted with
  `override_deny`, exactly as under `builtin`.

Not covered: tools that open raw TCP connections without a proxy hook. A
transparent redirect would need DNS in the guest, which opens a DNS-based
data channel past the prompt; left for later.

### D7: Harnesses inside the guest

The host harness binaries are macOS binaries and cannot run in the guest.
Each harness entry in `internal/config/harness.go` gains a **Linux install
recipe**: package source and version (npm package, or tarball URL plus
SHA-256), and the install command. On first launch, `omac guest` installs the
version that matches the host harness onto the cache disk, through the proxy
(the prompt applies), and reuses it afterwards. All six harnesses must have a
recipe and pass the E2E smoke test (tasks §7) before the runtime is
documented as available; a harness without a working recipe fails with an
error naming it.

**Logins.** Harness plugins can hold logins too: in the spike, OpenCode's
default provider only worked through a plugin that keeps its login under
`~/.local/share` and `~/.local/state`, outside OpenCode's own folders, so
the guest has to receive those folders or the provider fails. Some
harnesses keep their login in the macOS Keychain on the host
(for example Claude Code), which omac never exports into the guest. Others
keep it in a file in their config home. Each harness entry lists its
**guest-only paths**: login and machine-specific files that the guest keeps on
the cache disk instead of the shared config home. `omac guest` bind-mounts
them over the export inside the guest. This is not a security boundary, only
separation: a Linux login file never lands in the host config home, and the
user logs in once per cache scope inside the VM. The exact paths per harness
are established in tasks §1.

The harness runs as user `agent` with the host user's uid/gid,
passwordless `sudo` and membership in the `docker` group. `HOME` is the host
home path; only exported folders under it exist.

### D8: Environment, terminal and serve mode

- The host computes the harness environment exactly as for `builtin`
  (blocklist, `allow_vars`, injected `OMAC_*`, proxy variables) and sends it
  over the control channel. Path-valued variables keep host paths because
  exports use host paths. The `*_CACHE` variables point at the cache disk.
- `omac start`: harness in a guest PTY; host terminal in raw mode; bytes over
  the tty channel, window size over control; harness exit code becomes omac's
  exit code.
- `omac serve`: the harness port is a host→guest forward on the same port
  number, so OpenCode Desktop and the saved-server entry work unchanged.
- The sandbox briefing (`internal/sandboxbrief`) gets a microVM variant: root
  and Docker are available, only granted folders exist, network goes through
  the proxy, SSH works through the proxy for granted ports, and how to ask for
  more (same intent endpoint).
- `GET $OMAC_BASE/sandbox/denied?path=` keeps its meaning: protected paths are
  `denied: true`; paths outside the exports are not shared into the VM.

### D9: Defense in depth for `vfkit`

Device emulation runs in the `vfkit` process on the host. Because files are
served by omac's file server (D4), `vfkit` needs no access to user files. The
runner starts it under a generated Seatbelt profile that allows only the
image and disk files, the vsock Unix sockets in the session folder, and the
mach services Virtualization.framework needs (found in the spike); no network.
A guest-to-host escape through a hypervisor bug lands in that profile. If the
spike shows Virtualization.framework cannot run under Seatbelt, this becomes a
documented gap in `docs/security.md`.

### D10: Configuration

Global launcher config only:

```yaml
sandbox:
  default_profile: microvm
  microvm:                 # under sandbox: global-only like the rest of it
    image: ""              # "" = ~/.local/share/omac/microvm
    cpus: 4                # default 4
    memory_mib: 6144       # default 6144, at least 1024
    cache_disk_gib: 64     # size of a new sparse cache disk
    cache_conflict: error  # error | temporary
    vfkit: ""              # "" = look up on PATH
```

`OMAC_MICROVM_IMAGE`, `OMAC_MICROVM_CPUS`, `OMAC_MICROVM_MEMORY_MIB` and
`OMAC_VFKIT` override a setting for one run.

The sandbox profile format does not change. `network.enforcement: env-only`
is a Linux-only setting and is a launch error here, naming the field.

### D11: Diagnostics and audit

- `omac doctor`, when `microvm` is selected: macOS version, architecture,
  `vfkit` and its version, image cache and hash, cache disk state, Linux
  install recipe present for the selected harness.
- A preparation command (`omac setup --microvm`) downloads the image and
  installs the harnesses ahead of the first session.
- Audit trail: `microvm.start` (image hash, CPUs, memory, exports with access
  level, forwarded ports), `microvm.stop` (exit code, duration, forced),
  `microvm.vsock_refused`, file-server denials (path, operation), and
  `allow_tcp_connect` tunnels (host, port).

## Spike results

Measured with `scripts/microvm-spike/` on an Apple M5 Pro, macOS 26.5.2,
guest Linux 6.12.121, details in `tasks.md` §1. In short: the design
works end to end, with three changes it forced (one multiplexed vsock
connection per service, our own guest kernel, no `loose` caching for
folders the user edits) and one cost it makes visible (small-file work in
the shared folder).

| Question | Result |
|---|---|
| Boot | init runs 0.05 to 0.13 s after kernel start; root disk APFS clone 7 ms |
| Isolation | only `lo` in the guest; direct connections fail, also from containers; the proxy sees only the hosts the work needs |
| Host files | `.env` and other protected names denied in the guest (EACCES), also when Seatbelt alone enforces it; symlinks to host paths not followed; files the guest writes belong to the host user |
| Host edits | with `mmap` the guest sees changed and new files at once; with `loose` it keeps stale data, and a file shortened on the host crashes the guest kernel |
| git | `git status` 0.8 s warm in the shared folder (`mmap`), 1 ms on the VM's disk, 50 ms on the Mac |
| npm | `npm ci` offline 16 to 18 s in the shared folder, 2.6 s on the VM's disk, 2.1 s on the Mac; online 7.5 s through the proxy |
| Docker | `dockerd` 1.5 s, `docker pull` through the proxy 3 s, `docker run` 0.5 s, bind mounts of the shared folder work |
| SSH | through the proxy to `github.com:22` |
| Stability | Apple's Virtualization service crashes with one vsock connection per proxy connection under `npm ci`; one multiplexed connection is stable (D5) |
| Runner | vfkit works but leaks vsock connections under churn; an in-process runner cuts the vsock round trip from 55 to 40 µs and needs cgo and code signing (D1) |

Bugs found outside omac, with reports drafted: Apple's Virtualization
service crash (`scripts/microvm-spike/apple-feedback.md`); an xattr fid
sharing bug in `github.com/hugelgupf/p9` (`scripts/microvm-spike/p9-issue.md`,
worked around in the file server); a netfs read-retry stack overflow in
Linux 6.12 with 9P `cache=loose` (not reported yet).

## Security comparison with `builtin`

| Aspect | `builtin` (Seatbelt) | `microvm` |
|---|---|---|
| Agent's power | host user, restricted | root in a disposable VM |
| Host files | Seatbelt profile | the same Seatbelt profile on the file server, plus server-side checks |
| Outbound network | proxy, plus direct `allow_tcp_connect` ports | proxy only, no NIC; `allow_tcp_connect` tunnels are audited |
| UDP/ICMP | blocked by Seatbelt | no route exists |
| Host loopback | `open_port` (blanket bind on macOS) | only listed ports, per-port forwards |
| Docker | not available | in-guest daemon, no host socket |
| Escape requires | Seatbelt bypass | hypervisor escape, then a Seatbelt bypass of `vfkit`; or a file-server bug, then a Seatbelt bypass of the file server |
| Trusted code added | none | `vfkit`, guest image (hash-pinned), 9P server |

## Risks / Trade-offs

- **File access speed.** Measured in the spike: `npm ci` offline takes
  16.5 s in the shared folder, 2.8 s on the VM's disk, 2.4 s on the Mac;
  `rm -rf node_modules` 13.6 s, 0.14 s and 2.4 s; `git status` 0.8 to
  1.7 s, against 55 ms on the Mac. Small-file work in the shared folder is
  the main cost of this runtime. See Open Questions.
- **New security-critical component.** The 9P server parses guest-controlled
  input. Mitigation: a maintained library, fuzzing, and the Seatbelt layer
  under it (D4).
- **Harness Linux installs.** Six recipes to keep current with vendor
  releases. Mitigation: E2E smoke test per harness in CI; clear per-harness
  error.
- **First-run cost.** Image download (~300 MB) and harness install.
  Mitigation: `omac setup --microvm`; progress output.
- **External dependency `vfkit`.** Mitigation: interface boundary (D1),
  `doctor` check, version floor.
- **Image supply chain.** Reproducible build, hash compiled into omac, image
  updates only with omac updates.
- **Resource use.** Each session reserves memory; conservative default.
- **File events.** inotify in the guest does not see host-side edits over 9P.
  Documented; harness polling options where needed.

## Open Questions

1. Guest base distribution: Debian slim (glibc, prebuilt toolchains work) or
   Alpine (smaller, musl breaks some prebuilt binaries). Proposal: Debian
   slim.
2. Shared-folder caching: `mmap` makes `git status` 0.8 s warm; `loose`
   makes it 0.1 s but keeps stale sizes and contents, and a file the host
   shortens while the guest has it cached crashes the guest kernel (spike,
   Linux 6.12.0 and 6.12.121). So `loose` is out for folders the user
   edits on the Mac. A middle ground (attribute caching with a short timeout, or
   `loose` only for folders the host never writes) needs measuring.
3. Dependency and build folders (`node_modules`, `.venv`, `target`,
   `build`): keep them on the VM's disk (fast, but invisible to the user's
   editor on the Mac) or in the shared folder (visible, 6 to 100 times
   slower)? And which 9P cache mode for the `.git` folder, which `git
   status` reads in full each time?
4. Runner: vfkit or omac's own process (D1).
5. Logins: which Keychain items and plugin folders a harness's guest may
   receive, and how (D7).
