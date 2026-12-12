# MicroVM sandbox runtime for macOS

## Why

Today omac runs the harness under Seatbelt, macOS's process sandbox. Seatbelt
can only take things away from a process on the host. It cannot give the agent
anything the host does not safely have. That blocks real work:

- **Docker and Testcontainers.** The host's Docker daemon is effectively root on
  the host, so the sandbox never exposes it. Integration tests that start
  containers cannot run.
- **Daemons and loopback ports.** Gradle's daemon talks to its client over a
  random loopback port. On macOS the only workaround is `open_port: [0]`, which
  opens every loopback port on the host, including other users' services.
- **Root and kernel features.** Installing a system package, using `iptables`
  in a test, or running anything that needs root is impossible, and should be.
- **Linux-only tooling.** Build scripts that assume Linux fail on macOS.

A small virtual machine (a "microVM": a VM with a minimal Linux kernel and
root filesystem that boots in a second or two) solves all four at once. Inside
it, the agent can be root, run `dockerd`, open any port and install anything,
because none of that is the host. omac then only has to control what crosses
the VM boundary: which host files are visible, which network hosts are
reachable, and which host ports and skills the guest can talk to.

Example: `omac start` with the microVM runtime. The agent runs
`./gradlew test`, which starts Testcontainers. `dockerd` inside the VM pulls
`postgres:16` through omac's network proxy (after the usual approval prompt
for `registry-1.docker.io`), the tests run, and nothing on the Mac changed
except files in the project folder.

## Status

A spike (`scripts/microvm-spike/`) ran the design end to end on an Apple M5
Pro: isolation, protected files, git, npm, Docker, SSH and OpenCode in the
VM all worked. It changed the design in three places (one multiplexed vsock
connection per service, omac's own guest kernel, no `loose` caching for
folders the user edits) and measured its main cost (small-file work in the
shared folder). Results: design "Spike results"; decisions left for the
architecture meeting: ADR 0003 "For the meeting".

## What Changes

- A new built-in sandbox runtime `microvm`, selected in the global launcher
  config: `sandbox.default_profile: microvm`. No new CLI flag for sessions;
  `omac start` and `omac serve` work as before.
- Each session boots its own throwaway Linux VM using Apple's
  Virtualization.framework, through the `vfkit` helper or omac's own
  process (decision open, design D1). The root disk is a
  copy-on-write clone of a verified base image and is deleted when the session
  ends.
- **Inside the VM everything is exposed**: the agent runs as a user with
  passwordless `sudo`, a Docker engine is available, and there is no Seatbelt,
  Landlock or port restriction inside the guest.
- **What crosses the boundary** follows the existing sandbox profile
  (`~/.config/omac/sandbox-profiles/default.json`) with the same results as
  the `builtin` runtime, enforced on the host:
  - **Files** are served to the guest by omac's own file server, mounted at the
    same absolute paths as on the host. The file server runs under the same
    Seatbelt rules `builtin` would apply, so protected files such as `.env` or
    `~/.ssh` stay unreadable inside granted folders, exactly as today.
  - **Network:** the VM has **no network card**. Its only way out is omac's
    existing filtering proxy, reached over a host-guest socket (vsock). Domain
    filtering, the approval prompt, learned decisions and the audit trail work
    unchanged. UDP, ICMP and raw sockets have no route out at all.
  - **SSH and other `allow_tcp_connect` ports** go through the same proxy as
    tunnels. `ssh` and `git@github.com:...` work out of the box via a
    preconfigured `ProxyCommand`.
  - **Skills** are reached through the facade exactly as today.
  - `listen_port` and `open_port` become explicit port forwards between host
    loopback and guest loopback. Serve mode forwards the harness port so
    OpenCode Desktop connects as before.
- **All supported harnesses** (opencode, claude-code, codex, copilot, pi,
  codewhale) run inside the VM as Linux builds of the host's version,
  installed on first use into a persistent cache disk.
- `omac doctor` checks the microVM prerequisites; `omac setup --microvm`
  prepares image and harnesses ahead of time.
- **macOS only** in this change. Linux hosts reject `microvm` with a clear
  error.

## Architecture decision needed first

[ADR 0002](../../../docs/adr/0002-vm-execution-outside-core.md) says omac's
core gets "no VM lifecycle, no `--vm` flag, no `omac vm` command". That ADR is
about running *builds* on a VM while the agent stays in the Seatbelt sandbox.
This change is different: the VM is *where the agent itself runs*, a new
isolation backend next to `builtin` and `nono`, selected by the same launcher
mechanism. The agent still reaches everything outside through the facade.

The chosen delivery is **inside omac's core** (design D0), so a new ADR 0003
must be accepted in the architecture meeting before implementation starts. It
amends ADR 0002 for this case and adopts ADR 0002's security requirements for
VM skills.

## Capabilities

### New Capabilities

- `microvm-sandbox`: selecting the runtime, VM lifecycle, guest image
  verification, the filtering file server, network, SSH and port mediation,
  facade access, harnesses, terminal and serve mode, diagnostics.

### Modified Capabilities

<!-- none: the builtin sandbox, the profile format and the facade keep their
requirements; the microvm runtime interprets the same profile. The proxy
gains microVM-only behavior for allow_tcp_connect tunnels, specified in
microvm-sandbox. -->

## Impact

- **New code (host):** a microVM runner beside `internal/sandboxrun`; a 9P
  file server (`omac sandbox fs-server`, hidden) that runs under the SBPL
  from the existing generator; a CONNECT rule in `internal/netproxy` for
  `allow_tcp_connect` ports in microVM sessions. Reuses
  `internal/sandboxprofile`, `internal/netprompt`, `internal/audit`.
- **New code (guest):** `omac guest` (a Linux build of omac, hidden
  subcommand): mounts, port relays, `connect` for SSH, harness install, PTY.
- **Harness declarations:** each harness in `internal/config/harness.go`
  gains a Linux install recipe and a list of guest-only login paths.
- **New artifact:** a versioned guest image built in CI and published with
  each omac release; its SHA-256 is compiled into omac.
- **New dependencies:** `vfkit` on the host (Homebrew); a Go 9P server
  library.
- **Config:** `sandbox.default_profile` accepts `microvm`; a new global-only
  `microvm:` block for CPUs, memory and cache disk.
- **Docs:** `docs/configuration.md`, `docs/security.md` (threat model of this
  runtime), `docs/troubleshooting.md`, new ADR 0003.
- **Unchanged:** the default runtime stays `builtin`.

## Out of Scope / Future Work

- Linux hosts (a later change could use Firecracker or Cloud Hypervisor with
  the same guest image, guest agent and file server).
- Sharing one VM between sessions, VM snapshots, suspend and resume.
- `--learn` mode.
- Transparent TCP (tools that cannot use a proxy or `ProxyCommand`): needs DNS
  in the guest, which opens a data channel past the prompt.
- x86-64 guests on Apple silicon via Rosetta; GPU access.
