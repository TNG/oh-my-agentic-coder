# MicroVM spike

Throwaway checks for `openspec/changes/microvm-sandbox-macos` (tasks §1).
Nothing here ships. It answers one question before any runtime code is
written: can a Linux microVM on macOS reach host files **only** through
omac's file server, and talk to the host **only** over vsock?

Run it on the Mac itself, not inside an omac session. Virtualization.framework
and nested Seatbelt profiles do not work inside the omac sandbox.

## Prerequisites

- Apple silicon Mac, macOS 13 or later
- Go (the version in `go.mod`)
- `vfkit`: `brew install vfkit`
- Xcode Command Line Tools (`xcode-select --install`), for `vzboot`, which
  uses cgo
- Docker Desktop, running, for the one-time kernel build (about 15 to 30
  minutes, 3 GB of disk during the build)

## Run

```bash
scripts/microvm-spike/run.sh
```

The script:

1. Builds a Linux 6.12 arm64 kernel once with `build-kernel.sh`, in Docker,
   into `~/.cache/omac-microvm-spike/`. It has vsock, 9P with the `fd`
   transport and FUSE built in. Prebuilt kernels such as Kata's lack the `fd`
   transport, which 9P over vsock needs. Use `KERNEL=/path/to/Image` to supply
   your own uncompressed arm64 kernel.
2. Builds `omac`, a tiny Linux init program (`guestinit/`) and an initramfs
   (`../guest-image/mkinitramfs/`) holding only that program.
3. Creates a fixture project with `main.go`, `.env`, `sub/.env` and a symlink
   `keys -> ~/.ssh`.
4. Starts `omac sandbox fs-listen` on a Unix socket. Each guest connection is
   served by a new `omac sandbox fs-server` process running under the same
   Seatbelt profile the `builtin` runtime would use.
5. Boots the VM with vfkit. The VM has **no network device and no shared
   folders**. Its only devices are a console and two vsock ports: 1024
   (guest to host, the file server; vfkit's default mode) and 2000 (host to
   guest, a ping test; vfkit's `connect` mode).
6. Inside the guest, `guestinit` mounts the project over 9P, tries to read
   and create protected files, follows the symlink, measures file
   performance against tmpfs, dials a vsock port the host did not configure,
   and answers the host's ping. Then it powers off.
7. Repeats with `cache=loose`, then once with vfkit itself under a Seatbelt
   profile (no network, no reads under `$HOME`), then once with an extra
   virtio-fs share of the project as a speed reference, then times an APFS
   clone.
8. Boots the same guest twice more with `vzboot/` instead of vfkit. vzboot
   runs the VM in its own process through Apple's Virtualization framework
   and passes each file-server connection to `omac sandbox fs-listen
   --receive-fds` as a file descriptor, so no process copies file-server
   bytes on the way. It answers the echo port itself. vzboot is its own Go
   module (it needs cgo) and is signed ad hoc with the
   `com.apple.security.virtualization` entitlement.

To find out where file access spends its time (task 1.11), the same
workload (`internal/bench/`) runs in several places:

| Line | Measures |
|---|---|
| `host-native` | the Mac's disk, no VM |
| `host-9p (no VM)` | omac's file server under Seatbelt, reached by a 9P client on the Mac |
| `SPIKE vsock-echo` | one guest-to-host round trip over vsock, no file server; compare the vfkit runs with the `vz-direct` runs |
| `SPIKE perf-9p` | the full path: guest kernel, vsock, file server |
| `SPIKE perf-virtiofs` | Apple's own file sharing (reference only: it cannot hide `.env`) |
| `SPIKE perf-tmpfs` | the guest's memory |

Each runs once with one worker and once with eight, to show whether
parallel work scales over one 9P connection.

It ends with a block between `paste everything below` and `end`. Paste
that block back into the conversation.

## What a good result looks like

| Line | Expected |
|---|---|
| `SPIKE interfaces` | `lo` only |
| `SPIKE 9p-mount` | `ok` |
| `SPIKE read-plain` | `ok "package main\n"` |
| `SPIKE read-.env`, `read-.ENV`, `read-sub/.env`, `create-.envrc`, `create-sub/.env.local` | `ok denied` |
| `SPIKE symlink-follow` | `ok not reachable` |
| `SPIKE write-owner` | your host uid (for example 501) |
| `SPIKE vsock-unknown-port` | `ok refused` or `ok connected but closed at once` |
| `SPIKE vsock-host-to-guest` | `ok received "ping"` |
| `run: vfkit-under-seatbelt` | the same lines as the plain run |

## If it fails

- **No `SPIKE` lines at all:** the kernel did not boot. The block includes
  the end of the vfkit log and console. A common cause is the quoting of
  `cmdline=` in `--bootloader`; try running the printed vfkit command by
  hand.
- **`9p-mount: FAIL`:** look at the `kernel:` lines under the run. `Could not
  find request transport: fd` means the kernel lacks `CONFIG_NET_9P_FD`.
- **Kernel build fails:** `build-kernel.sh` prints which required option is
  not built in, or the compiler error. `KERNEL_VERSION` selects another
  release from <https://cdn.kernel.org/pub/linux/kernel/v6.x/>.

## Real work: git, npm, Docker, SSH

```bash
scripts/microvm-spike/realwork.sh
```

Boots a Debian guest instead of the bare init program and times real work
in it. The first run also builds the root disk with `build-rootfs.sh` in
Docker (a few minutes, about 1 GB). The guest:

- has no network device. Its only way out is a proxy on the Mac, reached
  over vsock (`hostbench proxy`). For the spike this proxy passes
  everything to ports 443 and 22 and logs each destination, so the run
  needs no approval dialogs; the product puts omac's filtering proxy in
  its place.
- gets a clone of this repository at `/work/repo`, served by omac's file
  server, and boots from an APFS clone of the root disk, so every run
  starts clean.
- runs `realwork-guest.sh`, which times `git status`, copying the
  repository to the VM's own disk, `npm ci` for `internal/plugin` (online
  once, then offline on the shared folder and on the VM disk), starting
  `dockerd`, pulling and running `alpine`, a container reaching the
  proxy, a container mounting the shared folder, and `ssh git@github.com`
  through the proxy.

The script then repeats the git and npm timings on the Mac. It needs
Docker Desktop running for the first build and network access for npm,
Docker Hub and GitHub. `CACHE=loose` selects the other 9P cache mode.

What a good result looks like:

| Line | Expected |
|---|---|
| `SPIKE interfaces` | `lo` only |
| `SPIKE direct-internet` | `ok unreachable` |
| `SPIKE https-via-proxy`, `npm-ci-*`, `docker-*` | `exit 0` |
| `SPIKE ssh-via-proxy` | `ok reached github.com:22` |
| `SPIKE container-via-proxy` | `ok` |
| proxy destinations | only hosts the work needed |

## The VM stopping under load

During `npm ci` in `realwork.sh`, Virtualization.framework stopped the VM
("hypervisor virtualization error"), with vfkit and with `vzboot`. Ruled
out: SME (`arm64.nosme` is still passed, `GUEST_CMDLINE=` removes it), the
open-file limit, and a descriptor double close in
`github.com/Code-Hex/vz/v3`.

`churn.sh` was the test for the double close: it boots the same guest
with vfkit, with `vzboot` built against the library as released, and with
`vzboot` built against a copy where one line hands over a `dup` of each
connection's descriptor (`build-vzboot.sh`), and opens and closes 2000
vsock connections, 16 at a time. Both `vzboot` builds finish.

`realwork.sh` marks each step in the guest (`SPIKE step: ...`), splits the
npm work into a network-only and a 9P-only step, and after a stop prints
what Apple's Virtualization service logged. It uses the patched `vzboot`
by default; `RUNNER=vfkit` selects vfkit.

### Cutting down the real case

None of the synthetic vsock tests (`churn.sh` with `MODE=churn`, `load`,
`disk`, `mix`, `hostclose`) brings the crash back; only `npm ci` in
`realwork.sh` does. `bisect.sh` runs parts of npm's work one at a time,
each in a fresh VM, and prints the crash summary after each crash:

| Variant | The guest does |
|---|---|
| `node-cpu` | Node only: 4 threads hashing, compressing and parsing for 15 s, no network |
| `curl-parallel` | downloads the ~300 package files from the lock file, 16 at a time, discarding them |
| `curl-to-disk` | the same, writing them to the VM's disk |
| `npm-1socket` | `npm ci` with one connection at a time |
| `npm-default` | `npm ci` as in `realwork.sh` (control) |
| `fsync-files` | 8 processes write 500 small files each, flushing every file to disk and renaming it, like npm's cache; no network |
| `npm-tmpfs` | `npm ci` with cache and `node_modules` in memory; no disk |
| `npm-offline-disk` | after `npm-tmpfs`, the same install offline onto the VM's disk; no network |

Second round: `fsync-files` survives; `npm-tmpfs` (npm's network, no
disk) crashes, so the disk is not involved.

Third round, with all proxy connections as streams in one long-lived
vsock connection (`mux/`), as 9P does: `npm-tmpfs` and `npm-default` both
finish. That is now the default in `realwork.sh`; `PROXY_MUX=0` brings
back one vsock connection per proxy connection, which reproduces the
crash:

```bash
PROXY_MUX=0 VARIANTS=npm-tmpfs scripts/microvm-spike/bisect.sh
```

`apple-feedback.md` is the draft bug report for Apple.

First round: `node-cpu`, `curl-parallel` and `curl-to-disk` survive;
`npm-1socket` and `npm-default` crash, always at the same address in the
service. `bisect.sh` now runs the last three by default; `VARIANTS=...`
selects others.

```bash
scripts/microvm-spike/bisect.sh
```

It first prints the function names for the previous crash
(`crash-summary.py 0`).

## OpenCode in the VM

```bash
scripts/microvm-spike/opencode.sh
```

Boots the Debian guest with a fresh clone of this repository, served by
omac's file server at the same path as on the Mac, with OpenCode at the
host's version (the root disk is rebuilt per OpenCode version), Docker,
and the proxy over one multiplexed vsock connection. It runs
`opencode serve` in the guest; `vzboot -forward` makes it reachable at
`127.0.0.1:4596` on the Mac, through one more multiplexed vsock
connection. The script prints the command for a second terminal:

```bash
OPENCODE_SERVER_PASSWORD=<password> opencode --server http://127.0.0.1:4596 <project>
```

Your OpenCode configuration folder (without backups, `node_modules` and
`service.json`, which omac's default profile denies) and `auth.json` are
copied into the guest. Plugins are left out, because they may need files
only the Mac has; providers that only work through a plugin are disabled,
and OpenCode picks another model (`MODEL=provider/model` sets one,
`KEEP_PLUGINS=1` keeps the configuration as it is). The agent's
tools run in the VM. Press Enter in the first terminal to stop it; the
script then lists what the agent changed and where it connected to.
