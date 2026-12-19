---
title: microVM sandbox (experimental)
description: Running the agent in a Linux virtual machine on macOS.
---

:::warning[Experimental]
The microVM runtime is a preview on macOS with Apple silicon. Its design is still under review ([ADR 0003](../adr/0003-microvm-sandbox-backend.md)), and it may change or go away.
:::

With the `microvm` runtime, omac starts a small Linux virtual machine (VM) for each session and runs the agent inside it. The agent can use `sudo`, install packages and run Docker in the VM, because nothing in the VM belongs to your Mac. Access to your Mac stays under omac's control, just as with the default runtime:

- **Files:** the VM sees only the folders your sandbox profile grants, plus the project folder, at the same paths as on your Mac. omac's own file server provides them. It runs under the same Seatbelt rules as the default runtime and applies `filesystem.deny` and the `.env` protection on top.
- **Network:** the VM has no network card. All traffic goes through omac's proxy, so the usual allow/deny rules and approval dialogs apply.
- **Ports and skills:** the VM reaches omac's facade (skills) and the ports listed with `open_ports`. Ports in `listen_ports` are forwarded from your Mac into the VM, and a port in both lists belongs to the VM. `omac serve` uses this for the harness's server port, so OpenCode Desktop connects as usual.

Example: the agent runs `sudo apt install postgresql` and `docker run redis`. Both happen inside the VM and disappear when the session ends. Changes to your project folder are written straight to your Mac.

## Setup

1. Install vfkit, the program that runs the VM: `brew install vfkit`.
2. Get the VM image, a Linux kernel and a Debian disk with Docker, git, Node.js and sudo:
   - With a released omac (Apple silicon), run `omac setup --microvm`. It downloads the image this omac version pins (about 1 GB) into `~/.cache/omac/microvm/images` and checks every file's SHA-256 against the hash built into omac; a file that does not match is deleted and setup fails. The Linux build of omac that runs inside the VM ships with omac itself.
   - With omac built from source, build the image from a checkout of this repository (about 15 minutes the first time; Docker Desktop must be running):

     ```sh
     scripts/guest-image/build.sh
     ```

     The image goes to `~/.local/share/omac/microvm`, which omac uses before a downloaded one. Set `OMAC_MICROVM_IMAGE` to build it in another folder, and point `sandbox.microvm.image` at that folder (see Settings). After updating omac, rebuild its Linux copy in the image with `scripts/guest-image/build.sh --initramfs-only` (seconds).
3. Select the runtime in `~/.config/omac/config.yaml`:

   ```yaml
   sandbox:
     default_profile: microvm
   ```

4. Run `omac doctor`. It shows which image a session would use and checks vfkit.

To try it on one command without changing the config: `omac sandbox run --runtime microvm --profile default -- uname -a`.

`scripts/guest-image/e2e.sh` runs a set of end-to-end checks (files, network, user, Docker) against the VM. Maintainers publish a new image with `scripts/guest-image/publish.sh <name>`, which writes the hashes into `internal/microvm/image/manifest.json`.

## Settings

The settings go in the global config, `~/.config/omac/config.yaml`. A project's config file cannot set them, because they choose what runs the agent.

```yaml
sandbox:
  default_profile: microvm
  microvm:
    image: ~/vm/omac                    # folder of a VM image; default: a local build, else the downloaded one
    cpus: 4                             # processor cores of the VM
    memory_mib: 6144                    # memory of the VM in MiB, at least 1024
    vfkit: vfkit                        # the vfkit program: a name looked up on PATH, or a path
    cache_disk_gib: 64                  # size of a new cache disk (see below), at least 4
    cache_conflict: error               # when another session uses the cache disk: error or temporary
```

All settings are optional; apart from `image`, the values above are the defaults. For a single run, the environment variables `OMAC_MICROVM_IMAGE`, `OMAC_MICROVM_CPUS`, `OMAC_MICROVM_MEMORY_MIB` and `OMAC_VFKIT` override them, for example `OMAC_MICROVM_CPUS=8 omac start opencode`.

vfkit runs under its own Seatbelt profile (see [Security model](../security.md#how-isolation-works)). `OMAC_MICROVM_VFKIT_SANDBOX` selects it: `strict` (the default) denies everything not listed, `compat` allows everything except IP networking and user folders, and `off` runs vfkit without a profile. If the VM does not start under `strict` on your macOS version, omac shows what the sandbox refused; please report those lines, and use `compat` meanwhile.

## Harnesses and logins

The VM image contains no harness. On the first session with a harness, the VM installs the same version as on your Mac, read from `<harness> --version`, from npm through omac's proxy (approve `registry.npmjs.org` when asked). It keeps that version on the cache disk, so later sessions start without installing; a new version on the Mac is installed on its next session. All harnesses omac supports have a recipe: OpenCode, Claude Code, Codex, Copilot, pi and CodeWhale.

Logins mostly carry over, because the harness's config folders are shared with the VM: a login stored in a file there works on both sides. Claude Code is different: on the Mac it keeps the login in the macOS keychain, which the VM cannot reach, and on Linux it would write the login as a plain file into your Mac's `~/.claude`. In the VM that file is kept on the cache disk instead, so you log in to Claude Code once per cache disk, inside the VM, and the login never lands on your Mac.

OpenCode keeps its sessions in a SQLite database in `~/.local/share/opencode`. SQLite cannot share a database between two machines through a file server, so in the VM that folder is on the cache disk too, except `auth.json` and `mcp-auth.json`, which stay shared: your provider logins work in the VM, but sessions started in the VM are listed only in the VM, and those from your Mac only on your Mac.

## Cache disk

Each VM gets a second disk that outlives the session: one per tool cache scope (`cache.scope`, see [Cache](./cache.md)), stored in `~/.local/share/omac/microvm-cache`. It holds the installed harnesses, package caches (npm, Go, pip, cargo, uv: the variables that point at omac's tool cache point at this disk inside the VM), Docker's images and containers, and the Claude Code login. The disk is sparse: it uses only the space the VM has written, up to `cache_disk_gib`.

Only one VM at a time can use a cache disk. A second session in the same scope stops with an error naming the other session's process, or, with `cache_conflict: temporary`, gets a fresh disk that is deleted at the end. With `--ephemeral-cache`, the cache disk is temporary too. To start over, delete the files in `~/.local/share/omac/microvm-cache` while no session runs.

## SSH and other TCP connections

Programs that do not support an HTTP proxy cannot reach the network from the VM on their own. SSH, and with it `git` over SSH, is set up to use omac's proxy: the VM's SSH configuration runs `omac guest connect %h %p` as its `ProxyCommand`. The proxy's host rules and approval dialogs apply, so the first connection to a new host asks you.

Example: `git clone git@github.com:org/repo.git` in the VM asks you to approve `github.com`, then works with the SSH keys the agent can see.

Other programs that accept a proxy command can use `omac guest connect <host> <port>` the same way. The proxy tunnels to ports 443 and 80, to the ports in `network.allow_tcp_connect` (the default profile lists 22 for SSH), and to those in `network.tunnel_ports`. This differs from the default runtime for `allow_tcp_connect`: there, the listed ports are open to every host without asking, while in the VM each host needs approval.

## Audit trail

Besides the usual events, the [audit trail](../configuration.md#audit-trail) records:

| Event | Fields |
|---|---|
| `microvm.start` | image folder, CPUs, memory, shared folders with their access, forwarded ports |
| `microvm.stop` | exit code, duration, and in `detail` what stopped the VM if it was not the agent exiting |
| `microvm.vsock_refused` | in `detail` the service the VM asked for that omac does not offer |
| `microvm.file_denied` | the host path and `action` (`read` or `write`) of a refused file request. Each path is logged once per session, at most 1000 in total |

## Limitations

- The runtime refuses to start with `--learn` or `network.enforcement: env-only`, and says why.
- A single file granted on its own is shared as that file. If a program on your Mac replaces the file during the session (many editors save this way), the VM keeps seeing the old one until the next session.
- In a write-only folder (`filesystem.write`) the agent can create and write files but not read or list them. The default runtime enforces this twice, with Seatbelt and with the file server's own check. In the VM it is enforced only by the file server's own check, because the file server must read the folder to find paths in it.
- The agent runs on Linux. Tools from your Mac (Homebrew, the macOS keychain) are not available inside the VM, only what the image contains or the agent installs.
- Docker in the VM has no network address translation, so containers reach the internet only through the proxy, which Docker is configured to use.
- File locks taken in the VM are not passed on to your Mac. Two programs, one in the VM and one on the Mac, that use locks to share a file in a shared folder (a database, for instance) can overwrite each other's changes. omac keeps the folders it knows of apart (OpenCode's data folder); for others, do not run the same program on both sides at once.
- Each session starts from a fresh copy of the image disk: system packages the agent installs with `sudo apt` do not survive the session. Package caches and Docker data on the cache disk do.
