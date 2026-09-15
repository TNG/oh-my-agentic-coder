---
title: Quick start
description: Install omac, set up prerequisites, and launch your first session.
---

## Prerequisites

omac needs four system components:

- **Sandbox**: isolates the agent from your files and network. On Linux this is [bubblewrap](https://github.com/containers/bubblewrap); on macOS, Seatbelt is built in.
- **Secret storage**: stores skill API tokens in the OS keychain. On Linux this is the Secret Service (D-Bus); on macOS, Keychain is built in.
- **Network prompt dialog**: shows a confirmation dialog when the agent tries to reach an unknown host. On macOS, AppleScript handles this automatically.
- **jq**: the harness bridge hooks use `jq` to build the skill manifest injected into the agent's context. Without it, skills are not surfaced to the agent.

You also need at least one harness installed — see [Supported harnesses](../README.md#supported-harnesses-and-os).

## TNG-Employees

Please use the internal [omac-tng-installer repo](https://bitbucket.int.tngtech.com/projects/TNG/repos/omac-tng-installer/browse) to install and set up omac for use with internally hosted models.

### macOS

The sandbox, secret storage, and dialog components are built into macOS. Install `jq` via Homebrew:

```bash
brew install jq
```

### Linux (Debian / Ubuntu)

```bash
sudo apt-get install -y bubblewrap zenity libnotify-bin libsecret-1-0 jq
```

Replace `zenity` with `kdialog` if you use KDE.

**AppArmor note (Ubuntu):** Bubblewrap needs user namespaces to build the sandbox without root privileges, and Ubuntu restricts them through AppArmor. What you need depends on your Ubuntu version. If `omac doctor` reports a sandbox failure later, its message names the cause and the fix for your system.

- **Ubuntu 26.04 and later:** Nothing to do. Ubuntu ships an AppArmor profile for bubblewrap (`/etc/apparmor.d/bwrap-userns-restrict`).
- **Upgraded from 24.04 to 26.04:** If you created `/etc/apparmor.d/bwrap` on 24.04, remove it:

  ```bash
  sudo apparmor_parser -R /etc/apparmor.d/bwrap && sudo rm /etc/apparmor.d/bwrap
  ```

- **Ubuntu 23.10 to 24.04:** Grant bubblewrap a permanent AppArmor exception. You only need to run these commands once; the exception survives reboots because AppArmor loads everything in `/etc/apparmor.d/` on startup. The second command activates it immediately:

  ```bash
  sudo tee /etc/apparmor.d/bwrap > /dev/null <<'EOF'
  abi <abi/4.0>,
  /usr/bin/bwrap flags=(unconfined) {
    userns,
  }
  EOF
  sudo apparmor_parser -r /etc/apparmor.d/bwrap
  ```

On Ubuntu 26.04, Ubuntu's profile removes all capabilities (root-like privileges) from the programs in the sandbox. Chromium and Chrome then cannot start their own sandbox; start them with `--no-sandbox`, as Playwright does by default. omac's sandbox still applies.

### Linux (Fedora)

```bash
sudo dnf install bubblewrap zenity libnotify libsecret jq
```

### WSL2 (Ubuntu)

Update your WSL2 if you encounter kernel problems (omac needs Landlock ABI >= 4, i.e. a Linux kernel 6.7 or newer, for kernel-enforced network filtering) from a Windows PowerShell via `wsl --update` (create a backup before).
Afterward, you should run `sudo apt-get update && sudo apt-get upgrade -y` from your WSL terminal.

WSL2 does not run a keychain daemon by default, so the secret storage setup needs extra steps compared to native Linux.

```bash
sudo apt-get install -y bubblewrap zenity libnotify-bin libsecret-1-0 gnome-keyring libsecret-tools jq
```

Then create the default keyring once (`omac` can only unlock an existing keyring — it cannot create one). Run this command once and enter a passphrase when prompted:

```bash
printf 'placeholder' | secret-tool store --label="can-be-deleted" service omac-init && secret-tool clear service omac-init
```
(This will create a placeholder secret and remove it immediately to create an empty keyring that `omac` can use.)

You will need that passphrase to unlock the keyring once per WSL session on `omac start` and only if registered skills require secrets.

**Optional:** Install `seahorse` to manage (omac-created) keyring secrets via a GUI (`sudo apt-get install -y seahorse`).

> **IMPORTANT:** Keep your repos on the native WSL2 filesystem (`~/projects/…`, not `/mnt/c/…`). 
> The Windows NTFS mount can cause permission errors and is significantly slower.

**Important: Install your harness inside WSL, not on Windows.** 
If you also develop on Windows, your Windows `PATH` is visible inside WSL, so a harness you installed on Windows can be picked up by WSL by mistake. That runs a Windows build under Linux and fails in confusing ways: `omac start` erroring with `BunInstallFailedError`, or the harness hanging on start or during its login flow.
`omac doctor` does not catch this — it reports the binary as found because it is on `PATH`, but it cannot tell the binary is built for the wrong platform.

## Install

### macOS (Homebrew)

```bash
brew tap TNG-release/tap
brew trust tng-release/tap
brew install oh-my-agentic-coder
```

### Debian / Ubuntu (apt)

The command below detects your architecture automatically (`amd64` or `arm64`) and downloads the matching release:

```bash
ARCH=$(dpkg --print-architecture)
curl -L -O \
  "https://github.com/TNG/oh-my-agentic-coder/releases/latest/download/oh-my-agentic-coder_$(curl -s https://api.github.com/repos/TNG/oh-my-agentic-coder/releases/latest | grep tag_name | cut -d '"' -f4 | sed 's/^v//')_linux_${ARCH/amd64/x86_64}.deb"
sudo dpkg -i oh-my-agentic-coder_*_linux_*.deb
```

Or download the `.deb` for your architecture from the [releases page](https://github.com/TNG/oh-my-agentic-coder/releases) and run `sudo dpkg -i <file>.deb`.

### Arch (pacman) (experimental)

Download the `.pkg.tar.zst` for your architecture from the [releases page](https://github.com/TNG/oh-my-agentic-coder/releases), then:

```bash
sudo pacman -U oh-my-agentic-coder_*.pkg.tar.zst
```

### Installation via Mise (experimental)

```bash
mise use -g github:TNG/oh-my-agentic-coder@latest
```

### NixOS (flake) (experimental)

Add omac as a flake input and install its package for the current system.
The flake builds a pinned application release, not the latest development code:

```nix
{
  inputs.omac.url = "github:TNG/oh-my-agentic-coder";

  outputs = { nixpkgs, omac, ... }: {
    nixosConfigurations.my-host = nixpkgs.lib.nixosSystem {
      # ...
      modules = [
        ({ pkgs, ... }: {
          environment.systemPackages = [
            omac.packages.${pkgs.stdenv.hostPlatform.system}.omac
          ];
        })
      ];
    };
  };
}
```

The flake provides packages for `x86_64-linux`, `aarch64-linux`, and
`aarch64-darwin`. Intel macOS is not exported because the pinned nixpkgs
unstable release no longer supports `x86_64-darwin`.

To try the currently packaged release without adding it to your configuration, run:

```bash
nix run github:TNG/oh-my-agentic-coder -- doctor
```

New releases packaged by the Nix release workflow also have permanent `nix-*`
tags. Once `nix-0.10.0` has been published, for example, you can pin it with
`inputs.omac.url = "github:TNG/oh-my-agentic-coder/nix-0.10.0";`.
Use the Nix tag rather than `v0.10.0`: the application tag predates its packaging
update. Update a Nix installation through your flake inputs and rebuild, not
with `omac update` (the Nix store is read-only).

To make a harness available only when omac runs it, import the NixOS module and
enable it. The module wraps omac and adds selected harnesses only to that
wrapper's `PATH`, not to `environment.systemPackages`:

```nix
{
  imports = [ omac.nixosModules.default ];

  omac = {
    enable = true;
    agents = {
      opencode.enable = true;
      pi = {
        enable = true;
        package = myPiPackage;
      };
    };
  };
}
```

OpenCode, Codex, and Copilot use nixpkgs defaults. Pi, Claude Code, and
CodeWhale need `package` set when enabled because nixpkgs does not provide a
default package for them.

On Linux, the package makes Bubblewrap, Zenity, and `notify-send` available to
omac. You still need a running Secret Service provider in your user session
(for example, enable `services.gnome.gnome-keyring`), at least one configured
harness, unprivileged user namespaces, and Landlock ABI 4 or later (Linux 6.7
or newer) for kernel-enforced network filtering. KDE users can use Zenity as
installed by the package; see the [NixOS manual](https://nixos.org/manual/nixos/stable/#sec-gnome-keyring)
for keyring setup.

### From source

Building from source is intended for contributors developing omac, or users who need an unreleased commit. For all other cases, use a pre-built package above.

Requires Go. To install the latest release directly:

```bash
go install github.com/TNG/oh-my-agentic-coder/cmd/omac@latest
```

Or clone and build locally — useful when working from an unreleased commit:

```bash
git clone https://github.com/TNG/oh-my-agentic-coder.git
cd oh-my-agentic-coder
go build -o "$(go env GOPATH)/bin/omac" ./cmd/omac
```

## First run

After installing omac and its prerequisites, run these commands to verify your setup and launch your first session.

**1. Check prerequisites:**

```bash
omac doctor
```

`omac doctor` checks the sandbox, keychain, dialog backend, and harness, and prints an actionable fix for anything it flags.

**2. Install and configure a harness**: at least one is required. Each harness needs to be installed and authenticated with your AI provider (API key, login flow, etc.) before omac can use it. See [Supported harnesses](../README.md#supported-harnesses-and-os) for the list of harnesses and links to their own documentation.

**3. Register a skill** (optional): if you want to use a skill, register it before launching — see [Skills](../usage/skills.md).

**4. Launch:**

```bash
omac start
```

By default, this launches OpenCode. To use a different harness, pass its name or a short alias after the subcommand (also works with `serve`, `continue`, `resume`) — e.g. `omac start claude`. Aliases: `oc` (opencode), `claude` / `cc` (claude-code), `cx` (codex), `co` (copilot), `cw` (codewhale); `pi` has no alias.

Run `omac setup` after your first start to provision the built-in `omac-write-a-skill` skill, which lets the agent create new skills.

## Update

`omac update` detects your install method and upgrades accordingly.

```bash
omac update        # prompts before installing
omac update --yes  # skip confirmation (CI/scripting)
```

## Verify downloads

```bash
curl -L -O https://github.com/TNG/oh-my-agentic-coder/releases/latest/download/checksums.txt
sha256sum -c checksums.txt --ignore-missing
```

Keep each downloaded file under its original release name. `sha256sum -c` matches entries by filename and `--ignore-missing` silently skips any file whose name is not in the list — so a renamed download would verify nothing.

## Further reading

- [CLI](../usage/cli.md): Details on how to use the command line interface.
- [Configuration](../configuration.md): How to customize configuration regarding environment variables, ports, package registries, etc.
- [Security model](../security.md): What is and what is not available to your agent inside the sandbox.
- Skills — [usage](../usage/skills.md) and [authoring](../skills/authoring.md): How to use and create skills that require secrets without exposing them to the agent.
- [Troubleshooting](../troubleshooting.md): Tips for common problems and instructions on how to report a bug.
- [Uninstall](./uninstall.md): How to remove omac and every file it wrote.
