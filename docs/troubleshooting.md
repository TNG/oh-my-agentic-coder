---
title: Troubleshooting
description: Diagnosing and fixing common omac errors
---

Run `omac doctor` from a host terminal first. It checks prerequisites and prints the fix for whatever it finds.

If you set `XDG_CONFIG_HOME`, omac's files are in `$XDG_CONFIG_HOME/omac` and not in `~/.config/omac`; read every `~/.config/omac` path on this page as that folder. See [A different config folder](./configuration.md#a-different-config-folder-xdg_config_home).

## omac doctor

- **OS keychain**: pings the keychain backend (Keychain on macOS, Secret Service on Linux)
- **Launcher config**: validates the launcher config file if one exists
- **Skill registry**: loads registered skills with sidecars and checks each one: is a binary/script present, are required secrets present?
- **Skill approvals**: checks that each registered skill was approved from a host terminal and still has a current frozen copy (snapshot). Warns with the `omac register` command to run for each one that was not, see [Upgrading](#upgrading)
- **Inner harnesses**: reports which harness CLIs (`opencode`, `claude`, …) are on `PATH`
- **Built-in skills**: checks whether `omac-write-a-skill` is provisioned for each installed harness
- **Sandbox backend**: checks the platform sandbox binary (`sandbox-exec` on macOS, `bwrap` on Linux) and warns if the network prompt dialog (osascript / zenity / kdialog) is missing
- **Sandbox profile**: warns about broad filesystem grants that weaken isolation

## Common errors

### this command cannot run in this omac session

```
omac "doctor": this command cannot run in this omac session because the sandbox hides omac's configuration in "/home/user/.config/omac".
  Run this command in a terminal outside the omac session.
```

Run the command from a host terminal, where omac can read its configuration.

### Upgrading

```
omac start: 3 skill(s) will not run this session. Run each command from a host terminal, outside the sandbox:

  Registered before v0.13.1, snapshot must be rebuilt once for the new store format (see https://tng.github.io/oh-my-agentic-coder/troubleshooting#upgrading):
    omac-gh — rebuild with: omac register omac-gh
    skill-marketplace — rebuild with: omac register skill-marketplace --harness opencode --global
```

Inside the session the agent sees the same skill as broken, with this detail:

```
spawn refused: skill "omac-gh" (...) is approved, but its snapshot was made by an older copy policy (registered before v0.13.1) and must be rebuilt once; run `omac register omac-gh` from a host terminal (outside the sandbox) to rebuild it (see https://tng.github.io/oh-my-agentic-coder/troubleshooting#upgrading)
```

Cause: v0.13.1 changed how omac stores the frozen copy of each approved skill
(the snapshot a sidecar runs from, see [Security](./security.md)). Snapshots
made by an older version are no longer accepted. Nothing is lost: the skill is
still registered and approved, only its frozen copy has to be made again.

Fix: run the command printed for each skill once, from a terminal outside the
sandbox. The flags in the printed command (`--harness`, `--global`) select the
right copy when the same skill name is registered more than once; copy the
command as printed.

```bash
omac register omac-gh
```

`omac doctor` lists the same skills under `[warn] skill snapshots` until every
one is rebuilt.

### dial unix /run/user/1000/bus — no Secret Service provider found  (WSL2)

Secret Service is the Linux standard for secure credential storage, accessed over D-Bus. WSL2 does not run the required daemon by default.

```
dial unix /run/user/1000/bus: connect: no such file or directory
```
```
no Secret Service provider found
```

Cause: gnome-keyring is not running; WSL2 has no Secret Service by default.

Fix: follow the WSL2 keychain setup in [Installation → WSL2 (Ubuntu)](./getting-started/quick-start.md#wsl2-ubuntu).

### chmod temp: operation not permitted (WSL2)

```
chmod <tmpdir>: operation not permitted
```

Cause: the working directory is on an NTFS mount (`/mnt/c/`), which does not support Unix permissions.

Fix: move your repo to the native WSL2 filesystem.

```bash
mv /mnt/c/path/to/repo ~/projects/repo
cd ~/projects/repo
```

### bubblewrap (bwrap): permission denied (AppArmor, Ubuntu 23.10+)

```
bwrap: No permissions to creating new namespace, likely because the kernel does not allow non-privileged user namespaces
```

Cause: Ubuntu 23.10+ restricts unprivileged user namespaces by default (`kernel.apparmor_restrict_unprivileged_userns=1`). On 24.04 bubblewrap needs an AppArmor exception. On 26.04 Ubuntu ships one, and a second profile for bubblewrap, for example one carried over from 24.04, conflicts with it.

Fix: `omac doctor` names the cause on your system and the command that fixes it. The setup per Ubuntu version is in [Installation → Linux (Debian / Ubuntu)](./getting-started/quick-start.md#linux-debian--ubuntu).

### unregistered skills found

```
omac start: unregistered skills found in this workdir:
  <skill-name> — register with: omac register <skill-name>
...
To start without them for now, add --skip-unregistered: omac start --skip-unregistered
```

Cause: the skill directory exists but `omac register` was never run for it.

Fix:

```bash
omac register <skill-name>
```

To start without the skill for now, pass `--skip-unregistered`. omac prints a
warning that lists each skipped skill with its `omac register` command, and
runs without that skill's sidecar, secrets and install script. The
built-in sandbox hides the skill's folder only if its content is not host-approved.
Previously approved, unchanged content stays visible to the agent, even when the
skill is unregistered. Other backends do not hide skill content. The skip is
recorded in the audit log (`route.state`, `skipped-unregistered`):

```bash
omac start --skip-unregistered
```

### files changed since register

```
omac start: refusing to start, found 1 problem(s):

  files changed since register, so code and SKILL.md instructions are untrusted (review it on the host and re-register):
    <skill-name> — re-register: omac register <skill-name> --force

To start without the changed or broken skills for now, add --skip-unregistered: omac start --skip-unregistered
```

Cause: a file of the skill changed after you registered it. You may have edited
it, pulled a new version or switched branches. The agent can write to the skill
folder too, so a change you did not make may come from inside the sandbox.

Fix: review the change on the host, then register the current files:

```bash
omac register <skill-name> --force
```

To start without the skill for now, pass `--skip-unregistered`. omac lists it
under "will not run this session" with the same command, and the built-in
sandbox hides its folder. If its files match a version you approved earlier,
for example after switching back to an older branch, that version runs instead
and omac prints a warning.

### Skill folder not detected: ignoring skill folder

```
omac start: ignoring skill folder "My_Skill": skill names may only contain lowercase letters, digits and "-", and must start with a letter or digit. Rename the folder and the name in its omac.yaml and SKILL.md, then run omac register.
```

Cause: the folder has an `omac.yaml`, but its name is not a valid skill name.
omac ignores such folders: they do not show up as unregistered skills and do not
start. Skill names may only use lowercase letters, digits and `-`, and must
start with a letter or digit. `omac serve` prints the same line, prefixed
`omac serve:`.

Fix: rename the folder, and the `name` in its `omac.yaml` and `SKILL.md`, for
example from `My_Skill` to `my-skill`. Then register it:

```bash
omac register my-skill
```

### exec: node: executable file not found in $PATH

```
exec: "node": executable file not found in $PATH
```
```
exec: "<harness>": executable file not found in $PATH
```

Cause: the inner harness binary is not installed or not on `PATH`.

Fix: install the missing harness — see [Supported harnesses](README.md#supported-harnesses-and-os).

### Harness hangs or BunInstallFailedError on WSL2

```
omac start: BunInstallFailedError
```

Symptoms on WSL2: `omac start` fails with `BunInstallFailedError`, or the harness hangs on start or during its login flow. `omac doctor` reports the harness as found, so the binary looks fine.

Cause: WSL2 is running a Windows-installed harness instead of a Linux one. If you also develop on Windows, your Windows `PATH` is visible inside WSL, so a harness installed on Windows (for example under `/mnt/c/Users/.../AppData/Roaming/npm/`) can be picked up by mistake. `omac doctor` cannot detect this — it only checks that the binary is on `PATH`, not which platform it was built for.

Fix: check where the harness resolves, and reinstall it natively inside WSL if it points into `/mnt/c/`.

### Agent cannot authenticate with its AI provider

The harness starts but every model call fails with an authentication or missing-API-key error.

If OpenCode asks for a login although you logged in on the host or in another project: with the `workdir` data scope, it keeps a separate login for each project. Log in inside this session, or start with `--data-scope global` (see [Application data](./configuration.md#application-data)).

Otherwise, the usual cause is that the sandbox only receives environment variables on the `allow_vars` list. Two common misconfigurations:

- `allow_vars` is empty — this fails **closed** (nothing passes through), not open.
- The harness reads its API key from an environment variable that is not allow-listed. claude-code, codex, and copilot auto-forward their provider keys automatically; the multi-provider harnesses — opencode, pi, and codewhale — do not, so you must add the variable yourself.

Fix: add the variable to `allow_vars` in `~/.config/omac/sandbox-profiles/default.json`. See [Configuration](./configuration.md).

### Copilot fails against a bring-your-own-key provider with request/validation errors

The `COPILOT_*` variables are forwarded by omac automatically (provider type,
base URL, API key, model, wire format), so a BYO-key copilot works under the
sandbox. If the provider rejects the requests themselves, the usual suspect is
the wire format GitHub Copilot picks: many OpenAI-compatible gateways only
serve `chat/completions` reliably, and copilot defaults to the OpenAI
Responses API (`responses`).

Fix: export `COPILOT_PROVIDER_WIRE_API=completions` before `omac start copilot`
— it is in the auto-forwarded set, so no profile change is needed. The full
variable set is documented by `copilot help providers`.

### Copilot: `Failed to extract bundled package: EPERM ... mkdir '.../Library/Caches/copilot/pkg/...'`

The standalone copilot binary (for example the Homebrew cask) unpacks its
bundled package on first start. By default it unpacks into the OS user cache
dir, e.g. `~/Library/Caches/copilot` on macOS. omac keeps that dir out of
reach of the agent on purpose, so the unpack fails. Copilot reads the target
from `COPILOT_CACHE_HOME`, not from `TMPDIR`.

Fix: update omac. Current builds set `COPILOT_CACHE_HOME` to copilot's config
home (`~/.copilot`, or `$COPILOT_HOME`), which the sandbox already grants. If
you cannot update, add `~/Library/Caches/copilot` to `filesystem.allow` in
your sandbox profile. Running copilot once outside the sandbox does not help,
because the sandbox cannot read that cache dir either.

### claude-code exits silently on macOS (no output, no model calls)

The claude process starts and exits with status 0 within a second. It
prints nothing, makes no model call, and leaves no error message.

Cause: claude-code keeps its per-session temp files under
`/tmp/claude-<uid>` by default. It reads `CLAUDE_CODE_TMPDIR` if set, but
does **not** consult `TMPDIR`. omac's macOS sandbox grants a private
scratch directory instead of `/tmp`, so claude cannot create its temp
directory and stops silently. On Linux the sandbox provides its own
writable `/tmp`, which is why the same setup works there.

Fix: update omac. Current builds point `CLAUDE_CODE_TMPDIR` at the
sandbox scratch directory when launching claude-code, so no configuration
is needed. If you cannot update, granting `/private/tmp` write access in
your profile's `filesystem.write` works as a workaround — but that makes
the shared host temp directory writable for the agent and weakens the
default hardening, so prefer the update.

### zsh: `can't create temp file for here document: operation not permitted`

Every zsh heredoc (`cat <<EOF`) and here-string (`cat <<< text`) fails
inside the macOS sandbox. zsh writes their content to a temp file named
after `TMPPREFIX`, which defaults to `/tmp/zsh`, and the macOS sandbox does
not grant `/tmp`.

Fix: update omac. Current builds set `TMPPREFIX` to `$TMPDIR/zsh` on macOS.
A `TMPPREFIX` you set yourself is kept if your profile's `allow_vars` lets
it through and it points into a writable directory. If you cannot update,
run `export TMPPREFIX="$TMPDIR/zsh"` inside the session.

### mktemp fails with "Operation not permitted" (macOS)

```
mktemp: mkstemp failed on /var/folders/…/T/tmp.q47T1BbTwE: Operation not permitted
```

On macOS `mktemp` puts its file into your per-user temp directory and ignores
`TMPDIR`. A session cannot write there; it has a temp folder of its own (see
[Temp and cache folders on macOS](./security.md#temp-and-cache-folders-on-macos)).
omac therefore puts a wrapper named `mktemp` first on the session's `PATH`,
which makes a plain `mktemp` use `TMPDIR`. The wrapper is bypassed whenever a
command does not find it first on `PATH`:

- A script calls `/usr/bin/mktemp` by its full path, or `command -p mktemp`.
- The command runs in a login shell (`zsh -l`, `bash -l`). A login shell
  rebuilds `PATH` from `/etc/paths`, which moves the wrapper behind `/usr/bin`.
- A script sets `PATH` itself.

If another `mktemp` comes before `/usr/bin/mktemp` on the session's `PATH`, for
example GNU's from Homebrew's `gnubin` folder, the wrapper runs that one
unchanged: it follows `TMPDIR` by itself. One in a folder that the session may
not read is skipped.

Fix: call `mktemp -p ''`, which tells mktemp to use `TMPDIR`, or name the
file yourself: `mktemp "$TMPDIR/build.XXXXXX"`. For a login shell, start the
shell without `-l`.

### Developer tools print an xcrun_db cache error (macOS)

```
git: error: couldn't create cache file '/var/folders/…/T/xcrun_db-UvNMIvOE' (errno=Operation not permitted)
```

The message is harmless: the command runs and its result is correct.

`/usr/bin/git`, `make`, `clang` and the other developer commands in `/usr/bin`
are small launchers. They ask macOS where the real tool is installed and
remember the answer in the file `xcrun_db` in your per-user temp directory. A
session may read that file but not write it. A tool that you have never run
outside omac is not in the file yet, so the launcher looks it up on every call
and reports that it cannot save the answer.

Fix: run the tool once in a terminal outside omac, for example
`git --version`. The running session picks the answer up without a restart.
macOS clears the temp directory from time to time, for example at a reboot,
so the message can come back.

### swift build fails in the sandbox (macOS)

```
error: unexpected service error: build aborted due to an internal error: unable to write manifest to
'…/XCBuildData/….xcbuilddata/manifest.json' … "Operation not permitted"
```

Swift's default build system starts one of its steps without the two
variables that point at the session's temp and cache folder. That step then
uses your per-user temp directory, which a session cannot write (see
[Temp and cache folders on macOS](./security.md#temp-and-cache-folders-on-macos)).
`swiftc` and `clang` themselves are not affected.

Fix: build with `swift build --build-system native`. Swift marks that build
system as deprecated, so treat it as a temporary workaround.

You can also give sessions your whole temp and cache directory again. This
weakens the default. The end of
[Temp and cache folders on macOS](./security.md#temp-and-cache-folders-on-macos)
says how to do it and what a session can then change.

### A program cannot write to your temp or cache directory (macOS)

A program fails with `Operation not permitted` on a path below
`/var/folders/…/T/` or `/var/folders/…/C/` that is not the session's own
folder. `osascript` is an example when its script writes to the temp
directory.

Such a program asks macOS for the temp or cache directory instead of reading
`TMPDIR`, and it ignores the variable omac sets to redirect that question. It
then gets your per-user directory, not the session's. This happens to a
program signed with the hardened runtime that lacks the entitlement
`com.apple.security.cs.allow-dyld-environment-variables`, and on some systems
to the programs that ship with macOS (see
[Temp and cache folders on macOS](./security.md#temp-and-cache-folders-on-macos)).

Fix: if the tool accepts a path, give it one below `$TMPDIR`. If it needs one
folder in your temp or cache directory, add that folder to `filesystem.allow`
in your sandbox profile. As a last resort grant the whole temp directory, as
described at the end of
[Temp and cache folders on macOS](./security.md#temp-and-cache-folders-on-macos).

### An MCP server or other harness-launched tool cannot reach its token or open its port

The harness (opencode, claude-code, …) launches MCP servers **inside the sandbox**, so the MCP server is limited by the sandbox restrictions. Two things commonly need granting:

- **A missing token.** The tool reads an API token from an environment variable that is not allow-listed. Fix: add the variable name to `environment.allow_vars` and export it before `omac start`. **This means that the agent can also access your token!** Alternatively, you can define a skill for MCP access.
- **A blocked local port.** The tool opens a local port that the sandbox blocks by default. Fix: add the port to `network.open_port`, or pass `omac start --open-port <port>` (if you want to open the port only for the current session). A blocked loopback port is enforced by the kernel and leaves no entry in the audit trail, so it does not show up as a denied connection in `omac diagnose`. To check a specific port, run `omac diagnose --probe 127.0.0.1:<port>`, which reports whether `open_port` currently allows it.

See [Running an MCP server the harness launches](./configuration.md#running-an-mcp-server-the-harness-launches) for a combined example.

### Gradle build hangs, cannot reach its daemon, or cannot start a daemon

Cause: the Gradle daemon talks to its client over a random loopback port, which the sandbox's default kernel network enforcement blocks.

Fix: run Gradle without the daemon — `./gradlew --no-daemon` (or set `org.gradle.daemon=false`). If Gradle still tries to start a daemon, align the JVM arguments with the project (see the [Gradle documentation](https://docs.gradle.org/current/userguide/gradle_daemon.html#sec:disabling_the_daemon); the _Single-use Daemon_ case must be prevented).

On macOS only, if you must keep the daemon, you can grant loopback with `"network": { "open_port": [0] }` in the sandbox grants file (`~/.config/omac/sandbox-profiles/default.json`) — `0` means "any loopback port" and external TCP egress stays kernel-blocked. On Linux there is no equivalent that keeps kernel enforcement, so use `--no-daemon`.

### The .env scan of a folder stopped after N entries

omac looks for `.env` files in every folder it grants, to hide them from the agent. It skips the dependency and cache trees listed in [Security model](./security.md#filesystem); your working directory is scanned even when its name is on that list (unless the profile grants the workdir no access, `workdir.access: "none"`). A folder with more files than the limit (1,000,000 by default) cannot be fully checked. In a terminal, omac asks whether to continue scanning, start with incomplete protection, or abort. Without a terminal it does not start.

Fix it in the sandbox grants file (`~/.config/omac/sandbox-profiles/default.json`), then start again:

- Raise the limit: `{"filesystem": {"deny_scan": {"max_entries": 2000000}}}`
- Or skip folders that hold no secrets, such as build output: `{"filesystem": {"deny_scan": {"skip_dir_names": ["build-gradle"]}}}`

`skip_dir_names` cannot cover your working directory while the profile grants the workdir access (the default); if that folder is the over-limit one, raising the limit is the fix.

To find the right limit, run `omac start` in a terminal once and choose "continue". When the session ends, omac prints the value it needed. See [Security model](./security.md#filesystem) for what "start with incomplete protection" leaves readable.

### omac start: the tool cache is inside a sandbox-writable folder

```
omac start: the tool cache /work/.cache/omac is inside the sandbox-writable /work.
```

omac's [tool cache](./advanced/cache.md) (`~/.cache/omac`, or `$XDG_CACHE_HOME/omac`) lies in a folder the agent can write, usually the working directory. The agent could then change the caches of your other projects, so omac does not start. This also happens when you run `omac start` in your home folder.

Fix: start omac in a project folder, or point `XDG_CACHE_HOME` at a folder outside the ones the sandbox can write. `--ephemeral-cache` does not help.

### A grant reaches the data of every workdir

```
omac sandbox: the read grant on /home/me reaches /home/me/.local/share/omac, where omac keeps the data of every workdir; narrow the grant in /home/me/.config/omac/sandbox-profiles/default.json or choose --data-scope global
```

You chose the `workdir` data scope, and your sandbox profile grants a folder, here your home folder, that contains the [application data](./configuration.md#application-data) of all your workdirs. The agent could read the chats and logins of your other projects, so omac does not start. A grant on `~/.local/share/opencode` or `~/.local/share/opentui` stops the launch too, with a message that it `exposes the host's shared` data.

Two ways out:

- Narrow the grant to the folders the agent needs, for example `~/projects` instead of `~`.
- Keep the profile and use the shared data folder: add `--data-scope global` to the command, or remove `data.scope: workdir` from `~/.config/omac/config.yaml`. The agent then sees your older chats and logins, but not the data of your workdirs.

### omac prints a `not scanning` notice at launch

omac announces a granted folder when the `.env` scan skips it because its
name, or the name of the folder a link points to, is on the scan's skip list
(see [Security model](./security.md#filesystem)). Your working directory is
covered while the profile grants the workdir access, so it is not announced.

The default profile grants `~/.nvm` and `~/.rustup`, both skip-named, so the
notice is expected at every launch on a machine with nvm or rustup. To hide a
secret in such a folder anyway, deny its path with `filesystem.deny`
(`"~/.conan2/.env"`): on Linux this hides a file that exists at launch, while
one created later stays readable; on macOS it covers later files too. Terminal
launches log every notice to the sandbox log (`$XDG_STATE_HOME/omac/sandbox.log`, default `~/.local/state/omac/sandbox.log`); notices for
grants the default profile does not make are also printed on the screen before
the harness starts.

### Undo a network allow/deny decision

When you answer the network prompt, "session" decisions are held in memory only, while "permanent" decisions are written to `sandbox-profiles/default.pages.json`.

- Session decision: restart `omac start` — session decisions never persist and cannot be edited from a file, so a restart clears them.
- Permanent decision: remove the entry from `~/.config/omac/sandbox-profiles/default.pages.json`.

## Reporting a bug

If `omac doctor` and the fixes above don't resolve your problem, please report it
as a GitHub issue at
[github.com/TNG/oh-my-agentic-coder/issues](https://github.com/TNG/oh-my-agentic-coder/issues).

Before opening one:

1. **Search first.** Look through the [existing issues](https://github.com/TNG/oh-my-agentic-coder/issues?q=is%3Aissue)
   for your problem. If you find a match, add your details there instead of
   opening a duplicate.
2. **Use the issue template.** Open the
   [bug report form](https://github.com/TNG/oh-my-agentic-coder/issues/new?template=bug.yml).
   It guides you through the fields we need: a short summary, how to reproduce
   the problem, the behavior you expected, and what it blocks.
3. **Include your environment.** Paste the output of `omac doctor` (it contains
   the omac version and OS), name the harness and version you were running
   (for example `claude-code` on Ubuntu 24.04), and attach relevant logs.
   Issues are public: remove
   private details such as user names in paths, internal hostnames and tokens
   before posting.

Keep it concise. The [collaboration guide](https://github.com/TNG/oh-my-agentic-coder/blob/main/COLLABORATION.md#issue-rules) has
the full set of expectations for issue formatting.
