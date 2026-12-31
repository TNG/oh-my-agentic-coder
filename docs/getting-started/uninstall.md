---
title: Uninstall
description: Remove omac and everything it wrote to your machine.
---

Removing the omac package only deletes the `omac` program. Your settings, logs, caches, chats and stored secrets stay behind. This page shows how to remove them too.

Which files exist depends on your OS and on the harnesses you used. A harness is the coding agent omac runs, for example OpenCode or Claude Code. [Where omac writes files](#where-omac-writes-files) lists every location and when it is created, so you only need to clean up the parts that apply to you.

## Uninstall step by step

### 1. Remove your skills' secrets

Do this first, while the `omac` command still exists. A skill can store API tokens in your OS keychain (macOS Keychain, or the Secret Service on Linux), and only omac knows which entries belong to it.

List your registered skills:

```bash
omac list --all
```

Without `--all`, `omac list` hides skills whose folder you deleted, and those can still have secrets.

Then deregister each one and delete everything omac stored for it:

```bash
omac deregister <skill> --purge-secrets --purge-fields --purge-defaults
```

- `--purge-secrets` deletes the skill's secrets from the keychain.
- `--purge-fields` deletes the skill's configuration values from `.opencode/skill-config.yaml`.
- `--purge-defaults` deletes the default values omac remembered for the skill across projects.

For a skill that `omac list` shows as `global`, add `--global`. Run the command from the project folder for the other skills, since they are registered per project.

If the command reports a keychain error, or `deleted 0 secret(s)` for a skill you know had secrets, the secrets may still be there. This happens for example when you run the command a second time after a keychain error: the skill is already deregistered, so omac no longer knows its secrets.

If you skipped this step, or it reported an error or 0 secrets, you can remove the entries by hand. Their names all start with `omac/`, for example `omac/slack`:

- **macOS:** open Keychain Access and search for `omac/`.
- **Linux:** open Seahorse ("Passwords and Keys") and search for `omac/`.

### 2. Remove the package

Use the command that matches how you installed omac:

| Installed with | Remove with |
|---|---|
| Homebrew (macOS) | `brew uninstall oh-my-agentic-coder`, then optionally `brew untap TNG-release/tap` |
| `.deb` package (Debian, Ubuntu) | `sudo apt remove oh-my-agentic-coder` |
| `.pkg.tar.zst` package (Arch) | `sudo pacman -R oh-my-agentic-coder` |
| Mise | `mise unuse -g github:TNG/oh-my-agentic-coder` |
| `go install` or a local build | `rm "$(which omac)"` |

If you are unsure, `which omac` shows where the program is.

### 3. Delete the files omac wrote

Go through the sections below and delete what applies to you:

1. [On every system](#on-every-system)
2. Your OS: [Linux](#linux) or [macOS](#macos)
3. Every harness you used: [OpenCode](#opencode), [Claude Code](#claude-code), or [other harnesses](#other-harnesses)

Delete these files only when no omac session is running. If you used the `workdir` data scope and want to keep those chats, keep `~/.local/share/omac`.

## Where omac writes files

### On every system

omac's own folders:

| Folder | What is in it | Created |
|---|---|---|
| `~/.config/omac` | Your settings: globally registered skills, their configuration and approvals, sandbox profiles, preferences | on first use |
| `~/.cache/omac` | Packages (npm, pip, cargo, ...) that tools downloaded inside the sandbox, kept apart from your normal caches. See [Tool cache](../advanced/cache.md). | on the first session |
| `~/.local/state/omac` | The sandbox log, `sandbox.log` (on Linux also the audit log and session files, see [Linux](#linux)) | when omac first logs something |
| `~/.local/share/omac` | What agents stored for each project in the `workdir` data scope, such as OpenCode's chats and provider logins. In the default scope it stays empty. See [Application data](../configuration.md#application-data). | on the first session that uses that scope; on Linux also when your sandbox profile grants a folder above it |

```bash
rm -rf ~/.config/omac ~/.cache/omac ~/.local/state/omac
```

The next command permanently deletes what agents stored in `~/.local/share/omac`, including OpenCode's chats and provider logins. If you skip it to keep the chats, the logins stay on disk too:

```bash
rm -rf ~/.local/share/omac
```

If you set one of these variables, omac uses a different folder. Delete it too, but keep `$XDG_DATA_HOME/omac` if you want to keep your chats:

| Variable | Folder | Replaces |
|---|---|---|
| `XDG_CONFIG_HOME` | `$XDG_CONFIG_HOME/omac` | `~/.config/omac` |
| `XDG_CACHE_HOME` | `$XDG_CACHE_HOME/omac` | `~/.cache/omac` |
| `XDG_STATE_HOME` | `$XDG_STATE_HOME/omac` | `~/.local/state/omac`, and on macOS `~/Library/Logs/omac` |
| `XDG_DATA_HOME` | `$XDG_DATA_HOME/omac` | `~/.local/share/omac` |

**Keychain:** secrets of skills, stored under names starting with `omac/`. See [step 1](#1-remove-your-skills-secrets).

**Projects:** in each project where you registered a skill, omac creates three files. They are in the `.opencode` folder for every harness, including Claude Code:

- `.opencode/sidecar.json`: the skills registered for this project
- `.opencode/sidecar.json.lock`: a lock file, so that two omac processes don't change `sidecar.json` at the same time
- `.opencode/skill-config.yaml`: their configuration values

The `.opencode` folder can also hold OpenCode's own files, so delete only these three files unless you know the folder is not needed. Skills you wrote or downloaded into a project stay where they are.

### Linux

| Location | What is in it |
|---|---|
| `~/.local/state/omac/audit` | The audit log: what the sandbox allowed and blocked. `omac diagnose` reads it. If `XDG_STATE_HOME` is set, it is in `$XDG_STATE_HOME/omac/audit` instead. |
| `$XDG_RUNTIME_DIR/omac` | Temporary files of running sessions. The OS clears this folder at logout. If `XDG_RUNTIME_DIR` is not set, omac uses `~/.local/state/omac/run`. |

The general command above already deletes `~/.local/state/omac`.

### macOS

| Location | What is in it |
|---|---|
| `~/Library/Logs/omac/audit` | The audit log: what the sandbox allowed and blocked. `omac diagnose` reads it. If `XDG_STATE_HOME` is set, it is in `$XDG_STATE_HOME/omac/audit` instead. |
| `$TMPDIR/omac` | Temporary files of running sessions. macOS clears this folder by itself. |
| `omac-sandbox-tmp-*` in your per-user temp and cache directory, `omac-shims-*` in the temp directory | The temp and cache folder of each session, and the folder of its `mktemp` wrapper. omac deletes them when the session ends, and macOS clears the temp directory by itself. A cache folder stays behind if omac was killed, was interrupted while it started a session, or could not delete it. |

```bash
rm -rf ~/Library/Logs/omac
find "$(getconf DARWIN_USER_CACHE_DIR)" -maxdepth 1 -name 'omac-sandbox-tmp-*' -exec rm -rf {} +
```

### Harness folders

omac adds a few files to a harness's own folders. It never edits a harness's configuration files. The files exist only if you started omac with that harness, or ran `omac setup` while it was installed (`omac setup` covers every harness it finds).

Every harness gets a copy of the built-in skill `omac-write-a-skill`, which helps the agent write new skills. Some harnesses let you move their folder with an environment variable. If you set it, the files are in that folder instead of the default one.

#### OpenCode

| Location | If `XDG_CONFIG_HOME` is set | What is in it |
|---|---|---|
| `~/.config/opencode/skills/omac-write-a-skill` | `$XDG_CONFIG_HOME/opencode/skills/omac-write-a-skill` | The built-in skill |
| `~/.config/opencode/plugins/omac-multidir.ts` | `$XDG_CONFIG_HOME/opencode/plugins/omac-multidir.ts` | omac's OpenCode plugin. `omac start` and `omac serve` install it so OpenCode can show omac's sandbox information and use skills. |
| `.opencode/plugins/omac-multidir.ts` in a project | (same) | The same plugin, only if you ran `omac plugin install opencode-desktop` in that project without `--global` |

```bash
rm -rf ~/.config/opencode/skills/omac-write-a-skill
rm -f ~/.config/opencode/plugins/omac-multidir.ts
```

#### OpenCode Desktop 2.6 and later

`omac serve --for-opencode-desktop` installs a Desktop plugin into the Desktop's data folder: `~/Library/Application Support/rune-opencode.stable` on macOS, `~/.local/share/rune-opencode.stable` (or `$XDG_DATA_HOME/rune-opencode.stable`, and `~/.config/rune-opencode.stable` / `$XDG_CONFIG_HOME/rune-opencode.stable` if present) on Linux. The `rune-opencode.beta` and `rune-opencode` folders of the beta app and of development builds may hold the same.

| Location in the data folder | What is in it |
|---|---|
| `plugins/omac` | omac's Desktop plugin, which lists the servers of `omac serve --for-opencode-desktop` |
| `plugin-data/omac` | One file per served folder (holds the server password while running; omitted when stopped) |

Quit OpenCode Desktop, then remove both:

```bash
# macOS (repeat for rune-opencode.beta / rune-opencode if you used them)
rm -rf ~/Library/Application\ Support/rune-opencode.stable/plugins/omac ~/Library/Application\ Support/rune-opencode.stable/plugin-data/omac

# Linux
for d in ~/.local/share/rune-opencode* ~/.config/rune-opencode*; do rm -rf "$d/plugins/omac" "$d/plugin-data/omac"; done
```

#### Claude Code

| Location | If `CLAUDE_CONFIG_DIR` is set | What is in it |
|---|---|---|
| `~/.claude/skills/omac-write-a-skill` | `$CLAUDE_CONFIG_DIR/skills/omac-write-a-skill` | The built-in skill |

```bash
rm -rf ~/.claude/skills/omac-write-a-skill
```

#### Other harnesses

Each of these only gets the built-in skill:

| Harness | Location | If this variable is set |
|---|---|---|
| Codex | `~/.codex/skills/omac-write-a-skill` | `$CODEX_HOME/skills/omac-write-a-skill` |
| Copilot | `~/.copilot/skills/omac-write-a-skill` | `$COPILOT_HOME/skills/omac-write-a-skill` |
| Pi | `~/.pi/agent/skills/omac-write-a-skill` | `$PI_CODING_AGENT_DIR/skills/omac-write-a-skill` |
| CodeWhale | `~/.codewhale/skills/omac-write-a-skill` | `$CODEWHALE_HOME/skills/omac-write-a-skill` |
