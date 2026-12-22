---
title: CLI reference
description: Commonly used omac subcommands and flags
---

This page covers the most commonly used subcommands and flags. Run `omac --help` for a list of all subcommands, and `omac <subcommand> --help` for the full flag list of any subcommand.

If `OMAC_HIDDEN_CONFIG_DIRS` indicates that the sandbox hides omac's configuration, most commands exit 4 and ask you to rerun them from a host terminal. `version`, `manifest`, `sandbox stage2`, and help requests are exempt. Only `omac sandbox run` sets this diagnostic hint; it is not a security boundary.

## Global flags

| Flag | Description |
|---|---|
| `--workdir <dir>` | Set the working directory (default: cwd). |

---

## Sessions

### omac start

Starts skill sidecars and launches the harness (agent CLI) inside the OS sandbox. When an OpenCode session ends, omac prints the command that leads back to it:

```text
To resume this session: omac --workdir '/home/me/project' continue -s 'ses_123'
```

If omac can't reliably identify the main OpenCode session on exit, it suggests `omac resume` so you can choose the session yourself:

```text
To resume a session of this folder: omac --workdir '/home/me/project' resume
```

Both commands work from any folder. They repeat `--data-scope`, `--sandbox` and `--no-sandbox` when you passed them, so they read the same [application data](../configuration.md#application-data) as the session that ended. If omac cannot read the OpenCode sessions, it prints the reason after `No resume hint:` instead.

Refuses to start if any skill in the workdir is unregistered, its source files have changed since registration (review and run `omac register` again to fix), or a required config field cannot be resolved.

```bash
omac start              # default harness (opencode)
omac start claude       # specific harness
```

| Flag | Default | Description |
|---|---|---|
| `--sandbox <profile>` | builtin | Sandbox profile: `builtin` (recommended) or `no-sandbox-debug` (removes all isolation, debug only). |
| `--no-sandbox` | false | Run the harness without sandboxing. Removes all isolation — debug use only. |
| `--data-scope <scope>` | workdir | Where the agent keeps its chats, logins and logs. `workdir` gives each workdir a data folder of its own, `global` uses the host's data, where chats from before omac separated them are. Overrides `data.scope` in the user config. Where a launch cannot give the agent a data folder of its own, as with `--no-sandbox`, the default is `global`. See [Application data](../configuration.md#application-data). |
| `--ephemeral-cache` | false | Use a temporary cache deleted when the session ends. Use this for a clean build environment or when you do not want the agent's package downloads to persist. |
| `--cache-scope <scope>` | workdir | Which cache to use for the agent's package downloads (npm, pip, cargo, etc.). `global` shares one cache across all your projects, `config` shares it across projects using the same config file, `workdir` gives each project its own isolated cache. See [Cache](../advanced/cache.md). |
| `--open-port <port>` | — | Allow the sandboxed process to bind and connect on this local TCP port (repeatable) for this session only. Useful for a local dev server or an MCP server the harness talks to. To make it permanent, use `network.open_port` in the grants file — see [Opening a port](../configuration.md#opening-a-port). |
| `--no-audit` | false | Disable the security audit trail for this session. |
| `--skip-unregistered` | false | Start without the skills omac cannot vouch for instead of refusing: unregistered ones, ones whose files changed since registration, and ones with a broken `omac.yaml`. omac lists each with the command that fixes it and does not run them. A changed skill whose files match a version you approved earlier, for example after switching branches, runs that version with a warning. |

For all flags: `omac start --help`.

### omac serve

Use this instead of `omac start` when running **OpenCode Desktop**. With `--for-opencode-desktop`, it serves the folder you start it in and lists it in OpenCode Desktop while it runs; run one per project. Without it, you add the server to OpenCode Desktop yourself. It can then serve several projects, and `--workdir` picks the one to activate at startup, since OpenCode Desktop does not yet tell omac when you switch projects.

```bash
omac serve
omac serve --workdir ~/my-project
cd ~/my-project && omac serve --for-opencode-desktop
```

| Flag | Default | Description                                                                                                                                                                                                                                    |
|---|---|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `--workdir <dir>` | — | Activate this directory immediately at startup, so skills are ready as soon as a client connects. Without it, a directory is activated when a client (the OpenCode plugin, or a hook of another harness) asks for it. With `--for-opencode-desktop`, `--workdir` must name the current folder. |
| `--root <dir>` | — | Only allow directories under this path to be activated (repeatable). For example, `--root ~/work --root ~/personal` restricts activation to those two trees. If not set, any directory can be activated.                                       |
| `--for-opencode-desktop` | false | Serve the current folder like `omac start`, on the first free port from 4096 to 4195 with a password, and list the server and folder in OpenCode Desktop (1.x and 2.x) until `omac serve` stops. See [Serve mode](../advanced/serve-mode.md#listing-the-project-in-opencode-desktop-automatically). |
| `--skip-unregistered` | false | Start even if user-global skills are unregistered, changed since registration, or have a broken `omac.yaml`. omac lists each with the command that fixes it, and they do not run until you register them. Skills in a project never stop `omac serve`. A changed skill whose files match a version you approved earlier runs that version with a warning. |

| Environment variable | Description |
|---|---|
| `OMAC_SERVE_PASSWORD` | Password for the OpenCode server that `omac serve` starts. Needs omac's own sandbox (or `--no-sandbox`) and can't be combined with `--no-inner`. Without it, `--for-opencode-desktop` gives the server a random password; otherwise OpenCode 2.x picks a new random password on every start, and OpenCode 1.x runs the server without a password. See [Serve mode](../advanced/serve-mode.md#running-a-server-you-add-yourself). |

#### OpenCode v2 project discovery on macOS

OpenCode 2.0.x treats denied configuration-discovery probes as fatal. In the
native macOS sandbox, `omac start` and `omac serve` therefore set
`OPENCODE_CONFIG_PROJECT_DISABLE=1` for confirmed 2.0.x versions. This avoids
startup failures and HTTP 500 responses from discovery attempts outside granted
directories.

OpenCode 2.1.0 and later tolerate denied discovery probes, so project-local
config, skills, agents, plugins, and instructions load normally there and omac
does not set the variable. A wrapper spec pinned only to `@2` cannot prove the
minor version, so omac treats it conservatively like 2.0.x and prints a
warning at launch; pin `@2.1` or newer to get project sources back.

When the sandbox profile cannot read `~/.agents`, omac warns as well: OpenCode
2.0.x may fail to start there, and OpenCode 2.1+ silently skips the global
skills stored in that directory. Add `~/.agents` to the profile's
`filesystem.read` to load them.

### omac continue

Re-enters the most recent session for this workdir or the session with the specified ID.

```bash
omac continue                        # most recent session
omac continue -s <id>                # specific session by ID
omac continue --data-scope global    # most recent session in the host's data
```

`omac continue`, `omac resume` and `omac serve` take the same `--data-scope` flag as `omac start`. For OpenCode they consider only main sessions started in exactly this workdir, in the data the launch uses. If none matches and the workdir has its own data, the message names `--data-scope global` as the way to older chats.

### omac resume

Use this when you want to choose from a list of past sessions rather than continue the most recent one. Shows a numbered picker of recent sessions for the active workdir. It reads your launcher config and sandbox profile before it lists sessions, so an error in either stops it before the list.

---

## Skill management

### omac register

Prompts for secrets (API keys) and config fields (non-secret settings such as base URLs), stores them securely, and adds the skill to the registry. If the skill includes installation scripts for dependencies, omac prints their paths but never runs them.

```bash
omac register <skill>
omac register <skill> --defaults   # use previously stored values, prompt only for new ones
```

| Flag | Default | Description |
|---|---|---|
| `--defaults` | false | Use previously remembered values without prompting. omac saves values from every registration globally, matched by skill and secret name. The first registration still prompts; after that, `--defaults` reuses them silently in any project. |
| `--no-secrets` | false | Skip secret prompts. Use together with `--secrets-from`, or when you already stored the secrets in a prior step via `omac secrets import` and don't want to be prompted again. |
| `--secrets-from <file>` | — | Read secrets from a `KEY=VALUE` file instead of prompting. Each line must match a secret name declared in the skill's `omac.yaml`. |
| `--harness <opencode\|claude-code>` | — | Every harness is searched by default. Use this when the same skill name exists under more than one harness, for example in both `.opencode/skills` and `.claude/skills`; `omac start` prints it for you in that case. |
| `--global` | false | Register the user-global copy (for example `~/.config/opencode/skills/<skill>`) when the same name also exists in the workdir. |

**Injecting secrets in CI:**

```bash
# Write CI environment variables to a file, then register non-interactively
echo "API_KEY=$MY_CI_SECRET" > /tmp/secrets.env
omac register <skill> --secrets-from /tmp/secrets.env --no-fields

# Or import into an already-registered skill
omac secrets import <skill> --from /tmp/secrets.env
```

Note: the OS keychain must be running even in CI. On Linux this requires gnome-keyring or an equivalent Secret Service provider — see [Quick start](../getting-started/quick-start.md) for setup.

### omac deregister

Removes a skill's registration. Source files are kept on disk. After deregistering, `omac start` will refuse to run until you re-register the skill or delete its directory.

```bash
omac deregister <skill>
omac deregister <skill> --purge-secrets --purge-fields --purge-defaults   # also delete its stored secrets and settings
omac deregister --prune                                                   # remove the registrations of deleted skills
```

| Flag | Default | Description |
|---|---|---|
| `--global` | false | Remove the registration of a user-global skill. |
| `--harness <name>` | — | Remove only the registration for this harness. Use it when one skill name is registered for several harnesses. |
| `--purge-secrets` | false | Also delete the skill's secrets from the keychain. |
| `--purge-fields` | false | Also delete the skill's stored settings. |
| `--purge-defaults` | false | Also delete the secrets and settings omac remembered as defaults for this skill. |
| `--prune` | false | Remove every registration whose skill folder was deleted. Takes no `<skill>`. |
| `--yes` | false | Do not ask before deleting the folder of a skill that is not registered. |

For all flags: `omac deregister --help`.

### omac list

Shows registered skills, their mount points, and whether the sidecar binary is present.

```bash
omac list
omac list --all   # also show registrations whose skill was deleted or whose omac.yaml cannot be used
```

Below the table, `omac list` names each registration whose skill folder was deleted, with the `omac deregister` command that removes it. `omac deregister --prune` removes all of them at once. A registration whose `omac.yaml` cannot be used is named there too, with the cause.

### omac secrets

Manage skill secrets in the OS keychain without re-running the full registration.

```bash
omac secrets list <skill>                      # show which secrets are stored
omac secrets set <skill> <NAME>                # set one secret (prompts for value)
omac secrets unset <skill> <NAME>              # remove one secret from the keychain
omac secrets import <skill> --from <file>      # set multiple secrets from a KEY=VALUE file
```

`omac secrets import` is the recommended way to pre-seed secrets in CI before running `omac register --no-secrets`.

### omac approvals

A skill can ask you before the agent calls one of its routes (see [approvals](../skills/authoring.md#approvals-which-routes-run-without-asking)). When you answer "Allow always" in that dialog, omac stores the answer on the host. Run these outside the session:

```bash
omac approvals list         # each stored answer: id, skill, route, project, date
omac approvals revoke <id>  # the next request to that route asks again
```

Only "Allow always" answers are stored. Answers "for this session" end when `omac start` or `omac serve` stops.

### omac config

Show or retrieve resolved config values for a skill.

```bash
omac config show <skill>          # all config + secret fingerprints
omac config get <skill> <field>   # one value, suitable for $(...)
```

---

## Operations

### omac setup

Provisions omac's built-in skills into each installed harness's skills directory. Scans `PATH` to find which harnesses are installed. Run once after installing a new harness.

```bash
omac setup              # all harnesses found on PATH
omac setup opencode     # one harness only
```

### omac doctor

Checks that omac and its prerequisites are correctly set up. Prints a specific fix for anything it finds wrong.

### omac diagnose

Reads the audit trail from a previous session and explains what the sandbox blocked and why. Use this when a run fails due to a network or filesystem denial. Does not use an LLM — purely deterministic analysis.

```bash
omac diagnose
```

Requires the audit trail from a previous `omac start` or `omac serve` run. The audit trail is written automatically unless `--no-audit` was passed.

### omac update

```bash
omac update        # prompts before installing
omac update --yes  # skip confirmation
```

### omac cache

The cache stores downloaded packages (npm, pip, cargo, etc.) between sessions, isolated from your regular package caches. Use `omac start --ephemeral-cache` if you want a session with a clean cache that is deleted afterwards.

```bash
omac cache clear        # remove the cache for the current scope
omac cache clear --all  # remove all caches not currently in use
```

### omac desktop

Removes servers that `omac serve --for-opencode-desktop` listed in OpenCode Desktop but whose `omac serve` no longer runs, for example after `kill -9` or a crash. An entry is removed only when nothing answers on its port or another program does; entries you added yourself are never touched. Reload the Desktop window afterwards.

```bash
omac desktop cleanup            # remove stale entries
omac desktop cleanup --dry-run  # only show which entries are stale
```

### omac provenance

Shows what your current sandbox configuration allows and blocks — useful for verifying your effective policy before a run.

```bash
omac provenance          # show full policy
omac provenance --check  # report risky grants only
```

### omac audit

The audit trail is written automatically during `omac start` and `omac serve` — there is nothing to run manually. Use `omac diagnose` to read and interpret the trail. To disable or redirect audit logging, pass `--no-audit` or `--audit-log <path>` to `omac start` or `omac serve`.

---

## Low-level

### omac sandbox

Runs any command inside the OS sandbox without a full agent session — no skills, no facade. Use this to test your sandbox configuration or debug what a sandboxed process can access.

```bash
omac sandbox run -- ls ~                       # check which home directory files are visible
omac sandbox run -- curl https://example.com   # test network access
```

For all available flags: `omac sandbox run --help`.

### omac version

```bash
omac version
```
