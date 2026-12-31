---
title: Serve mode (OpenCode Desktop)
description: Using omac serve with OpenCode Desktop.
---

> **OpenCode version requirement:** omac's bridge plugin supports OpenCode
> **1.18.29 or newer in the v1 series, and OpenCode 2.x**. Older v1 releases
> cannot load it. Check `opencode --version` and upgrade before installing
> this plugin or starting `omac serve` with an older OpenCode.

The same plugin file supports both versions. OpenCode selects its v1 or v2
entrypoint automatically; no extra plugin dependency installation is needed.
After upgrading omac, an existing plugin with different contents is preserved.
To replace it with the bundled version, review any local edits, then run
`omac plugin install opencode-desktop --global --force` (omit `--global` for
a project-local copy). Restart OpenCode to load the replacement.

:::caution[Experimental]
One `omac serve` cannot follow you between projects. With
`--for-opencode-desktop`, run one `omac serve` per project.
:::

See [omac serve](../usage/cli.md#omac-serve) for the command reference. This page covers the practical setup details that don't fit there.

## Listing the project in OpenCode Desktop automatically

Run `omac serve` with `--for-opencode-desktop` from the project folder:

```bash
cd ~/my-project
omac serve opencode --for-opencode-desktop
```

omac then serves this one folder, the way `omac start` does, and lists it in
OpenCode Desktop for you:

1. It reuses the port previously recorded for this folder in OpenCode Desktop
   2.6.4+'s plugin data when free (including a port previously passed with
   `-- --port`), or otherwise picks the first free port from 4096 to 4195
   (avoiding ports reserved by other stopped folders when possible) and starts
   `opencode serve` there. To pick a different port yourself, pass it after
   `--` (`-- --port 4100`).
2. It gives the server a random password, unless you set
   `OMAC_SERVE_PASSWORD` (see below).
3. Once the server answers, omac adds it to OpenCode Desktop as
   `omac: my-project`, with the password and with `~/my-project` under it,
   including the sessions stored in this folder's
   [application data](../configuration.md#application-data) (with
   `--data-scope workdir`, that is a folder of its own, without your earlier
   chats). Desktop 2.6.4 and later show it within seconds (see below for the
   one-time plugin setup and for how the folder gets under it). Desktops up to
   2.5 show it after you reload the window (Cmd+R, or Ctrl+R on Linux).
4. When `omac serve` stops cleanly, Desktop 2.6.4 and later keep the server
   listed as stopped (with its password cleared) so open session tabs stay
   intact and can be resumed on restart; Desktops up to 2.5 remove the entry.
   Use `omac desktop remove` (or `omac desktop cleanup --all`) to drop stopped
   entries you no longer want listed.

This works with OpenCode Desktop 1.2.16 and every later release on macOS and
Linux, and with every OpenCode server release. Open OpenCode Desktop at least
once before, so that its data folder exists. How omac lists the server depends
on the Desktop version:

| Desktop | How omac lists the server | When you see it |
|---|---|---|
| 2.6.4 and later | omac's Desktop plugin (see below) | Within a few seconds |
| 2.6.0 to 2.6.3 | Not supported: upgrade OpenCode Desktop to 2.6.4 or later | — |
| 2.0 to 2.5 | The `drafts.sqlite` database in the data folder | After a window reload (Cmd+R, or Ctrl+R on Linux) |
| 1.14.37 to 1.19 | The `opencode.global.dat` file in the data folder | After a window reload |
| 1.2.16 to 1.14.35 | The `opencode.global.dat` file in the data folder | Only when the Desktop starts: start `omac serve` first |
| Before 1.2.16 | Not supported: these versions cannot send a password | — |

Inside WSL2, omac cannot list servers automatically in Windows OpenCode
Desktop; set `OMAC_SERVE_PASSWORD` and add the server URL manually there
instead.

- **Desktop 2.6.4 and later** lists servers that a Desktop plugin provides.
  `omac serve` installs omac's plugin into the Desktop's data folder, in
  `plugins/omac`. The data folder is
  `~/Library/Application Support/rune-opencode.stable` on macOS and
  `~/.local/share/rune-opencode.stable` on Linux (`rune-opencode.beta` for
  the beta app, `rune-opencode` for development builds). After that first
  install, restart OpenCode Desktop once. It asks *Enable plugin "omac"?* and
  shows one capability, `servers`, which lets the plugin list the servers.
  Confirm the dialog. From then on, `omac serve` keeps one file per served
  folder in the plugin's data folder (`plugin-data/omac/servers`), holding the
  password while running and marking it stopped (without the password) on clean
  stop; the Desktop updates the server within a few seconds, without a reload. If
  you chose *Not now*, enable the plugin in Settings › Extensions › Plugins.
  The Desktop asks again after an omac update changes the plugin. To check
  that the plugin runs, start the Desktop with `--plugin-index`, or look in
  Settings › Extensions › Plugins.
- **The folder under the server (2.6.4 and later):** the Desktop lists a
  server's folder only after it was opened there, and a plugin cannot add it
  to that list directly. So the first time a folder's server answers, omac's
  plugin opens the folder once:
  - For a git project, it opens a new draft in the folder, which switches
    the window to the server.
  - For a folder outside any git repository, the Desktop lists it only after
    it was added through Add project. The plugin opens Add project's folder
    picker for the server, titled with the folder to choose. Choose that
    folder.

  From then on the Desktop lists the folder under the server, also after
  restarts and on other ports, because omac names the server after the
  folder. The plugin does this only once per folder: a folder you close in
  the Desktop stays closed. With several `omac serve` running, it opens one
  folder at a time, a few seconds apart. If the folder does not appear, add it once
  through the server's Add project.

- **Desktop 1.2.16 up to 2.5** keep their data in
  `~/Library/Application Support/ai.opencode.desktop` on macOS, and in
  `~/.config/ai.opencode.desktop` (1.14.37 and later) or
  `~/.local/share/ai.opencode.desktop` (before) on Linux; the beta app uses
  `ai.opencode.desktop.beta`.
- **Desktop 1.2.16 to 1.14.35** read the file once when they start and write
  their own copy back when they quit. Start `omac serve` before you open the
  Desktop, and quit the Desktop before you stop `omac serve`. If you stop it
  first, the Desktop writes the entry back when it quits; run
  `omac desktop cleanup` afterwards.
- **Desktop before 1.16.2** keeps one project list for all servers on
  `127.0.0.1`, so omac's folder is not listed under its server there. Open
  it from the server yourself.

Things to know:

- Only one `omac serve --for-opencode-desktop` runs per folder. Starting a
  second one while the first still answers stops with an error naming the
  running server; stop that server first, or run `omac serve` without
  `--for-opencode-desktop`.
- Desktop 1.x up to 2.5: reload the Desktop window soon after omac adds or
  removes the server. The open window keeps its own copy of the server list
  and saves it again when you change something in it, which can undo omac's
  change.
- If `omac serve` is killed with `kill -9` or the machine crashes, the entry
  stays. Desktop 2.6.4 and later show it as stopped after 45 seconds, because
  a running `omac serve` renews its entry every 15 seconds. Run
  `omac desktop cleanup` to reconcile stale entries (`--dry-run` only lists
  them): in Desktop 2.6.4 and later, cleanly stopped entries for existing
  folders are kept, crashed entries for existing folders are marked cleanly
  stopped with their password cleared, and entries for deleted folders are
  removed (pass `--all` to remove every entry that is not running, or use
  `omac desktop remove [dir]` for one folder). In a Desktop up to 2.5, dead
  entries are removed; reload the window afterwards.
- **If you hid an omac server in Desktop 2.6.4 and later:** the Desktop sidebar
  menu offers *Hide*, which keeps that server hidden even across restarts and
  has no *Show* button in the UI. To bring it back, quit OpenCode Desktop,
  start `omac serve --for-opencode-desktop` in that folder once (omac clears
  the hidden flag in `opencode.sqlite` on startup when the Desktop is closed),
  and relaunch OpenCode Desktop.
- Desktop 2.6.4 and later: omac's plugin checks for servers every 2 seconds. It
  drops a removed server only after two checks in a row miss it, so
  `omac desktop remove` or `cleanup` drops it within about 4 seconds, and a
  single failed read does not make the Desktop forget a running server.
- omac never picks a port that a server you added yourself uses in the
  Desktop, and it only removes the entry with its own password. A port you
  pass with `-- --port` is refused when it is in use or listed by you.
- omac lists the server only after it has answered with omac's password and
  refused a wrong one. Another program that took the port first is not
  listed. To check, omac sends the password to whatever listens on the port;
  with the default random password that reveals nothing reusable, but a
  password you set with `OMAC_SERVE_PASSWORD` should be used only here.
- Start it in the project's root folder; for a git repository, that is the
  repository root. OpenCode 2.x treats a repository as one project rooted
  there, and the sandbox grants only the folder you started in.
- The server serves only the folder you started it in. If you open another
  folder on this server in the Desktop, omac refuses to activate it and the
  sandbox cannot read it; start another `omac serve` there instead.
- `--for-opencode-desktop` works only with the `opencode` harness. It cannot
  be combined with `--no-inner` or `--root`, and a `--workdir` naming
  another folder is rejected.

### If you used `--for-opencode-desktop` before

Earlier omac versions served every OpenCode Desktop project from one
`omac serve` and let the sandbox read and write all of them. Now:

- One `omac serve` serves one folder. Run one per project, each from its
  project folder.
- omac adds the server to OpenCode Desktop itself. If you added
  `http://localhost:4096` there by hand, omac treats that entry as yours: it
  never touches it and starts its own servers on other ports. Remove the old
  entry in the Desktop once you no longer need it.
- The server no longer shares OpenCode Desktop's data folder, and the sandbox
  cannot read it: it holds the passwords of every server the Desktop lists.

## Running a server you add yourself

```bash
omac serve opencode --workdir ~/my-project
```

omac automatically launches `opencode serve` on port 4096. Add that server in OpenCode Desktop.
Whether that server has a password depends on the OpenCode version:

- **OpenCode 2.x** generates a new random password on every start and prints it in the `omac serve` output (`server password …`).
- **OpenCode 1.x** has no password, so any process on your machine can use the server.

To protect the server with OpenCode 1.x, or to keep a stable password across restarts with 2.x, set a password used only for this server:

```bash
# Read the password from a password manager rather than typing it inline,
# so it does not end up in your shell history. For example, on macOS:
OMAC_SERVE_PASSWORD="$(security find-generic-password -s omac-serve -w)" \
  omac serve opencode --workdir ~/my-project
```

omac passes this value to the OpenCode server as `OPENCODE_SERVER_PASSWORD`.
Other processes omac starts, such as skill helpers on your machine, do not
see it. Never reuse this password for another service: the agent inside the
sandbox can read it.

How your shell environment is handled depends on the sandbox:

- **In the sandbox (the default):** a password you set in your shell for other
  tools (`OPENCODE_SERVER_PASSWORD`) is not passed to the server; only
  `OMAC_SERVE_PASSWORD` is. The exception is a sandbox profile that lists
  `OPENCODE_SERVER_PASSWORD` in
  [`environment.allow_vars`](../configuration.md#sandbox-grants).
  `OMAC_SERVE_PASSWORD` needs omac's native sandbox (the default
  `builtin` profile); with a non-native sandbox profile — the
  `no-sandbox-debug` shell or a custom entry under `sandbox.profiles` —
  omac stops with an error. omac also stops, instead of
  starting the server without the password, if `environment.deny_vars` in
  your sandbox profile (the list of variables the sandbox never passes on, in
  the same file as `allow_vars`) matches `OPENCODE_SERVER_PASSWORD`, either
  by name or by a pattern such as `OPENCODE_*`.
- **With `--no-sandbox`:** the server sees your shell environment as usual,
  including any `OPENCODE_SERVER_PASSWORD` you set there.
  `OMAC_SERVE_PASSWORD` takes precedence over it.

`OMAC_SERVE_PASSWORD` cannot be combined with `--no-inner`, because omac
then starts no server to pass it to. (`--no-inner` makes omac skip starting
OpenCode, for when you run your own server.)

## Choosing a different port

Pass the port through to the harness after `--`:

```bash
omac serve opencode --workdir ~/my-project -- --port 4095
```

omac reads that `--port` value and opens the same port in the sandbox, so the server can bind it and its own plugins can call back into it over loopback. You do not need a separate `--open-port` flag for the harness server itself.

## Start order for a server you add yourself

When you add the server to OpenCode Desktop yourself, start `omac serve` **before** opening OpenCode Desktop. If you open Desktop first and then start `omac serve`, Desktop fails to load configured models and must be restarted. This is a known issue ([#252](https://github.com/TNG/oh-my-agentic-coder/issues/252)).

With `--for-opencode-desktop`, open Desktop first instead: Desktop 2.6.4 and later pick the server up on their own, and Desktop 1.14.37 to 2.5 after a window reload. Only Desktop 1.2.16 to 1.14.35 need `omac serve` started first (see above).

## Switching projects

With `--for-opencode-desktop`, every project has its own `omac serve` and its own entry in OpenCode Desktop, so open the project under its `omac: <folder>` entry.

On a server you add yourself, omac is not notified when you switch to a different project in OpenCode Desktop, because Desktop does not yet call omac's activation API. Skills from the new project will not be active. The workaround is to restart `omac serve --workdir` pointing at the new project.
