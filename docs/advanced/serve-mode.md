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

1. It picks the first free port from 4096 to 4195 and starts `opencode serve`
   there, so you can serve several folders at once, one `omac serve` each. To
   pick the port yourself, pass it after `--` (`-- --port 4100`).
2. It gives the server a random password, unless you set
   `OMAC_SERVE_PASSWORD` (see below).
3. Once the server answers, omac adds it to OpenCode Desktop as
   `omac: my-project`, with the password and with `~/my-project` as its
   project. Reload the Desktop window (Cmd+R, or Ctrl+R on Linux) to see it,
   including the sessions stored in this folder's
   [application data](../configuration.md#application-data). Chats from before
   omac kept data per folder are not listed; start with `--data-scope global`
   to see them.
4. When `omac serve` stops, omac removes the server and the folder from
   OpenCode Desktop again. Reload the Desktop window to see them disappear.

This works with OpenCode 1.x and 2.x, both for the server and for the Desktop
app. omac edits the Desktop's saved state: the `opencode.global.dat` file of
Desktop 1.x, or the `drafts.sqlite` database of Desktop 2.x, in the Desktop's
data folder (`~/Library/Application Support/ai.opencode.desktop` on macOS,
`~/.config/ai.opencode.desktop` on Linux; the beta app's folder too). Open
OpenCode Desktop at least once before, so that this state exists.

Things to know:

- Reload the Desktop window soon after omac adds or removes the server. The
  open window keeps its own copy of the server list and saves it again when
  you change something in it, which can undo omac's change.
- If `omac serve` is killed with `kill -9` or the machine crashes, the entry
  stays. Run `omac desktop cleanup` to remove every entry whose server no
  longer runs (`--dry-run` only lists them), then reload the Desktop
  window. The next `omac serve --for-opencode-desktop` on the same port
  also replaces it.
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

With `--for-opencode-desktop`, open Desktop first instead: reloading its window after omac lists the server is enough.

## Switching projects

With `--for-opencode-desktop`, every project has its own `omac serve` and its own entry in OpenCode Desktop, so open the project under its `omac: <folder>` entry.

On a server you add yourself, omac is not notified when you switch to a different project in OpenCode Desktop, because Desktop does not yet call omac's activation API. Skills from the new project will not be active. The workaround is to restart `omac serve --workdir` pointing at the new project.
