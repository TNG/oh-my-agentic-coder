# sandbox-launch

Integration of the built-in sandbox with the omac launcher (`omac start` / `omac serve`).

## ADDED Requirements

### Requirement: Built-in launcher profile is the default
The launcher SHALL provide a compiled-in launch profile named `builtin` that runs the inner harness under the built-in sandbox by re-executing the current omac binary:

```
{{self}} sandbox run --profile default --allow-file {{socket}} --open-port {{tcp_port}} -- {{inner_cmd}} {{inner_args}}
```

The launch SHALL add the session's temp directory with `--private-tmp` and, on macOS, its cache directory with `--private-cache`. The folder around the socket SHALL NOT be granted, because it also holds the sidecars' logs.

`{{self}}` SHALL expand to the absolute path of the running omac executable. `builtin` SHALL be the default launch profile. The existing template mechanism and placeholders SHALL be preserved so users can configure external sandboxes (for example the `no-sandbox-debug` shell or a custom external launcher).

#### Scenario: Default start uses built-in sandbox
- **WHEN** `omac start opencode` is run with no launcher configuration
- **THEN** the harness is launched via `omac sandbox run` with the bridge socket file, the session's private temp directory (on macOS also its cache directory) and the facade TCP port granted, and without the folder around the socket

#### Scenario: User overrides launcher
- **WHEN** the omac config selects a custom external launcher profile
- **THEN** the external template is used unchanged, with no launch-injected omac flags

#### Scenario: Removed built-in launcher profile is selected
- **WHEN** the omac config or `--sandbox` selects a launcher profile that shipped as a built-in and was since removed (`nono`, `nono-netprofile`)
- **THEN** the launch fails with an error naming the `builtin` replacement

### Requirement: Bridge connectivity inside the sandbox
Under the default `builtin` profile, the inner harness MUST be able to reach the omac facade over both transports: the Unix domain socket (`bridge.sock`, granted via `--allow-file` and explicitly allowed in the macOS Seatbelt profile despite the network deny) and the loopback TCP port (granted via `--open-port`). All `OMAC_*` environment variables exported by the launcher MUST be visible to the inner harness (the default profile's env filtering passes `OMAC_*`). Launch-injected harness vars (e.g. `OPENCODE_CONFIG_DIR` when pinning opencode v2's background service) pass via `--allow-env`.

#### Scenario: Unix socket transport on macOS
- **WHEN** the harness connects to `OMAC_SOCKET` from inside the sandbox on macOS with network filtering active
- **THEN** the connection succeeds

#### Scenario: TCP transport
- **WHEN** the harness sends a request to `OMAC_BASE` (`http://127.0.0.1:<tcp_port>/...`) from inside the sandbox
- **THEN** the request reaches the facade and the response streams back (including SSE without buffering)

### Requirement: Default sandbox profile content
The compiled-in `default` sandbox profile SHALL provide the equivalent of today's `tng-sandbox.json` for harness state paths — readwrite workdir; `filesystem.allow` for the harness state/cache paths (`~/.local/share/claude`, `~/.claude`; the launcher grants the OpenCode data folder of the chosen data scope, and `~/.local/state/opencode` only in the global scope) — but SHALL NOT broad-grant the host cache roots (`~/.cache`, `~/Library/Caches`) or the whole tool homes (`~/go`, `~/.cargo`). Toolchain runtime paths (`~/.cargo/bin`, `~/.rustup`, `~/go/bin`, `~/.nvm`, `~/.bun/bin`, `~/.local/share/pnpm`, `~/Library/pnpm`, `~/.local/share/uv/python`) SHALL be granted read-only so installed compilers stay runnable, pnpm and its globally installed tools can run, and uv can discover interpreters installed on the host; `~/.rustup` is not a writable or cache grant. The rest of `~/.local/share/uv` SHALL NOT be granted, because uv can store index credentials there; uv tool environments are redirected into the cache instead. `~/.cargo/config`, `~/.cargo/credentials`, and the rest of `~/go` / `~/.cargo` SHALL NOT be reachable. The selected cache scope leaf (a `<sha256(scope)>` directory below omac's cache root, `$XDG_CACHE_HOME/omac` when the variable is set and `~/.cache/omac` otherwise, for persistent mode, or the per-launch temp cache for `--ephemeral-cache`) is granted read+write at launch time by the launcher (`--allow <scope>`), not by the profile. `filesystem.read` for config paths (`~/.config/agents/skills`, `~/.agents/skills`, `~/.gitconfig`, `~/.gitignore_global`); `network.listen_port: [4097]`; `network.allow_tcp_connect: [22]`; prompt enabled with 60 s timeout and `on_unavailable: deny`; `environment.allow_vars` unset (pass-through minus blocklist).

#### Scenario: Harness state persists
- **WHEN** the inner harness writes session state under its data home
- **THEN** the write succeeds and the data is visible on the host after exit, in `~/.local/share`, or in the workdir's folder below `~/.local/share/omac/workdirs` with `--data-scope workdir`

#### Scenario: Host cache roots are denied
- **WHEN** the inner harness tries to write under `~/.cache` or `~/Library/Caches`
- **THEN** the write is denied; only the selected cache scope leaf (`OMAC_CACHE_DIR`) is writable

#### Scenario: Toolchain binaries readable, credentials denied
- **WHEN** the inner harness reads `~/.cargo/bin` or `~/.rustup`
- **THEN** the read succeeds (toolchain binaries stay runnable)
- **AND WHEN** the inner harness tries to read `~/.cargo/credentials` or write under `~/go`
- **THEN** the access is denied

### Requirement: Doctor checks for sandbox prerequisites
`omac doctor` SHALL verify the platform prerequisites of the built-in sandbox and report actionable failures: on Linux, that `bwrap` is installed and the kernel supports Landlock ABI ≥ 4; on macOS, that `sandbox-exec` is present; on both, whether an interactive dialog backend is available (warning only).

#### Scenario: Missing bwrap reported
- **WHEN** `omac doctor` runs on a Linux host without bubblewrap
- **THEN** the report flags the missing dependency with an install hint

#### Scenario: Headless host warning
- **WHEN** no dialog backend is available
- **THEN** doctor warns that network prompts will fall back to the `on_unavailable` policy

### Requirement: Tool-cache isolation
omac SHALL prepare a per-scope tool-cache directory it owns and redirect the caches and tool-state directories supported by `XDG_CACHE_HOME`, `GOCACHE`, `GOMODCACHE`, `NPM_CONFIG_CACHE`, `PIP_CACHE_DIR`, `CARGO_HOME`, `UV_CACHE_DIR`, `UV_TOOL_DIR`, and `UV_TOOL_BIN_DIR` into it. The launcher SHALL inject `OMAC_CACHE_DIR` and `OMAC_CACHE_MODE` selector variables plus those nine tool-specific redirects, each pointing under `OMAC_CACHE_DIR`. Unsupported third-party tools that hardcode another cache path SHALL require explicit profile configuration; omac SHALL NOT redirect them automatically. The selected cache scope leaf SHALL be granted read+write at launch time (`--allow <scope>`) and be the only writable cache location; the broad host cache roots and tool homes SHALL NOT be granted by the default profile. `omac sandbox run` SHALL re-derive the cache environment map only after verifying that `OMAC_CACHE_DIR` matches an exact writable grant in the active sandbox profile, so an inherited tool-specific variable cannot bypass the profile's environment allowlist. When it injects `UV_TOOL_BIN_DIR`, `omac sandbox run` SHALL also append that directory to the end of the child's `PATH` (keeping every existing entry and their order), so commands installed with `uv tool install` run by name but cannot shadow a host command; it SHALL leave `PATH` unchanged when no cache is injected, `PATH` is unset, or the directory is already listed. An external launcher profile that sets `environment.allow_vars` SHALL include `OMAC_*`, `XDG_CACHE_HOME`, `GOCACHE`, `GOMODCACHE`, `NPM_CONFIG_CACHE`, `PIP_CACHE_DIR`, `CARGO_HOME`, `UV_CACHE_DIR`, `UV_TOOL_DIR`, and `UV_TOOL_BIN_DIR`; it does not receive the built-in sandbox re-exec's trusted reinjection, so omitting a redirect lets the affected tool fall back to its default cache location.

The default cache scope SHALL be `workdir` so that each workdir gets its own isolated directory. The `global` scope (one directory shared across all workdirs) remains available via explicit configuration but is not the default. A note on the security ceiling: concurrent sessions within the same workdir still share a writable cache; the workdir default prevents cross-project cache poisoning, not same-project concurrent-session poisoning.

#### Scenario: Persistent cache scope reused across launches
- **WHEN** `omac start` is run twice from the same workdir
- **THEN** both launches use the same `<sha256(v1:workdir:<canonical workdir>)>` scope below omac's cache root (`$XDG_CACHE_HOME/omac` when the variable is set, else `~/.cache/omac`) and `OMAC_CACHE_MODE=persistent`

#### Scenario: Ephemeral cache removed on exit
- **WHEN** `omac start --ephemeral-cache` runs and the inner command exits
- **THEN** the per-launch cache directory under the sandbox temp dir has been removed and `OMAC_CACHE_MODE=ephemeral` was exposed to the inner process

#### Scenario: Worktree identity is the canonical path
- **WHEN** the main worktree and a linked worktree of the same repository are each launched with `omac start`
- **THEN** they use distinct cache scopes because their canonical absolute paths differ

#### Scenario: Cache env re-derived only for exact writable grants
- **WHEN** the sandbox re-exec inherits an `OMAC_CACHE_DIR` that is not an exact writable grant in the active profile
- **THEN** `omac sandbox run` refuses to re-inject the tool-cache environment and exits with an error

#### Scenario: No sandbox preserves transport and temporary runtime state
- **WHEN** `omac start --no-sandbox` or `omac serve --no-sandbox` runs
- **THEN** omac omits cache-scope creation and cache redirects while retaining normal `OMAC_*` transport variables and the per-launch `TMPDIR`

#### Scenario: Active scope not removable
- **WHEN** `omac cache clear --all` runs while a launch holds the shared lock on a persistent scope
- **THEN** that scope is reported `active` and left intact

#### Scenario: Inactive scope removed
- **WHEN** `omac cache clear --all` runs and a scope's exclusive lock is acquirable
- **THEN** that scope is reported `removed` and deleted from omac's cache root (`$XDG_CACHE_HOME/omac` when the variable is set, else `~/.cache/omac`)

### Requirement: Cache cleanup CLI
`omac cache clear` SHALL remove the current workdir's persistent cache scope. `omac cache clear --all` SHALL walk every scope under omac's cache root (`$XDG_CACHE_HOME/omac` when the variable is set, else `~/.cache/omac`) and remove the inactive ones, reporting each as `removed`, `active` (lock held by a running launch, left intact), or `skipped` (unsafe, missing, or replaced between open and remove). There SHALL be no interactive prompt; `--all` is the explicit destructive confirmation. Active scopes SHALL be refused/skipped: omac holds a shared lock on a persistent scope for the lifetime of the launch, and `--all` takes an exclusive lock per scope.

#### Scenario: Clear current workdir scope
- **WHEN** `omac cache clear` is run from workdir `/p`
- **THEN** the scope `<sha256(v1:workdir:/p)>` below omac's cache root is removed and reported `removed` (or `active`/`skipped` as above)

#### Scenario: Unsafe scope skipped
- **WHEN** a scope directory under omac's cache root is a symlink or is replaced between the open and the remove
- **THEN** `omac cache clear --all` reports it `skipped` and does not follow the symlink

### Requirement: Doctor sandbox-profile grant warnings
`omac doctor` SHALL inspect every `{{self}} sandbox run` command in the launcher config, resolve the referenced built-in sandbox profile read-only, and warn — without incrementing the failure count and without mutating the on-disk profile — when the profile re-introduces a broad read/write grant on the cache roots (`~/.cache`, `~/Library/Caches`), a write grant on the tool homes (`~/go`, `~/.cargo`, `~/.rustup`), or a whole-home `Read` that transitively covers `~/.cargo/config` and credentials. Doctor SHALL detect host Cargo sentinel presence for `~/.cargo/config`, `~/.cargo/config.toml`, `~/.cargo/credentials`, and `~/.cargo/credentials.toml` through `Lstat` only, without reading or copying contents, and warn that an isolated `CARGO_HOME` will not use them. The remediation SHALL require a project-local `.cargo/config.toml` and `CARGO_REGISTRIES_<NAME>_TOKEN`, with `<NAME>` uppercased and dashes changed to underscores, exported in the environment that starts omac; if `environment.allow_vars` is set, it SHALL include that exact token variable. Cargo SHALL receive the token through the sandboxed harness environment, not `sidecar.env_passthrough`.

#### Scenario: Broad cache-root grant warned
- **WHEN** a sandbox profile grants `Allow` on `~/.cache` or `~/Library/Caches`
- **THEN** doctor emits an advisory warning naming the grant and the impact, and does not rewrite the profile

#### Scenario: Cargo credentials presence warned
- **WHEN** `~/.cargo/credentials` exists on disk and the profile grants something under `~/.cargo`
- **THEN** doctor warns that an isolated `CARGO_HOME` will not pick it up, and never reads the file

### Requirement: OpenCode Desktop server for one folder
`omac serve` SHALL accept a `--for-opencode-desktop` flag. When set, omac SHALL serve only the folder it was started in, with the same sandbox grants as `omac start` there, and SHALL pre-activate that folder's skills. No other folder SHALL be activatable in that serve process. omac SHALL start the OpenCode server on the first free loopback port from 4096 to 4195, skipping ports that a server entry not added by omac uses in OpenCode Desktop, unless the harness arguments set a port. The server SHALL get `OMAC_SERVE_PASSWORD` as its password, or a random one when that is unset. Once the server answers, omac SHALL list it in every installed OpenCode Desktop (1.x: `opencode.global.dat`; 2.x: the `state` table of `drafts.sqlite`, in the `ai.opencode.desktop` / `ai.opencode.desktop.beta` data directories) under the name `omac: <folder name>`, with its password, with the folder as its project, and with the server's project ID for the folder when the server reports one. When `omac serve` stops, omac SHALL remove that entry and everything stored under its URL, but only an entry carrying its own password. omac SHALL NOT grant the Desktop's data directory to the sandbox. The flag SHALL be rejected for other harnesses, with `--no-inner`, with `--root`, and with a `--workdir` naming another folder.

#### Scenario: Server listed and removed
- **WHEN** `omac serve opencode --for-opencode-desktop` runs in `/a/proj` and port 4096 is taken
- **THEN** OpenCode serves `/a/proj` on port 4097, OpenCode Desktop lists `omac: proj` at `http://127.0.0.1:4097` with `/a/proj` after a window reload, and the entry is gone after `omac serve` stops

#### Scenario: User's own server entry kept
- **WHEN** the user listed `http://127.0.0.1:4096` in OpenCode Desktop themselves and nothing listens there
- **THEN** omac does not pick port 4096 and never changes or removes that entry

#### Scenario: Other folder refused
- **WHEN** the Desktop, or an `omac register` in another folder, asks this serve to activate `/b`
- **THEN** activation is refused and `/b` is not accessible in the sandbox

### Requirement: Learn mode
`omac start` and `omac serve` SHALL accept a `--learn` flag. In learn mode the sandbox SHALL NOT restrict filesystem access (network filtering and env filtering remain active), and omac SHALL record every directory the inner process opens outside the already-granted set. At session end omac SHALL present the recorded folders and ask the user whether to append them to the active profile's `filesystem.allow` list; on confirmation the profile file is rewritten pretty-printed with the additions.

Folder recording SHALL aggregate to a sensible granularity (project/directory level, deduplicated, ancestors-collapse-descendants) and SHALL exclude paths already granted, baseline system paths, temp dirs, and protected paths (protected paths are never offered for allowlisting).

#### Scenario: Learn mode records and offers folders
- **WHEN** a learn-mode session reads files under `/Users/u/newproject` (not granted in the profile) and then exits
- **THEN** omac asks whether to add `/Users/u/newproject` to the profile, and on "yes" the profile's `filesystem.allow` gains that entry, pretty-printed

#### Scenario: Learn mode declines
- **WHEN** the user answers "no" at session end
- **THEN** the profile file is unchanged

#### Scenario: Protected paths never offered
- **WHEN** a learn-mode session touches `~/.ssh`
- **THEN** `~/.ssh` does not appear in the offered folder list

### Requirement: Human-readable output formatting
All JSON files omac writes (profiles, pages files, scaffolded defaults) SHALL be pretty-printed (2-space indent, trailing newline). Sandbox log lines (`$XDG_STATE_HOME/omac/sandbox.log` when the variable is set, else `~/.local/state/omac/sandbox.log`, and stderr diagnostics) SHALL carry a timestamp and a level/category prefix in aligned columns so the log is scannable.

#### Scenario: Scaffolded profile is pretty-printed
- **WHEN** `default.json` is auto-created on first start
- **THEN** the file is indented JSON with a trailing newline, suitable for hand-editing

#### Scenario: Log line format
- **WHEN** the proxy denies a host
- **THEN** the log line contains a timestamp, a level, the `net` category, and the decision (e.g. `2026-06-11 10:42:01 INFO  net   DENY tracker.example:443 (deny_domain)`)
