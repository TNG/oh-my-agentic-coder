# Read all omac config from one folder when `XDG_CONFIG_HOME` is set

Issue: #369

## Why

`XDG_CONFIG_HOME` is the standard environment variable for "put my config
files here instead of `~/.config`". It is defined by the
[XDG Base Directory Specification][xdg-basedir]; the passages this change
relies on are quoted under [References](#references). omac follows the
variable for some files and not for
others, so one setup ends up split across two folders:

| File | Location today when `XDG_CONFIG_HOME=/home/me/work/.config` |
|---|---|
| Registered skills, skill config, approvals, preferences | `/home/me/work/.config/omac` |
| Sandbox profiles (`sandbox-profiles/*.json`) | `/home/me/.config/omac` |
| Launcher config (`config.yaml`) | `/home/me/.config/omac` |

A user who sets the variable to keep a work setup apart from a private one
gets the same sandbox profile in both, and may edit the wrong file. The two
files that ignore the variable are the ones that define what the sandbox
allows.

A second problem shows in the issue's own example,
`XDG_CONFIG_HOME="~/path/to/.config" omac …`. Inside quotes the shell does not
expand `~`, so omac receives the literal text `~/path/to/.config`, which is a
relative path. omac joins it as-is and creates a folder named `~` in the
current directory. Skills and approvals then depend on the directory omac was
started from, and they sit inside the project folder that the agent may write
to.

## What Changes

**1. One folder for all config.** Sandbox profiles and `config.yaml` are read
from `$XDG_CONFIG_HOME/omac` when the variable is set, and from
`~/.config/omac` otherwise. Users who do not set the variable see no change.

**2. A value that is not an absolute path stops omac.** omac exits with an
error that shows the value and how to fix it. It does not use the value, does
not fall back to `~/.config`, and does not expand `~`. The same holds for the
other XDG variables omac reads: `XDG_STATE_HOME`, `XDG_CACHE_HOME`,
`XDG_DATA_HOME` and, on Linux, `XDG_RUNTIME_DIR`. Only `omac version` and help texts
(`omac --help`, `omac <command> --help`) still work.

```console
$ XDG_CONFIG_HOME="~/work/.config" omac start
omac: XDG_CONFIG_HOME must be an absolute path, but is "~/work/.config".
  omac does not expand ~, and the shell skips it inside quotes. Write $HOME instead:  XDG_CONFIG_HOME="$HOME/work/.config"
  Set it to an absolute path, or unset it.
  This check runs before every omac command; "omac version" and "--help" still work.
$ echo $?
3
```

**3. Files that exist only in the old folder stop omac.** Some users already
set the variable today and therefore have their profiles in `~/.config/omac`.
After this change omac would look in the new folder, find nothing and create a
fresh default profile, which silently drops their custom deny rules. Instead
omac stops and prints the two ways forward. The same rule applies to
`config.yaml`, which decides the default profile and the audit settings. One
message lists whatever is affected:

```console
$ omac list
omac: XDG_CONFIG_HOME is "/home/me/work/.config", so omac reads its config from /home/me/work/.config/omac.
  These exist only in the old folder /home/me/.config/omac and are not used:
    sandbox-profiles/   (2 profiles)
    config.yaml

  To keep them:
    mkdir -p '/home/me/work/.config/omac' && cp -R '/home/me/.config/omac/sandbox-profiles' '/home/me/.config/omac/config.yaml' '/home/me/work/.config/omac/'
    Afterwards, if config.yaml names a sandbox profile by file path under /home/me/.config/omac, change it to the copy under /home/me/work/.config/omac.
  To start with the built-in defaults instead (the old files stay unused):
    mkdir -p '/home/me/work/.config/omac/sandbox-profiles' && touch '/home/me/work/.config/omac/config.yaml'
  Or unset XDG_CONFIG_HOME to keep using /home/me/.config/omac.
  This check runs before every omac command; "omac version" and "--help" still work.
$ echo $?
3
```

Every subcommand except `omac version` prints this, also those that read
neither file, such as `omac list`. Message wording is illustrative; the
required content is in `specs/config-location/spec.md`.

| Situation | Before | After |
|---|---|---|
| Variable not set | everything in `~/.config/omac` | unchanged |
| Variable set to `/a/b`, new setup | profiles and `config.yaml` in `~/.config/omac`, the rest in `/a/b/omac` | everything in `/a/b/omac` |
| Variable set to `/a/b`, profiles only in `~/.config/omac` | old profiles used | omac stops and prints the copy and start-fresh commands |
| Variable set to `/a/b`, profiles in both folders | old profiles used | profiles in `/a/b/omac` used, old folder ignored |
| Variable set to `$HOME/.config` | everything in `~/.config/omac` | unchanged |
| Variable set to `~/x` (literal) or `x/y` | folder created relative to the current directory | omac stops with the error above |
| `XDG_STATE_HOME=state` on Linux | audit log in `./state/omac/audit`, inside the project | omac stops with the same kind of error |

## Decisions

Decided by the maintainer:

- **Follow the variable for all config, with no fallback to `~/.config/omac`.**
  The [XDG Base Directory Specification][xdg-basedir] uses `$HOME/.config`
  only when the variable is "either not set or empty" (quote 2 under
  [References](#references)). It names no fallback for a variable that is
  set, and reading the old folder "just this once" would keep the split alive.
- **Refuse a value that is not absolute.** The specification says an
  implementation "should consider the path invalid and ignore it" (quote 1
  under [References](#references)). Ignoring means using `~/.config`, which is
  the silent fallback ruled out above. The wording is "should", not "must",
  and omac deliberately does the stricter thing: it stops. Go's standard
  library makes the same choice: [`os.UserConfigDir`][go-userconfigdir]
  returns an error when "the path in $XDG_CONFIG_HOME is relative".
- **A literal `~` counts as a relative value.** The specification does not
  mention the tilde. Expanding it is a shell feature, so a program that
  receives `~/work/.config` holds a path that does not start with `/`.
- **Do not expand `~`.** omac passes `XDG_CONFIG_HOME` on to the harness
  unchanged, and OpenCode uses it as-is. If omac expanded the tilde, omac and
  OpenCode would use different folders.
- **The absolute-path check covers every XDG variable omac reads today**:
  `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, `XDG_CACHE_HOME`, `XDG_RUNTIME_DIR` and `XDG_DATA_HOME`.
  A relative `XDG_STATE_HOME` puts the Linux audit log inside the project,
  where the agent can write to it. Where these files go for a valid value does
  not change.
- **Both checks run once in the entry point (`cli.Run`), before any
  subcommand, and only `version` is exempt.** `version` reads no config and is
  what users are asked for in bug reports. Seven run functions reach the two
  config lookups through 16 call sites, and six of those ignore a lookup
  error today (`start`, `serve`, `doctor`, `diagnose`). A check inside the
  lookups would need all of them changed and would be lost again by the next
  call site that ignores the error.
- **Refuse when files exist only in the old folder.** No interactive prompt.
  The refusal is needed for starts without a terminal in any case, and the
  printed command is one paste.
- **`config.yaml` counts too.** It decides the default profile and whether the
  audit is strict, so ignoring it silently is the same kind of loss as
  ignoring the profiles.
- **Refuse only on a sighting.** The check refuses when omac actually sees a
  profile or a `config.yaml` in the old folder. A missing, empty or unreadable
  old folder continues. The entry point also runs inside the sandbox
  (`omac sandbox stage2`, and any `omac` command the agent runs), where the
  old folder is blocked on macOS and hidden on Linux.
- **An item that exists in the new folder means the user has decided**, also
  when it is empty. After a partial copy, a profile left behind gives the
  normal "profile not found" error.
- **Messages print the config folder in use**, with the default profile name.
  Naming the exact profile of the running session is a separate improvement.
- **The guard is a test for joined paths only.** A check of message text
  would also fire on correct text such as "default: `~/.config/omac`".
- **Tests clear the XDG variables once per package, and CI checks it.** One
  CI run sets `XDG_CONFIG_HOME` to an empty temp folder and fails if anything
  is in it afterwards.
- **Config only.** Where `sandbox.log` and the tool cache go is a separate
  issue, see "Out of Scope".
- **One pull request.**

Decided while writing this proposal, open to change:

- **An old `sandbox-profiles` folder without any `.json` file counts as
  absent.** There is nothing to lose in it.
- **Folders are compared after resolving symlinks.** If `XDG_CONFIG_HOME`
  points at `~/.config` through a symlink, there is no "old folder" case.
- **Exit code 3** (`ExitConfigInvalid`) for both refusals.
- **`~/.config/omac` stays on the protected list** next to
  `$XDG_CONFIG_HOME/omac` (`internal/sandboxprofile/baseline.go`). It still
  holds the profiles and approvals of setups that run without the variable.
- **No new output that shows the config folder.** `omac provenance` already
  shows the profile path.

## Capabilities

### New Capabilities

- `config-location`: where omac's own config folder is, and what happens with
  an invalid `XDG_CONFIG_HOME` or with files left in the old folder.

### Modified Capabilities

- `sandbox-profile`: the requirement "Profile resolution and first-start
  scaffolding" names the config folder instead of the fixed path
  `~/.config/omac`. Its baseline lives in the active change `native-sandbox`,
  so `native-sandbox` must be archived before this change is archived.

## Impact

- **`internal/pathutil`** (extended): the one place that turns
  `XDG_CONFIG_HOME` and the home directory into omac's config folder. It
  imports no other omac package, so every package can use it. Today
  `internal/registry` holds the lookup, but `registry` imports `config`, which
  imports `sandboxprofile`, so neither of those two can call it.
- **Three identical `GlobalDir` copies** delegate to it:
  `internal/registry/registry.go:82`, `internal/prefs/prefs.go:170`,
  `internal/skillconfig/skillconfig.go:109`.
- **`internal/sandboxprofile/resolve.go:83`** (`ProfileDir`) and
  **`internal/config/launcher.go:404`** (`LoadLauncher`) use it. They never
  read the old folder. `ProfileDir` is also the folder that an explicit
  `--profile <path>` must lie in, so that check follows automatically.
- **`internal/cli/cli.go`** (`Run`): the absolute-path check and the
  old-folder check, before the subcommand is dispatched.
- **`internal/sandboxrun/learn.go:60`**: learn mode never offers the config
  folder as a grant. It excludes the resolved folder in addition to
  `~/.config/omac`.
- **`internal/cli/provenance.go:191`**: both branches return `"global"`. The
  hardcoded path goes away.
- **Messages that print `~/.config/omac/sandbox-profiles/default.json`**
  or `~/.config/omac`** print the config folder in use:
  `internal/sandboxrun/backend_linux.go:227`,
  `internal/sandboxrun/doctor_linux.go:45`, `internal/sandboxdeny/deny.go:74`,
  `internal/netproxy/server.go:157`. The briefing omac gives the agent
  (`internal/sandboxbrief/brief.md`) gets the path filled in at run time. A
  path below the home folder is shortened to `~/…`, so nothing changes in
  these texts without the variable. `internal/cli/register.go:385` and the
  help text of `omac deregister --global` (`internal/cli/deregister.go:27`)
  get a wording without a path.
- **Tests**: 58 test files in 14 packages set `HOME` to a temp folder, and 35
  of them leave `XDG_CONFIG_HOME` alone. On a developer machine that sets the
  variable, they would read or write the developer's real config after this
  change. 18 packages now clear the XDG variables once before their tests
  run: those 14, and four more whose tests reach omac's config folder.
- **CI** (`.github/workflows/ci.yml`): one of the existing test runs sets
  `XDG_CONFIG_HOME` to an empty temp folder and fails if it is not empty
  afterwards.
- **Docs**: `docs/getting-started/uninstall.md` no longer says "The sandbox
  profiles always stay in `~/.config/omac`". `docs/configuration.md` gains a
  section on the config folder and the absolute-path rule.
  `docs/troubleshooting.md` and `docs/security.md` point to that section.
  `docs/contributing/testing.md` explains the clean-up in `TestMain`.

## Risks

- **Users who set the variable today hit the refusal once per machine.** That
  is intended, and belongs in the release notes with the copy command.
- **`omac serve` started by OpenCode Desktop has no visible terminal.** The
  refusal then appears only as a failed start. The message goes to stderr like
  every other start-up error.
- **`omac list`, `omac register` and other commands that read neither file
  refuse too** until the user has copied or started fresh.
- **An old folder the user cannot read gives no warning.** Outside the
  sandbox, for example after `chmod 000`, omac continues and creates a default
  profile in the new folder.
- **A tool cache tied to `config.yaml` starts empty once.** With the cache
  scope "config", the cache is identified by the path of `config.yaml`, which
  changes with the copy.
- **A globally exported relative value blocks every omac command** until it is
  fixed. Other tools on the same machine silently accept such a value, so the
  user may see the problem in omac first.
- **Not executed.** The behavior described under "Why" is read from the code.
  Nothing was run with the variable set.

## Out of Scope

Follow-up issues:

- **`XDG_STATE_HOME` and `XDG_CACHE_HOME`** for `sandbox.log`
  (`internal/sandboxrun/diag.go:75`) and the tool cache
  (`internal/toolcache/cache.go:74`, `internal/toolcache/clear.go:444`), on
  Linux and macOS. This needs a decision first on which modes may move omac's
  logs: `omac serve --for-opencode-desktop` points `XDG_STATE_HOME` at the
  Desktop app's data folder, which the session may write to
  (`internal/cli/serve.go:677`).

Not planned unless a user asks: an interactive copy-or-start-fresh prompt.

Also out of scope:

- `XDG_DATA_HOME`. omac stores nothing in a data folder.
- The folders omac grants to the OpenCode harness when `XDG_*` variables are
  set (#532). They benefit from the absolute-path check but are not otherwise
  changed. About 15 places read XDG variables directly for this; moving them
  to shared accessors belongs to #532.
- Moving or deleting anything in `~/.config/omac`.

## References

The [XDG Base Directory Specification][xdg-basedir], version 0.8, is the
standard that defines `XDG_CONFIG_HOME` and its sibling variables. This change
rests on three passages of it, quoted verbatim.

1. Section "Basics", on values that are not absolute paths:

   > All paths set in these environment variables must be absolute. If an
   > implementation encounters a relative path in any of these variables it
   > should consider the path invalid and ignore it.

2. Section "Environment variables", on the config folder and its default:

   > $XDG_CONFIG_HOME defines the base directory relative to which
   > user-specific configuration files should be stored. If $XDG_CONFIG_HOME
   > is either not set or empty, a default equal to $HOME/.config should be
   > used.

   The sentences for `XDG_DATA_HOME` (`$HOME/.local/share`), `XDG_STATE_HOME`
   (`$HOME/.local/state`) and `XDG_CACHE_HOME` (`$HOME/.cache`) have the same
   shape.

3. Section "Environment variables", on what belongs into `XDG_STATE_HOME`,
   which is why the follow-up for `sandbox.log` names that variable:

   > The $XDG_STATE_HOME contains state data that should persist between
   > (application) restarts, but that is not important or portable enough to
   > the user that it should be stored in $XDG_DATA_HOME. It may contain:
   > actions history (logs, history, recently used files, …)

How this change relates to the specification:

| Topic | Specification | omac after this change |
|---|---|---|
| Variable set to an absolute path | use it | uses it for all config |
| Variable unset or empty | use `$HOME/.config` | same |
| Variable set to a relative path | "should" ignore it, which means `$HOME/.config` | stops with an error (stricter, deliberate) |
| Leading `~` | not mentioned | not expanded; treated as a relative path |
| Operating systems | not mentioned | follows the variable on Linux and macOS |

Also referenced: the documentation of Go's
[`os.UserConfigDir`][go-userconfigdir], which states that it returns an error
when "the path in $XDG_CONFIG_HOME is relative".

[xdg-basedir]: https://specifications.freedesktop.org/basedir-spec/latest/
[go-userconfigdir]: https://pkg.go.dev/os#UserConfigDir
