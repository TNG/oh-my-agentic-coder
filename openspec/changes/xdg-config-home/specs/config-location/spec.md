# config-location

Terms used below:

- **config folder**: `$XDG_CONFIG_HOME/omac` when `XDG_CONFIG_HOME` is set and
  not empty, otherwise `$HOME/.config/omac`.
- **old folder**: `$HOME/.config/omac`, when it is a different folder than the
  config folder after resolving symlinks. When both are the same folder, there
  is no old folder.

The variables and their defaults come from the
[XDG Base Directory Specification](https://specifications.freedesktop.org/basedir-spec/latest/),
version 0.8. The passages this capability relies on, and the one point where
omac is deliberately stricter than the specification, are listed under
"References" in `proposal.md` of this change.

## ADDED Requirements

### Requirement: One config folder
omac SHALL read and write all of its own user-level config in the config folder: the skill registry, skill configuration, approvals, preferences, sandbox profiles with their sibling pages files, and the launcher config `config.yaml`. No omac command SHALL read any of these from the old folder.

#### Scenario: Variable not set
- **WHEN** `XDG_CONFIG_HOME` is unset or empty and `omac start` runs for the first time
- **THEN** the default profile is created at `$HOME/.config/omac/sandbox-profiles/default.json`

#### Scenario: Variable set, new setup
- **WHEN** `XDG_CONFIG_HOME=/a/b`, `$HOME/.config/omac` does not exist, and `omac start` runs for the first time
- **THEN** the default profile is created at `/a/b/omac/sandbox-profiles/default.json` and nothing is created under `$HOME/.config`

#### Scenario: Launcher config follows the variable
- **WHEN** `XDG_CONFIG_HOME=/a/b` and `/a/b/omac/config.yaml` sets a sandbox profile name
- **THEN** omac uses that profile name

#### Scenario: Both folders hold profiles
- **WHEN** `XDG_CONFIG_HOME=/a/b` and both `/a/b/omac/sandbox-profiles/default.json` and `$HOME/.config/omac/sandbox-profiles/default.json` exist with different content
- **THEN** omac uses the file under `/a/b/omac` and prints no message about the old folder

#### Scenario: Explicit profile path
- **WHEN** `XDG_CONFIG_HOME=/a/b` and `omac sandbox run --profile <path>` is invoked
- **THEN** a path inside `/a/b/omac/sandbox-profiles/` is accepted, and a path inside `$HOME/.config/omac/sandbox-profiles/` is refused as outside the trusted directory

#### Scenario: Messages name the folder in use
- **WHEN** `XDG_CONFIG_HOME=/a/b` and omac prints a message that tells the user to edit the sandbox profile
- **THEN** the message names `/a/b/omac/sandbox-profiles/default.json`, not a path under `$HOME/.config`

### Requirement: XDG variables must be absolute paths
This requirement applies to the XDG variables omac reads: `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, `XDG_CACHE_HOME` and `XDG_DATA_HOME`, and on Linux also `XDG_RUNTIME_DIR`. When one of them is set, not empty, and not an absolute path, every omac subcommand except `version` SHALL exit with code 3 before it reads or writes any file. A subcommand invoked with `--help` SHALL print its help instead. The error SHALL name the variable, SHALL show its value, and SHALL say that an absolute path is required. omac SHALL NOT use the value, SHALL NOT fall back to the default folder, and SHALL NOT expand a leading `~`.

The specification's section "Basics" says a relative path "should" be considered invalid and ignored. omac considers it invalid and stops instead of ignoring it, because ignoring it means silently using the default folder.

Where omac puts its files for a valid value of these variables is not changed by this requirement.

#### Scenario: Literal tilde
- **WHEN** `XDG_CONFIG_HOME` is the literal text `~/work/.config` and `omac start` is invoked in `/repo`
- **THEN** omac exits with code 3, the error contains `XDG_CONFIG_HOME` and `~/work/.config`, and no folder `/repo/~` exists afterwards

#### Scenario: Relative path
- **WHEN** `XDG_CONFIG_HOME=conf` and `omac list` is invoked
- **THEN** omac exits with code 3 and creates no folder `conf`

#### Scenario: Relative state folder
- **WHEN** `XDG_STATE_HOME=state` and `omac start` is invoked on Linux
- **THEN** omac exits with code 3, the error names `XDG_STATE_HOME`, and no folder `state` exists afterwards

#### Scenario: Version still works
- **WHEN** `XDG_CONFIG_HOME=conf` and `omac version` is invoked
- **THEN** omac prints its version and exits with code 0

#### Scenario: Help still works
- **WHEN** `XDG_CONFIG_HOME=conf` and `omac --help` or `omac list --help` is invoked
- **THEN** omac prints the help text and does not exit with code 3

#### Scenario: Runtime folder variable outside Linux
- **WHEN** `XDG_RUNTIME_DIR=run` and `omac list` is invoked on macOS
- **THEN** omac does not refuse because of that variable

### Requirement: Config left in the old folder is not used silently
This requirement applies to two items, each checked on its own: the folder `sandbox-profiles` and the file `config.yaml`.

- An item is **seen in the old folder** when omac can read the old folder and finds `config.yaml` there, or finds at least one `.json` file in `sandbox-profiles` there. An old folder or item that is missing, empty, or cannot be read is not seen.
- An item is **present in the config folder** when the folder `sandbox-profiles` or the file `config.yaml` exists there, also when it is empty. When omac cannot tell, because the config folder cannot be read, the item counts as present.

When an item is seen in the old folder and is not present in the config folder, every omac subcommand except `version` SHALL exit with code 3 before it reads or writes any other file, unless it was invoked with `--help`. One error message SHALL list every affected item, SHALL name the config folder and the old folder, and SHALL give one command that copies the listed items to the config folder and one that makes omac start without them. omac SHALL NOT read an item from the old folder and SHALL NOT create anything in the config folder in this case.

omac SHALL decide this without input from the user, with and without a terminal.

A `sandbox-profiles` folder that is present but empty behaves as on a first start: omac creates the default profile in it. A `config.yaml` that is present but empty SHALL load as a config without settings.

#### Scenario: Profiles only in the old folder
- **WHEN** `XDG_CONFIG_HOME=/a/b`, `$HOME/.config/omac/sandbox-profiles/default.json` exists, and `/a/b/omac/sandbox-profiles` does not exist
- **THEN** `omac start` exits with code 3, the error names both folders and both commands, and `/a/b/omac/sandbox-profiles` still does not exist

#### Scenario: Both items in one message
- **WHEN** `XDG_CONFIG_HOME=/a/b`, the old folder holds a profile and a `config.yaml`, and the config folder holds neither
- **THEN** omac prints one error that lists `sandbox-profiles` and `config.yaml`, and each of the two commands covers both

#### Scenario: Launcher config only in the old folder
- **WHEN** `XDG_CONFIG_HOME=/a/b`, `$HOME/.config/omac/config.yaml` exists, `/a/b/omac/config.yaml` does not exist, and no profile is in the old folder
- **THEN** omac exits with code 3 and the error lists only `config.yaml`

#### Scenario: Start fresh
- **WHEN** the user creates the empty folder `/a/b/omac/sandbox-profiles` after the refusal and runs `omac start` again
- **THEN** omac creates `/a/b/omac/sandbox-profiles/default.json` from the built-in default and starts

#### Scenario: Keep the old profiles
- **WHEN** the user runs the printed copy command after the refusal and runs `omac start` again
- **THEN** omac starts with the copied profile

#### Scenario: Partial copy
- **WHEN** the old folder holds `default.json` and `strict.json`, and the user copied only `default.json`
- **THEN** omac starts without a message about the old folder, and `omac start --profile strict` fails with the error for a missing profile that names the config folder

#### Scenario: Commands that read neither item refuse too
- **WHEN** profiles exist only in the old folder and `omac list` is invoked
- **THEN** omac exits with code 3 with the same error

#### Scenario: Version still works
- **WHEN** profiles exist only in the old folder and `omac version` is invoked
- **THEN** omac prints its version and exits with code 0

#### Scenario: Empty old profile folder
- **WHEN** `XDG_CONFIG_HOME=/a/b` and `$HOME/.config/omac/sandbox-profiles` exists but holds no `.json` file
- **THEN** omac behaves as for a new setup

#### Scenario: Old folder cannot be read
- **WHEN** `XDG_CONFIG_HOME=/a/b` and reading `$HOME/.config/omac` fails with a permission error, as it does for an omac process inside the sandbox
- **THEN** omac does not refuse because of the old folder

#### Scenario: Config folder cannot be read
- **WHEN** profiles exist in the old folder and reading `/a/b/omac` fails with a permission error
- **THEN** omac does not refuse because of the old folder and prints no copy command

#### Scenario: Variable points at the default location
- **WHEN** `XDG_CONFIG_HOME` is `$HOME/.config`, or a symlink to it
- **THEN** omac behaves exactly as with the variable unset

#### Scenario: No terminal
- **WHEN** profiles exist only in the old folder and `omac serve` is started without a terminal
- **THEN** omac exits with code 3 with the same error and asks nothing

### Requirement: Both folders stay closed to the sandbox
The sandbox SHALL deny the sandboxed process access to the config folder and to `$HOME/.config/omac`, whether or not `XDG_CONFIG_HOME` is set. Learn mode SHALL NOT offer either folder as a grant.

#### Scenario: Old folder stays protected
- **WHEN** `XDG_CONFIG_HOME=/a/b` and a sandboxed process reads `$HOME/.config/omac/approvals.json`
- **THEN** the read is denied

#### Scenario: Learn mode
- **WHEN** `XDG_CONFIG_HOME=/a/b` and a process in learn mode touches files under `/a/b/omac`
- **THEN** the learn summary does not suggest `/a/b/omac` as a grant
