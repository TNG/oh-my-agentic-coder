# Tasks: xdg-config-home

One pull request, `fix(config): …`, `Closes #369`. Work test-first: each
section starts with the failing tests.

## 1. One lookup for the config folder (`internal/pathutil`)

- [ ] 1.1 Tests: variable unset or empty gives `$HOME/.config/omac`; an
  absolute value gives `<value>/omac`; `~/x`, `x/y` and `./x` give an error
  that carries the variable name and the value; no home directory and no
  variable gives an error
- [ ] 1.2 Add the lookup for the config folder and one for the old folder
  (`$HOME/.config/omac`, or none when both are the same folder after
  resolving symlinks). `internal/pathutil` keeps importing no other omac
  package
- [ ] 1.3 Add the check for a list of XDG variable names: the first one that
  is set, not empty and not absolute gives the error from 1.1
- [ ] 1.4 The three `GlobalDir` functions delegate to the lookup
  (`internal/registry/registry.go:82`, `internal/prefs/prefs.go:170`,
  `internal/skillconfig/skillconfig.go:109`). They keep returning `""` when no
  folder can be resolved, so their callers need no change. Update or remove
  their comments

## 2. Entry-point checks (`internal/cli/cli.go`)

Both checks run in `Run` after the subcommand is known and before it is
dispatched. `version` skips both. `--help` is handled before them.

- [ ] 2.1 Tests for every scenario of "XDG variables must be absolute paths",
  including that no folder is created in the current directory
- [ ] 2.2 The absolute-path check for `XDG_CONFIG_HOME`, `XDG_STATE_HOME`,
  `XDG_CACHE_HOME`, `XDG_RUNTIME_DIR` and `XDG_DATA_HOME`, exit code `ExitConfigInvalid`. The
  message names the variable and shows the value. When the value starts with
  `~`, it also explains the quoting and suggests `$HOME`
- [ ] 2.3 Tests for every scenario of "Config left in the old folder is not
  used silently". The permission case: an old folder with mode `000`, skipped
  when the test runs as root
- [ ] 2.4 The old-folder check. It reports which of the two items are seen in
  the old folder and not present in the config folder. Any read error on the
  old folder counts as "not seen"
- [ ] 2.5 One message for all affected items, with real, quoted paths. The
  copy command uses `cp -R` when the profiles folder is listed; the
  start-fresh command uses `mkdir -p` for the folder and `touch` for
  `config.yaml`

## 3. Sandbox profiles and `config.yaml` follow the config folder

- [ ] 3.1 Tests for every scenario of "One config folder". Copy
  `TestSecurityProfileRefOutsideTrustedDirRefused`
  (`internal/sandboxprofile/profile_ref_security_test.go:19`) with the
  variable set
- [ ] 3.2 `ProfileDir` (`internal/sandboxprofile/resolve.go:83`) and
  `LoadLauncher` (`internal/config/launcher.go:404`) use the lookup. Update
  their comments, which name `~/.config/omac`
- [ ] 3.3 Confirm with a test that an empty `config.yaml` loads without
  settings

## 4. Remaining hardcoded paths

- [ ] 4.1 Learn mode excludes the config folder and `~/.config/omac`
  (`internal/sandboxrun/learn.go:60`), with a test
- [ ] 4.2 Remove the dead branch in `classifyProfilePath`
  (`internal/cli/provenance.go:191`)
- [ ] 4.3 Messages print the config folder in use:
  `internal/sandboxrun/backend_linux.go:227`,
  `internal/sandboxrun/doctor_linux.go:45`, `internal/sandboxdeny/deny.go:74`,
  `internal/netproxy/server.go:157`, and the agent briefing
  `internal/sandboxbrief/brief.md`. `internal/cli/register.go:385` gets a
  wording without a path.
  The path comes from `internal/pathutil`, which every package may import
- [ ] 4.4 The help text of `omac deregister --global`
  (`internal/cli/deregister.go:27`) names "the user-global registry" without a
  path
- [ ] 4.5 Keep both entries `~/.config/omac` and `$XDG_CONFIG_HOME/omac` in
  `protectedCommon` (`internal/sandboxprofile/baseline.go:69`). Add a test for
  the scenario "Old folder stays protected" if none covers it

## 5. Guards against the same mistake

- [ ] 5.1 A test fails when Go code outside `internal/pathutil` (tests
  excluded) joins a path from the literals `".config"` and `"omac"`. It reads
  the parsed source, not text, so comments and messages do not count. It must
  fail on today's `main` for `resolve.go`, `launcher.go`, `learn.go`,
  `provenance.go` and the three `GlobalDir` copies, and pass after sections 1
  to 4
- [ ] 5.2 Every package whose tests set `HOME`, or reach omac's config
  folder, clears `XDG_CONFIG_HOME`, `XDG_STATE_HOME` and `XDG_DATA_HOME` once
  before its tests run (`TestMain`, through `internal/testenv`). Where a
  package already has a `TestMain`, extend it. A test that needs a variable
  sets it itself. `XDG_RUNTIME_DIR` is left alone: it holds only per-session
  sockets, and its short path keeps Unix socket paths under the length limit
- [ ] 5.3 `.github/workflows/ci.yml`: the unit-test job sets
  `XDG_CONFIG_HOME` to a new empty temp folder and fails if the tests left
  anything in it, apart from the Go toolchain's own `go` folder
- [ ] 5.4 State in the pull request what the guards do not cover: message
  text and docs that name the old folder; code that reads XDG variables
  directly for the harness's folders (`internal/config/harness.go`,
  `internal/skillsource`, `internal/opencodestate`), which is protected only
  by the entry-point check; a package added later without the start-up file
  that never writes config

## 6. Documentation

- [ ] 6.1 `docs/getting-started/uninstall.md:83`: remove "The sandbox profiles
  always stay in `~/.config/omac`"; the section then says that everything is
  in `$XDG_CONFIG_HOME/omac`
- [ ] 6.2 `docs/configuration.md`: one short paragraph. All omac config
  follows `XDG_CONFIG_HOME`; XDG variables must be absolute paths; after
  setting `XDG_CONFIG_HOME` for the first time, copy `sandbox-profiles` and
  `config.yaml` from `~/.config/omac` or start fresh
- [ ] 6.3 Check the other pages that mention `~/.config/omac`
  (`docs/security.md`, `docs/troubleshooting.md`, `docs/advanced/cache.md`).
  They may keep the default path; change only sentences that become wrong
- [ ] 6.4 Release note: users who already set `XDG_CONFIG_HOME` copy their
  files once, with the command. A tool cache with scope "config" starts empty
  once after the copy. A relative XDG variable now stops omac

## 7. Decision records

- [ ] 7.1 `decisions/human/<PR number>-….md`: the entries under "Decided by
  the maintainer" in `proposal.md` that describe lasting behavior. Leave out
  "one pull request"
- [ ] 7.2 `decisions/agent/<PR number>-….md`: the entries under "Decided
  while writing this proposal" that the implementation kept

## 8. Verification for the pull request

- [ ] 8.1 `go test ./...` and the security suite (`-tags vuln`), see
  `docs/contributing/testing.md`
- [ ] 8.2 `XDG_CONFIG_HOME="$(mktemp -d)" go test ./...` passes and the folder
  is still empty
- [ ] 8.3 By hand with a temp `HOME`: the rows of the before/after table in
  `proposal.md`, with the commands and their output in the pull request
- [ ] 8.4 Inside an omac session on macOS and on Linux with
  `XDG_CONFIG_HOME` set to a second folder: the session starts, and an
  `omac list` run by the agent is not stopped by the old-folder check
