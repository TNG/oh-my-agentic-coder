---
title: Testing
description: omac's testing strategy — what is automated, what requires manual verification, and how to run each tier.
---

## Overview

omac has three tiers of automated tests and a set of areas that require manual verification.

---

## Unit and integration tests

These run on every PR via CI. They need no harness installation or provider credentials.

```bash
go test ./...          # all packages
go test -race ./...    # with race detector (matches CI)
```

These cover: CLI subcommands, config parsing, sandbox grant resolution, the HTTP facade (SSE and WebSocket forwarding), the network proxy, keychain reads and writes, skill registry atomic writes, and plugin discovery.

The OpenCode bridge also has adapter tests and a typecheck against both
supported APIs, run on every PR. With Node 24 and npm:

```sh
cd internal/plugin
npm ci --ignore-scripts
npm run typecheck
npm test
```

These exercise the v1 and v2 hooks with simulated host contexts. The oldest
supported OpenCode release is **1.18.29**; earlier v1 loaders cannot load the
dual entrypoint. The pinned OpenCode E2E version exercises that minimum.

Platform-specific behaviour lives in separate files gated by a `//go:build` constraint — `*_integration_linux_test.go` (tagged `linux`) tests bwrap and Landlock; `*_integration_darwin_test.go` (tagged `darwin`) tests Seatbelt. Go compiles each file only on its target OS, so on the other OS those tests are left out of the test binary entirely.

On macOS, `TestIntegrationUsabilityMatrix` in `internal/sandboxrun/integration_usability_darwin_test.go` runs what a session typically does (read, write, run a program, connect, listen) under every network mode, and fails where a result differs from the expected one. It also logs one line per check, for example `MATRIX filtered+proxy/kernel/unix-connect-unixdir allowed`. To see every access a change opens or closes, run it on both commits and compare the lines:

```bash
go test -v -run TestIntegrationUsabilityMatrix ./internal/sandboxrun/ | grep MATRIX | sed 's/^.*MATRIX //' > matrix.txt
```

Terminal resize on Linux is covered at two levels, because bwrap detaches the sandboxed program from the terminal and omac has to pass resize notifications (`SIGWINCH`) on by itself. The tests in `internal/sandboxrun/resize_integration_linux_test.go` run a small shell script that prints the window size on every resize. They start it inside a pseudo-terminal, through `omac sandbox run` and through `omac start`, resize the terminal and check that the new size arrives. The E2E stage `resize` (below) does the same with the real OpenCode interface.

Restoring the terminal after the harness exits (raw mode, mouse and focus reports) is tested with fakes in `internal/sandbox/termreset_unix_test.go`, which run on macOS, Linux and the BSDs. The test with a real pseudo-terminal, `internal/sandbox/termreset_linux_test.go`, runs on Linux only.

A test that needs a compiled binary, such as `omac` or a fake sidecar, builds it with `testbuild.Omac(t)` or `testbuild.Binary(t, …)` from `internal/testbuild`, so the build also works in a checkout that `git` refuses. A guard test flags direct `os/exec` calls with literal `go build` or `go install` arguments.

Runtime skipping is a separate mechanism: some facade and serve tests are compiled everywhere but skip themselves at runtime when they cannot open a loopback TCP port or Unix socket (e.g. on locked-down CI runners), and these do show up as skipped in the test output. Security tests in the migrated packages do not skip on a missing loopback capability: `sectest` fails instead, so the capability cannot read as the property holding. In a sandbox that denies loopback, they run with `go test -skip 'TestSecurity' ./internal/config ./internal/facade ./internal/netproxy`. `internal/cli` and `internal/e2e` are not migrated yet: they need a host run, and a loopback-less run there can still skip a security test.

Some `internal/cli` tests run a real `omac start`, for example `TestLaunchReportsRefusalsOnce`. omac creates its Unix socket below `$TMPDIR`, and a socket path may be at most about 100 characters long. Inside an omac sandbox the temporary folder's path is too long, so these tests fail with `bind: invalid argument`. Run them with a short `TMPDIR` in the checkout:

```bash
mkdir -p .t && TMPDIR=$PWD/.t go test ./internal/cli/
rm -rf .t
```

Two more limits apply inside an omac session on macOS:

- macOS refuses to start a sandbox inside another one. The `TestIntegration*` tests in `internal/sandboxrun` then fail with `sandbox_apply: Operation not permitted`, or are skipped. Run them in a host terminal, or let CI run them.
- The session cannot write your per-user temp and cache directory, where a real launch creates the session's temp and cache folder. The unit tests of `internal/cli` and `internal/sandboxrun` therefore create those folders below a test folder (`createPrivateTemp`, replaced in each package's `TestMain`). Two kinds of test need the real directories and fail with `mkdir …: operation not permitted`: many of the `TestIntegration*` tests above, and the cases of `TestOpenCodeProjectDiscoveryDeniedLaunch` that start a sandboxed session, because they run a built `omac`.

Two Linux sandbox integration tests (`TestIntegrationProtectedMaskedUnderGrant`, `TestIntegrationOverrideDenyGrantsAccess` in `internal/sandboxrun/`) grant a staged temporary home directory, then check that sensitive folders (`~/.ssh`, `~/.aws`, `~/.azure`, …) are still hidden inside the sandbox. Staging the home keeps the broad grant a small scan root and avoids depending on which home paths happen to exist on the machine.

### Keeping tests away from your own config

omac reads its config from `$XDG_CONFIG_HOME/omac` when that variable is set. A test that points only `HOME` at a temp folder would then use your real config. So every test package that reaches omac's config clears the XDG variables once, before its tests run:

```go
func TestMain(m *testing.M) {
	testenv.ClearXDGBaseDirs()
	os.Exit(m.Run())
}
```

Add this `main_test.go` to a new package whose tests set `HOME`. A test that needs one of the variables sets it itself with `t.Setenv`. CI runs the unit tests with `XDG_CONFIG_HOME` pointing at an empty folder and fails when a test writes into it.

---

## E2E tests

E2E tests run against real installed harnesses and are **not** run on every PR. Running them requires real model credentials and takes several minutes; the full suite runs weekly on `main` instead (and can be triggered manually on any branch). Run them locally when your change touches the sandbox, harness integration, or the Facade.

### With `go test`

```bash
go test -tags=e2e -v ./internal/e2e/
```

To run a single stage in isolation:

```bash
# Only the contract check (no credentials needed):
go test -tags=e2e -run TestHarnessCLIContract -v ./internal/e2e/

# Only sandbox_denied:
go test -tags=e2e -run TestE2ESandboxDenied -v ./internal/e2e/
```

E2E tests use temporary home directories and do not modify your real keychain or global omac config.

### Stages

| Stage | What it tests | Needs credentials? | Harnesses             |
|---|---|---|-----------------------|
| `contract` | Every CLI flag omac depends on is still present in the harness's `--help` | no | all                   |
| `launch` | omac boots the real harness inside the sandbox — checked by running the harness's own `--version`, so no model call | no | all                   |
| `serve` | `omac serve` boots the harness's HTTP daemon in the sandbox, then opens a project directory, reads its skills manifest, and closes it | no | OpenCode Desktop only |
| `llm` | A single agent turn through the [echo-rest](echo-rest.md) skill verifies model auth and the sidecar facade | yes | all                   |
| `cache_isolation` | Tool cache scoping — downloaded packages are redirected to an isolated directory, not `~/.cache` | no | all                   |
| `sandbox_denied` | Protected paths (`.ssh`, `.aws`, `.env`, …) stay inaccessible inside the sandbox | no | all                   |
| `security_assertions` | A live agent runs an in-sandbox self-audit script; the test then checks its output to confirm protected files (read/write, incl. symlink escape), secrets, filtered env vars, and disallowed network requests were all blocked, while allowed paths still worked | yes | all                   |
| `self_authored_skill` | A user-written skill can be registered and executed | no | all                   |
| `approvals` | A skill's `approvals` block through `omac register`, `omac serve` and `omac start`: what asks, every dialog answer, path cleaning, stored answers and how far they reach. The dialog is a fake `zenity` on `PATH` (Linux only) | no | n/a (`--inner` probe) |
| `resize` | `omac start opencode` runs in a pseudo-terminal that is resized from 24x80 to 50x160; OpenCode must redraw at the new size (Linux only) | no | OpenCode only         |

The `shell` test is not part of the stage table. It makes three `echo hi` calls through OpenCode's shell API under `omac serve opencode`, with OpenCode 2.3.2 installed as `@opencode/cli` next to the pinned `opencode-ai`. The first call may take 30 s, the next two 5 s each. OpenCode's log must not report `process daemon unavailable`. The test needs no credentials. It runs in the full E2E workflow (`.github/workflows/e2e.yml`) on the OpenCode jobs, but not in the weekly drift workflow. To run it yourself:

```bash
go test -tags=e2e -run TestOpenCodeShellCallDoesNotStall -v ./internal/e2e/
```

Two more tests check the `workdir` data scope, in which every workdir keeps its own [application data](../configuration.md#application-data). They need no credentials, but network access, `bun` and `npm` to install OpenCode and Claude Code.

- `TestE2EWorkdirData` checks which data folders the agent can reach, and that a workdir finds its data again, for example after a restart. The part that chats with a real OpenCode runs on Linux only.
- `TestE2EOpenCodeRecovery` checks that an OpenCode service in one workdir does not take over a running task of another. It runs on Linux only.

```bash
go test -tags=e2e -run 'TestE2EWorkdirData|TestE2EOpenCodeRecovery' -v ./internal/e2e/
```

**For the `llm` stage:** credentials are read from environment variables at runtime — `internal/e2e/versions.go` declares which variable names, and `.github/workflows/e2e.yml` wires them from GitHub Actions encrypted secrets. When running tests locally, you supply credentials through your own shell environment.
All harnesses except claude-code use a shared OpenAI-compatible model gateway, trustedtokens.eu (`https://api.trustedtokens.eu/v1`), with `deepseek-ai/DeepSeek-V4.1-Flash-1017` (codex: `zai-org/GLM-5.3`, because codex cannot use DeepSeek's replies on the `/responses` route), because it is cost-effective.
They read the gateway URL from `SKAINET_INTERNAL` and its key from `SKAINET_TOKEN` (the names predate the switch; CI fills them from the `TRUSTEDTOKENS_TOKEN` secret).
claude-code is the exception because it speaks the Anthropic API, so it uses `claude-sonnet-5-5` through the SkaiNet Anthropic proxy: set `ANTHROPIC_BASE_URL` and `ANTHROPIC_AUTH_TOKEN` (CI: the `ANTHROPIC_BASE_URL` and `SKAINET_TOKEN` secrets).

### With the wrapper scripts

The bare `go test -tags=e2e` above needs the full toolchain (harness installs,
bwrap/Seatbelt) on your host. Two wrappers cover the cases where that's awkward.

Run the wrapper subcommand for the stage you want (each runs just that one
stage's test); don't run the full suite in the container by hand — it's only
provisioned for those specific tests. CI runs everything.

**In a container — `scripts/e2e-docker.sh`** runs the Linux (bwrap) path on any
host. The container is `--privileged` so
bwrap can create user namespaces; on Linux, Podman works too (`DOCKER_CMD=podman`).
macOS Seatbelt paths are not covered — the `e2e.yml` CI matrix handles those on
`macos-latest`.

```sh
scripts/e2e-docker.sh build                # one-time (~3 min): Ubuntu + Go + bun/node + bubblewrap + rust/pip
SKAINET_TOKEN=<trustedtokens key> SKAINET_INTERNAL=https://api.trustedtokens.eu/v1 scripts/e2e-docker.sh run opencode     # echo-rest lifecycle (llm stage)
SKAINET_TOKEN=<trustedtokens key> SKAINET_INTERNAL=https://api.trustedtokens.eu/v1 scripts/e2e-docker.sh audit opencode   # security_assertions stage
scripts/e2e-docker.sh cache                # cache_isolation stage — no secrets
scripts/e2e-docker.sh prompt "..."         # run echo-rest with a custom prompt
scripts/e2e-docker.sh artifact opencode-linux-echo-rest | tar -x   # fetch a run's output
scripts/e2e-docker.sh shell                # open a shell in the container
scripts/e2e-docker.sh logs                 # tail the container logs
scripts/e2e-docker.sh stop                 # stop the container
```

**Inside an omac sandbox — `scripts/e2e-local.sh`** lets an agent already in a
sandbox (`OMAC_SOCKET` set) run E2E without a host shell. With `OMAC_SOCKET`
unset it is a thin passthrough to `go test`, so it works on a plain host shell too.

```sh
scripts/e2e-local.sh smoke opencode         # no secrets, ~10s: contract + launch stages
SKAINET_TOKEN=<trustedtokens key> SKAINET_INTERNAL=https://api.trustedtokens.eu/v1 scripts/e2e-local.sh echo opencode     # echo-rest lifecycle / llm stage (needs secrets)
SKAINET_TOKEN=<trustedtokens key> SKAINET_INTERNAL=https://api.trustedtokens.eu/v1 scripts/e2e-local.sh audit opencode    # security_assertions stage (needs secrets)
```

When `OMAC_SOCKET` is set, the wrapper sets three vars the tests read, to work
around running a sandbox inside a sandbox (CI never sets `OMAC_SOCKET`, so it is
unaffected):

- `E2E_NESTED=1` — forces `--no-sandbox`; a sandbox can't be applied inside an existing one (macOS rejects nested Seatbelt).
- `E2E_RECOVER_INSTALL=1` — retries harness install with `--ignore-scripts` + a manual postinstall, since the sandbox blocks the package manager's spawned postinstall (and falls back from bun to npm when `~/.bun` isn't writable).
- `TMPDIR=/tmp/omac-e2e…` — a short path so the facade's `bridge.sock` stays under macOS's 104-byte socket-path limit.

### Using an already installed harness

By default each E2E test installs its harness (via bun or npm) into a temporary home, which needs network access. To use a harness that is already installed instead, for example on a machine without network, set `E2E_HARNESS_PREINSTALLED=1`:

```bash
E2E_HARNESS_PREINSTALLED=1 go test -tags=e2e -run TestHarnessCLIContract -v ./internal/e2e/
```

The tests then take the harness binary from `PATH` and skip the installation. The binary's `--version` must match the pinned version (in `internal/e2e/pinned_package.go`, or `E2E_VERSION_<HARNESS>` if set); otherwise the test fails and names both versions. To check against a different version, override one harness's pin, for example `E2E_VERSION_OPENCODE=opencode-ai@1.18.29`. With `E2E_USE_LATEST=1` the tests drop all pins and install the newest release of each harness, so a preinstalled harness of any version is accepted. A pin without a version number, such as `opencode-ai@latest`, accepts any version too.

---

## Harness compatibility drift detection

*Mostly maintainer-facing — a contributor running tests can skip this section.*

The weekly `E2E: drift` workflow installs the **latest released version** of every harness (not a pinned version) and runs the model-free stages (those needing no credentials — see the `Needs credentials?` column above) against both `main` and the latest published omac binary.

The workflow exists because a harness release can silently break omac by renaming a CLI flag, moving a subcommand, or changing a config schema. At runtime, omac simply trusts its own harness registry (`internal/config/harness.go`). The `contract` test is the safety net: it compares that registry against the installed harness's actual `--help` (`internal/e2e/harnesses.go`), so a mismatch surfaces in CI before it reaches users.

### Running the model-free checks locally

```bash
go test -tags=e2e -run 'TestHarnessCLIContract|TestHarnessLaunchProbe|TestHarnessServeProbe' -v ./internal/e2e/
```

The `serve` probe requires opencode to be installable via [bun](https://bun.sh) (a JavaScript runtime used by opencode) and a working sandbox backend — bubblewrap on Linux or Seatbelt on macOS.

### What to do when the drift suite fails

- **`contract` failure**: the harness renamed or removed a flag omac depends on. Fix the harness descriptor in `internal/config/harness.go` and the e2e contract in `internal/e2e/harnesses.go`. `internal/config/harness.go` declares what CLI flags omac uses; `internal/e2e/harnesses.go` declares which of those to validate against the harness's `--help`.
- **`launch` failure**: usually a sandbox grant or PATH issue. Run `omac doctor` to check whether the harness binary is on `PATH` and the sandbox backend is working. Check the sandbox log (`$XDG_STATE_HOME/omac/sandbox.log`, default `~/.local/state/omac/sandbox.log`) for denied paths.
- **`llm` failure**: often a model availability or auth issue, not an omac regression.

### Where results live

- **[GitHub tracking issue](https://github.com/TNG/oh-my-agentic-coder/issues?q=is%3Aissue+label%3A%22auto-update+tracker%22)**: titled *"Harness compatibility matrix"*, label `auto-update tracker`. Updated in place each run with a rolling 30-day history. This is the public place to check when CI turns red.
- **Private archive repo**: maintainer-only; full diffable history of every run.
- **Slack**: maintainer-only; pass/fail summary posted after each run.

---

## Manual testing

These areas have no automated coverage and must be verified by hand, especially before a release:

- **Installation packages**: Homebrew tap trust and `brew install`, Debian `.deb` postinstall, Arch `.pkg.tar.zst` via pacman.
- **Network prompt and sidecar approval dialogs**: zenity/kdialog (Linux) and osascript (macOS) dialogs require a real display session. The `approvals` E2E tests check the argv omac passes, not how zenity renders it; zenity 4, for example, parses list text as markup even with `--no-markup`. CI runs them with `xvfb-run` on a best-effort basis; visual appearance and button behaviour need a human.
- **Keychain interaction**: macOS Keychain unlock prompts and Linux Secret Service interaction (especially the WSL2 setup flow) require a live user session.
- **WSL2 end-to-end**: The full WSL2 keychain setup (dbus, gnome-keyring, Secret Service) needs a real WSL2 instance to verify — neither WSL detection (`internal/osinfo/`) nor the live keychain wiring is covered by automated tests.
- **Platform sandbox binaries**: Confirming bwrap + Landlock on a given kernel version, or Seatbelt on a given macOS release, requires running on that platform.
