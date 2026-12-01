# Build test helper binaries without VCS stamping

Issue: #549

## Why

The five `TestE2EApprovals*` tests fail on every WSL2 leg of "E2E: full"
since they were added in #460 (2026-11-20). They fail before testing
anything, while compiling a small fake sidecar:

```
approvals_test.go:589: build sidecar: exit status 1
    error obtaining VCS status: exit status 128
    	Use -buildvcs=false to disable VCS stamping.
```

Failing runs: https://github.com/TNG/oh-my-agentic-coder/actions/runs/46124776875
and https://github.com/TNG/oh-my-agentic-coder/actions/runs/46509390094

`go build` asks `git` for the current commit and stamps it into the binary.
If that `git` call fails, the build fails. `go install` behaves the same;
`go run` and `go test` do not stamp and are not affected.

`git` fails because of the user that runs the tests. The E2E WSL2 job runs
as `runner` (`wsl-shell-user: runner` in `.github/workflows/e2e.yml`)
against a checkout on the Windows drive that belongs to another user. Git
refuses to work in such a repository ("dubious ownership") and exits with
128. The PR-CI WSL2 job (`.github/workflows/ci.yml`) uses the same kind of
checkout but runs as `root`, and its plain `go build` calls work. The
"E2E: drift" workflow (`.github/workflows/e2e-smoke.yml`) has a WSL2 job set
up the same way; its log shows git's own message:
`fatal: detected dubious ownership in repository at '/mnt/d/a/oh-my-agentic-coder/oh-my-agentic-coder'`.
There, `git describe` fails and the compatibility matrix records the version
of every WSL2 `omac@main` row as `main@`.

The failure reproduces on any machine. With a fake `git` that exits 128
first on `PATH`, `go build ./internal/e2e/testdata/approvals-sidecar` fails
with the same message, and `go build -buildvcs=false` succeeds.

Two other `go build` calls in `internal/e2e` already pass `-buildvcs=false`.
The approvals tests added a third one without it. PR CI runs these tests
only on Ubuntu, where `git` works, so the gap first showed up in the weekly
WSL2 run.

The same gap exists in eight more places. Tests in `internal/sandboxrun`
build `omac` with a plain `go build`:

| File | Line |
|---|---|
| `internal/sandboxrun/datagram_confinement_security_test.go` | 99 |
| `internal/sandboxrun/proxyinject_integration_linux_test.go` | 143 |
| `internal/sandboxrun/browser_integration_linux_test.go` | 98 |
| `internal/sandboxrun/integration_linux_test.go` | 437, 514 |
| `internal/sandboxrun/playwright_integration_linux_test.go` | 58 |
| `internal/sandboxrun/integration_worktree_linux_test.go` | 327 |
| `internal/sandboxrun/workflow_integration_linux_test.go` | 215 |

They pass today only because no job runs them as a user `git` rejects. A
developer running them from such a checkout, for example a WSL setup on
`/mnt/c`, gets the same error.

## What Changes

- A new package `internal/testbuild` is the one way tests compile a Go
  binary. It always passes `-buildvcs=false`. It has two functions:

  ```go
  // Builds into tb.TempDir()/<Name> and fails the test with go's output on error.
  func Binary(tb testing.TB, b Build) string

  type Build struct {
      Package string   // "github.com/TNG/oh-my-agentic-coder/cmd/omac", "./testdata/approvals-sidecar", "."
      Name    string   // output file name, e.g. "omac"
      Dir     string   // working directory; empty means the current one
      Flags   []string // extra go build flags, e.g. -ldflags
  }

  // Builds cmd/omac; a thin wrapper around Binary.
  func Omac(tb testing.TB, flags ...string) string
  ```

- All twelve test builds use it, including the three that already pass the
  flag (`internal/e2e/fixtures.go:37`,
  `internal/e2e/cache_isolation_test.go:1004`,
  `internal/cli/opencode_discovery_test.go:476`). The nine `omac` builds
  use `Omac`; the `internal/cli` one passes its `-ldflags`.
- `buildOmac` in `internal/e2e` keeps its `OMAC_BIN` override (a prebuilt
  binary for the "E2E: drift" workflow) and otherwise calls
  `testbuild.Omac`.
- A guard test in `internal/testbuild` reads every Go file in the
  repository as text and fails if a line outside `internal/testbuild`
  starts `go build` or `go install` through `exec.Command` or
  `exec.CommandContext`. It runs in the default `go test ./...`, so every
  PR runs it.
- The WSL2 jobs of "E2E: full" and "E2E: drift" make `git` accept their
  checkout with `git config --global --add safe.directory "$PWD"`.
- `internal/ciguard/doc.go` stops claiming that its tests need the `vuln`
  build tag. None of its files has a build tag.

Nothing outside tests and CI changes. Release builds go through
GoReleaser, which sets its own flags.

## Decisions

Made by the person working on this change during review of the spec:

**One pull request for the fix, the migration and the guard.** The failure
does not block a release, so nothing waits on a one-line quick fix.

**Fix `git` in the WSL2 jobs too.** They then no longer run tests in a
checkout where `git` fails. The helper's regression test with a fake
`git` (task 2.2) becomes the only runtime check and is required.

**The guard lives in `internal/testbuild`.** The rule and the helper it
points to change together. `internal/ciguard` would also run it, but its
package is about the security of CI workflows and release scripts.

**The guard matches lines of text instead of parsing Go.** This follows
`TestHintsUseDocumentedFlagOrder` in `internal/cli/hints_test.go`, and
reviewers can read the whole guard at a glance. It misses a call where
`"go",` and `"build"` are on separate lines, which `gofmt` does not create.
Switching to `go/parser` later is local to one test file.

**A shortcut `Omac` next to `Binary`.** Nine of the twelve builds are of
`omac`.

**`OMAC_BIN` stays in `internal/e2e`.** Honouring it in `Omac` would let a
variable left in a shell silently run the `sandboxrun` tests against an
old binary, and the `internal/cli` build must always build from source
because its `-ldflags` patch a test-only value.

Made by the agent:

**No `env` parameter on the helper.** Every current call site sets
`Env = os.Environ()`, which is what a command inherits anyway.

**`safe.directory` names the checkout path, not `'*'`.** Only the one
repository needs to be trusted.

## Capabilities

### New Capabilities

- `test-binary-builds`: how tests compile helper binaries, and the guard
  that keeps them on that path.

### Modified Capabilities

None.

## Impact

- New: `internal/testbuild/` (helpers, regression test, guard).
- Changed: the twelve call sites listed above, the `internal/sandboxrun`
  wrappers `buildOmac` and `buildOmacBinary` (removed; callers use
  `testbuild.Omac`), the WSL2 job setup in `.github/workflows/e2e.yml` and
  `.github/workflows/e2e-smoke.yml`, `internal/ciguard/doc.go`,
  `docs/contributing/testing.md`.

## Risks

- **The guard reads only literal arguments on one line.** A call that
  builds its arguments in a variable, for example
  `exec.Command("go", args...)`, or that breaks the line between `"go",`
  and `"build"`, is not detected. No such call exists today.
- **Shell scripts are not covered.** `scripts/` and workflow `run:` blocks
  can still call `go build` without the flag.
- **No CI job exercises a failing `git` after this change.** The fake-`git`
  regression test covers the helper; a plain `go build` that slips past the
  guard would only fail on a developer machine.

## Out of Scope

- Making E2E tests a release gate. That is a separate workflow change.
- `go run` calls. They do not stamp VCS information.
