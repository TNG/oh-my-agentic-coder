# Tasks: test-builds-without-vcs

Issue #549. One pull request for all sections.

## 1. Reproduce without WSL2

Put a fake `git` first on `PATH`:

```bash
mkdir -p /tmp/fakegit
printf '#!/bin/sh\necho "fatal: detected dubious ownership" >&2\nexit 128\n' > /tmp/fakegit/git
chmod +x /tmp/fakegit/git
```

- [x] 1.1 `PATH=/tmp/fakegit:$PATH go build -o /tmp/x ./internal/e2e/testdata/approvals-sidecar`
  fails with `error obtaining VCS status: exit status 128`
- [x] 1.2 The same command with `-buildvcs=false` succeeds
- [x] 1.3 `go install` fails the same way; `go run` does not. No test calls
  either

## 2. Helper package (`internal/testbuild`)

- [x] 2.1 `Binary(tb, Build{Package, Name, Dir, Flags})` runs
  `go build -buildvcs=false <Flags> -o <tb.TempDir()>/<Name> <Package>` in
  `Dir`, fails the test with go's output on error, and returns the path
- [x] 2.2 Regression test, required: `Binary` builds a probe module of
  the test's own, which has an empty `.git` directory, with the fake `git`
  from section 1 first on `PATH` and `GOFLAGS` cleared. It fails without
  `-buildvcs=false` on any machine, whether or not the source tree has
  `.git`
- [x] 2.3 `Omac(tb, flags...)` builds
  `github.com/TNG/oh-my-agentic-coder/cmd/omac` as `omac` through `Binary`
- [x] 2.4 Package doc comment: test-only, imported only from `_test.go`
  files and E2E fixtures

## 3. Guard test (`internal/testbuild`)

Follow `TestHintsUseDocumentedFlagOrder` in `internal/cli/hints_test.go`.

- [x] 3.1 Walk the repository from the module root, skipping `.git`,
  `.worktrees`, `node_modules`, `website` and `internal/testbuild`. Read
  every `.go` file as text, whatever its build tags
- [x] 3.2 Skip comment lines. Report every line where `exec.Command` or
  `exec.CommandContext` (with any context argument) gets the literal
  program `go`, or a path ending in `/go`, followed by the literal
  subcommand `build` or `install`. The failure lists `file:line` for each
  hit and says to use `testbuild.Binary` or `testbuild.Omac`
- [x] 3.3 Control test: on a small in-memory snippet, the same matcher
  reports each direct `go build` or `go install` call and nothing for
  comments, `go run` or other programs, so a broken pattern cannot make
  the guard pass silently
- [x] 3.4 Before migrating, run the guard and check it reports all twelve
  call sites

## 4. Migrate call sites

- [x] 4.1 The nine `omac` builds use `testbuild.Omac`;
  `internal/cli/opencode_discovery_test.go` passes its `-ldflags`
- [x] 4.2 `internal/e2e/approvals_test.go` and
  `internal/e2e/cache_isolation_test.go` use `testbuild.Binary`, the latter
  with its working directory
- [x] 4.3 `buildOmac` in `internal/e2e/fixtures.go` keeps the `OMAC_BIN`
  override and otherwise calls `testbuild.Omac`
- [x] 4.4 Remove the `Env = os.Environ()` lines and any comments that only
  explained the inline build
- [x] 4.5 `go vet -tags=e2e,e2e_fast,external_tools ./...` and the same
  with `GOOS=linux` pass, so every migrated file still compiles

## 5. CI and docs

- [x] 5.1 In the WSL2 jobs of `.github/workflows/e2e.yml` and
  `.github/workflows/e2e-smoke.yml`, run
  `git config --global --add safe.directory "$PWD"` as `runner` before the
  tests. Use the checkout path, not `'*'`
- [x] 5.2 Correct `internal/ciguard/doc.go`: its tests have no build tag
  and run in every `go test ./...`

## 6. Verify

- [x] 6.1 `go test ./internal/testbuild/` passes, and the guard reports no
  hits
- [x] 6.2 Add a plain `go build` call to any test file. The guard fails and
  names that file and line. Revert
- [ ] 6.3 CI on the PR is green
- [ ] 6.4 Run "E2E: full" on the branch with the harness filter
  `opencode/wsl2`. The five `TestE2EApprovals*` tests get past the sidecar
  build

## 7. Pull request

- [ ] 7.1 `Closes #549` in the PR description; ask the other maintainers
  for feedback on the guard
- [ ] 7.2 Add `docs/decisions/human/<PR number>-test-builds-without-vcs.md`
  and `docs/decisions/agent/<PR number>-test-builds-without-vcs.md` with
  the decisions from the proposal, split by who made them
- [ ] 7.3 Every commit has a `Signed-off-by:` line
