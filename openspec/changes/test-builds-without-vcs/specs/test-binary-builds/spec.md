# test-binary-builds

## ADDED Requirements

### Requirement: Tests build helper binaries without VCS stamping
Every test in this repository that compiles a Go binary SHALL do so through `internal/testbuild`, which SHALL pass `-buildvcs=false` after caller-supplied build flags. A test build SHALL succeed whether or not `git` works in the checkout, so that test results do not depend on how or where the repository was checked out or which user runs the tests.

#### Scenario: git fails in the checkout
- **WHEN** a test builds a module that has a `.git` directory through `testbuild.Binary`, the first `git` on `PATH` exits with status 128, and `GOFLAGS` is empty
- **THEN** the build succeeds

#### Scenario: Approvals tests on WSL2
- **WHEN** "E2E: full" runs the `TestE2EApprovals*` tests on a WSL2 leg
- **THEN** none of them fails with `error obtaining VCS status`

### Requirement: Guard against direct go build calls in tests
A test in `internal/testbuild` SHALL parse Go source outside `internal/testbuild` regardless of build tags and SHALL fail on a direct call to `os/exec.Command` or `os/exec.CommandContext` with literal program `go` (or a path to `go`) and literal subcommand `build` or `install`. Line breaks and the context expression SHALL NOT affect detection. The failure SHALL name each offending `file:line` and the helper to use instead. The guard SHALL run in the default `go test ./...`, without extra build tags.

#### Scenario: New direct build call
- **WHEN** a pull request adds `exec.Command("go", "build", "-o", bin, "./cmd/omac")` to a file tagged `//go:build linux`
- **THEN** `go test ./...` fails on macOS and on Linux, and the message names that file and line

#### Scenario: Guard cannot pass silently
- **WHEN** the guard's matcher runs on a source snippet that contains a direct `go build` call
- **THEN** it reports each direct `go build` or `go install` call, including `exec.CommandContext` with any context argument, and nothing for comments, `go run` or other programs
