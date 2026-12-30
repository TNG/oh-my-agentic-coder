// Package testbuild compiles Go binaries that tests run as subprocesses.
// Tests must build through this package rather than calling go build
// themselves; a guard test in this package enforces that. Import it only
// from _test.go files and test fixtures, never from production code.
package testbuild

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// buildTimeout bounds one go build invocation. A build that hangs (for example
// on a stale build-cache lock or an unresponsive mount) would otherwise run
// into the go-test deadline and take the whole suite's remaining budget.
const buildTimeout = 5 * time.Minute

// Build describes one binary to compile.
type Build struct {
	// Package is the go build target, as an import path or a path
	// relative to Dir, e.g. "./testdata/approvals-sidecar".
	Package string
	// Name is the output file name.
	Name string
	// Dir is the working directory for go build. Empty means the
	// test's current directory.
	Dir string
	// Flags are extra go build flags, e.g. "-ldflags", "-X ...".
	Flags []string
	// Env are extra environment variables for go build, e.g. "GOARCH=386".
	Env []string
}

// Binary compiles b into a fresh temporary directory and returns the
// binary's path. It fails the test with go's output if the build fails.
func Binary(tb testing.TB, b Build) string {
	tb.Helper()
	out := filepath.Join(tb.TempDir(), b.Name)
	// Without -buildvcs=false, go build asks git for the commit and fails
	// wherever git rejects the checkout, e.g. one owned by another user.
	args := append([]string{"build"}, b.Flags...)
	args = append(args, "-buildvcs=false", "-o", out, b.Package)
	ctx, cancel := context.WithTimeout(tb.Context(), buildTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = b.Dir
	if len(b.Env) > 0 {
		cmd.Env = append(os.Environ(), b.Env...)
	}
	// CombinedOutput uses a pipe; a compiler or linker child that outlives the
	// go command keeps it open and blocks the read side of the pipe.
	cmd.WaitDelay = 30 * time.Second
	output, err := cmd.CombinedOutput()
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			tb.Fatalf("go build %s: did not finish within %v\n%s", b.Package, buildTimeout, output)
		}
		tb.Fatalf("go build %s: %v\n%s", b.Package, err, output)
	}
	return out
}

// Omac compiles cmd/omac and returns the binary's path.
func Omac(tb testing.TB, flags ...string) string {
	tb.Helper()
	return Binary(tb, Build{
		Package: "github.com/TNG/oh-my-agentic-coder/cmd/omac",
		Name:    "omac",
		Flags:   flags,
	})
}
