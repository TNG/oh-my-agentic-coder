// Package testbuild compiles Go binaries that tests run as subprocesses.
// Tests must build through this package rather than calling go build
// themselves; a guard test in this package enforces that. Import it only
// from _test.go files and test fixtures, never from production code.
package testbuild

import (
	"os/exec"
	"path/filepath"
	"testing"
)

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
	cmd := exec.Command("go", args...)
	cmd.Dir = b.Dir
	if output, err := cmd.CombinedOutput(); err != nil {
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
