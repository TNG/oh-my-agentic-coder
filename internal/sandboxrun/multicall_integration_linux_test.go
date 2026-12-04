//go:build linux

package sandboxrun

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/testbuild"
)

// These tests run the whole launch path (`omac sandbox run` ->
// BuildChildArgv -> bwrap -> `omac sandbox stage2` -> exec) and prove it
// execs the PATH-entry link, symlinks unresolved — see absoluteInnerArgv.
// multicall (testdata/multicall) succeeds only when invoked as "harness",
// the multi-call shape of NixOS coreutils and busybox: exec'ing the
// symlink TARGET instead of the link runs the binary under the wrong
// name and the launch dies.

func TestIntegrationSandboxRunExecsTheSymlinkNotItsTarget(t *testing.T) {
	requireBwrap(t)
	// --block-net sends stage2 down the Landlock path.
	if !LandlockNetSupported() {
		t.Skipf("Landlock ABI %d < 4: cannot run the blocked-net launch", LandlockABI())
	}
	omac := testbuild.Omac(t)

	// The workdir of the sandboxed run; the harness fixture lives OUTSIDE
	// it, so the launch depends on the per-launch symlink-chain grants
	// (resolveInnerBinaryDirs), not on the workdir being writable.
	wd := t.TempDir()
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	multicall := testbuild.Binary(t, testbuild.Build{
		Package: "./testdata/multicall",
		Name:    "multicall",
	})
	// testbuild writes to its own temp dir; move the binary into the
	// fixture so the symlink hop crosses directories like a real shim.
	if err := os.Rename(multicall, filepath.Join(realDir, "multicall")); err != nil {
		t.Fatal(err)
	}
	harness := filepath.Join(binDir, "harness")
	if err := os.Symlink("../real/multicall", harness); err != nil {
		t.Fatal(err)
	}

	run := func(inner, marker string) (string, int) {
		cmd := exec.Command(omac, "sandbox", "run", "--block-net", "--", inner, marker)
		cmd.Dir = wd
		cmd.Env = resizeTestEnv(t)
		out, err := cmd.CombinedOutput()
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				return string(out), ee.ExitCode()
			}
			t.Fatalf("exec: %v (%s)", err, out)
		}
		return string(out), 0
	}

	// Invoked via the symlink, argv[0] is "harness" and the multi-call
	// dispatch succeeds.
	marker := filepath.Join(wd, "marker")
	if out, code := run(harness, marker); code != 0 {
		t.Errorf("symlink-invoked multicall harness: exit %d, output:\n%s", code, out)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Errorf("the harness did not run: marker %s missing (dispatch on argv[0] failed)", marker)
	}

	// Negative control, guarding the guard: under its own file name the
	// same binary must refuse, so the positive case really proves
	// name-based dispatch and not a helper that always succeeds.
	if out, code := run(filepath.Join(realDir, "multicall"), filepath.Join(wd, "marker2")); code != 9 {
		t.Errorf("own-name invocation: exit %d, want 9 (dispatch refusal), output:\n%s", code, out)
	}
}
