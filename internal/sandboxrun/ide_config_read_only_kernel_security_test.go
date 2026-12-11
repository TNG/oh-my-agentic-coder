//go:build linux

package sandboxrun

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
	"github.com/TNG/oh-my-agentic-coder/internal/testbuild"
)

// IDE config present at launch stays readable but cannot be changed or
// moved, also not together with the workdir when only a parent is granted,
// and pinning the workdir must not widen its access.
func TestSecurityWorkdirIDEConfigReadOnlyAtKernelLevel(t *testing.T) {
	requireWorkingBwrap(t)
	omac := testbuild.Omac(t)
	t.Run("workdir granted", func(t *testing.T) {
		wd := t.TempDir()
		assertIDEConfigReadOnlyInSandbox(t, omac, readWriteProfile(), wd)
	})
	t.Run("only parent granted", func(t *testing.T) {
		wd := filepath.Join(t.TempDir(), "proj")
		if err := os.Mkdir(wd, 0o755); err != nil {
			t.Fatal(err)
		}
		p := readWriteProfile()
		p.Workdir.Access = sandboxprofile.AccessNone
		p.Filesystem.Allow = []string{filepath.Dir(wd)}
		assertIDEConfigReadOnlyInSandbox(t, omac, p, wd)
	})
	t.Run("read grant between parent and workdir", func(t *testing.T) {
		readOnly := filepath.Join(t.TempDir(), "sub")
		wd := filepath.Join(readOnly, "proj")
		if err := os.MkdirAll(wd, 0o755); err != nil {
			t.Fatal(err)
		}
		ideConfigFixture(t, wd)
		p := readWriteProfile()
		p.Workdir.Access = sandboxprofile.AccessNone
		p.Filesystem.Allow = []string{filepath.Dir(readOnly)}
		p.Filesystem.Read = []string{readOnly}
		run := sandboxRunner(t, omac, p, wd)
		if out := run("echo x > main.go && echo WRITE-SUCCEEDED"); strings.Contains(out, "WRITE-SUCCEEDED") {
			t.Errorf("the read grant must keep the workdir read-only, got %q", out)
		}
	})
}

func sandboxRunner(t *testing.T, omac string, p *sandboxprofile.Profile, wd string) func(script string) string {
	t.Helper()
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	g.WritePaths = stripBareTmp(g.WritePaths)
	g.AllowPaths = stripBareTmp(g.AllowPaths)
	g.ReadPaths = append(g.ReadPaths, filepath.Dir(omac))
	return func(script string) string {
		t.Helper()
		stage2 := append([]string{omac, "sandbox", "stage2"}, Stage2Args(g)...)
		argv, err := BuildBwrapArgv(g, append(append(stage2, "--"), "/bin/sh", "-c", script))
		if err != nil {
			t.Fatal(err)
		}
		out, _ := exec.Command(argv[0], argv[1:]...).CombinedOutput()
		return string(out)
	}
}

func assertIDEConfigReadOnlyInSandbox(t *testing.T, omac string, p *sandboxprofile.Profile, wd string) {
	t.Helper()
	paths := ideConfigFixture(t, wd)
	run := sandboxRunner(t, omac, p, wd)

	if out := run("echo x > main.go && echo control-written"); !strings.Contains(out, "control-written") {
		t.Fatalf("control: the workdir is not writable at all (%q), so a refusal below would prove nothing", out)
	}
	for _, p := range paths {
		write := "echo x > " + p + "/planted"
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			write = "echo x >> " + p
		}
		out := run("cat " + p + " >/dev/null 2>&1 || ls " + p + " >/dev/null && echo readable; " +
			write + " && echo WRITE-SUCCEEDED; mv " + p + " " + p + ".moved && echo MOVE-SUCCEEDED")
		if !strings.Contains(out, "readable") {
			t.Errorf("%s must stay readable, got %q", p, out)
		}
		if strings.Contains(out, "WRITE-SUCCEEDED") || strings.Contains(out, "MOVE-SUCCEEDED") {
			t.Errorf("%s must be read-only and pinned in place, got %q", p, out)
		}
	}
	if out := run("mv " + wd + " " + wd + ".moved && echo MOVE-SUCCEEDED"); strings.Contains(out, "MOVE-SUCCEEDED") {
		t.Errorf("the workdir must not be movable, or new IDE config could take its place: %q", out)
	}
}
