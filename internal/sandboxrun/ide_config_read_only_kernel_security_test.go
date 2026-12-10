//go:build linux

package sandboxrun

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/testbuild"
)

// IDE config present at launch stays readable but cannot be changed or moved.
func TestSecurityWorkdirIDEConfigReadOnlyAtKernelLevel(t *testing.T) {
	requireWorkingBwrap(t)
	omac := testbuild.Omac(t)
	wd := t.TempDir()
	paths := ideConfigFixture(t, wd)

	g, err := ResolveGrants(readWriteProfile(), wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	g.WritePaths = stripBareTmp(g.WritePaths)
	g.AllowPaths = stripBareTmp(g.AllowPaths)
	g.ReadPaths = append(g.ReadPaths, filepath.Dir(omac))
	run := func(script string) string {
		t.Helper()
		stage2 := append([]string{omac, "sandbox", "stage2"}, Stage2Args(g)...)
		argv, err := BuildBwrapArgv(g, append(append(stage2, "--"), "/bin/sh", "-c", script))
		if err != nil {
			t.Fatal(err)
		}
		out, _ := exec.Command(argv[0], argv[1:]...).CombinedOutput()
		return string(out)
	}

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
}
