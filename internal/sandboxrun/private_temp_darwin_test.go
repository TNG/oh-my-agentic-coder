//go:build darwin

package sandboxrun

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/privatetmp"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

func TestRunDirectUsesAndRemovesItsOwnPair(t *testing.T) {
	writeScanProfile(t, 1000)
	calls := stubPrivateTemp(t)
	var childEnv map[string]string
	var tmpDuringRun os.FileInfo
	old := runChild
	runChild = func(_ []string, env []string, _ string, _ func(int)) (int, error) {
		childEnv = envMap(env)
		tmpDuringRun, _ = os.Stat(childEnv["TMPDIR"])
		return 0, nil
	}
	t.Cleanup(func() { runChild = old })
	var stderr bytes.Buffer

	code := Run(Options{
		Flags:   &sandboxprofile.Flags{ProfileRef: "scan", InnerArgv: []string{"true"}},
		Workdir: t.TempDir(),
		Stderr:  &stderr,
	})

	if code != 0 || *calls != 1 {
		t.Fatalf("code = %d, pairs created = %d\n%s", code, *calls, stderr.String())
	}
	name := filepath.Base(childEnv["TMPDIR"])
	if !strings.HasPrefix(name, privatetmp.NamePrefix) {
		t.Errorf("child TMPDIR = %q, want a %s* directory", childEnv["TMPDIR"], privatetmp.NamePrefix)
	}
	if childEnv[privatetmp.SuffixEnv] != name {
		t.Errorf("child %s = %q, want %q", privatetmp.SuffixEnv, childEnv[privatetmp.SuffixEnv], name)
	}
	if tmpDuringRun == nil || !tmpDuringRun.IsDir() {
		t.Errorf("TMPDIR did not exist while the child ran")
	}
	assertGone(t, childEnv["TMPDIR"])
}

func TestRunStopsWhenPairCannotBeCreated(t *testing.T) {
	writeScanProfile(t, 1000)
	failPrivateTemp(t)
	children := stubChild(t, 0)
	var stderr bytes.Buffer

	code := Run(Options{
		Flags:   &sandboxprofile.Flags{ProfileRef: "scan", InnerArgv: []string{"true"}},
		Workdir: t.TempDir(),
		Stderr:  &stderr,
	})

	if code != 1 || *children != 0 {
		t.Fatalf("code = %d, child runs = %d; want a refusal before the child starts\n%s", code, *children, stderr.String())
	}
	if !strings.Contains(stderr.String(), "private temp directory: temp root is closed") {
		t.Errorf("stderr does not explain the failure:\n%s", stderr.String())
	}
}
