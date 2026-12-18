//go:build darwin

package sandboxrun

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

// installedMktempShim returns the wrapper as a session finds it. The tests
// below run it without a sandbox against the real /usr/bin/mktemp.
func installedMktempShim(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	flags := &sandboxprofile.Flags{PrivateTmp: filepath.Join(root, "omac-sandbox-tmp-1")}
	cleanup, err := setupMktempShim("darwin", flags, &Grants{}, map[string]string{}, pathEnv("/usr/bin:/bin"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanup)
	return filepath.Join(shimFolders(t, root)[0], "mktemp")
}

func runMktempShim(t *testing.T, shim, tmpDir string, args ...string) string {
	t.Helper()
	cmd := exec.Command(shim, args...)
	cmd.Env = append(os.Environ(), "TMPDIR="+tmpDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("mktemp %v: %v\n%s", args, err, out)
	}
	created := strings.TrimSpace(string(out))
	if _, err := os.Stat(created); err != nil {
		t.Fatalf("mktemp %v printed %q, which does not exist: %v", args, created, err)
	}
	return created
}

func TestMktempShimFollowsTMPDIR(t *testing.T) {
	shim := installedMktempShim(t)
	for _, args := range [][]string{
		{},
		{"-d"},
		{"-t", "build"},
		{"-tbuild"},
		{"-dt", "build"},
		{"-d", "-t", "build"},
		{"-q"},
		{"-d", "--"},
	} {
		tmpDir := t.TempDir()
		if created := runMktempShim(t, shim, tmpDir, args...); filepath.Dir(created) != tmpDir {
			t.Errorf("mktemp %v created %s, want it in TMPDIR %s", args, created, tmpDir)
		}
	}
}

func TestMktempShimLeavesExplicitChoicesAlone(t *testing.T) {
	shim := installedMktempShim(t)
	other := t.TempDir()
	for _, args := range [][]string{
		{filepath.Join(other, "x.XXXXXX")},
		{"-d", filepath.Join(other, "x.XXXXXX")},
		{"-p", other},
		{"-dp", other},
		{"--tmpdir=" + other},
		{"--", filepath.Join(other, "y.XXXXXX")},
	} {
		if created := runMktempShim(t, shim, t.TempDir(), args...); filepath.Dir(created) != other {
			t.Errorf("mktemp %v created %s, want it in %s", args, created, other)
		}
	}

	tmpDir := t.TempDir()
	if created := runMktempShim(t, shim, tmpDir, "--tmpdir"); filepath.Dir(created) != tmpDir {
		t.Errorf("mktemp --tmpdir created %s, want it in TMPDIR %s", created, tmpDir)
	}
}

func TestRunPutsMktempWrapperFirstOnPath(t *testing.T) {
	writeScanProfile(t, 1000)
	stubPrivateTemp(t)
	t.Setenv("PATH", "/usr/bin:/bin")
	var childEnv map[string]string
	var wrapperDuringRun os.FileInfo
	old := runChild
	runChild = func(_ []string, env []string, _ string, _ func(int)) (int, error) {
		childEnv = envMap(env)
		first, _, _ := strings.Cut(childEnv["PATH"], ":")
		wrapperDuringRun, _ = os.Stat(filepath.Join(first, "mktemp"))
		return 0, nil
	}
	t.Cleanup(func() { runChild = old })

	code := Run(Options{
		Flags:   &sandboxprofile.Flags{ProfileRef: "scan", InnerArgv: []string{"true"}},
		Workdir: t.TempDir(),
		Stderr:  os.Stderr,
	})

	if code != 0 {
		t.Fatalf("exit code %d", code)
	}
	first, rest, _ := strings.Cut(childEnv["PATH"], ":")
	if filepath.Dir(first) != filepath.Dir(childEnv["TMPDIR"]) || !strings.HasPrefix(filepath.Base(first), "omac-shims-") {
		t.Errorf("first PATH entry = %q, want an omac-shims-* folder beside the private temp directory %q", first, childEnv["TMPDIR"])
	}
	if rest != "/usr/bin:/bin" {
		t.Errorf("rest of PATH = %q, want the inherited /usr/bin:/bin", rest)
	}
	if wrapperDuringRun == nil {
		t.Errorf("no mktemp wrapper in %s while the child ran", first)
	}
	assertGone(t, first)
}
