//go:build darwin

package sandboxrun

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

// putMktemp places another mktemp in dir. It only says that it ran.
func putMktemp(t *testing.T, dir string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "mktemp"), []byte("#!/bin/sh\necho \"another mktemp: $*\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

// TestPlainMktempInASession runs `mktemp` the way a script in a session does
// and checks which program answers. A folder in hidden loses its permissions
// after omac prepared the session: omac reaches it and the session does not,
// like a folder the sandbox does not grant.
func TestPlainMktempInASession(t *testing.T) {
	another, hidden, holdsFolder := filepath.Join(t.TempDir(), "with space"), t.TempDir(), t.TempDir()
	notExecutable := t.TempDir()
	for _, dir := range []string{another, filepath.Join(holdsFolder, "mktemp")} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	putMktemp(t, another)
	putMktemp(t, hidden)
	if err := os.WriteFile(filepath.Join(notExecutable, "mktemp"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(hidden, 0o700) })
	secondWrapper := filepath.Dir(installedMktempShim(t))

	for name, tc := range map[string]struct {
		path    string
		another bool
	}{
		"the system's alone":                   {"/usr/bin:/bin", false},
		"another one first":                    {another + ":/usr/bin:/bin", true},
		"another one behind the system's":      {"/usr/bin:/bin:" + another, false},
		"another one the session cannot reach": {hidden + ":/usr/bin:/bin", false},
		"a folder of that name first":          {holdsFolder + ":/usr/bin:/bin", false},
		"a file that cannot run first":         {notExecutable + ":/usr/bin:/bin", false},
		"a second wrapper":                     {secondWrapper + ":/usr/bin:/bin", false},
		"none":                                 {"/bin", false},
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.Chmod(hidden, 0o700); err != nil {
				t.Fatal(err)
			}
			injected := map[string]string{"PATH": tc.path}
			flags := &sandboxprofile.Flags{PrivateTmp: filepath.Join(t.TempDir(), "omac-sandbox-tmp-1")}
			cleanup, err := setupMktempShim("darwin", flags, &Grants{}, injected, pathEnv(tc.path))
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			if err := os.Chmod(hidden, 0); err != nil {
				t.Fatal(err)
			}
			tmpDir := t.TempDir()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "mktemp -d -t build")
			cmd.Env = []string{"PATH=" + injected["PATH"], "TMPDIR=" + tmpDir}

			out, err := cmd.CombinedOutput()

			answer := strings.TrimSpace(string(out))
			if err != nil {
				t.Fatalf("mktemp: %v\n%s", err, answer)
			}
			if tc.another {
				if want := "another mktemp: -d -t build"; answer != want {
					t.Errorf("mktemp printed %q, want %q", answer, want)
				}
				return
			}
			if filepath.Dir(answer) != tmpDir {
				t.Errorf("mktemp printed %q, want a folder in TMPDIR %s", answer, tmpDir)
				_ = os.Remove(answer)
			}
		})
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
