//go:build linux

package sandboxrun

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

// absentSharedPTYDir returns the real shared helper folder and removes it
// after the test. It skips when the folder exists, so a developer's running
// OpenCode is never touched.
func absentSharedPTYDir(t *testing.T) string {
	t.Helper()
	dir := sandboxprofile.SharedOpenCodePTYDir()
	if _, err := os.Lstat(dir); err == nil {
		t.Skipf("%s exists; not touching a folder that an OpenCode may be using", dir)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func writeProfile(t *testing.T, name, json string) {
	t.Helper()
	dir := filepath.Join(stagedHome(t), ".config", "omac", "sandbox-profiles")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".json"), []byte(json), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRunCreatesSharedPTYDirOnlyUnderAGrant(t *testing.T) {
	cases := []struct {
		name, filesystem string
		wantCreated      bool
	}{
		{"profile grants /tmp", `{"read":["/tmp"]}`, true},
		{"profile does not grant /tmp", `{}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requireBwrap(t)
			dir := absentSharedPTYDir(t)
			t.Setenv("OMAC_CACHE_DIR", "")
			writeProfile(t, "p", `{"workdir":{"access":"readwrite"},"network":{"mode":"blocked"},"environment":{"allow_vars":["PATH"]},"filesystem":`+tc.filesystem+`}`)
			stubChild(t, 0)
			var stderr bytes.Buffer

			code := Run(Options{
				Flags:   &sandboxprofile.Flags{ProfileRef: "p", InnerArgv: []string{"true"}},
				Workdir: t.TempDir(),
				Stderr:  &stderr,
			})

			if code != 0 {
				t.Fatalf("Run = %d\n%s", code, stderr.String())
			}
			fi, err := os.Stat(dir)
			if created := err == nil; created != tc.wantCreated {
				t.Fatalf("created = %v, want %v (stat error: %v)", created, tc.wantCreated, err)
			}
			if tc.wantCreated && fi.Mode().Perm() != 0o700 {
				t.Errorf("mode = %o, want 700", fi.Mode().Perm())
			}
		})
	}
}

// The case the folder is created for: it is missing when the session starts,
// and a program outside the sandbox fills it while the session runs.
func TestIntegrationSharedPTYDirStaysHiddenWhenFilledLater(t *testing.T) {
	requireBwrap(t)
	dir := absentSharedPTYDir(t)
	stagedHome(t)
	wd := t.TempDir()
	p := &sandboxprofile.Profile{
		Workdir:    sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{Read: []string{"/tmp"}},
		Network:    sandboxprofile.Network{Mode: sandboxprofile.ModeBlocked},
	}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	if warnings := createMissingProtectedDirs(g, sandboxprofile.PlatformBaseline().CreatedToHide); len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}

	started := filepath.Join(wd, "started")
	filled := filepath.Join(wd, "filled")
	go func() {
		for !exists(started) {
			time.Sleep(20 * time.Millisecond)
		}
		// A late helper creates the folder itself when it is missing.
		_ = os.MkdirAll(dir, 0o700)
		_ = os.WriteFile(filepath.Join(dir, "late.sock"), nil, 0o600)
		_ = os.WriteFile(filled, nil, 0o600)
	}()
	script := "touch " + started + "; while [ ! -e " + filled + " ]; do sleep 0.05; done; ls -A " + dir + " | wc -l"
	out, _, finished := runBwrappedShell(t, g, 20*time.Second, script)

	if !finished {
		t.Fatalf("the sandboxed shell did not finish:\n%s", out)
	}
	if strings.TrimSpace(out) != "0" {
		t.Errorf("the session sees %q entries of %s, want 0", strings.TrimSpace(out), dir)
	}
}

// A global-scope session with a grant on the data home: omac's data folder
// is missing at launch, and a workdir-scope launch elsewhere creates a
// workdir's data in it while the session runs.
func TestIntegrationDataHomeOmacDirStaysHiddenWhenFilledLater(t *testing.T) {
	requireBwrap(t)
	stagedHome(t)
	dataHome := canonicalPath(t.TempDir())
	t.Setenv("XDG_DATA_HOME", dataHome)
	dir := filepath.Join(dataHome, "omac")
	wd := t.TempDir()
	p := &sandboxprofile.Profile{
		Workdir:    sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{Read: []string{dataHome}},
		Network:    sandboxprofile.Network{Mode: sandboxprofile.ModeBlocked},
	}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	if warnings := createMissingProtectedDirs(g, sandboxprofile.PlatformBaseline().CreatedToHide); len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("%s was not created for your user only before the launch: %v", dir, err)
	}

	started := filepath.Join(wd, "started")
	filled := filepath.Join(wd, "filled")
	go func() {
		for !exists(started) {
			time.Sleep(20 * time.Millisecond)
		}
		data := filepath.Join(dir, "workdirs", "other", "data", "opencode")
		_ = os.MkdirAll(data, 0o700)
		_ = os.WriteFile(filepath.Join(data, "auth.json"), []byte("{}"), 0o600)
		_ = os.WriteFile(filled, nil, 0o600)
	}()
	script := "touch " + started + "; while [ ! -e " + filled + " ]; do sleep 0.05; done; ls -A " + dir + " | wc -l"
	out, _, finished := runBwrappedShell(t, g, 20*time.Second, script)

	if !finished {
		t.Fatalf("the sandboxed shell did not finish:\n%s", out)
	}
	if strings.TrimSpace(out) != "0" {
		t.Errorf("the session sees %q entries of %s, want 0", strings.TrimSpace(out), dir)
	}
}
