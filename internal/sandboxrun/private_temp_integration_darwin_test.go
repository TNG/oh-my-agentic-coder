//go:build darwin

package sandboxrun

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/privatetmp"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

// testSession is what Run gives a sandboxed process on top of its profile:
// a temp and cache directory of its own in the user's real temp and cache
// folder, the variables that point at them, read access to the xcrun cache
// and the mktemp wrapper.
type testSession struct {
	grants *Grants
	env    []string
	pair   privatetmp.Dirs
}

// newTestSession composes the same steps as Run does for a direct
// `omac sandbox run` with this profile.
func newTestSession(t *testing.T, profile *sandboxprofile.Profile, workdir string) testSession {
	t.Helper()
	pair, err := privatetmp.Create()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pair.Remove)
	flags := &sandboxprofile.Flags{PrivateTmp: pair.Temp, PrivateCache: pair.Cache}
	merged, _ := sandboxprofile.Merge(profile, flags)
	g, err := ResolveGrants(merged, workdir, nil)
	if err != nil {
		t.Fatal(err)
	}
	g.ReadFiles = append(g.ReadFiles, xcrunCacheFile("darwin", flags))
	injected := privateTempEnv(flags)
	removeShim, err := setupMktempShim("darwin", flags, g, injected, os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(removeShim)
	s := testSession{grants: g, pair: pair}
	for name, value := range injected {
		s.env = append(s.env, name+"="+value)
	}
	requireSandboxStarts(t, g)
	return s
}

func privateTempSession(t *testing.T) testSession {
	t.Helper()
	return newTestSession(t, &sandboxprofile.Profile{
		Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Network: sandboxprofile.Network{Mode: sandboxprofile.ModeBlocked},
	}, t.TempDir())
}

func (s testSession) run(t *testing.T, argv ...string) (string, int) {
	t.Helper()
	return runSandboxedEnv(t, s.grants, s.env, argv...)
}

// lastLines returns the last n lines of a command's output. /bin/sh prints a
// harmless diagnostic first when it starts in a folder the sandbox does not
// grant, as it does in these tests.
func lastLines(out string, n int) []string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}

// requireSandboxStarts stops a test when nothing runs under its grants: a
// test that expects a denial would otherwise pass for the wrong reason, for
// example inside another sandbox, where Seatbelt cannot be nested.
func requireSandboxStarts(t *testing.T, g *Grants) {
	t.Helper()
	if out, code := runSandboxed(t, g, "/usr/bin/true"); code != 0 {
		t.Fatalf("the sandbox does not start under these grants: exit %d\n%s", code, out)
	}
}

// hostFile stands for a file some program outside the sandbox keeps in dir.
func hostFile(t *testing.T, dir string) string {
	t.Helper()
	f, err := os.CreateTemp(dir, "omac-616-host-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(f.Name()) })
	if _, err := f.WriteString("host"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return f.Name()
}

func assertHostFileUntouched(t *testing.T, path string) {
	t.Helper()
	if got, err := os.ReadFile(path); err != nil || string(got) != "host" {
		t.Errorf("%s changed: %q, %v", path, got, err)
	}
}

// TestIntegrationHostTempAndCacheUnreachable is the reproduction of issue
// #616: a file that a program outside the sandbox keeps in the user's temp
// or cache directory.
func TestIntegrationHostTempAndCacheUnreachable(t *testing.T) {
	s := privateTempSession(t)
	for name, root := range map[string]string{"temp": filepath.Dir(s.pair.Temp), "cache": filepath.Dir(s.pair.Cache)} {
		t.Run(name, func(t *testing.T) {
			probe := hostFile(t, root)
			created := probe + "-created-inside"
			t.Cleanup(func() { os.Remove(created) })

			for what, script := range map[string]string{
				"read the file":           `/bin/cat "$1"`,
				"append to the file":      `echo changed >> "$1"`,
				"delete the file":         `/bin/rm "$1"`,
				"create a file beside it": `echo new > "$2"`,
				"list the folder":         `/bin/ls "$3"`,
			} {
				if out, code := s.run(t, "/bin/sh", "-c", script, "sh", probe, created, root); code == 0 {
					t.Errorf("the session could %s in %s:\n%s", what, root, out)
				}
			}

			assertHostFileUntouched(t, probe)
			if _, err := os.Stat(created); !os.IsNotExist(err) {
				t.Errorf("the session created %s (stat error: %v)", created, err)
			}
		})
	}
}

// TestIntegrationSharedTmpUnreachable: /tmp is shared by every program on
// the machine. A session reaches a folder there only through a grant.
func TestIntegrationSharedTmpUnreachable(t *testing.T) {
	s := privateTempSession(t)
	probe := hostFile(t, "/tmp")

	if out, code := s.run(t, "/bin/cat", probe); code == 0 {
		t.Errorf("the session read %s:\n%s", probe, out)
	}
	if out, code := s.run(t, "/bin/ls", "/tmp"); code == 0 {
		t.Errorf("the session listed /tmp:\n%s", out)
	}
	if out, code := s.run(t, "/bin/sh", "-c", `echo changed >> "$1"`, "sh", probe); code == 0 {
		t.Errorf("the session wrote %s:\n%s", probe, out)
	}
	assertHostFileUntouched(t, probe)
}

func TestIntegrationOtherSessionPairUnreachable(t *testing.T) {
	s := privateTempSession(t)
	other, err := privatetmp.Create()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(other.Remove)

	for _, dir := range other.Paths() {
		probe := hostFile(t, dir)
		if out, code := s.run(t, "/bin/cat", probe); code == 0 {
			t.Errorf("the session read another session's %s:\n%s", probe, out)
		}
		if out, code := s.run(t, "/bin/sh", "-c", `echo new > "$1/planted"`, "sh", dir); code == 0 {
			t.Errorf("the session wrote into another session's %s:\n%s", dir, out)
		}
		assertHostFileUntouched(t, probe)
	}
}

func TestIntegrationOwnPairReadWrite(t *testing.T) {
	s := privateTempSession(t)
	for _, dir := range s.pair.Paths() {
		out, code := s.run(t, "/bin/sh", "-c", `echo own > "$1/f" && /bin/cat "$1/f"`, "sh", dir)
		if code != 0 || lastLines(out, 1)[0] != "own" {
			t.Errorf("the session cannot use its own %s: exit %d\n%s", dir, code, out)
		}
	}
}

// TestIntegrationSocketWithoutFolderGrant: the builtin launcher grants the
// facade socket and not the runtime directory around it.
func TestIntegrationSocketWithoutFolderGrant(t *testing.T) {
	dir, sock, log := runtimeFolderWithSocket(t)
	s := newTestSession(t, &sandboxprofile.Profile{
		Workdir:    sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{Allow: []string{sock}},
		Network:    sandboxprofile.Network{Mode: sandboxprofile.ModeFiltered},
	}, t.TempDir())

	out, code := s.run(t, "/usr/bin/curl", "-sS", "--noproxy", "*", "--max-time", "3", "--unix-socket", sock, "http://x/")
	if code != 0 || !strings.Contains(out, "facade-reached") {
		t.Errorf("the session cannot reach the socket without a grant on its folder: exit %d\n%s", code, out)
	}
	if out, code := s.run(t, "/bin/ls", dir); code == 0 {
		t.Errorf("the session listed the socket's folder:\n%s", out)
	}
	if out, code := s.run(t, "/bin/cat", log); code == 0 {
		t.Errorf("the session read a sidecar log:\n%s", out)
	}
}

// TestIntegrationSuffixRedirectsSystemLookup: a program that asks macOS for
// the temp or cache directory instead of reading TMPDIR (Foundation, the
// clang module cache) gets the session's pair. The helper stands for a
// project's own code, which follows the variable on every system. Programs
// shipped with macOS follow it on some systems only.
func TestIntegrationSuffixRedirectsSystemLookup(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler")
	}
	s := privateTempSession(t)
	build := t.TempDir()
	source := filepath.Join(build, "dirs.c")
	program := `#include <limits.h>
#include <stdio.h>
#include <unistd.h>
int main(void) {
  char b[PATH_MAX];
  printf("temp=%s\n", confstr(_CS_DARWIN_USER_TEMP_DIR, b, sizeof b) ? b : "(lookup failed)");
  printf("cache=%s\n", confstr(_CS_DARWIN_USER_CACHE_DIR, b, sizeof b) ? b : "(lookup failed)");
  return 0;
}
`
	if err := os.WriteFile(source, []byte(program), 0o600); err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(build, "dirs")
	if out, err := exec.Command(cc, source, "-o", helper).CombinedOutput(); err != nil {
		t.Skipf("cannot compile the helper: %v\n%s", err, out)
	}

	out, code := s.run(t, helper)

	want := "temp=" + s.pair.Temp + "/\ncache=" + s.pair.Cache + "/\n"
	if code != 0 || out != want {
		t.Errorf("exit %d, the system reported\n%swant\n%s", code, out, want)
	}
}

// TestIntegrationXcrunCacheReadOnly: the /usr/bin developer shims read their
// lookup cache on every call. The session may read it and nothing else in
// the folder, and must never change it: the host's shims execute the paths
// in that file.
func TestIntegrationXcrunCacheReadOnly(t *testing.T) {
	s := privateTempSession(t)
	cache := filepath.Join(filepath.Dir(s.pair.Temp), "xcrun_db")
	if _, err := os.Stat(cache); err != nil {
		_ = exec.Command("/usr/bin/xcrun", "--find", "cc").Run()
	}
	before, err := os.ReadFile(cache)
	if err != nil {
		t.Skipf("no xcrun cache on this machine: %v", err)
	}

	if out, code := s.run(t, "/bin/sh", "-c", `/bin/cat "$1" > /dev/null`, "sh", cache); code != 0 {
		t.Errorf("the session cannot read the xcrun cache:\n%s", out)
	}
	if out, code := s.run(t, "/bin/sh", "-c", `echo x >> "$1"`, "sh", cache); code == 0 {
		t.Errorf("the session could write the xcrun cache:\n%s", out)
	}
	if out, code := s.run(t, "/bin/rm", cache); code == 0 {
		t.Errorf("the session could delete the xcrun cache:\n%s", out)
	}

	if after, err := os.ReadFile(cache); err != nil || !bytes.Equal(before, after) {
		t.Errorf("the xcrun cache changed (read error: %v)", err)
	}
}

// TestIntegrationMktempThroughWrapper runs mktemp the way a script in a
// session does. The shell is not a login shell on purpose: a login shell
// rebuilds PATH with /usr/bin first and so bypasses the wrapper.
func TestIntegrationMktempThroughWrapper(t *testing.T) {
	s := privateTempSession(t)

	out, code := s.run(t, "/bin/sh", "-c", `f=$(mktemp) && echo hi > "$f" && /bin/cat "$f" && echo "$f"`)

	lines := lastLines(out, 2)
	if code != 0 || len(lines) != 2 || lines[0] != "hi" || filepath.Dir(lines[1]) != s.pair.Temp {
		t.Errorf("mktemp through the wrapper: exit %d, want \"hi\" and a file in %s\n%s", code, s.pair.Temp, out)
	}

	// A call by full path bypasses the wrapper. Where the programs shipped
	// with macOS follow SuffixEnv, the file still lands in the session's
	// folder; elsewhere the call is refused. Either way it must not reach the
	// user's temp directory.
	if out, code := s.run(t, "/usr/bin/mktemp"); code == 0 {
		file := lastLines(out, 1)[0]
		os.Remove(file)
		if filepath.Dir(file) != s.pair.Temp {
			t.Errorf("/usr/bin/mktemp created %s outside the session's temp folder %s", file, s.pair.Temp)
		}
	}
}
