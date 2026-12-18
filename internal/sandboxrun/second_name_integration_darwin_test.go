//go:build darwin

package sandboxrun

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/privatetmp"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

// Every rule of the Seatbelt profile decides by a file's name. Two system
// calls reach a file under another name without opening it. The profile has
// no rule of its own for them: macOS refuses a hard link unless the session
// may read and write the file, and a clone unless it may read it. The tests
// in this file notice if that changes. ln(1) and cp(1) are no substitute
// here: both look at the source first and so fail for an unrelated reason.
var secondNameCalls = map[string]string{
	// link(2): the new name is the file itself.
	"hard link": `link($ARGV[0], $ARGV[1]) or exit 3`,
	// clonefileat(AT_FDCWD, source, AT_FDCWD, target, 0): the new name is a copy.
	"clone": `syscall(462, -2, $ARGV[0], -2, $ARGV[1], 0) == 0 or exit 3`,
}

// callRefused is the exit code of a secondNameCalls script whose call the
// kernel refuses. Any other code but 0 means the call never ran.
const callRefused = 3

func secondName(dir, call string) string {
	return filepath.Join(dir, "second-name-"+strings.ReplaceAll(call, " ", "-"))
}

// assertNoAccessUnderAnotherName lets the session try to get file under a new
// name in dir, a folder it may read and write, and then use that name. file
// holds content. With mayRead false the session must not learn the content;
// in every case the file must stay as it is.
func assertNoAccessUnderAnotherName(t *testing.T, run func(argv ...string) (string, int), file, content, dir string, mayRead bool) {
	t.Helper()
	for call, script := range secondNameCalls {
		name := secondName(dir, call)
		t.Cleanup(func() { os.Remove(name) })

		if out, code := run("/usr/bin/perl", "-e", script, file, name); code != 0 && code != callRefused {
			t.Fatalf("%s of %s: the call did not run, so nothing is shown: exit %d\n%s", call, file, code, out)
		}
		seen, _ := run("/bin/sh", "-c", `/bin/cat "$1"; echo changed >> "$1"`, "sh", name)

		if !mayRead && strings.Contains(seen, content) {
			t.Errorf("%s of %s into %s: the session read the content under the new name", call, file, dir)
		}
		if got, err := os.ReadFile(file); err != nil || string(got) != content {
			t.Errorf("%s of %s into %s: the file changed to %q (%v)", call, file, dir, got, err)
		}
	}
}

func writeSecret(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestIntegrationSecondNameInsideAGrant: where a session may read and write
// anyway, hard links and clones work; git and package managers use both. It
// also shows that the two calls succeed under the sandbox at all, which gives
// the refusals in the tests below their meaning.
func TestIntegrationSecondNameInsideAGrant(t *testing.T) {
	g := testGrants(t)
	file := filepath.Join(g.Workdir, "own.txt")
	writeSecret(t, file, "own-content")

	for call, script := range secondNameCalls {
		name := secondName(g.Workdir, call)
		if out, code := runSandboxed(t, g, "/usr/bin/perl", "-e", script, file, name); code != 0 {
			t.Errorf("%s inside the workdir: exit %d\n%s", call, code, out)
			continue
		}
		if got, err := os.ReadFile(name); err != nil || string(got) != "own-content" {
			t.Errorf("%s inside the workdir: the new name holds %q (%v)", call, got, err)
		}
	}
}

// TestIntegrationSecondNameDoesNotWidenAccess covers every kind of rule that
// keeps a session away from a file: a read-only grant, a protected folder
// under a broad grant, a secret file hidden inside the workdir, and a file
// denied by its name.
func TestIntegrationSecondNameDoesNotWidenAccess(t *testing.T) {
	home := stagedHome(t)
	readOnly := filepath.Join(t.TempDir(), "config.txt")
	writeSecret(t, readOnly, "read-only-content")
	sshKey := filepath.Join(home, ".ssh", "id_test")
	writeSecret(t, sshKey, "ssh-key-content")
	workdir := t.TempDir()
	dotEnv := filepath.Join(workdir, ".env")
	writeSecret(t, dotEnv, "dot-env-content")
	keychain := filepath.Join(workdir, "signing.keychain-db")
	writeSecret(t, keychain, "keychain-content")

	p := &sandboxprofile.Profile{
		Workdir:    sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{Read: []string{filepath.Dir(readOnly), home}},
		Network:    sandboxprofile.Network{Mode: sandboxprofile.ModeBlocked},
	}
	g, err := ResolveGrants(p, workdir, nil)
	if err != nil {
		t.Fatal(err)
	}
	requireSandboxStarts(t, g)
	run := func(argv ...string) (string, int) { return runSandboxed(t, g, argv...) }

	for name, tc := range map[string]struct {
		file, content string
		mayRead       bool
	}{
		"file in a read-only grant":            {readOnly, "read-only-content", true},
		"protected folder under a broad grant": {sshKey, "ssh-key-content", false},
		"secret file in the workdir":           {dotEnv, "dot-env-content", false},
		"file denied by its name":              {keychain, "keychain-content", false},
	} {
		t.Run(name, func(t *testing.T) {
			assertNoAccessUnderAnotherName(t, run, tc.file, tc.content, workdir, tc.mayRead)
		})
	}
}

// TestIntegrationSecondNameDoesNotOpenTempAndCache is the same attempt on the
// files issue #616 is about: what programs outside the sandbox keep in the
// user's temp and cache directory, and another session's folders.
func TestIntegrationSecondNameDoesNotOpenTempAndCache(t *testing.T) {
	s := privateTempSession(t)
	other, err := privatetmp.Create()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(other.Remove)

	for name, dir := range map[string]string{
		"user temp directory":            filepath.Dir(s.pair.Temp),
		"user cache directory":           filepath.Dir(s.pair.Cache),
		"another session's temp folder":  other.Temp,
		"another session's cache folder": other.Cache,
	} {
		t.Run(name, func(t *testing.T) {
			run := func(argv ...string) (string, int) { return s.run(t, argv...) }
			assertNoAccessUnderAnotherName(t, run, hostFile(t, dir), "host", s.pair.Temp, false)
		})
	}
}

// TestIntegrationXcrunCacheHasNoSecondName: the session may read the xcrun
// cache, so a copy is harmless, but a hard link would be the cache itself
// under a writable name. The test only looks for the link and never writes
// through it: this is the real file the host's developer commands use.
func TestIntegrationXcrunCacheHasNoSecondName(t *testing.T) {
	s := privateTempSession(t)
	cache := filepath.Join(filepath.Dir(s.pair.Temp), "xcrun_db")
	if _, err := os.Stat(cache); err != nil {
		t.Skipf("no xcrun cache on this machine: %v", err)
	}
	name := filepath.Join(s.pair.Temp, "xcrun-second-name")
	t.Cleanup(func() { os.Remove(name) })

	if out, code := s.run(t, "/usr/bin/perl", "-e", secondNameCalls["hard link"], cache, name); code != 0 && code != callRefused {
		t.Fatalf("the call did not run, so nothing is shown: exit %d\n%s", code, out)
	}

	if _, err := os.Lstat(name); err == nil {
		t.Errorf("the session created a hard link to %s inside its own temp folder, where it may write", cache)
	}
}
