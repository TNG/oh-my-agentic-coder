package sandboxrun

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// gitInDir runs git in dir during test setup (outside the sandbox), with a
// hermetic identity and no host config. Shared by the linux and darwin
// integration_worktree test files.
func gitInDir(t *testing.T, dir string, args ...string) {
	t.Helper()
	c := exec.Command("git", args...)
	c.Dir = dir
	c.Env = append(os.Environ(),
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// testGitRun runs git in dir during unit tests (outside the sandbox) with a
// hermetic identity. Used by grants_test.go tests that drive a real git
// repo to exercise resolve -> backend-generation. Unlike gitInDir it does
// not null out GIT_CONFIG_GLOBAL/SYSTEM (the grants tests historically
// didn't), preserving their original behaviour.
func testGitRun(t *testing.T, dir string, args ...string) {
	t.Helper()
	c := exec.Command("git", args...)
	c.Dir = dir
	c.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t.t",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t.t")
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// stagedHome points HOME at a fresh temp dir so a profile that grants the
// whole home is a small scan root. The launch-time walk for protected
// basenames fails closed past the scan limit, and a real CI home can
// overflow it even with the dependency/cache-dir pruning, so tests that
// need a "broad home grant" must not depend on the host home's size.
func stagedHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	return home
}

// serveUnixSocket answers every HTTP request on a Unix socket at sock with
// body, from outside the sandbox, like a skill sidecar's facade.
func serveUnixSocket(t *testing.T, sock, body string) {
	t.Helper()
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, body)
	}))
}

// runtimeFolderWithSocket stages what omac's runtime directory holds: the
// facade socket and, next to it, a sidecar log the session has no business
// reading. The folder lies in /tmp, where no baseline grants anything and
// the socket path stays short.
func runtimeFolderWithSocket(t *testing.T) (dir, sock, log string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "omac-sockonly-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock = filepath.Join(dir, "bridge.sock")
	serveUnixSocket(t, sock, "facade-reached")
	log = filepath.Join(dir, "logs", "skill.log")
	if err := os.Mkdir(filepath.Dir(log), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(log, []byte("sidecar log line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, sock, log
}
