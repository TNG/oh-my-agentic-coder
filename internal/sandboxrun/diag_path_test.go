package sandboxrun

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestDiagLogPathFollowsXDGStateHome pins where the sandbox log goes when
// the user redirects their state: $XDG_STATE_HOME/omac/sandbox.log, so two
// setups that share a home do not share one log.
func TestDiagLogPathFollowsXDGStateHome(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	xdg := t.TempDir()
	t.Setenv("XDG_STATE_HOME", xdg)

	got, err := DiagLogPath()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(xdg, "omac", "sandbox.log"); got != want {
		t.Fatalf("DiagLogPath() = %q, want %q", got, want)
	}
}

// TestDiagLogPathDefaultsBelowHome pins the default without the variable.
func TestDiagLogPathDefaultsBelowHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", "")

	got, err := DiagLogPath()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(home, ".local", "state", "omac", "sandbox.log"); got != want {
		t.Fatalf("DiagLogPath() = %q, want %q", got, want)
	}
}

// TestDiagSinkWritesToPassedLogPath pins the opencode-pin case: the
// launch parent passes the host log path explicitly, so a pinned
// XDG_STATE_HOME in this process's env cannot drag the session log into
// the per-launch tmp.
func TestDiagSinkWritesToPassedLogPath(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	pinned := t.TempDir()
	t.Setenv("XDG_STATE_HOME", pinned)

	logPath := filepath.Join(t.TempDir(), "sandbox.log")
	var out bytes.Buffer
	d := newDiagSinkForTTYPath(&out, true, logPath)
	defer d.Close()
	d.Logf("omac sandbox: net DENY example.com:443 (deny_domain)")

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("sink did not write to the passed path: %v", err)
	}
	if !strings.Contains(string(raw), "DENY example.com:443") {
		t.Errorf("log content = %q", raw)
	}
	if _, err := os.Stat(filepath.Join(pinned, "omac", "sandbox.log")); !os.IsNotExist(err) {
		t.Errorf("sink wrote under the pinned XDG_STATE_HOME: %v", err)
	}
}
