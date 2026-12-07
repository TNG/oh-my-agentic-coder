package sandboxrun

import (
	"path/filepath"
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
