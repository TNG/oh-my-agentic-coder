package audit

import (
	"path/filepath"
	"runtime"
	"testing"
)

// TestDefaultDirFollowsXDGStateHomeOnEveryPlatform pins the resolution the
// uninstall page documents: XDG_STATE_HOME moves the audit dir on Linux and
// macOS alike; only the platform default differs.
func TestDefaultDirFollowsXDGStateHomeOnEveryPlatform(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	xdg := t.TempDir()
	t.Setenv("XDG_STATE_HOME", xdg)

	dir, notGuaranteed := DefaultDir()

	if notGuaranteed {
		t.Fatalf("DefaultDir reported persistNotGuaranteed with XDG_STATE_HOME set: %s", dir)
	}
	if want := filepath.Join(xdg, "omac", "audit"); dir != want {
		t.Fatalf("DefaultDir() = %q, want %q", dir, want)
	}
}

// TestDefaultDirPlatformDefaultWithoutVariable pins that the platform
// defaults stay where they were: $HOME/.local/state/omac/audit on Linux,
// $HOME/Library/Logs/omac/audit on macOS.
func TestDefaultDirPlatformDefaultWithoutVariable(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", "")

	dir, notGuaranteed := DefaultDir()

	if notGuaranteed {
		t.Fatalf("DefaultDir reported persistNotGuaranteed with a resolvable home: %s", dir)
	}
	want := filepath.Join(home, ".local", "state", "omac", "audit")
	if runtime.GOOS == "darwin" {
		want = filepath.Join(home, "Library", "Logs", "omac", "audit")
	}
	if dir != want {
		t.Fatalf("DefaultDir() = %q, want %q", dir, want)
	}
}
