package opencodestate

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

func TestExistingDesktopDirs(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("XDG_DATA_HOME", "")
	want := []string{
		filepath.Join(home, "Library", "Application Support", "ai.opencode.desktop"), // macOS
		filepath.Join(xdg, "ai.opencode.desktop"),                                    // Linux, XDG_CONFIG_HOME
		filepath.Join(home, ".config", "ai.opencode.desktop.beta"),                   // Linux beta
	}
	for _, dir := range want {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, ".config", "ai.opencode.desktop"), nil, 0o600); err != nil {
		t.Fatal(err) // a file, not a data dir
	}
	if err := os.MkdirAll(filepath.Join(home, ".local", "share"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(home, ".local", "share", "ai.opencode.desktop")); err != nil {
		t.Fatal(err) // a link to a folder, not a data dir
	}
	if got := existingDesktopDirs(home); !reflect.DeepEqual(got, want) {
		t.Errorf("existingDesktopDirs = %v, want %v", got, want)
	}
}

// Every folder omac writes Desktop server passwords into must be hidden
// from the sandbox; this keeps desktopDataCandidates and the baseline's
// protected paths from drifting apart.
func TestDesktopDataDirsAreProtected(t *testing.T) {
	// Spelled as the baseline spells them: ~ and unexpanded variables.
	t.Setenv("XDG_CONFIG_HOME", "$XDG_CONFIG_HOME")
	t.Setenv("XDG_DATA_HOME", "$XDG_DATA_HOME")
	protected := map[string]bool{}
	for _, p := range sandboxprofile.PlatformBaseline().ProtectedPaths {
		protected[p] = true
	}
	check := func(ids []string, candidates func(home, appID string) []string) {
		for _, id := range ids {
			for _, dir := range candidates("~", id) {
				if !protected[dir] {
					t.Errorf("%s is not a protected path of the sandbox baseline", dir)
				}
			}
		}
	}
	check(desktopAppIDs, desktopDataCandidates)
	check(runeAppIDs, runeDataCandidates)
}
