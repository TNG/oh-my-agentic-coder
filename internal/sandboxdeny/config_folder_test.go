package sandboxdeny

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestNotProtectedNoteNamesTheSandboxProfileInUse(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)

	note := Default().NotProtectedNote

	if want := filepath.Join(xdg, "omac", "sandbox-profiles", "default.json"); !strings.Contains(note, want) {
		t.Errorf("note does not name %s:\n%s", want, note)
	}
	if strings.Contains(note, "~/.config/omac") {
		t.Errorf("note still names ~/.config/omac although XDG_CONFIG_HOME points elsewhere:\n%s", note)
	}
}
