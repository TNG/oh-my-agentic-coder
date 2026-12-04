package sandboxbrief

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultBriefNamesTheSandboxProfileInUse(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)

	brief := Default()

	if want := filepath.Join(xdg, "omac", "sandbox-profiles", "default.json"); !strings.Contains(brief, want) {
		t.Errorf("briefing does not name %s", want)
	}
	if strings.Contains(brief, "~/.config/omac") {
		t.Error("briefing still names ~/.config/omac although XDG_CONFIG_HOME points elsewhere")
	}
	if strings.Contains(brief, profilePlaceholder) {
		t.Errorf("briefing still contains the placeholder %s", profilePlaceholder)
	}
}

func TestDefaultBriefKeepsTheFamiliarPathWithoutTheVariable(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", "")

	if want := "~/.config/omac/sandbox-profiles/default.json"; !strings.Contains(Default(), want) {
		t.Errorf("briefing does not name %s", want)
	}
}
