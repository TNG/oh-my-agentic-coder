package netproxy

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestDenyBodyNamesTheSandboxProfileFolderInUse(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)

	body := denyBody("tracker.example", Verdict{Reason: "deny_domain"})

	if want := filepath.Join(xdg, "omac", "sandbox-profiles", "<profile>.json"); !strings.Contains(body, want) {
		t.Errorf("deny body does not name %s:\n%s", want, body)
	}
	if strings.Contains(body, "~/.config/omac") {
		t.Errorf("deny body still names ~/.config/omac although XDG_CONFIG_HOME points elsewhere:\n%s", body)
	}
}
