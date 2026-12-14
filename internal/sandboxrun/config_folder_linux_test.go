//go:build linux

package sandboxrun

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/osinfo"
)

// Both texts tell the user which profile file to edit on a kernel too old to
// enforce the network policy. CI kernels are newer, so the texts are built
// here with made-up kernel facts.
func TestOldKernelAdviceNamesTheSandboxProfileInUse(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	want := filepath.Join(xdg, "omac", "sandbox-profiles", "default.json")

	texts := map[string]string{
		"launch refusal": oldKernelRefusal("6.1.0", 3).Error(),
		"doctor notes":   strings.Join(oldKernelNotes(3, "6.1.0", osinfo.Detect()), "\n"),
	}
	for name, text := range texts {
		if !strings.Contains(text, want) {
			t.Errorf("%s does not name %s:\n%s", name, want, text)
		}
		if strings.Contains(text, "~/.config/omac") {
			t.Errorf("%s still names ~/.config/omac although XDG_CONFIG_HOME points elsewhere:\n%s", name, text)
		}
	}
}
