//go:build linux

package sandboxrun

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/osinfo"
)

// The texts tell the user which profile file to edit on a machine that cannot
// enforce the network policy: a kernel that is too old, or a processor
// architecture without a seccomp filter. CI machines can enforce it, so the
// texts are built here with made-up facts.
func TestOldKernelAdviceNamesTheSandboxProfileInUse(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	want := filepath.Join(xdg, "omac", "sandbox-profiles", "default.json")

	texts := map[string]string{
		"launch refusal": oldKernelRefusal("6.1.0", 3).Error(),
		"doctor notes":   strings.Join(oldKernelNotes(3, "6.1.0", osinfo.Detect()), "\n"),

		"launch refusal on an unsupported architecture": unsupportedArchRefusal("riscv64").Error(),
		"doctor notes on an unsupported architecture":   strings.Join(unsupportedArchNotes("riscv64"), "\n"),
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
