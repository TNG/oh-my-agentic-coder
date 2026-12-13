package guest

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestGuestShellReplacesAShellTheGuestLacks(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "bin"), 0o755)
	os.WriteFile(filepath.Join(root, "bin/bash"), nil, 0o755)

	got := guestShell([]string{"HOME=/Users/me", "SHELL=/bin/zsh"}, root)
	if !slices.Equal(got, []string{"HOME=/Users/me", "SHELL=/bin/bash"}) {
		t.Fatalf("got %v", got)
	}
	got = guestShell([]string{"SHELL=/bin/bash"}, root)
	if !slices.Equal(got, []string{"SHELL=/bin/bash"}) {
		t.Fatalf("an existing shell was replaced: %v", got)
	}
}
