package sandboxprofile

import (
	"slices"
	"strings"
	"testing"
)

// No platform baseline grants a temp tree. A session gets its temp space as
// an explicit per-launch grant instead: on Linux the scratch directory from
// {{tmpdir_flags}} plus a private tmpfs over /tmp, on macOS a private temp
// and cache directory (see internal/privatetmp). A baseline grant would be
// shared with every other program of the user: host tools, skill sidecars
// and other sessions keep files in these trees.

// TestSecurityBaselineDoesNotGrantHostTmp asserts that no platform baseline
// grants write access to the shared host temp root.
func TestSecurityBaselineDoesNotGrantHostTmp(t *testing.T) {
	if slices.Contains(linuxBaseline().Write, "$TMPDIR") {
		t.Error("linux baseline grants $TMPDIR write: this re-exposes the host /tmp " +
			"(when $TMPDIR=/tmp) and suppresses the private --tmpfs /tmp that protects it")
	}

	// "/private/tmp" is the same directory as "/tmp" on macOS, where /tmp is
	// a symlink; both spellings count.
	for name, b := range map[string]Baseline{
		"linux":  linuxBaseline(),
		"darwin": darwinBaseline(),
	} {
		for _, p := range []string{"/tmp", "/private/tmp"} {
			if slices.Contains(b.Write, p) {
				t.Errorf("%s baseline grants write on %s: the confined agent shares the host temp directory with every other session on the machine, including omac's own runtime sockets", name, p)
			}
		}
	}
}

// TestSecurityDarwinBaselineGrantsNoTempTree asserts that the macOS baseline
// reaches no temp or cache tree, neither for reading nor for writing: not
// the tree itself, not a folder above it, not one inside.
func TestSecurityDarwinBaselineGrantsNoTempTree(t *testing.T) {
	// The per-user temp and cache directory both lie in /var/folders, which
	// is /private/var/folders behind a symlink. $TMPDIR is the launching
	// process's temp directory: by default the whole per-user one. /tmp
	// (/private/tmp behind a symlink) is shared by all users and programs.
	tempTrees := []string{"$TMPDIR", "/var/folders", "/private/var/folders", "/tmp", "/private/tmp"}

	base := darwinBaseline()
	for list, entries := range map[string][]string{"Read": base.Read, "Write": base.Write} {
		for _, entry := range entries {
			for _, tree := range tempTrees {
				if entry == tree || strings.HasPrefix(tree, entry+"/") || strings.HasPrefix(entry, tree+"/") {
					t.Errorf("darwin baseline %s entry %q reaches the temp tree %s: every session would share it with host programs, skill sidecars and other sessions", list, entry, tree)
				}
			}
		}
	}
}
