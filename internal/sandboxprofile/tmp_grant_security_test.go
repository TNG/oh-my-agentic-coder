package sandboxprofile

import (
	"path"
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

// tempTrees are the folders programs keep temporary and cached files in.
// The per-user temp and cache directory of macOS both lie in /var/folders,
// which is /private/var/folders behind a symlink, as /tmp and /var/tmp are
// /private/tmp and /private/var/tmp. $TMPDIR is the launching process's
// temp directory: on macOS by default the whole per-user one, on Linux /tmp.
var tempTrees = []string{
	"$TMPDIR",
	"/tmp", "/private/tmp",
	"/var/tmp", "/private/var/tmp",
	"/var/folders", "/private/var/folders",
}

// reachesTree reports whether a baseline entry opens a tree or part of it:
// the entry is the tree, a folder above it, or a folder inside it.
func reachesTree(entry, tree string) bool {
	entry = path.Clean(entry)
	return entry == tree || entry == "/" || strings.HasPrefix(tree, entry+"/") || strings.HasPrefix(entry, tree+"/")
}

func TestReachesTree(t *testing.T) {
	for _, tc := range []struct {
		entry, tree string
		want        bool
	}{
		{"/tmp", "/tmp", true},
		{"/tmp/", "/tmp", true},
		{"/", "/tmp", true},
		{"/var", "/var/folders", true},
		{"/private/var/", "/private/var/folders", true},
		{"/var/folders/ab/T", "/var/folders", true},
		{"$TMPDIR/sub", "$TMPDIR", true},
		{"/var/db", "/var/folders", false},
		{"/tmpfiles", "/tmp", false},
		{"/usr", "/tmp", false},
	} {
		if got := reachesTree(tc.entry, tc.tree); got != tc.want {
			t.Errorf("reachesTree(%q, %q) = %t, want %t", tc.entry, tc.tree, got, tc.want)
		}
	}
}

// TestSecurityBaselineGrantsNoTempTree asserts that nothing every default
// session gets reaches a temp or cache tree, neither for reading nor for
// writing: not a platform baseline and not the default profile.
func TestSecurityBaselineGrantsNoTempTree(t *testing.T) {
	linux, darwin, profile := linuxBaseline(), darwinBaseline(), DefaultProfile().Filesystem
	for list, entries := range map[string][]string{
		"linux baseline Read": linux.Read, "linux baseline Write": linux.Write,
		"darwin baseline Read": darwin.Read, "darwin baseline Write": darwin.Write,
		"default profile read": profile.Read, "default profile write": profile.Write, "default profile allow": profile.Allow,
	} {
		for _, entry := range entries {
			for _, tree := range tempTrees {
				if reachesTree(entry, tree) {
					t.Errorf("%s entry %q reaches the temp tree %s: every session would share it with host programs, skill sidecars and other sessions", list, entry, tree)
				}
			}
		}
	}
}
