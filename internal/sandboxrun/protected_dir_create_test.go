package sandboxrun

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

func TestCreateMissingProtectedDirs(t *testing.T) {
	cases := []struct {
		name        string
		granted     bool
		protected   bool
		wantCreated bool
	}{
		{"missing, protected and under a grant", true, true, true},
		{"no grant covers it", false, true, false},
		{"no longer protected (override_deny, learn mode)", true, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			dir := filepath.Join(parent, "helper")
			g := &Grants{}
			if tc.granted {
				g.AllowPaths = []string{parent}
			}
			if tc.protected {
				g.ProtectedPaths = []string{dir}
			}

			if warnings := createMissingProtectedDirs(g, []string{dir}); len(warnings) != 0 {
				t.Fatalf("unexpected warnings: %v", warnings)
			}

			fi, err := os.Stat(dir)
			if created := err == nil; created != tc.wantCreated {
				t.Fatalf("created = %v, want %v (stat error: %v)", created, tc.wantCreated, err)
			}
			if tc.wantCreated && fi.Mode().Perm() != 0o700 {
				t.Errorf("mode = %o, want 700", fi.Mode().Perm())
			}
		})
	}
}

func TestCreateMissingProtectedDirsLeavesExistingFolderAlone(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "helper")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	g := &Grants{AllowPaths: []string{parent}, ProtectedPaths: []string{dir}}

	if warnings := createMissingProtectedDirs(g, []string{dir}); len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}

	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o750 {
		t.Errorf("existing folder was changed: mode %v, error %v", fi.Mode().Perm(), err)
	}
}

func TestCreateMissingProtectedDirsWarnsWhenItCannotCreate(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can write into a read-only folder")
	}
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0o700) })
	dir := filepath.Join(parent, "helper")
	g := &Grants{ReadPaths: []string{parent}, ProtectedPaths: []string{dir}}

	warnings := createMissingProtectedDirs(g, []string{dir})

	if len(warnings) != 1 || !strings.Contains(warnings[0], dir) || !strings.Contains(warnings[0], "not hidden") {
		t.Errorf("warnings = %q, want one that names %s and says it is not hidden", warnings, dir)
	}
}

// The folder that createMissingProtectedDirs makes is what the Linux backend
// needs in order to hide a protected path: without it no mask is emitted.
func TestBwrapMasksProtectedDirCreatedAtLaunch(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "helper")
	g := &Grants{
		Workdir:        parent,
		AllowPaths:     []string{parent},
		ProtectedPaths: []string{dir},
		NetworkMode:    sandboxprofile.ModeBlocked,
	}
	mask := "--tmpfs " + dir

	before, err := BuildBwrapArgv(g, []string{"x"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(before, " "), mask) {
		t.Fatal("a missing protected folder is masked; this test no longer shows the gap it guards")
	}

	createMissingProtectedDirs(g, []string{dir})
	after, err := BuildBwrapArgv(g, []string{"x"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(after, " "), mask) {
		t.Errorf("created folder is not masked: %s", strings.Join(after, " "))
	}
}
