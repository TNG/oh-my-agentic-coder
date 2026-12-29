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
		name          string
		granted       bool
		protected     bool
		missingParent string
		inTheWay      func(t *testing.T, parent, dir string)
		wantCreated   bool
		wantWarning   bool
	}{
		{name: "missing, protected and under a grant", granted: true, protected: true, wantCreated: true},
		{name: "its parent is missing too", granted: true, protected: true, wantCreated: true, missingParent: "share"},
		{name: "no grant covers it", protected: true},
		{name: "no longer protected (override_deny, learn mode)", granted: true},
		{
			name: "a file is at its path", granted: true, protected: true,
			inTheWay: func(t *testing.T, _, dir string) {
				if err := os.WriteFile(dir, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "its parent is a link to a missing folder", granted: true, protected: true, missingParent: "share", wantWarning: true,
			inTheWay: func(t *testing.T, parent, _ string) {
				if err := os.Symlink(filepath.Join(parent, "missing"), filepath.Join(parent, "share")); err != nil {
					t.Fatal(err)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			dir := filepath.Join(parent, tc.missingParent, "helper")
			if tc.inTheWay != nil {
				tc.inTheWay(t, parent, dir)
			}
			g := &Grants{}
			if tc.granted {
				g.AllowPaths = []string{parent}
			}
			if tc.protected {
				g.ProtectedPaths = []string{dir}
			}

			warnings := createMissingProtectedDirs(g, []sandboxprofile.HiddenDir{{Path: dir, Risk: "The agent can then do X."}})
			if warned := len(warnings) != 0; warned != tc.wantWarning {
				t.Fatalf("warnings = %q, want a warning: %v", warnings, tc.wantWarning)
			}

			fi, err := os.Stat(dir)
			if created := err == nil && fi.IsDir(); created != tc.wantCreated {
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

	if warnings := createMissingProtectedDirs(g, []sandboxprofile.HiddenDir{{Path: dir, Risk: "The agent can then do X."}}); len(warnings) != 0 {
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

	warnings := createMissingProtectedDirs(g, []sandboxprofile.HiddenDir{{Path: dir, Risk: "The agent can then do X."}})

	want := "could not create " + dir + " (permission denied), so omac cannot block it. The agent can then do X. To avoid this, remove the grant that covers it from your profile."
	if len(warnings) != 1 || warnings[0] != want {
		t.Errorf("warnings = %q\nwant one: %q", warnings, want)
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

	createMissingProtectedDirs(g, []sandboxprofile.HiddenDir{{Path: dir, Risk: "The agent can then do X."}})
	after, err := BuildBwrapArgv(g, []string{"x"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(after, " "), mask) {
		t.Errorf("created folder is not masked: %s", strings.Join(after, " "))
	}
}
