package sandboxprofile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
)

// redirectConfigHome isolates HOME and points XDG_CONFIG_HOME at a second
// folder. It returns the profile folder omac must use and the one under
// ~/.config that it must leave alone.
func redirectConfigHome(t *testing.T) (profileDir, oldProfileDir string) {
	t.Helper()
	home := t.TempDir()
	xdg := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", xdg)
	return filepath.Join(xdg, "omac", pathutil.SandboxProfilesDirName), filepath.Join(home, ".config", "omac", pathutil.SandboxProfilesDirName)
}

func TestProfileDirFollowsXDGConfigHome(t *testing.T) {
	profileDir, _ := redirectConfigHome(t)

	got, err := ProfileDir()
	if err != nil {
		t.Fatal(err)
	}
	if got != profileDir {
		t.Fatalf("ProfileDir() = %q, want %q", got, profileDir)
	}
}

func TestResolveScaffoldsDefaultProfileInConfigFolder(t *testing.T) {
	profileDir, oldProfileDir := redirectConfigHome(t)

	_, path, err := Resolve("", WithScaffold())
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(profileDir, "default.json"); path != want {
		t.Fatalf("scaffolded %q, want %q", path, want)
	}
	if _, err := os.Stat(filepath.Dir(filepath.Dir(oldProfileDir))); !os.IsNotExist(err) {
		t.Fatalf("something was created under ~/.config (stat error: %v)", err)
	}
}

func TestResolveNeverReadsProfilesFromOldFolder(t *testing.T) {
	profileDir, oldProfileDir := redirectConfigHome(t)
	old := DefaultProfile()
	old.Filesystem.Allow = []string{"/only-in-old-profile"}
	if err := WriteProfile(filepath.Join(oldProfileDir, "default.json"), old); err != nil {
		t.Fatal(err)
	}
	if err := WriteProfile(filepath.Join(oldProfileDir, "strict.json"), old); err != nil {
		t.Fatal(err)
	}
	if err := WriteProfile(filepath.Join(profileDir, "default.json"), DefaultProfile()); err != nil {
		t.Fatal(err)
	}

	p, path, err := Resolve("default")
	if err != nil {
		t.Fatal(err)
	}
	if path != filepath.Join(profileDir, "default.json") {
		t.Fatalf("Resolve read %q, want the profile in %q", path, profileDir)
	}
	for _, allowed := range p.Filesystem.Allow {
		if allowed == "/only-in-old-profile" {
			t.Fatal("Resolve returned the profile from ~/.config/omac")
		}
	}

	_, _, err = Resolve("strict")
	if err == nil || !strings.Contains(err.Error(), filepath.Join(profileDir, "strict.json")) {
		t.Fatalf("Resolve(strict) error = %v, want one naming the config folder", err)
	}
}

// TestSecurityProfileRefInOldFolderRefused asserts that the trusted profile
// directory moves with XDG_CONFIG_HOME: a --profile path under ~/.config/omac
// is then as untrusted as any other path.
func TestSecurityProfileRefInOldFolderRefused(t *testing.T) {
	profileDir, oldProfileDir := redirectConfigHome(t)
	blanket := DefaultProfile()
	blanket.Filesystem.Allow = []string{"/"}
	inOldFolder := filepath.Join(oldProfileDir, "evil.json")
	if err := WriteProfile(inOldFolder, blanket); err != nil {
		t.Fatal(err)
	}
	inConfigFolder := filepath.Join(profileDir, "control.json")
	if err := WriteProfile(inConfigFolder, DefaultProfile()); err != nil {
		t.Fatal(err)
	}

	if _, _, err := Resolve(inConfigFolder); err != nil {
		t.Fatalf("control: a path inside the config folder failed to resolve (%v): the fixture is broken, not the security property", err)
	}
	if _, _, err := Resolve(inOldFolder); err == nil {
		t.Errorf("Resolve(%q) loaded a profile from ~/.config/omac although XDG_CONFIG_HOME selects %s", inOldFolder, profileDir)
	}
}

func TestPagesFileSitsNextToProfileInConfigFolder(t *testing.T) {
	profileDir, _ := redirectConfigHome(t)

	_, path, err := Resolve("", WithScaffold())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := PagesPath(path), filepath.Join(profileDir, "default.pages.json"); got != want {
		t.Fatalf("PagesPath = %q, want %q", got, want)
	}
}

func TestIsProfileFileName(t *testing.T) {
	for name, want := range map[string]bool{
		"default.json":       true,
		"strict.json":        true,
		"default.pages.json": false,
		"notes.txt":          false,
	} {
		if got := IsProfileFileName(name); got != want {
			t.Errorf("IsProfileFileName(%q) = %v, want %v", name, got, want)
		}
	}
}
