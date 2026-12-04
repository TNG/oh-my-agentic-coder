package pathutil

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestConfigDirDefaultsToHomeConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")

	got, err := ConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(home, ".config", "omac"); got != want {
		t.Fatalf("ConfigDir() = %q, want %q", got, want)
	}
}

func TestConfigDirFollowsAbsoluteXDGConfigHome(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)

	got, err := ConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(xdg, "omac"); got != want {
		t.Fatalf("ConfigDir() = %q, want %q", got, want)
	}
}

func TestConfigDirRejectsRelativeXDGConfigHome(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, value := range []string{"~/work/.config", "conf/dir", "./conf"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", value)

			_, err := ConfigDir()

			var relErr *RelativeXDGPathError
			if !errors.As(err, &relErr) {
				t.Fatalf("ConfigDir() error = %v, want *RelativeXDGPathError", err)
			}
			if relErr.Var != "XDG_CONFIG_HOME" || relErr.Value != value {
				t.Fatalf("error carries %q=%q, want XDG_CONFIG_HOME=%q", relErr.Var, relErr.Value, value)
			}
		})
	}
}

func TestConfigDirFailsWithoutHomeAndVariable(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")

	if dir, err := ConfigDir(); err == nil {
		t.Fatalf("ConfigDir() = %q, want an error", dir)
	}
}

func TestCheckXDGPathsAbsoluteNamesTheOffendingVariable(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", "state")
	t.Setenv("XDG_DATA_HOME", "")

	err := CheckXDGPathsAbsolute("XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME")

	var relErr *RelativeXDGPathError
	if !errors.As(err, &relErr) || relErr.Var != "XDG_STATE_HOME" || relErr.Value != "state" {
		t.Fatalf("CheckXDGPathsAbsolute() = %v, want XDG_STATE_HOME=state", err)
	}
}

func TestCheckXDGPathsAbsoluteAcceptsUnsetEmptyAndAbsolute(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", "")
	os.Unsetenv("XDG_DATA_HOME")

	if err := CheckXDGPathsAbsolute("XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME"); err != nil {
		t.Fatal(err)
	}
}

func TestLegacyConfigDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	legacy := filepath.Join(home, ".config", "omac")

	t.Run("none when the variable is unset", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", "")
		if got := LegacyConfigDir(); got != "" {
			t.Fatalf("LegacyConfigDir() = %q, want none", got)
		}
	})
	t.Run("home config folder when the variable points elsewhere", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		if got := LegacyConfigDir(); got != legacy {
			t.Fatalf("LegacyConfigDir() = %q, want %q", got, legacy)
		}
	})
	t.Run("none when the variable names the default location", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
		if got := LegacyConfigDir(); got != "" {
			t.Fatalf("LegacyConfigDir() = %q, want none", got)
		}
	})
	t.Run("none when the variable is a symlink to the default location", func(t *testing.T) {
		if err := os.MkdirAll(filepath.Join(home, ".config"), 0o755); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(filepath.Join(home, ".config"), link); err != nil {
			t.Fatal(err)
		}
		t.Setenv("XDG_CONFIG_HOME", link)
		if got := LegacyConfigDir(); got != "" {
			t.Fatalf("LegacyConfigDir() = %q, want none", got)
		}
	})
}

func TestSandboxProfileHintNamesTheFolderInUse(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)

	if got, want := SandboxProfileHint("default.json"), filepath.Join(xdg, "omac", "sandbox-profiles", "default.json"); got != want {
		t.Fatalf("SandboxProfileHint = %q, want %q", got, want)
	}
}

func TestSandboxProfileHintShortensPathsBelowHome(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", "")

	if got, want := SandboxProfileHint("default.json"), filepath.Join("~", ".config", "omac", "sandbox-profiles", "default.json"); got != want {
		t.Fatalf("SandboxProfileHint = %q, want %q", got, want)
	}
}
