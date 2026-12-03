package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// preflightFixture is an isolated home with XDG_CONFIG_HOME pointing at a
// second folder, the setup in which config can be left behind.
type preflightFixture struct {
	configDir string
	oldDir    string
}

func newPreflightFixture(t *testing.T) preflightFixture {
	t.Helper()
	home := t.TempDir()
	xdg := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", xdg)
	return preflightFixture{
		configDir: filepath.Join(xdg, "omac"),
		oldDir:    filepath.Join(home, ".config", "omac"),
	}
}

func writeFile(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func runPreflight(subcommand string) (int, string) {
	var stderr bytes.Buffer
	code := configPreflight(subcommand, &stderr)
	return code, stderr.String()
}

func assertExists(t *testing.T, path string, want bool) {
	t.Helper()
	_, err := os.Lstat(path)
	if got := err == nil; got != want {
		t.Fatalf("exists(%s) = %v, want %v", path, got, want)
	}
}

func TestPreflightRejectsRelativeXDGValues(t *testing.T) {
	cases := []struct {
		name, variable, value string
		wantInMessage         []string
	}{
		{"literal tilde", "XDG_CONFIG_HOME", "~/work/.config", []string{`"~/work/.config"`, `XDG_CONFIG_HOME="$HOME/work/.config"`}},
		{"relative config", "XDG_CONFIG_HOME", "conf", []string{`"conf"`, "absolute path", "unset it", `"omac version"`}},
		{"relative state", "XDG_STATE_HOME", "state", []string{"XDG_STATE_HOME", `"state"`}},
		{"relative data", "XDG_DATA_HOME", "data", []string{"XDG_DATA_HOME"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			t.Chdir(t.TempDir())
			t.Setenv(tc.variable, tc.value)

			code, msg := runPreflight("list")

			if code != ExitConfigInvalid {
				t.Fatalf("exit code = %d, want %d (message %q)", code, ExitConfigInvalid, msg)
			}
			if !strings.Contains(msg, tc.variable) {
				t.Errorf("message does not name %s: %q", tc.variable, msg)
			}
			for _, want := range tc.wantInMessage {
				if !strings.Contains(msg, want) {
					t.Errorf("message lacks %q: %q", want, msg)
				}
			}
			if entries, _ := os.ReadDir("."); len(entries) != 0 {
				t.Errorf("preflight created %v in the current directory", entries)
			}
		})
	}
}

// omac reads XDG_RUNTIME_DIR only on Linux (runtimeDirBase), so a bad value
// elsewhere is none of its business.
func TestPreflightChecksRuntimeDirOnlyWhereOmacReadsIt(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_RUNTIME_DIR", "run")

	code, msg := runPreflight("list")

	want := ExitOK
	if runtime.GOOS == "linux" {
		want = ExitConfigInvalid
	}
	if code != want {
		t.Fatalf("exit code = %d, want %d (message %q)", code, want, msg)
	}
}

func TestPreflightLetsVersionThrough(t *testing.T) {
	fx := newPreflightFixture(t)
	writeFile(t, filepath.Join(fx.oldDir, "sandbox-profiles", "default.json"))

	if code, msg := runPreflight("version"); code != ExitOK || msg != "" {
		t.Fatalf("stranded config: code = %d, message %q; want pass", code, msg)
	}
	t.Setenv("XDG_CONFIG_HOME", "conf")
	if code, msg := runPreflight("version"); code != ExitOK || msg != "" {
		t.Fatalf("relative value: code = %d, message %q; want pass", code, msg)
	}
}

func TestPreflightRefusesProfilesLeftInOldFolder(t *testing.T) {
	fx := newPreflightFixture(t)
	writeFile(t, filepath.Join(fx.oldDir, "sandbox-profiles", "default.json"))
	writeFile(t, filepath.Join(fx.oldDir, "sandbox-profiles", "strict.json"))

	code, msg := runPreflight("list")

	if code != ExitConfigInvalid {
		t.Fatalf("exit code = %d, want %d", code, ExitConfigInvalid)
	}
	for _, want := range []string{
		fx.configDir, fx.oldDir, "sandbox-profiles", "2 profiles",
		"XDG_CONFIG_HOME is \"" + filepath.Dir(fx.configDir) + "\"",
		"Or unset XDG_CONFIG_HOME to keep using " + fx.oldDir,
		"built-in defaults", `"omac version"`,
		"cp -R '" + filepath.Join(fx.oldDir, "sandbox-profiles") + "'",
		"mkdir -p '" + filepath.Join(fx.configDir, "sandbox-profiles") + "'",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "config.yaml") {
		t.Errorf("message lists config.yaml although none is left behind:\n%s", msg)
	}
	assertExists(t, fx.configDir, false)
}

func TestPreflightListsBothItemsInOneMessage(t *testing.T) {
	fx := newPreflightFixture(t)
	writeFile(t, filepath.Join(fx.oldDir, "sandbox-profiles", "default.json"))
	writeFile(t, filepath.Join(fx.oldDir, "config.yaml"))

	code, msg := runPreflight("start")

	if code != ExitConfigInvalid {
		t.Fatalf("exit code = %d, want %d", code, ExitConfigInvalid)
	}
	for _, want := range []string{
		"cp -R '" + filepath.Join(fx.oldDir, "sandbox-profiles") + "' '" + filepath.Join(fx.oldDir, "config.yaml") + "'",
		"touch '" + filepath.Join(fx.configDir, "config.yaml") + "'",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
}

func TestPreflightRefusesLauncherConfigLeftInOldFolder(t *testing.T) {
	fx := newPreflightFixture(t)
	writeFile(t, filepath.Join(fx.oldDir, "config.yaml"))

	code, msg := runPreflight("doctor")

	if code != ExitConfigInvalid || !strings.Contains(msg, "config.yaml") {
		t.Fatalf("code = %d, message:\n%s", code, msg)
	}
	if strings.Contains(msg, "sandbox-profiles") {
		t.Errorf("message lists sandbox-profiles although none is left behind:\n%s", msg)
	}
}

func TestPreflightPassesOnceTheItemExistsInTheConfigFolder(t *testing.T) {
	t.Run("empty profiles folder means start fresh", func(t *testing.T) {
		fx := newPreflightFixture(t)
		writeFile(t, filepath.Join(fx.oldDir, "sandbox-profiles", "default.json"))
		if err := os.MkdirAll(filepath.Join(fx.configDir, "sandbox-profiles"), 0o755); err != nil {
			t.Fatal(err)
		}
		if code, msg := runPreflight("start"); code != ExitOK {
			t.Fatalf("code = %d, message:\n%s", code, msg)
		}
	})
	t.Run("partial copy", func(t *testing.T) {
		fx := newPreflightFixture(t)
		writeFile(t, filepath.Join(fx.oldDir, "sandbox-profiles", "default.json"))
		writeFile(t, filepath.Join(fx.oldDir, "sandbox-profiles", "strict.json"))
		writeFile(t, filepath.Join(fx.configDir, "sandbox-profiles", "default.json"))
		if code, msg := runPreflight("start"); code != ExitOK {
			t.Fatalf("code = %d, message:\n%s", code, msg)
		}
	})
	t.Run("empty config.yaml", func(t *testing.T) {
		fx := newPreflightFixture(t)
		writeFile(t, filepath.Join(fx.oldDir, "config.yaml"))
		writeFile(t, filepath.Join(fx.configDir, "config.yaml"))
		if code, msg := runPreflight("start"); code != ExitOK {
			t.Fatalf("code = %d, message:\n%s", code, msg)
		}
	})
}

func TestPreflightIgnoresAnOldFolderWithNothingToLose(t *testing.T) {
	t.Run("no old folder", func(t *testing.T) {
		newPreflightFixture(t)
		if code, msg := runPreflight("start"); code != ExitOK {
			t.Fatalf("code = %d, message:\n%s", code, msg)
		}
	})
	t.Run("old profiles folder without a profile", func(t *testing.T) {
		fx := newPreflightFixture(t)
		writeFile(t, filepath.Join(fx.oldDir, "sandbox-profiles", "notes.txt"))
		if code, msg := runPreflight("start"); code != ExitOK {
			t.Fatalf("code = %d, message:\n%s", code, msg)
		}
	})
	t.Run("old folder cannot be read", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads a folder with mode 000")
		}
		fx := newPreflightFixture(t)
		writeFile(t, filepath.Join(fx.oldDir, "sandbox-profiles", "default.json"))
		writeFile(t, filepath.Join(fx.oldDir, "config.yaml"))
		if err := os.Chmod(fx.oldDir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(fx.oldDir, 0o755) })
		if code, msg := runPreflight("start"); code != ExitOK {
			t.Fatalf("code = %d, message:\n%s", code, msg)
		}
	})
}

// An unreadable config folder (an unmounted volume, say) may well hold the
// migrated files. Printing the copy command then would invite the user to
// overwrite them with the old ones.
func TestPreflightDoesNotRefuseWhenConfigFolderCannotBeRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a folder with mode 000")
	}
	fx := newPreflightFixture(t)
	writeFile(t, filepath.Join(fx.oldDir, "sandbox-profiles", "default.json"))
	writeFile(t, filepath.Join(fx.oldDir, "config.yaml"))
	writeFile(t, filepath.Join(fx.configDir, "sandbox-profiles", "default.json"))
	if err := os.Chmod(fx.configDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(fx.configDir, 0o755) })

	if code, msg := runPreflight("start"); code != ExitOK {
		t.Fatalf("code = %d, message:\n%s", code, msg)
	}
}

// A copied config.yaml may name a profile by file path into the old folder,
// which omac refuses after the copy. The note belongs to the copy option.
func TestPreflightWarnsAboutProfilePathsInCopiedLauncherConfig(t *testing.T) {
	fx := newPreflightFixture(t)
	writeFile(t, filepath.Join(fx.oldDir, "config.yaml"))

	_, msg := runPreflight("start")

	note := strings.Index(msg, "names a sandbox profile by file path")
	startFresh := strings.Index(msg, "To start with the built-in defaults")
	if note < 0 || startFresh < 0 || note > startFresh {
		t.Errorf("the note on profile paths must follow the copy command:\n%s", msg)
	}
}

func TestPreflightOmitsProfilePathNoteWhenLauncherConfigIsNotCopied(t *testing.T) {
	fx := newPreflightFixture(t)
	writeFile(t, filepath.Join(fx.oldDir, "sandbox-profiles", "default.json"))

	if _, msg := runPreflight("start"); strings.Contains(msg, "by file path") {
		t.Errorf("message mentions profile paths although config.yaml is not affected:\n%s", msg)
	}
}

func TestPreflightTreatsTheDefaultLocationAsUnset(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	writeFile(t, filepath.Join(home, ".config", "omac", "sandbox-profiles", "default.json"))

	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	if code, msg := runPreflight("start"); code != ExitOK {
		t.Fatalf("variable names the default location: code = %d, message:\n%s", code, msg)
	}

	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(filepath.Join(home, ".config"), link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", link)
	if code, msg := runPreflight("start"); code != ExitOK {
		t.Fatalf("variable is a symlink to the default location: code = %d, message:\n%s", code, msg)
	}
}

func TestRunChecksConfigBeforeDispatchButAfterHelp(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", "conf")

	if code := Run([]string{"list"}, "test"); code != ExitConfigInvalid {
		t.Errorf("omac list: exit code = %d, want %d", code, ExitConfigInvalid)
	}
	if code := Run([]string{"version"}, "test"); code != ExitOK {
		t.Errorf("omac version: exit code = %d, want %d", code, ExitOK)
	}
	if code := Run([]string{"--help"}, "test"); code != ExitOK {
		t.Errorf("omac --help: exit code = %d, want %d", code, ExitOK)
	}
	if code := Run([]string{"list", "--help"}, "test"); code == ExitConfigInvalid {
		t.Errorf("omac list --help was stopped by the config check")
	}
	if entries, _ := os.ReadDir("."); len(entries) != 0 {
		t.Errorf("omac created %v in the current directory", entries)
	}
}
