package cli

import (
	"bytes"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
)

// A command added to this list must not read omac's config folder, which a
// sandbox session hides, or must refuse its config-reading verbs itself, as
// runSandbox does.
func TestSessionSafeCommands(t *testing.T) {
	var safe []string
	for name, cmd := range commands() {
		if cmd.SessionSafe {
			safe = append(safe, name)
		}
	}
	slices.Sort(safe)
	if want := []string{"manifest", "sandbox", "version"}; !slices.Equal(safe, want) {
		t.Errorf("session-safe commands = %v, want %v", safe, want)
	}
}

func TestRunRefusesCommandsInASessionThatHidesConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Chdir(t.TempDir())
	configDir := filepath.Join(home, ".config", "omac")
	t.Setenv(pathutil.HiddenConfigDirsEnv, configDir)

	for _, args := range [][]string{{"provenance"}, {"list"}, {"sandbox", "run", "--", "true"}, {"sandbox", "new-verb"}} {
		if code := Run(args, "test"); code != ExitPrerequisiteMissing {
			t.Errorf("omac %s: exit code = %d, want %d", strings.Join(args, " "), code, ExitPrerequisiteMissing)
		}
	}
	for _, args := range [][]string{{"version"}, {"list", "--help"}, {"sandbox", "help"}, {"sandbox", "stage2"}} {
		if code := Run(args, "test"); code == ExitPrerequisiteMissing {
			t.Errorf("omac %s was refused in the session", strings.Join(args, " "))
		}
	}
	assertExists(t, configDir, false)
}

func TestRunAllowsCommandsWhenTheSessionHidesAnotherConfigFolder(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	t.Setenv(pathutil.HiddenConfigDirsEnv, filepath.Join(t.TempDir(), ".config", "omac"))

	if code := Run([]string{"list"}, "test"); code != ExitOK {
		t.Errorf("omac list with its own HOME: exit code = %d, want %d", code, ExitOK)
	}
}

func TestRefuseHiddenConfigNamesTheFolderAndTheWayOut(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	configDir := filepath.Join(home, ".config", "omac")
	t.Setenv(pathutil.HiddenConfigDirsEnv, configDir)

	var stderr bytes.Buffer
	if !refuseHiddenConfig("provenance", &stderr) {
		t.Fatal("refuseHiddenConfig did not refuse")
	}
	for _, want := range []string{configDir, "omac provenance:", "Run this command in a terminal outside the omac session"} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("message lacks %q:\n%s", want, stderr.String())
		}
	}

	t.Setenv(pathutil.HiddenConfigDirsEnv, "")
	stderr.Reset()
	if refuseHiddenConfig("provenance", &stderr) || stderr.Len() != 0 {
		t.Errorf("refused outside a session: %q", stderr.String())
	}
}
