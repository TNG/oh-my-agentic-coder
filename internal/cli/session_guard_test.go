package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
)

// See the hidden-config guard in docs/contributing/guards.md.
func TestSessionSafeCommands(t *testing.T) {
	registry := commands()
	var safe []string
	for name, cmd := range registry {
		if cmd.InSession != nil {
			safe = append(safe, name)
		}
	}
	slices.Sort(safe)
	if want := []string{"manifest", "sandbox", "version"}; !slices.Equal(safe, want) {
		t.Errorf("commands declaring a session predicate = %v, want %v", safe, want)
	}
	for _, name := range []string{"manifest", "version"} {
		if !registry[name].allowedInSession(nil) {
			t.Errorf("omac %s is not allowed in a session", name)
		}
	}
}

func TestSandboxAllowedInSession(t *testing.T) {
	cmd := commands()["sandbox"]
	for _, tc := range []struct {
		verb string
		want bool
	}{
		{verb: "stage2", want: true},
		{verb: "run"},
		{verb: "new-verb"},
		// "help" is answered by Command.Usage before Run asks the predicate.
		{verb: "help"},
	} {
		t.Run(tc.verb, func(t *testing.T) {
			if got := cmd.allowedInSession([]string{tc.verb}); got != tc.want {
				t.Errorf("allowedInSession = %t, want %t", got, tc.want)
			}
		})
	}
}

// A bare "help" reaches Command.Usage, so the command table is the single
// place that knows which commands have that verb. Pin both the set and the
// behaviour, in a session that would refuse the command without it.
func TestHelpVerbFollowsTheCommandTable(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Chdir(t.TempDir())
	t.Setenv(pathutil.HiddenConfigDirsEnv, filepath.Join(home, ".config", "omac"))

	var withUsage []string
	for name, cmd := range commands() {
		if cmd.Usage == nil {
			continue
		}
		withUsage = append(withUsage, name)
		if code := Run([]string{name, "help"}, "test"); code != ExitOK {
			t.Errorf("omac %s help: exit code = %d, want %d", name, code, ExitOK)
		}
	}
	slices.Sort(withUsage)
	if want := []string{"approvals", "cache", "desktop", "plugin", "sandbox"}; !slices.Equal(withUsage, want) {
		t.Errorf("commands declaring a help verb = %v, want %v", withUsage, want)
	}
}

// Help that the user asked for belongs on stdout; only a misuse response
// goes to stderr, as every other help request in the CLI does.
func TestHelpVerbWritesToStdout(t *testing.T) {
	for name, cmd := range commands() {
		if cmd.Usage == nil {
			continue
		}
		outF, err := os.CreateTemp(t.TempDir(), "out")
		if err != nil {
			t.Fatal(err)
		}
		errF, err := os.CreateTemp(t.TempDir(), "err")
		if err != nil {
			t.Fatal(err)
		}
		cmd.Usage(&Env{Stdout: outF, Stderr: errF})
		out, err := os.ReadFile(outF.Name())
		if err != nil {
			t.Fatal(err)
		}
		errOut, err := os.ReadFile(errF.Name())
		if err != nil {
			t.Fatal(err)
		}
		if len(out) == 0 {
			t.Errorf("omac %s help wrote nothing to stdout", name)
		}
		if len(errOut) != 0 {
			t.Errorf("omac %s help wrote to stderr: %q", name, errOut)
		}
	}
}

func TestRunRefusesCommandsInASessionThatHidesConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Chdir(t.TempDir())
	configDir := filepath.Join(home, ".config", "omac")
	t.Setenv(pathutil.HiddenConfigDirsEnv, configDir)

	for _, args := range [][]string{
		{"provenance"}, {"doctor"}, {"list"}, {"list", "help"}, {"update"}, {"desktop", "cleanup"},
		{"sandbox"}, {"sandbox", "run", "--", "true"}, {"sandbox", "run", "--", "true", "--help"},
		{"sandbox", "new-verb"},
	} {
		if code := Run(args, "test"); code != ExitPrerequisiteMissing {
			t.Errorf("omac %s: exit code = %d, want %d", strings.Join(args, " "), code, ExitPrerequisiteMissing)
		}
	}
	for _, args := range [][]string{
		{"version"}, {"list", "--help"}, {"sandbox", "help"},
		{"desktop", "help"}, {"cache", "help"}, {"approvals", "help"}, {"plugin", "help"},
	} {
		if code := Run(args, "test"); code != ExitOK {
			t.Errorf("omac %s: exit code = %d, want %d", strings.Join(args, " "), code, ExitOK)
		}
	}
	if code := Run([]string{"sandbox", "stage2"}, "test"); code != ExitSandboxAbnormal {
		t.Errorf("omac sandbox stage2 without arguments: exit code = %d, want %d", code, ExitSandboxAbnormal)
	}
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
	if !refuseHiddenConfig("sandbox verb\nname", &stderr) {
		t.Fatal("refuseHiddenConfig did not refuse")
	}
	for _, want := range []string{configDir, `"sandbox verb\nname": this command cannot run in this omac session`, "Run this command in a terminal outside the omac session"} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("message lacks %q:\n%s", want, stderr.String())
		}
	}
	if lines := strings.Count(stderr.String(), "\n"); lines != 2 {
		t.Errorf("refusal has %d lines, want 2: %q", lines, stderr.String())
	}

	t.Setenv(pathutil.HiddenConfigDirsEnv, "")
	stderr.Reset()
	if refuseHiddenConfig("provenance", &stderr) || stderr.Len() != 0 {
		t.Errorf("refused outside a session: %q", stderr.String())
	}
}
