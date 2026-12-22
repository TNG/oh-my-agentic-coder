package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/appdata"
	"github.com/TNG/oh-my-agentic-coder/internal/config"
	"github.com/TNG/oh-my-agentic-coder/internal/facade"
	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

// wireForTest runs the real launch wiring for the named launcher profile
// ("" = the config default) and returns the facade plus any warnings.
func wireForTest(t *testing.T, launcherProfile string, noSandbox bool) (*facade.Facade, []string) {
	t.Helper()
	return wireModeForTest(t, launcherProfile, noSandbox, false)
}

func wireModeForTest(t *testing.T, launcherProfile string, noSandbox, learnMode bool) (*facade.Facade, []string) {
	t.Helper()
	plan, err := resolveSandboxPlan(config.DefaultLauncherConfig(), launcherProfile)
	if err != nil {
		t.Fatalf("resolveSandboxPlan(%q): %v", launcherProfile, err)
	}
	f := facade.New("", "", nil, 0, 0, "", "test")
	var warnings []string
	wireFacadeSandbox(f, noSandbox, learnMode, plan, "", func(format string, args ...any) {
		warnings = append(warnings, fmt.Sprintf(format, args...))
	})
	return f, warnings
}

// TestWireFacadeSandboxDefaultProfileWiresChecker is the regression guard
// for #173: the default launch resolves the LAUNCHER profile "builtin",
// whose POLICY ref is "default". Feeding the launcher name to the policy
// resolver (what wireFacadeSandbox used to do) always failed, leaving
// ProtectedPathChecker nil and GET /sandbox/denied answering 404 on every
// default `omac start` / `omac serve` — the endpoint's whole purpose is to
// distinguish a sandbox denial from a missing file.
func TestWireFacadeSandboxDefaultProfileWiresChecker(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	f, warnings := wireForTest(t, "", false)

	if len(warnings) != 0 {
		t.Errorf("default profile must wire cleanly; got warnings: %v", warnings)
	}
	if f.ProtectedPathChecker == nil {
		t.Fatal("ProtectedPathChecker is nil; GET /sandbox/denied would 404 on a default launch")
	}
	// A baseline-protected path must be recognized, so the agent gets a
	// real answer rather than a 404.
	creds := filepath.Join(home, ".aws", "credentials")
	rule, ok := f.ProtectedPathChecker.IsProtected(creds)
	if !ok {
		t.Errorf("IsProtected(%q) = false; baseline credentials path must be protected", creds)
	}
	if rule != "baseline" {
		t.Errorf("rule = %q, want baseline", rule)
	}
	if _, ok := f.ProtectedPathChecker.IsProtected(filepath.Join(home, "code", "main.go")); ok {
		t.Error("an ordinary path must not be reported as protected")
	}
	if f.IntentRegistry == nil {
		t.Error("IntentRegistry is nil; POST /sandbox/intent would 503")
	}
}

// TestWireFacadeSandboxFollowsTheDataScope: in the workdir data scope the
// sandbox grants the agent its own folder below <data home>/omac, so the
// facade must not report that folder as blocked; in the global scope the
// whole folder is blocked. The data home is reached through a link, as the
// launch names the data folder by its resolved path.
func TestWireFacadeSandboxFollowsTheDataScope(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	base := pathutil.Canonical(t.TempDir())
	link := filepath.Join(t.TempDir(), "data-home")
	if err := os.Symlink(base, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_DATA_HOME", link)
	workdir := t.TempDir()
	own := appdata.WorkdirDataDir(base, workdir)
	rel, err := filepath.Rel(base, own)
	if err != nil {
		t.Fatal(err)
	}
	ownFile := filepath.Join(own, "opencode", "auth.json")
	ownFileViaLink := filepath.Join(link, rel, "opencode", "auth.json")

	for _, tc := range []struct {
		name string
		data appdata.Source
		want map[string]bool
	}{
		{"workdir scope", appdata.Source{Dir: own, Isolated: true}, map[string]bool{ownFile: false, ownFileViaLink: false}},
		{"global scope", appdata.Source{Dir: base}, map[string]bool{ownFileViaLink: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := sandboxPlan{Native: true, Policy: &sandboxprofile.Profile{}, Data: tc.data}
			f := facade.New("", "", nil, 0, 0, "", "test")
			wireFacadeSandbox(f, false, false, plan, workdir, func(format string, args ...any) {
				t.Errorf("unexpected warning: "+format, args...)
			})
			for path, want := range tc.want {
				if rule, blocked := f.ProtectedPathChecker.IsProtected(path); blocked != want {
					t.Errorf("IsProtected(%s) = %v (rule %q), want %v", path, blocked, rule, want)
				}
			}
		})
	}
}

// TestWireFacadeSandboxAppliesDenialFacadeNote: denial.facade_note from the
// resolved POLICY profile must reach f.DenialNote — it never did while the
// resolution failed.
func TestWireFacadeSandboxAppliesDenialFacadeNote(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	const note = "custom note from the profile"
	stageProfile(t, home, `{"meta": {"name": "default"}, "denial": {"facade_note": "`+note+`"}}`)

	f, warnings := wireForTest(t, "", false)

	if len(warnings) != 0 {
		t.Errorf("unexpected warnings: %v", warnings)
	}
	if f.DenialNote != note {
		t.Errorf("DenialNote = %q, want %q", f.DenialNote, note)
	}
}

// TestWireFacadeSandboxOpaqueLauncherDisablesEndpoint: an external launcher
// (no omac policy to read) leaves the endpoint off — but the warning now says
// why, instead of reporting a bogus resolve failure for a policy file that
// was never meant to exist.
func TestWireFacadeSandboxOpaqueLauncherDisablesEndpoint(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	f, warnings := wireForTest(t, "no-sandbox-debug", false)

	if f.ProtectedPathChecker != nil {
		t.Error("an opaque launcher must not get a protected-path checker")
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "no-sandbox-debug") {
		t.Errorf("expected one warning naming the launcher profile; got %v", warnings)
	}
	if f.IntentRegistry == nil {
		t.Error("IntentRegistry must be wired regardless of the sandbox backend")
	}
}

// TestWireFacadeSandboxNoSandboxIsSilent: with --no-sandbox there is no
// sandbox to describe, so the checker stays nil and nothing is warned.
func TestWireFacadeSandboxNoSandboxIsSilent(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	f, warnings := wireForTest(t, "", true)

	if f.ProtectedPathChecker != nil {
		t.Error("--no-sandbox must not wire a protected-path checker")
	}
	if len(warnings) != 0 {
		t.Errorf("--no-sandbox must not warn; got %v", warnings)
	}
	if f.IntentRegistry == nil {
		t.Error("IntentRegistry must be wired even without a sandbox")
	}
}

// TestWireFacadeSandboxLearnModeProtectsNothing: `omac serve --learn` lifts
// every filesystem restriction in the child (Grants.withUnrestrictedFilesystem
// drops ProtectedPaths and grants "/"), so the endpoint must not report the
// profile's static set — that would tell the agent a genuinely missing file
// was blocked by the sandbox, inverting the very confusion the endpoint
// exists to remove.
func TestWireFacadeSandboxLearnModeProtectsNothing(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	f, warnings := wireModeForTest(t, "", false, true)

	if len(warnings) != 0 {
		t.Errorf("learn mode must not warn; got %v", warnings)
	}
	if f.ProtectedPathChecker == nil {
		t.Fatal("learn mode should still answer the endpoint (with denied:false), not 404")
	}
	creds := filepath.Join(home, ".aws", "credentials")
	if rule, ok := f.ProtectedPathChecker.IsProtected(creds); ok {
		t.Errorf("IsProtected(%q) = (%q, true) under --learn; nothing is protected in a learn session", creds, rule)
	}
}

// TestWireFacadeSandboxAnchorsRelativeDenyAtWorkdir runs omac from another
// folder: the facade must report a relative deny where the sandbox applies
// it, below the workdir.
func TestWireFacadeSandboxAnchorsRelativeDenyAtWorkdir(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	workdir := t.TempDir()
	processDir := t.TempDir()
	t.Chdir(processDir)
	plan := sandboxPlan{Native: true, Policy: &sandboxprofile.Profile{
		Filesystem: sandboxprofile.Filesystem{Deny: []string{"rel-deny/secret"}},
	}}
	f := facade.New("", "", nil, 0, 0, "", "test")
	wireFacadeSandbox(f, false, false, plan, workdir, func(format string, args ...any) {
		t.Errorf("unexpected warning: "+format, args...)
	})

	if _, ok := f.ProtectedPathChecker.IsProtected(filepath.Join(workdir, "rel-deny", "secret")); !ok {
		t.Error("the deny below the workdir is not reported as protected")
	}
	if rule, ok := f.ProtectedPathChecker.IsProtected(filepath.Join(processDir, "rel-deny", "secret")); ok {
		t.Errorf("the deny is reported below the process folder (rule %q)", rule)
	}
}
