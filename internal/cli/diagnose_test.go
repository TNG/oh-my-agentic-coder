package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/audit"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxrun"
)

// writeAuditFixture writes a JSONL audit trail at the default path under the
// isolated HOME and returns nothing; callers isolateHome(t) first.
func writeAuditFixture(t *testing.T, lines ...string) {
	t.Helper()
	path, _ := audit.DefaultPath()
	writeAuditTrailAt(t, path, lines...)
}

// writeAuditTrailAt writes a JSONL audit trail at an explicit path, for
// trails omac no longer reads (the pre-redirect location).
func writeAuditTrailAt(t *testing.T, path string, lines ...string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// writeProfileFixture writes a default sandbox profile at its resolved path
// under the isolated HOME; callers isolateHome(t) first.
func writeProfileFixture(t *testing.T, json string) {
	t.Helper()
	path, err := sandboxprofile.ProfilePath("default")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(json), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDiagnoseSurfacesBlockedHostAndHint(t *testing.T) {
	isolateHome(t)
	// A profile with an unused allow entry, so there is one advisory to
	// collapse alongside the blocked-host problem.
	writeProfileFixture(t, `{"meta":{"name":"default"},"network":{"mode":"filtered","allow_domain":["unused.example"],"network_prompt":{"enabled":false}}}`)
	writeAuditFixture(t,
		`{"ts":"2026-07-18T10:00:00Z","run_id":"r1","type":"session.start"}`,
		`{"ts":"2026-07-18T10:00:01Z","run_id":"r1","type":"net.decision","host":"registry.npmjs.org","port":443,"allow":false,"source":"allowlist"}`,
		`{"ts":"2026-07-18T10:00:02Z","run_id":"r1","type":"net.decision","host":"registry.npmjs.org","port":443,"allow":false,"source":"allowlist"}`,
	)

	env, out, _, drain := newPipeEnv(t, "")
	env.Workdir = t.TempDir()
	code := runDiagnose(nil, env)
	drain()

	if code != ExitOK {
		t.Fatalf("code=%d, want ExitOK", code)
	}
	s := out.String()
	if !strings.Contains(s, "registry.npmjs.org") {
		t.Fatalf("blocked host not surfaced:\n%s", s)
	}
	if !strings.Contains(s, "2/2 connection(s) blocked") {
		t.Fatalf("blocked count not shown in status line:\n%s", s)
	}
	if !strings.Contains(s, "What to look at:") || !strings.Contains(s, "is not in any allow rule") {
		t.Fatalf("actionable problem not surfaced:\n%s", s)
	}
	// The dead-rule note (example.com unused) is an advisory: collapsed, not
	// dumped inline — keeping the default view focused.
	if strings.Contains(s, "matched no traffic") {
		t.Fatalf("advisory should be collapsed by default, not shown inline:\n%s", s)
	}
	if !strings.Contains(s, "advisory note(s)") {
		t.Fatalf("advisory collapse summary missing:\n%s", s)
	}
}

func TestDiagnoseVerboseExpandsAdvisoriesAndConfig(t *testing.T) {
	isolateHome(t)
	writeAuditFixture(t,
		`{"ts":"2026-07-18T10:00:00Z","run_id":"r1","type":"session.start"}`,
		`{"ts":"2026-07-18T10:00:01Z","run_id":"r1","type":"net.decision","host":"registry.npmjs.org","port":443,"allow":false,"source":"allowlist"}`,
	)
	env, out, _, drain := newPipeEnv(t, "")
	env.Workdir = t.TempDir()
	runDiagnose([]string{"-v"}, env)
	drain()
	s := out.String()
	if !strings.Contains(s, "Effective network policy") {
		t.Fatalf("-v should show the effective config:\n%s", s)
	}
	if !strings.Contains(s, "audit trail:") {
		t.Fatalf("-v should show log paths:\n%s", s)
	}
}

func TestDiagnoseNoTrailIsGraceful(t *testing.T) {
	isolateHome(t)
	env, out, _, drain := newPipeEnv(t, "")
	env.Workdir = t.TempDir()
	code := runDiagnose(nil, env)
	drain()

	if code != ExitOK {
		t.Fatalf("code=%d, want ExitOK when no trail exists", code)
	}
	if !strings.Contains(out.String(), "no audit trail yet") {
		t.Fatalf("missing friendly no-trail note:\n%s", out.String())
	}
}

// XDG_STATE_HOME redirects omac's logs to a fresh directory; when the
// pre-redirect trail and sandbox log still exist, diagnose must point at
// them instead of only claiming there is no trail yet.
func TestDiagnosePointsAtPreRedirectLogs(t *testing.T) {
	isolateHome(t)
	legacyTrail, _ := audit.HomeDefaultPath()
	writeAuditTrailAt(t, legacyTrail, `{}`)
	legacyLog, err := sandboxrun.LegacyDiagLogPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(legacyLog), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyLog, []byte("2026-07-18 10:00:01 INFO  net   DENY tracker.example:443 (deny_domain)\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	env, out, _, drain := newPipeEnv(t, "")
	env.Workdir = t.TempDir()
	code := runDiagnose(nil, env)
	drain()

	if code != ExitOK {
		t.Fatalf("code=%d, want ExitOK", code)
	}
	got := out.String()
	for _, want := range []string{legacyTrail, legacyLog} {
		if !strings.Contains(got, want) {
			t.Errorf("diagnose output lacks the pre-redirect path %q:\n%s", want, got)
		}
	}
}

// A configured audit.path moves the trail; when that file does not exist
// yet but runs from before the move still sit at the platform default,
// diagnose must give the generic no-trail note, not blame an
// XDG_STATE_HOME redirect the user never set.
func TestDiagnoseCustomAuditPathGetsNoRedirectNote(t *testing.T) {
	isolateHome(t)
	// Unset the redirect so the default and the pre-redirect location are
	// the same path — the layout whose surviving trail used to trigger the
	// wrong XDG claim next to a custom path.
	t.Setenv("XDG_STATE_HOME", "")
	legacyTrail, _ := audit.HomeDefaultPath()
	writeAuditTrailAt(t, legacyTrail, `{}`)

	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	customTrail := filepath.Join(t.TempDir(), "moved", "audit.jsonl")
	configPath := filepath.Join(home, ".config", "omac", "config.yaml")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	configText := fmt.Sprintf("audit:\n  enabled: true\n  path: %q\n", customTrail)
	if err := os.WriteFile(configPath, []byte(configText), 0o600); err != nil {
		t.Fatal(err)
	}

	env, out, _, drain := newPipeEnv(t, "")
	env.Workdir = t.TempDir()
	code := runDiagnose(nil, env)
	drain()

	if code != ExitOK {
		t.Fatalf("code=%d, want ExitOK\n%s", code, out.String())
	}
	got := out.String()
	if !strings.Contains(got, "no audit trail yet") {
		t.Errorf("missing the generic no-trail note:\n%s", got)
	}
	if strings.Contains(got, "XDG_STATE_HOME redirects") {
		t.Errorf("diagnose blames an XDG_STATE_HOME redirect for a trail that a configured audit.path moved:\n%s", got)
	}
}

func TestDiagnoseJSONIsValid(t *testing.T) {
	isolateHome(t)
	writeAuditFixture(t,
		`{"ts":"2026-07-18T10:00:00Z","run_id":"r1","type":"session.start"}`,
		`{"ts":"2026-07-18T10:00:01Z","run_id":"r1","type":"net.decision","host":"a.example","port":443,"allow":false,"source":"allowlist"}`,
	)
	env, out, _, drain := newPipeEnv(t, "")
	env.Workdir = t.TempDir()
	code := runDiagnose([]string{"--json"}, env)
	drain()

	if code != ExitOK {
		t.Fatalf("code=%d", code)
	}
	var got struct {
		Report struct {
			Denied  int `json:"denied"`
			Blocked []struct {
				Host string `json:"host"`
			} `json:"blocked"`
		} `json:"report"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, out.String())
	}
	if got.Report.Denied != 1 {
		t.Fatalf("want denied=1, got %d", got.Report.Denied)
	}
	if len(got.Report.Blocked) != 1 || got.Report.Blocked[0].Host != "a.example" {
		t.Fatalf("want blocked[0].host=a.example, got %+v", got.Report.Blocked)
	}
}

// Probe of a hard-deny host is definitive regardless of prompt config.
func TestDiagnoseProbeHardDeny(t *testing.T) {
	isolateHome(t)
	env, out, _, drain := newPipeEnv(t, "")
	env.Workdir = t.TempDir()
	code := runDiagnose([]string{"--probe", "169.254.169.254"}, env)
	drain()

	if code != ExitOK {
		t.Fatalf("code=%d", code)
	}
	s := out.String()
	if !strings.Contains(s, "HTTP(S) via proxy: DENY") || !strings.Contains(s, "hard-deny") {
		t.Fatalf("hard-deny probe should DENY the proxy path:\n%s", s)
	}
	if !strings.Contains(s, "raw TCP") {
		t.Fatalf("remote probe should also report the raw-TCP path:\n%s", s)
	}
}

// A raw-TCP tool (SSH, DB) uses allow_tcp_connect, not the proxy. The probe
// must report that path independently so `git@host` (SSH:22) is diagnosable.
func TestDiagnoseProbeRawTCP(t *testing.T) {
	isolateHome(t)
	writeProfileFixture(t, `{"meta":{"name":"default"},"network":{"mode":"filtered","allow_tcp_connect":[22]}}`)
	env, out, _, drain := newPipeEnv(t, "")
	env.Workdir = t.TempDir()
	code := runDiagnose([]string{"--probe", "github.com:22"}, env)
	drain()
	if code != ExitOK {
		t.Fatalf("code=%d", code)
	}
	s := out.String()
	if !strings.Contains(s, "raw TCP (SSH/DB):  ALLOW") {
		t.Fatalf("port 22 in allow_tcp_connect should ALLOW the raw-TCP path:\n%s", s)
	}
}

// On the default profile an unlisted host has no static rule and the prompt
// is enabled, so the probe reports the interactive-prompt outcome rather
// than a misleading allow/deny.
func TestDiagnoseProbeUnlistedHostReportsPrompt(t *testing.T) {
	isolateHome(t)
	env, out, _, drain := newPipeEnv(t, "")
	env.Workdir = t.TempDir()
	code := runDiagnose([]string{"--probe", "example.com:443"}, env)
	drain()

	if code != ExitOK {
		t.Fatalf("code=%d", code)
	}
	if !strings.Contains(out.String(), "HTTP(S) via proxy: PROMPT") {
		t.Fatalf("unlisted host on default profile should report PROMPT on the proxy path:\n%s", out.String())
	}
}

// Diagnose is read-only: it must not scaffold default.json in a fresh
// home that has no profile yet. (Regression guard: an earlier version
// called the mutating sandboxprofile.Resolve, which wrote the file.)
func TestDiagnoseDoesNotScaffoldProfileInFreshHome(t *testing.T) {
	isolateHome(t)
	env, _, _, drain := newPipeEnv(t, "")
	env.Workdir = t.TempDir()
	_ = runDiagnose([]string{}, env)
	drain()

	defaultPath, err := sandboxprofile.ProfilePath("default")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(defaultPath); !os.IsNotExist(err) {
		t.Errorf("diagnose scaffolded %s in a fresh home; must be read-only", defaultPath)
	}
}

// Under --run all, the JSON view must not report a single run's exit
// code under a scope labeled "all runs" — it would mislead consumers.
func TestDiagnoseJSONRunAllOmitsExitCode(t *testing.T) {
	isolateHome(t)
	writeAuditFixture(t,
		`{"ts":"2026-07-18T10:00:00Z","run_id":"r1","type":"session.start"}`,
		`{"ts":"2026-07-18T10:00:01Z","run_id":"r1","type":"session.stop","exit_code":2}`,
		`{"ts":"2026-07-18T11:00:00Z","run_id":"r2","type":"session.start"}`,
		`{"ts":"2026-07-18T11:00:01Z","run_id":"r2","type":"session.stop","exit_code":0}`,
	)
	env, out, _, drain := newPipeEnv(t, "")
	env.Workdir = t.TempDir()
	code := runDiagnose([]string{"--json", "--run", "all"}, env)
	drain()

	if code != ExitOK {
		t.Fatalf("code=%d", code)
	}
	var got struct {
		RunScope string `json:"run_scope"`
		ExitCode *int   `json:"exit_code"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, out.String())
	}
	if got.RunScope != "all" {
		t.Fatalf("want run_scope=all, got %q", got.RunScope)
	}
	if got.ExitCode != nil {
		t.Fatalf("want exit_code omitted under --run all, got %d", *got.ExitCode)
	}
}

// A stat error other than "does not exist" must not count as a missing
// current log: the note would point at the legacy path although the current
// log may be there, only unreadable. A regular file where the current log's
// directory should be produces ENOTDIR, a non-NotExist error, without
// relying on file permissions.
func TestPreRedirectPathIgnoresNonNotExistError(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "legacy.jsonl")
	if err := os.WriteFile(legacy, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	notADir := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(notADir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(notADir, "audit.jsonl")

	if got, ok := preRedirectPath(current, legacy); ok {
		t.Fatalf("preRedirectPath(%q, %q) = %q, true; want false for a stat error that is not NotExist", current, legacy, got)
	}
}

// A profile omac cannot load must not silence diagnose: it reports the
// profile problem first and still shows what the audit trail alone tells.
func TestDiagnoseReportsUnloadableProfileAndKeepsGoing(t *testing.T) {
	isolateHome(t)
	writeProfileFixture(t, `{"meta":{"name":"default"},"mcp":{}}`)
	writeAuditFixture(t,
		`{"ts":"2026-07-18T10:00:00Z","run_id":"r1","type":"session.start"}`,
		`{"ts":"2026-07-18T10:00:01Z","run_id":"r1","type":"net.decision","host":"registry.npmjs.org","port":443,"allow":false,"source":"dns"}`,
		`{"ts":"2026-07-18T10:00:02Z","run_id":"r1","type":"session.stop","exit_code":1}`,
	)

	env, out, _, drain := newPipeEnv(t, "")
	env.Workdir = t.TempDir()
	code := runDiagnose([]string{"-v"}, env)
	drain()

	// Like `omac doctor`, diagnose reports the profile problem without
	// failing, so a script can still read the report.
	if code != ExitOK {
		t.Fatalf("code=%d, want ExitOK", code)
	}
	s := out.String()
	for _, want := range []string{
		"last run exited 1",
		"unknown network mode (profile not loaded)",
		"1/1 connection(s) blocked",
		"registry.npmjs.org",
		"The sandbox profile could not be loaded",
		`unknown field "mcp"`,
		"Some hosts failed DNS resolution",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("output lacks %q:\n%s", want, s)
		}
	}
	// Without a policy, a "not in any allow rule" verdict would be a guess.
	if strings.Contains(s, "not in any allow rule") || strings.Contains(s, "Effective network policy") {
		t.Errorf("policy-based findings shown although no policy was loaded:\n%s", s)
	}
}

func TestDiagnoseJSONCarriesProfileError(t *testing.T) {
	isolateHome(t)
	writeProfileFixture(t, `{"mcp":{}}`)
	writeAuditFixture(t,
		`{"ts":"2026-07-18T10:00:00Z","run_id":"r1","type":"session.start"}`,
		`{"ts":"2026-07-18T10:00:01Z","run_id":"r1","type":"net.decision","host":"a.example","port":443,"allow":false,"source":"allowlist"}`,
	)
	env, out, _, drain := newPipeEnv(t, "")
	env.Workdir = t.TempDir()
	code := runDiagnose([]string{"--json"}, env)
	drain()

	if code != ExitOK {
		t.Fatalf("code=%d, want ExitOK", code)
	}
	var got struct {
		ProfileError string           `json:"profile_error"`
		Policy       *json.RawMessage `json:"policy"`
		Report       struct {
			Blocked []struct {
				Host string `json:"host"`
			} `json:"blocked"`
		} `json:"report"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, out.String())
	}
	if !strings.Contains(got.ProfileError, `unknown field "mcp"`) {
		t.Errorf("profile_error=%q, want the parse error", got.ProfileError)
	}
	if got.Policy != nil {
		t.Errorf("policy=%s, want it omitted when the profile did not load", *got.Policy)
	}
	if len(got.Report.Blocked) != 1 || got.Report.Blocked[0].Host != "a.example" {
		t.Errorf("blocked=%+v, want a.example from the audit trail", got.Report.Blocked)
	}
}

// --probe answers a question about the policy, so without one it can only
// report why the profile did not load.
func TestDiagnoseProbeFailsOnUnloadableProfile(t *testing.T) {
	isolateHome(t)
	writeProfileFixture(t, `{"mcp":{}}`)
	env, _, errOut, drain := newPipeEnv(t, "")
	env.Workdir = t.TempDir()
	code := runDiagnose([]string{"--probe", "example.com"}, env)
	drain()

	if code != ExitConfigInvalid {
		t.Fatalf("code=%d, want ExitConfigInvalid", code)
	}
	if !strings.Contains(errOut.String(), `unknown field "mcp"`) {
		t.Fatalf("stderr lacks the parse error:\n%s", errOut.String())
	}
}
