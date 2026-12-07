package cli

// The consolidated refusal report and its exit-code priority rule had NO test
// before issue #174: they were inline in a 769-line runLaunch, reachable only
// by launching a harness, so `grep "refusing to start\|ExitSecretRefused"`
// across every _test.go returned nothing. Extracting renderSkillRefusal as a
// pure function over (writer, problems) is what makes these assertions possible.

import (
	"bytes"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/skillstate"
)

func render(problems []skillstate.Problem) (string, int) {
	var buf bytes.Buffer
	code := renderSkillRefusal(&buf, "omac start", problems)
	return buf.String(), code
}

// TestRenderSkillRefusalNoProblems: a clean preflight prints nothing and does
// not claim a refusal.
func TestRenderSkillRefusalNoProblems(t *testing.T) {
	out, code := render(nil)
	if out != "" {
		t.Errorf("output = %q, want empty", out)
	}
	if code != ExitOK {
		t.Errorf("code = %d, want ExitOK", code)
	}
}

// TestRenderSkillRefusalEveryKind checks that each problem class gets a section
// naming both the affected skill and its remedy. A class rendered without its
// fix string is the failure mode that sends a user to the docs.
func TestRenderSkillRefusalEveryKind(t *testing.T) {
	cases := []struct {
		name    string
		problem skillstate.Problem
		want    []string
		banned  []string
	}{
		{
			name: "meta broken",
			problem: skillstate.Problem{Kind: skillstate.MetaBroken, Skill: "alpha",
				Detail: "yaml: line 3: bad", Fix: "omac register alpha --force"},
			want: []string{"omac.yaml broken", "alpha", "yaml: line 3: bad", "omac register alpha --force"},
		},
		{
			name: "bundle drift",
			problem: skillstate.Problem{Kind: skillstate.BundleDrift, Skill: "bravo",
				Detail: "files changed since register", Fix: "omac register bravo --force"},
			// The remedy is review-then-re-register. The drift-acceptance
			// flag must NOT be recommended: a change the user did not make
			// may have been written inside the sandbox.
			want: []string{"files changed since register", "code and SKILL.md instructions are untrusted", "review it on the host",
				"inside the sandbox", "bravo",
				"re-register", "omac register bravo --force"},
			banned: []string{"--accept-skill-changes"},
		},
		{
			name: "missing secret",
			problem: skillstate.Problem{Kind: skillstate.MissingSecret, Skill: "charlie", Field: "TOKEN",
				Detail: "required secret missing", Fix: "omac secrets set charlie TOKEN"},
			want: []string{"required secret missing", "charlie/TOKEN", "omac secrets set charlie TOKEN"},
		},
		{
			name: "invalid secret",
			problem: skillstate.Problem{Kind: skillstate.InvalidSecret, Skill: "delta", Field: "TOKEN",
				Detail: "value for TOKEN does not match /^tngai_/", Fix: "fix the exported value, or run omac secrets set delta TOKEN"},
			want: []string{"pattern validation", "--skip-secret-pattern", "delta/TOKEN",
				"does not match", "fix the exported value"},
		},
		{
			name: "missing field",
			problem: skillstate.Problem{Kind: skillstate.MissingField, Skill: "echo", Field: "API_BASE",
				Detail: "required config field missing", Fix: "omac register echo --reprompt-fields"},
			want: []string{"required config field missing", "echo", "fields: API_BASE",
				"set them with", "omac register echo --reprompt-fields"},
		},
		{
			name: "keychain unavailable",
			problem: skillstate.Problem{Kind: skillstate.KeychainUnavailable, Skill: "foxtrot", Field: "TOKEN",
				Detail: "dbus: no session bus", Fix: "no Secret Service provider found — install gnome-keyring"},
			want: []string{"keychain unavailable", "foxtrot/TOKEN", "dbus: no session bus", "gnome-keyring"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, _ := render([]skillstate.Problem{c.problem})
			if !strings.Contains(out, "refusing to start, found 1 problem(s)") {
				t.Errorf("missing the header:\n%s", out)
			}
			for _, want := range c.want {
				if !strings.Contains(out, want) {
					t.Errorf("output missing %q:\n%s", want, out)
				}
			}
			for _, banned := range c.banned {
				if strings.Contains(out, banned) {
					t.Errorf("output must not contain %q:\n%s", banned, out)
				}
			}
		})
	}
}

// TestRenderSkillRefusalExitCodePriority locks the ordering: a dead keychain
// outranks a missing secret because `omac secrets set` cannot work until the
// backend does, and both outrank the config-invalid classes.
func TestRenderSkillRefusalExitCodePriority(t *testing.T) {
	keychainDown := skillstate.Problem{Kind: skillstate.KeychainUnavailable, Skill: "a", Field: "T", Detail: "no bus"}
	missingSecret := skillstate.Problem{Kind: skillstate.MissingSecret, Skill: "b", Field: "T", Fix: "omac secrets set b T"}
	invalidSecret := skillstate.Problem{Kind: skillstate.InvalidSecret, Skill: "c", Field: "T", Detail: "bad", Fix: "fix"}
	missingField := skillstate.Problem{Kind: skillstate.MissingField, Skill: "d", Field: "F", Fix: "omac register d --reprompt-fields"}
	drift := skillstate.Problem{Kind: skillstate.BundleDrift, Skill: "e", Fix: "omac register e --force"}
	metaBroken := skillstate.Problem{Kind: skillstate.MetaBroken, Skill: "f", Detail: "bad yaml"}

	cases := []struct {
		name     string
		problems []skillstate.Problem
		want     int
	}{
		{"drift alone is config-invalid", []skillstate.Problem{drift}, ExitConfigInvalid},
		{"broken meta alone is config-invalid", []skillstate.Problem{metaBroken}, ExitConfigInvalid},
		{"missing secret is refused", []skillstate.Problem{missingSecret}, ExitSecretRefused},
		{"invalid secret is refused", []skillstate.Problem{invalidSecret}, ExitSecretRefused},
		{"missing field is refused", []skillstate.Problem{missingField}, ExitSecretRefused},
		{"refused outranks config-invalid", []skillstate.Problem{drift, missingField}, ExitSecretRefused},
		{"keychain outranks refused", []skillstate.Problem{missingSecret, keychainDown}, ExitKeychainError},
		{"keychain outranks everything", []skillstate.Problem{drift, metaBroken, missingField, keychainDown}, ExitKeychainError},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, code := render(c.problems); code != c.want {
				t.Errorf("code = %d, want %d", code, c.want)
			}
		})
	}
}

// TestRenderSkillRefusalReportsEveryClassForOneSkill: start accumulates instead
// of returning on the first problem precisely so the user isn't sent round the
// loop N times for N problems. A skill hitting several classes must therefore
// appear in every relevant section, not just the first.
func TestRenderSkillRefusalReportsEveryClassForOneSkill(t *testing.T) {
	problems := []skillstate.Problem{
		{Kind: skillstate.BundleDrift, Skill: "alpha", Fix: "omac register alpha --force"},
		{Kind: skillstate.MissingSecret, Skill: "alpha", Field: "TOKEN", Fix: "omac secrets set alpha TOKEN"},
		{Kind: skillstate.MissingField, Skill: "alpha", Field: "API_BASE", Fix: "omac register alpha --reprompt-fields"},
	}
	out, code := render(problems)

	if !strings.Contains(out, "found 3 problem(s)") {
		t.Errorf("want all three counted:\n%s", out)
	}
	for _, want := range []string{
		"omac register alpha --force",
		"omac secrets set alpha TOKEN",
		"omac register alpha --reprompt-fields",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q — the user would need another round trip:\n%s", want, out)
		}
	}
	if code != ExitSecretRefused {
		t.Errorf("code = %d, want ExitSecretRefused", code)
	}
}

// TestRenderSkillRefusalGroupsFieldsPerSkill: one `omac register <skill>
// --reprompt-fields` run re-prompts ALL of a skill's fields, so printing the
// command once per field would imply it must be run repeatedly.
func TestRenderSkillRefusalGroupsFieldsPerSkill(t *testing.T) {
	problems := []skillstate.Problem{
		{Kind: skillstate.MissingField, Skill: "alpha", Field: "A", Fix: "omac register alpha --reprompt-fields"},
		{Kind: skillstate.MissingField, Skill: "alpha", Field: "B", Fix: "omac register alpha --reprompt-fields"},
		{Kind: skillstate.MissingField, Skill: "bravo", Field: "C", Fix: "omac register bravo --reprompt-fields"},
	}
	out, _ := render(problems)

	if !strings.Contains(out, "fields: A, B") {
		t.Errorf("want alpha's fields on one line:\n%s", out)
	}
	if n := strings.Count(out, "omac register alpha --reprompt-fields"); n != 1 {
		t.Errorf("alpha's fix printed %d times, want once:\n%s", n, out)
	}
	if !strings.Contains(out, "fields: C") {
		t.Errorf("want bravo's own line:\n%s", out)
	}
}

// TestRenderSkillRefusalOmitsAbsentSections: a preflight that hit one class must
// not print empty headers for the other five.
func TestRenderSkillRefusalOmitsAbsentSections(t *testing.T) {
	out, _ := render([]skillstate.Problem{
		{Kind: skillstate.MissingSecret, Skill: "alpha", Field: "TOKEN", Fix: "omac secrets set alpha TOKEN"},
	})
	for _, unwanted := range []string{
		"omac.yaml broken", "files changed since register", "pattern validation",
		"required config field missing", "keychain unavailable",
	} {
		if strings.Contains(out, unwanted) {
			t.Errorf("output should not contain the empty section %q:\n%s", unwanted, out)
		}
	}
}

// TestRenderSkillRefusalNoFixNoInvention: an opaque keychain failure (a macOS
// authorization denial) has no known remedy, so the report shows the cause
// rather than inventing advice like "install gnome-keyring" on a Mac.
func TestRenderSkillRefusalNoFixNoInvention(t *testing.T) {
	out, code := render([]skillstate.Problem{{
		Kind: skillstate.KeychainUnavailable, Skill: "alpha", Field: "TOKEN",
		Detail: "keychain get omac/alpha/TOKEN: authorization denied",
	}})
	if !strings.Contains(out, "authorization denied") {
		t.Errorf("want the raw cause:\n%s", out)
	}
	if strings.Contains(out, "Secret Service") || strings.Contains(out, "gnome-keyring") {
		t.Errorf("must not invent a remedy for an opaque failure:\n%s", out)
	}
	if strings.Contains(out, "— \n") || strings.HasSuffix(strings.TrimSpace(out), "—") {
		t.Errorf("dangling em dash from an empty Fix:\n%s", out)
	}
	if code != ExitKeychainError {
		t.Errorf("code = %d, want ExitKeychainError", code)
	}
}

// TestRenderSkillRefusalUsesPrefix: the same renderer serves `omac start`,
// `omac continue` and `omac resume`, so a failure surfaced via continue must not
// be mislabeled as start.
func TestRenderSkillRefusalUsesPrefix(t *testing.T) {
	var buf bytes.Buffer
	renderSkillRefusal(&buf, "omac continue", []skillstate.Problem{
		{Kind: skillstate.BundleDrift, Skill: "alpha", Fix: "omac register alpha --force"},
	})
	if !strings.HasPrefix(buf.String(), "omac continue: refusing to start") {
		t.Errorf("want the caller's prefix:\n%s", buf.String())
	}
}

// TestRenderSkillRefusalPrintsKeychainHintOnce: the keychain remedy is
// OS-derived, identical for every affected secret, and long. Repeating it per
// row would bury the list of affected secrets under a dozen copies of the same
// gnome-keyring instructions — and would break the grouping this renderer's doc
// comment promises.
func TestRenderSkillRefusalPrintsKeychainHintOnce(t *testing.T) {
	hint := "no Secret Service provider found — install and start one (e.g. gnome-keyring or kwalletd)"
	var problems []skillstate.Problem
	for _, skill := range []string{"alpha", "bravo", "charlie"} {
		for _, field := range []string{"TOKEN", "SECRET"} {
			problems = append(problems, skillstate.Problem{
				Kind: skillstate.KeychainUnavailable, Skill: skill, Field: field,
				Detail: "dbus: no session bus", Fix: hint,
			})
		}
	}
	out, code := render(problems)

	if n := strings.Count(out, hint); n != 1 {
		t.Errorf("hint printed %d times, want exactly 1:\n%s", n, out)
	}
	// Every affected secret is still named.
	for _, want := range []string{"alpha/TOKEN", "alpha/SECRET", "bravo/TOKEN", "charlie/SECRET"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if code != ExitKeychainError {
		t.Errorf("code = %d, want ExitKeychainError", code)
	}
}

func renderApproval(problems []skillstate.Problem) string {
	var buf bytes.Buffer
	renderApprovalRefusals(&buf, "omac start", problems)
	return buf.String()
}

// TestRenderApprovalRefusalsGroupsByClass (issue #514): spawn-gate refusals are
// one report with the remedy stated once per class and one labelled line per
// skill, instead of one ~250-character sentence per skill.
func TestRenderApprovalRefusalsGroupsByClass(t *testing.T) {
	out := renderApproval([]skillstate.Problem{
		{Kind: skillstate.SnapshotStale, Skill: "omac-gh", Fix: "omac register omac-gh"},
		{Kind: skillstate.SnapshotStale, Skill: "skill-marketplace", Fix: "omac register skill-marketplace --harness opencode --global"},
		{Kind: skillstate.NotApproved, Skill: "self-audit", Fix: "omac register self-audit --harness opencode"},
		{Kind: skillstate.SnapshotMissing, Skill: "gone", Fix: "omac register gone"},
		{Kind: skillstate.SpawnRefused, Skill: "odd", Detail: "cannot read the host approval store: boom"},
	})
	want := []string{
		"omac start: 5 skill(s) will not run this session. Run each command from a host terminal, outside the sandbox:",
		"\n  Registered before v0.13.1, snapshot must be rebuilt once for the new store format (see https://tng.github.io/oh-my-agentic-coder/troubleshooting#upgrading):\n" +
			"    omac-gh — rebuild with: omac register omac-gh\n" +
			"    skill-marketplace — rebuild with: omac register skill-marketplace --harness opencode --global\n",
		"\n  Current version not approved from a host terminal (new skill, or changed since it was registered):\n" +
			"    self-audit — re-register with: omac register self-audit --harness opencode\n",
		"\n  Snapshot missing from the host store:\n" +
			"    gone — rebuild with: omac register gone\n",
		"\n  Could not be checked (fix the cause, then relaunch):\n" +
			"    odd — cannot read the host approval store: boom\n",
		"\n  The session starts without them; the agent sees them listed as unavailable. Once registered, the running session picks them up.\n",
	}
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("output missing %q:\n%s", w, out)
		}
	}
	if strings.Count(out, "host terminal") != 2 {
		t.Errorf("the remedy sentence must appear once in the header and once in a section header, not per skill:\n%s", out)
	}
	if strings.Contains(out, "refusing to start") {
		t.Errorf("the launch continues; the report must not claim a refusal to start:\n%s", out)
	}
}

func TestRenderApprovalRefusalsOmitsAbsentSectionsAndCountsSkills(t *testing.T) {
	if out := renderApproval(nil); out != "" {
		t.Errorf("no refusals must print nothing, got %q", out)
	}
	out := renderApproval([]skillstate.Problem{
		{Kind: skillstate.NotApproved, Skill: "a", Fix: "omac register a"},
		{Kind: skillstate.NotApproved, Skill: "a", Fix: "omac register a"},
	})
	if !strings.HasPrefix(out, "omac start: 1 skill(s) will not run") {
		t.Errorf("header must count distinct skills:\n%s", out)
	}
	for _, banned := range []string{"Registered before", "Snapshot missing", "Could not be checked"} {
		if strings.Contains(out, banned) {
			t.Errorf("empty section %q rendered:\n%s", banned, out)
		}
	}
}

// TestRenderApprovalRefusalsStripsControlChars: skill names and details come
// from agent-writable files, so the report sanitizes them like the start
// refusal does.
func TestRenderApprovalRefusalsStripsControlChars(t *testing.T) {
	out := renderApproval([]skillstate.Problem{
		{Kind: skillstate.SpawnRefused, Skill: "x\x1b[2J", Detail: "bad\x1b[31m"},
	})
	if strings.Contains(out, "\x1b") {
		t.Errorf("escape sequence leaked into the report: %q", out)
	}
}

// TestSpawnRefusalClassesCoverEveryKind (F8): the launch report, doctor and
// the reload line all take a class's wording from spawnRefusalClasses, so a
// kind without a class would render as nothing.
func TestSpawnRefusalClassesCoverEveryKind(t *testing.T) {
	for _, k := range []skillstate.ProblemKind{skillstate.SnapshotStale, skillstate.NotApproved, skillstate.SnapshotMissing, skillstate.SpawnRefused} {
		c := spawnRefusalClassOf(k)
		if c == nil || c.cause == "" {
			t.Errorf("kind %q has no class with a cause", k)
		}
	}
	if spawnRefusalClassOf(skillstate.MissingSecret) != nil {
		t.Error("a resolver problem kind must not have a spawn-refusal class")
	}
	// The same wording the report prints as a header is what the doctor and
	// reload lines use, so the stale cause must carry its docs pointer once.
	if c := spawnRefusalClassOf(skillstate.SnapshotStale); !strings.Contains(c.header(), "troubleshooting") {
		t.Errorf("stale header lacks the docs pointer: %q", c.header())
	}
}

// TestReloadRefusalLine (F7): a refusal that first appears on a live reload is
// printed as one short line in the report's words, not the agent-facing
// sentence with the full location.
func TestReloadRefusalLine(t *testing.T) {
	stale := skillstate.Problem{Kind: skillstate.SnapshotStale, Skill: "omac-gh", Fix: "omac register omac-gh"}
	if got, want := reloadRefusalLine(stale), "omac start: omac-gh will not run: registered before v0.13.1, snapshot must be rebuilt once for the new store format; run from a host terminal: omac register omac-gh"; got != want {
		t.Errorf("stale line = %q\nwant %q", got, want)
	}
	odd := skillstate.Problem{Kind: skillstate.SpawnRefused, Skill: "odd", Detail: "cannot read the host approval store: boom"}
	if got, want := reloadRefusalLine(odd), "omac start: odd will not run: cannot read the host approval store: boom"; got != want {
		t.Errorf("untyped line = %q\nwant %q", got, want)
	}
	if got := reloadRefusalLine(skillstate.Problem{Kind: skillstate.NotApproved, Skill: "x\x1b[2J", Fix: "omac register x"}); strings.Contains(got, "\x1b") {
		t.Errorf("escape sequence leaked: %q", got)
	}
}

// TestRenderApprovalRefusalsWithoutCommands (F14): when no refused skill has a
// command, the header and footer must not promise one.
func TestRenderApprovalRefusalsWithoutCommands(t *testing.T) {
	out := renderApproval([]skillstate.Problem{
		{Kind: skillstate.SpawnRefused, Skill: "odd", Detail: "cannot read the host approval store: boom"},
	})
	if !strings.HasPrefix(out, "omac start: 1 skill(s) will not run this session:\n") {
		t.Errorf("header must end after the count:\n%s", out)
	}
	for _, banned := range []string{"Run each command", "Once registered"} {
		if strings.Contains(out, banned) {
			t.Errorf("output promises a command (%q) although none is printed:\n%s", banned, out)
		}
	}
	if !strings.Contains(out, "The session starts without them; the agent sees them listed as unavailable.\n") {
		t.Errorf("footer missing:\n%s", out)
	}
}

// TestReloadRefusalLineWithoutClass (F17): a kind without a class row falls
// back to the detail instead of dereferencing a nil class.
func TestReloadRefusalLineWithoutClass(t *testing.T) {
	got := reloadRefusalLine(skillstate.Problem{Kind: skillstate.MissingSecret, Skill: "x", Detail: "secret TOKEN missing"})
	if want := "omac start: x will not run: secret TOKEN missing"; got != want {
		t.Errorf("line = %q, want %q", got, want)
	}
}
