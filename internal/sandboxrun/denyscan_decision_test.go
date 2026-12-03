package sandboxrun

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

type recordedAsk struct {
	roots []string
	limit int64
}

// scriptedAsk answers with choices in order and records every call.
func scriptedAsk(calls *[]recordedAsk, choices ...ScanChoice) ScanAsk {
	return func(roots []string, limit int64) ScanChoice {
		*calls = append(*calls, recordedAsk{roots: slices.Clone(roots), limit: limit})
		if len(*calls) > len(choices) {
			return ScanAbort
		}
		return choices[len(*calls)-1]
	}
}

func profileWithReadRoots(limit int64, roots ...string) *sandboxprofile.Profile {
	return &sandboxprofile.Profile{
		Filesystem: sandboxprofile.Filesystem{
			Read:     roots,
			DenyScan: &sandboxprofile.DenyScan{MaxEntries: int64Ptr(limit)},
		},
		Network: sandboxprofile.Network{Mode: sandboxprofile.ModeBlocked},
	}
}

// lateEnvTree builds root/{1000 files, d1/{1000 files, d2/{400 files, .env}}}:
// with a limit of 1000 the .env is only reached at a limit of 3000.
func lateEnvTree(t *testing.T) (root, env string) {
	t.Helper()
	root = canonicalPath(t.TempDir())
	writeFiles(t, root, 1000)
	writeFiles(t, filepath.Join(root, "d1"), 1000)
	d2 := filepath.Join(root, "d1", "d2")
	writeFiles(t, d2, 400)
	return root, writeEnv(t, d2)
}

func TestScanProtectedContinueFindsLateEnv(t *testing.T) {
	setDenyByName(t, false)
	root, env := lateEnvTree(t)
	var calls []recordedAsk

	s, err := ScanProtected(profileWithReadRoots(1000, root), root, "/p/default.json", scriptedAsk(&calls, ScanContinue, ScanContinue))
	if err != nil {
		t.Fatalf("ScanProtected: %v", err)
	}
	if notes := strings.Join(s.SessionEndNotes(), "\n"); !strings.Contains(notes, "in /p/default.json") {
		t.Errorf("SessionEndNotes = %q, want the profile path given to ScanProtected", notes)
	}
	if len(calls) != 2 {
		t.Fatalf("ask called %d times, want 2: %+v", len(calls), calls)
	}
	if calls[0].limit != 1000 || calls[1].limit != 2000 {
		t.Errorf("ask limits = %d, %d; want 1000, 2000", calls[0].limit, calls[1].limit)
	}
	if s.Limit != 3000 || !s.Continued {
		t.Errorf("Limit = %d, Continued = %v; want 3000, true", s.Limit, s.Continued)
	}
	if !slices.Contains(s.Matches, env) {
		t.Errorf("%s not in Matches %v", env, s.Matches)
	}
	if got := s.Entries[root]; got <= 2000 || got > 3000 {
		t.Errorf("Entries[root] = %d, want the last pass's count between 2000 and 3000", got)
	}
}

func TestScanProtectedContinueReusesCache(t *testing.T) {
	setDenyByName(t, false)
	steadyState(t)
	root := canonicalPath(t.TempDir())
	writeFiles(t, filepath.Join(root, "a"), 600)
	writeFiles(t, filepath.Join(root, "b"), 600)
	var calls []recordedAsk

	s, err := ScanProtected(profileWithReadRoots(1000, root), root, "", scriptedAsk(&calls, ScanContinue))
	if err != nil {
		t.Fatalf("ScanProtected: %v", err)
	}
	if len(calls) != 1 {
		t.Fatalf("ask called %d times, want 1", len(calls))
	}
	if skips := s.cache.state(root).skips.Load(); skips == 0 {
		t.Error("second pass re-read every folder; want unchanged folders skipped via the cache")
	}
}

func TestScanProtectedStartIncomplete(t *testing.T) {
	setDenyByName(t, false)
	root, _ := lateEnvTree(t)
	var calls []recordedAsk

	s, err := ScanProtected(profileWithReadRoots(1000, root), root, "", scriptedAsk(&calls, ScanStartIncomplete))
	if err != nil {
		t.Fatalf("ScanProtected: %v", err)
	}
	if !slices.Equal(s.Accepted, []string{root}) {
		t.Errorf("Accepted = %v, want [%s]", s.Accepted, root)
	}
	flags := strings.Join(s.SandboxFlags(), " ")
	for _, want := range []string{"--deny-scan-limit 1000", "--deny-scan-accept-incomplete " + root} {
		if !strings.Contains(flags, want) {
			t.Errorf("SandboxFlags() = %q, missing %q", flags, want)
		}
	}
	notes := strings.Join(s.SessionEndNotes(), "\n")
	if !strings.Contains(notes, "these folders were not fully protected this session: "+root) {
		t.Errorf("SessionEndNotes = %q, want the incomplete-protection reminder", notes)
	}
}

func TestScanProtectedNoTerminal(t *testing.T) {
	setDenyByName(t, false)
	root, _ := lateEnvTree(t)

	s, err := ScanProtected(profileWithReadRoots(1000, root), root, "/p/default.json", nil)
	var incomplete *IncompleteScanError
	if !errors.As(err, &incomplete) {
		t.Fatalf("err = %v (%T), want *IncompleteScanError", err, err)
	}
	if s != nil {
		t.Errorf("result = %+v, want nil on error", s)
	}
	if incomplete.GrewDuringStart {
		t.Error("GrewDuringStart set for a first scan without a terminal")
	}
	if !slices.Equal(incomplete.Roots, []string{root}) || incomplete.Limit != 1000 || incomplete.ProfilePath != "/p/default.json" {
		t.Errorf("error = %+v, want root %s, limit 1000, profile /p/default.json", incomplete, root)
	}
}

func TestScanProtectedAbort(t *testing.T) {
	setDenyByName(t, false)
	root, _ := lateEnvTree(t)
	var calls []recordedAsk

	s, err := ScanProtected(profileWithReadRoots(1000, root), root, "", scriptedAsk(&calls, ScanAbort))
	if !errors.Is(err, errScanAborted) {
		t.Fatalf("err = %v, want errScanAborted", err)
	}
	if s != nil {
		t.Errorf("result = %+v, want nil", s)
	}
	if err.Error() != "the .env scan was aborted, so nothing was started" {
		t.Errorf("err text = %q", err.Error())
	}
}

func TestScanProtectedMultipleRoots(t *testing.T) {
	setDenyByName(t, false)
	a := canonicalPath(t.TempDir())
	b := canonicalPath(t.TempDir())
	writeFiles(t, a, 1500)
	writeFiles(t, b, 1500)
	var calls []recordedAsk

	s, err := ScanProtected(profileWithReadRoots(1000, a, b), a, "", scriptedAsk(&calls, ScanStartIncomplete))
	if err != nil {
		t.Fatalf("ScanProtected: %v", err)
	}
	if len(calls) != 1 {
		t.Fatalf("ask called %d times, want one question for both roots", len(calls))
	}
	got := slices.Sorted(slices.Values(calls[0].roots))
	want := slices.Sorted(slices.Values([]string{a, b}))
	if !slices.Equal(got, want) {
		t.Errorf("ask roots = %v, want %v", got, want)
	}
	if accepted := slices.Sorted(slices.Values(s.Accepted)); !slices.Equal(accepted, want) {
		t.Errorf("Accepted = %v, want %v", accepted, want)
	}
}

func TestScanProtectedMultipleRootsContinue(t *testing.T) {
	setDenyByName(t, false)
	a := canonicalPath(t.TempDir())
	b := canonicalPath(t.TempDir())
	writeFiles(t, a, 1500)
	writeFiles(t, b, 1500)
	var calls []recordedAsk

	s, err := ScanProtected(profileWithReadRoots(1000, a, b), a, "", scriptedAsk(&calls, ScanContinue))
	if err != nil {
		t.Fatalf("ScanProtected: %v", err)
	}
	if len(calls) != 1 {
		t.Fatalf("ask called %d times, want both roots finished after one continue", len(calls))
	}
	if s.Limit != 2000 || len(s.Accepted) != 0 {
		t.Errorf("Limit = %d, Accepted = %v; want 2000 and none", s.Limit, s.Accepted)
	}
	for _, root := range []string{a, b} {
		if got := s.Entries[root]; got <= 1000 || got > 2000 {
			t.Errorf("Entries[%s] = %d, want a finished count between 1000 and 2000", root, got)
		}
	}
}

func TestScanProtectedNameRuleRootNoPrompt(t *testing.T) {
	setDenyByName(t, true)
	a := canonicalPath(t.TempDir())
	b := canonicalPath(t.TempDir())
	writeFiles(t, a, 1500)
	writeFiles(t, b, 1500)
	p := profileWithReadRoots(1000, a, b)
	p.Filesystem.OverrideDeny = []string{filepath.Join(b, ".env")}
	var calls []recordedAsk

	s, err := ScanProtected(p, a, "", scriptedAsk(&calls, ScanStartIncomplete))
	if err != nil {
		t.Fatalf("ScanProtected: %v", err)
	}
	if len(calls) != 1 || !slices.Equal(calls[0].roots, []string{b}) {
		t.Fatalf("ask calls = %+v, want one call with only %s", calls, b)
	}
	if !slices.Equal(s.ByNameRoots, []string{a}) {
		t.Errorf("ByNameRoots = %v, want [%s]", s.ByNameRoots, a)
	}
}

func TestScanProtectedNoPromptUnderLimit(t *testing.T) {
	setDenyByName(t, false)
	root := canonicalPath(t.TempDir())
	writeFiles(t, root, 10)
	env := writeEnv(t, filepath.Join(root, "x"))
	var calls []recordedAsk

	s, err := ScanProtected(profileWithReadRoots(1000, root), root, "", scriptedAsk(&calls))
	if err != nil {
		t.Fatalf("ScanProtected: %v", err)
	}
	if len(calls) != 0 {
		t.Errorf("ask called %d times for a tree under the limit", len(calls))
	}
	if !slices.Contains(s.Matches, env) {
		t.Errorf("%s not in Matches %v", env, s.Matches)
	}
	if notes := s.SessionEndNotes(); len(notes) != 0 {
		t.Errorf("SessionEndNotes = %q, want none", notes)
	}
	if flags := s.SandboxFlags(); !slices.Equal(flags, []string{"--deny-scan-limit", "1000"}) {
		t.Errorf("SandboxFlags() = %q, want only the limit", flags)
	}
}

// A granted skip-named root is dropped from the launch scan too, not
// only from ResolveGrants: re-wiring the dropped roots back into the
// walk would return the #540 launch refusal — the over-limit cache
// would prompt (or refuse without a terminal) and land on the
// mid-session watch.
func TestScanProtectedDropsSkipNamedGrant(t *testing.T) {
	setDenyByName(t, false)
	cache := filepath.Join(t.TempDir(), ".conan2")
	writeFiles(t, filepath.Join(cache, "p"), 40)

	ask := func(roots []string, limit int64) ScanChoice {
		t.Errorf("a dropped skip-named grant must not prompt: %v", roots)
		return ScanAbort
	}
	s, err := ScanProtected(profileWithReadRoots(20, cache), t.TempDir(), "", ask)
	if err != nil {
		t.Fatalf("the launch scan must drop a skip-named grant instead of walking it into the limit: %v", err)
	}
	if slices.Contains(s.roots, cache) {
		t.Errorf("a skip-named grant must not be on the scan's roots: %v", s.roots)
	}
}

func TestSessionEndNotesRounding(t *testing.T) {
	root := "/home/x/monorepo"
	s := &ProtectedScan{Continued: true, Entries: map[string]int64{root: 2_400_000}, asked: []string{root}, profilePath: "/p/default.json"}

	notes := strings.Join(s.SessionEndNotes(), "\n")
	want := "note: the .env scan of /home/x/monorepo needed 2,400,000 entries.\n" +
		"Set filesystem.deny_scan.max_entries to 3000000 in /p/default.json to skip the question next time."
	if notes != want {
		t.Errorf("notes = %q, want %q", notes, want)
	}

	exact := &ProtectedScan{Continued: true, Entries: map[string]int64{root: 2_000_000}, asked: []string{root}}
	if notes := strings.Join(exact.SessionEndNotes(), "\n"); !strings.Contains(notes, "max_entries to 2000000 in your sandbox profile") {
		t.Errorf("notes = %q, want an exact million kept and the generic profile name", notes)
	}
}

func TestSessionEndNotesTwoRootsSuggestOneValue(t *testing.T) {
	a, b := "/home/x/a", "/home/x/b"
	s := &ProtectedScan{Continued: true, Entries: map[string]int64{a: 1_200_000, b: 4_100_000}, asked: []string{a, b}, profilePath: "/p/default.json"}

	notes := strings.Join(s.SessionEndNotes(), "\n")
	want := "note: the .env scan of /home/x/a needed 1,200,000 entries.\n" +
		"note: the .env scan of /home/x/b needed 4,100,000 entries.\n" +
		"Set filesystem.deny_scan.max_entries to 5000000 in /p/default.json to skip the question next time."
	if notes != want {
		t.Errorf("notes = %q, want %q", notes, want)
	}
}
