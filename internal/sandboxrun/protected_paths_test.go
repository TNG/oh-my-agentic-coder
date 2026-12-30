package sandboxrun

import (
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/sandboxdeny"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

func TestProtectedPathSetBaselineMatch(t *testing.T) {
	prof := &sandboxprofile.Profile{}
	set := NewProtectedPathSet(prof, "", "")
	if set == nil {
		t.Fatal("nil set")
	}
	// Find a baseline path that expands to an absolute path.
	var sample string
	for _, e := range set.entries {
		if len(e) > 0 && e[0] == '/' {
			sample = e
			break
		}
	}
	if sample == "" {
		t.Skip("no expanded baseline path found")
	}
	rule, ok := set.IsProtected(sample)
	if !ok {
		t.Errorf("IsProtected(%q) = false; want true", sample)
	}
	if rule != "baseline" {
		t.Errorf("rule = %q; want baseline", rule)
	}
}

func TestProtectedPathSetSubpathMatch(t *testing.T) {
	prof := &sandboxprofile.Profile{}
	set := NewProtectedPathSet(prof, "", "")
	var sample string
	for _, e := range set.entries {
		if len(e) > 0 && e[0] == '/' {
			sample = e
			break
		}
	}
	if sample == "" {
		t.Skip("no expanded baseline path found")
	}
	sub := sample + "/credentials"
	rule, ok := set.IsProtected(sub)
	if !ok {
		t.Errorf("IsProtected(%q) = false; want true (subpath of %q)", sub, sample)
	}
	if rule != "baseline" {
		t.Errorf("rule = %q; want baseline", rule)
	}
}

func TestProtectedPathSetNoMatch(t *testing.T) {
	prof := &sandboxprofile.Profile{}
	set := NewProtectedPathSet(prof, "", "")
	_, ok := set.IsProtected("/tmp/random-file")
	if ok {
		t.Error("IsProtected(/tmp/random-file) = true; want false")
	}
}

func TestProtectedPathSetProfileDeny(t *testing.T) {
	prof := &sandboxprofile.Profile{
		Filesystem: sandboxprofile.Filesystem{
			Deny: []string{"~/secrets.json"},
		},
	}
	set := NewProtectedPathSet(prof, "", "")
	var found bool
	for _, e := range set.entries {
		rule, ok := set.IsProtected(e)
		if ok && rule == "profile" {
			found = true
			break
		}
	}
	if !found {
		t.Error("no profile-rule entry found for ~/secrets.json")
	}
}

func TestProtectedPathSetNilSafe(t *testing.T) {
	var set *ProtectedPathSet
	_, ok := set.IsProtected("/anything")
	if ok {
		t.Error("nil set should return false")
	}
	set.Add("/x", sandboxdeny.RuleMidSession) // must not panic
}

func TestProtectedPathSetAddMidSession(t *testing.T) {
	// A name no static entry covers: ".env" is in the baseline's workdir list,
	// so it answers true before Add and would test nothing here.
	set := NewProtectedPathSet(&sandboxprofile.Profile{}, "", "")
	if _, ok := set.IsProtected("/workdir/notes.md"); ok {
		t.Fatal("IsProtected before Add = true; want false")
	}
	set.Add("/workdir/notes.md", sandboxdeny.RuleMidSession)
	rule, ok := set.IsProtected("/workdir/notes.md")
	if !ok {
		t.Fatal("IsProtected after Add = false; want true")
	}
	if rule != sandboxdeny.RuleMidSession {
		t.Errorf("rule = %q; want %q", rule, sandboxdeny.RuleMidSession)
	}
	// Subpaths of a dynamically added directory are covered too,
	// matching the static-entry semantics.
	rule, ok = set.IsProtected("/workdir/notes.md/nested")
	if !ok || rule != sandboxdeny.RuleMidSession {
		t.Errorf("IsProtected(subpath) = %q,%v; want %q,true", rule, ok, sandboxdeny.RuleMidSession)
	}
}

// TestProtectedPathSetBasenameDeny is #598: a deny entry without a path, such
// as ".gacrc", masks the file in every granted tree, but the facade answered
// "not protected", so the agent was told a masked file was simply missing.
func TestProtectedPathSetBasenameDeny(t *testing.T) {
	prof := &sandboxprofile.Profile{
		Filesystem: sandboxprofile.Filesystem{Deny: []string{".gacrc", "*.key"}},
	}
	set := NewProtectedPathSet(prof, "", "")

	for _, path := range []string{"/workdir/.gacrc", "/workdir/sub/.gacrc", "/workdir/server.key"} {
		rule, ok := set.IsProtected(path)
		if !ok {
			t.Errorf("IsProtected(%q) = false; want true (a basename deny masks the file)", path)
			continue
		}
		if rule != "profile" {
			t.Errorf("IsProtected(%q) rule = %q; want profile", path, rule)
		}
	}
	if rule, ok := set.IsProtected("/workdir/notes.txt"); ok {
		t.Errorf("IsProtected(/workdir/notes.txt) = %q, true; want false", rule)
	}
}

// TestProtectedPathSetBaselineWorkdirProtected covers the same answer for the
// platform's own basename list: ".env" is masked inside the workdir, so the
// endpoint must say so, and override_deny must still take it back.
func TestProtectedPathSetBaselineWorkdirProtected(t *testing.T) {
	set := NewProtectedPathSet(&sandboxprofile.Profile{}, "", "")
	rule, ok := set.IsProtected("/workdir/.env")
	if !ok {
		t.Fatal("IsProtected(/workdir/.env) = false; want true — the baseline masks that name")
	}
	if rule != "baseline" {
		t.Errorf("rule = %q; want baseline", rule)
	}

	holed := NewProtectedPathSet(&sandboxprofile.Profile{
		Filesystem: sandboxprofile.Filesystem{OverrideDeny: []string{".env"}},
	}, "", "")
	if rule, ok := holed.IsProtected("/workdir/.env"); ok {
		t.Errorf("IsProtected(/workdir/.env) = %q, true after override_deny; want false", rule)
	}
}
