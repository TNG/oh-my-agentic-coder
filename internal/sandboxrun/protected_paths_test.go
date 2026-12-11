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

// Add records a path the mid-session watch found protected by a walk: the
// file it names did not exist at launch, so only the watch can know about it.
// A basename rule needs no Add — it answers for every folder (see
// TestProtectedPathSetBasenameGlobsMatchAnywhere).
func TestProtectedPathSetAddMidSession(t *testing.T) {
	set := NewProtectedPathSet(&sandboxprofile.Profile{}, "", "")
	if _, ok := set.IsProtected("/workdir/build/cache.bin"); ok {
		t.Fatal("IsProtected before Add = true; want false")
	}
	set.Add("/workdir/build/cache.bin", sandboxdeny.RuleMidSession)
	rule, ok := set.IsProtected("/workdir/build/cache.bin")
	if !ok {
		t.Fatal("IsProtected after Add = false; want true")
	}
	if rule != sandboxdeny.RuleMidSession {
		t.Errorf("rule = %q; want %q", rule, sandboxdeny.RuleMidSession)
	}
	// Subpaths of a dynamically added directory are covered too,
	// matching the static-entry semantics.
	rule, ok = set.IsProtected("/workdir/build/cache.bin/nested")
	if !ok || rule != sandboxdeny.RuleMidSession {
		t.Errorf("IsProtected(subpath) = %q,%v; want %q,true", rule, ok, sandboxdeny.RuleMidSession)
	}
}

// TNG/oh-my-agentic-coder#598: the sandbox masks a file by its name inside
// every granted tree, so the endpoint must answer for a name-only rule too.
func TestProtectedPathSetBasenameGlobsMatchAnywhere(t *testing.T) {
	prof := &sandboxprofile.Profile{}
	prof.Filesystem.Deny = []string{".gacrc"}
	set := NewProtectedPathSet(prof, "", "")

	for _, tc := range []struct {
		path string
		rule string
	}{
		{"/work/project/.gacrc", "profile"},
		{"/work/project/.env", "baseline"},
		{"/tmp/other/.env", "baseline"},
	} {
		rule, ok := set.IsProtected(tc.path)
		if !ok {
			t.Errorf("IsProtected(%q) = false; want true", tc.path)
			continue
		}
		if rule != tc.rule {
			t.Errorf("IsProtected(%q) rule = %q; want %q", tc.path, rule, tc.rule)
		}
	}
}

// A user's own glob names the user's knob, and override_deny still lifts a
// baseline name it lists.
func TestProtectedPathSetBasenameGlobsRespectOverride(t *testing.T) {
	prof := &sandboxprofile.Profile{}
	prof.Filesystem.Deny = []string{"*.key"}
	prof.Filesystem.OverrideDeny = []string{".env"}
	set := NewProtectedPathSet(prof, "", "")

	if rule, ok := set.IsProtected("/work/id.key"); !ok || rule != "profile" {
		t.Errorf("IsProtected(/work/id.key) = %q, %v; want profile, true", rule, ok)
	}
	if _, ok := set.IsProtected("/work/.env"); ok {
		t.Error("override_deny \".env\" did not lift the baseline name")
	}
	if _, ok := set.IsProtected("/work/notes.txt"); ok {
		t.Error("IsProtected(/work/notes.txt) = true; want false")
	}
}
