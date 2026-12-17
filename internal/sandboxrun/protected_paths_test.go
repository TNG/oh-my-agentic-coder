package sandboxrun

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/sandboxdeny"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

func TestProtectedPathSetBaselineMatch(t *testing.T) {
	prof := &sandboxprofile.Profile{}
	set := NewProtectedPathSet(prof)
	if set == nil {
		t.Fatal("nil set")
	}
	// Find a baseline path that expands to an absolute path.
	var sample string
	for _, e := range set.profileEntries {
		if filepath.IsAbs(e.path) {
			sample = e.path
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
	if rule != sandboxdeny.RuleBuiltinPath {
		t.Errorf("rule = %q; want builtin-path", rule)
	}
}

func TestProtectedPathSetSubpathMatch(t *testing.T) {
	prof := &sandboxprofile.Profile{}
	set := NewProtectedPathSet(prof)
	var sample string
	for _, e := range set.profileEntries {
		if filepath.IsAbs(e.path) {
			sample = e.path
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
	if rule != sandboxdeny.RuleBuiltinPath {
		t.Errorf("rule = %q; want builtin-path", rule)
	}
}

func TestProtectedPathSetNoMatch(t *testing.T) {
	prof := &sandboxprofile.Profile{}
	set := NewProtectedPathSet(prof)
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
	set := NewProtectedPathSet(prof)
	var found bool
	for _, e := range set.profileEntries {
		rule, ok := set.IsProtected(e.path)
		if ok && rule == sandboxdeny.RuleProfilePath {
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
	set := NewProtectedPathSet(&sandboxprofile.Profile{})
	if _, ok := set.IsProtected("/workdir/.env"); ok {
		t.Fatal("IsProtected before Add = true; want false")
	}
	set.Add("/workdir/.env", sandboxdeny.RuleMidSession)
	rule, ok := set.IsProtected("/workdir/.env")
	if !ok {
		t.Fatal("IsProtected after Add = false; want true")
	}
	if rule != sandboxdeny.RuleMidSession {
		t.Errorf("rule = %q; want %q", rule, sandboxdeny.RuleMidSession)
	}
	// Subpaths of a dynamically added directory are covered too,
	// matching the static-entry semantics.
	rule, ok = set.IsProtected("/workdir/.env/nested")
	if !ok || rule != sandboxdeny.RuleMidSession {
		t.Errorf("IsProtected(subpath) = %q,%v; want %q,true", rule, ok, sandboxdeny.RuleMidSession)
	}
}

func writeNamedFiles(t *testing.T, root string, names ...string) {
	t.Helper()
	for _, name := range names {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestProtectedPathSetReportsFilesMaskedByNameAtLaunch(t *testing.T) {
	workdir := t.TempDir()
	writeNamedFiles(t, workdir, ".env", ".envrc", "sub/.gacrc", "certs/a.pem", "full/secret.txt", "readme.md")
	fullPathDeny := filepath.Join(workdir, "full", "secret.txt")
	prof := &sandboxprofile.Profile{
		Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		// .envrc is a built-in name as well: removing it from the profile
		// would not unprotect the file, so the built-in origin is reported.
		Filesystem: sandboxprofile.Filesystem{Deny: []string{".gacrc", "*.pem", ".envrc", fullPathDeny}},
	}
	scan, err := ScanProtected(prof, workdir, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	set := NewProtectedPathSet(prof)
	set.AddLaunchScan(scan)

	for path, wantRule := range map[string]string{
		filepath.Join(workdir, ".env"):           sandboxdeny.RuleBuiltinName,
		filepath.Join(workdir, ".envrc"):         sandboxdeny.RuleBuiltinName,
		filepath.Join(workdir, "sub", ".gacrc"):  sandboxdeny.RuleProfileName,
		filepath.Join(workdir, "certs", "a.pem"): sandboxdeny.RuleProfileName,
		fullPathDeny:                             sandboxdeny.RuleProfilePath,
	} {
		if rule, ok := set.IsProtected(path); !ok || rule != wantRule {
			t.Errorf("IsProtected(%q) = %q, %v; want %q, true", path, rule, ok, wantRule)
		}
	}
	for _, path := range []string{
		filepath.Join(workdir, "readme.md"),
		filepath.Join(workdir, ".env.local"), // protected name, but no such file was masked
	} {
		if rule, ok := set.IsProtected(path); ok {
			t.Errorf("IsProtected(%q) = %q, true; want not protected", path, rule)
		}
	}
}

// A folder too large to scan is hidden by a name rule on macOS, so the
// scan has no list of its files to report.
func TestProtectedPathSetReportsNamesInFoldersHiddenByNameRule(t *testing.T) {
	setDenyByName(t, true)
	workdir := t.TempDir()
	populateLargeTree(t, workdir)
	prof := &sandboxprofile.Profile{
		Workdir:    sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{DenyScan: smallScanLimit(), Deny: []string{"*.pem"}},
	}
	scan, err := ScanProtected(prof, workdir, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(scan.ByNameRoots, workdir) {
		t.Fatalf("ByNameRoots = %v, want %s", scan.ByNameRoots, workdir)
	}
	set := NewProtectedPathSet(prof)
	set.AddLaunchScan(scan)

	reportedMidSession := filepath.Join(workdir, "nested-grant", ".env")
	set.Add(reportedMidSession, sandboxdeny.RuleMidSession)

	for path, wantRule := range map[string]string{
		filepath.Join(workdir, "deep", "er", ".env"):  sandboxdeny.RuleBuiltinName,
		filepath.Join(workdir, ".env", "inside"):      sandboxdeny.RuleBuiltinName,
		filepath.Join(workdir, "line\nbreak", ".env"): sandboxdeny.RuleBuiltinName,
		filepath.Join(workdir, "deep", "a.pem"):       sandboxdeny.RuleProfileName,
		reportedMidSession:                            sandboxdeny.RuleBuiltinName,
	} {
		if rule, ok := set.IsProtected(path); !ok || rule != wantRule {
			t.Errorf("IsProtected(%q) = %q, %v; want %q, true", path, rule, ok, wantRule)
		}
	}
	for _, path := range []string{
		filepath.Join(workdir, "deep", "readme.md"),
		filepath.Join(workdir, "deep", "a.pem.txt"),
		filepath.Join(filepath.Dir(workdir), ".env"),
	} {
		if rule, ok := set.IsProtected(path); ok {
			t.Errorf("IsProtected(%q) = %q, true; want not protected", path, rule)
		}
	}
}

// A --deny flag with a path reaches the scan but not the profile the set
// is built from.
func TestProtectedPathSetTagsPathDenyFromLaunchScanAsProfilePath(t *testing.T) {
	workdir := t.TempDir()
	writeNamedFiles(t, workdir, "full/secret.txt")
	pathDeny := filepath.Join(workdir, "full", "secret.txt")
	policy := &sandboxprofile.Profile{Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite}}
	withFlag := &sandboxprofile.Profile{
		Workdir:    policy.Workdir,
		Filesystem: sandboxprofile.Filesystem{Deny: []string{pathDeny}},
	}
	scan, err := ScanProtected(withFlag, workdir, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	set := NewProtectedPathSet(policy)
	set.AddLaunchScan(scan)

	if rule, ok := set.IsProtected(pathDeny); !ok || rule != sandboxdeny.RuleProfilePath {
		t.Errorf("IsProtected(%q) = %q, %v; want %q, true", pathDeny, rule, ok, sandboxdeny.RuleProfilePath)
	}
}

func TestProtectedPathSetAddLaunchScanNilSafe(t *testing.T) {
	var set *ProtectedPathSet
	set.AddLaunchScan(&ProtectedScan{Matches: []string{"/x/.env"}})
	NewProtectedPathSet(&sandboxprofile.Profile{}).AddLaunchScan(nil)
}

func TestProtectedPathSetMidSessionReportWinsOverLaunchScan(t *testing.T) {
	set := NewProtectedPathSet(&sandboxprofile.Profile{})
	set.AddLaunchScan(&ProtectedScan{Matches: []string{"/proj/.env"}, builtinNames: []string{".env"}})
	set.Add("/proj/.env", sandboxdeny.RuleMidSession)

	if rule, ok := set.IsProtected("/proj/.env"); !ok || rule != sandboxdeny.RuleMidSession {
		t.Errorf("IsProtected = %q, %v; want %q, true", rule, ok, sandboxdeny.RuleMidSession)
	}
}

// A default macOS disk opens /proj/.ENV as /proj/.env, so the sandbox
// denies both spellings.
func TestProtectedPathSetIgnoresLetterCaseWhereTheDiskDoes(t *testing.T) {
	prof := &sandboxprofile.Profile{Filesystem: sandboxprofile.Filesystem{Deny: []string{"/Proj/Full/secret.txt"}}}
	newSet := func(ignoreCase bool) *ProtectedPathSet {
		set := newProtectedPathSet(prof, ignoreCase)
		set.AddLaunchScan(&ProtectedScan{Matches: []string{"/proj/.env"}, builtinNames: []string{".env"}})
		set.Add("/proj/Late/.env.local", sandboxdeny.RuleMidSession)
		return set
	}
	otherSpellings := map[string]string{
		"/proj/.ENV":            sandboxdeny.RuleBuiltinName,
		"/PROJ/.env/inside":     sandboxdeny.RuleBuiltinName,
		"/proj/full/SECRET.txt": sandboxdeny.RuleProfilePath,
		"/proj/late/.ENV.local": sandboxdeny.RuleMidSession,
	}

	set := newSet(true)
	for path, wantRule := range otherSpellings {
		if rule, ok := set.IsProtected(path); !ok || rule != wantRule {
			t.Errorf("IsProtected(%q) = %q, %v; want %q, true", path, rule, ok, wantRule)
		}
	}
	if rule, ok := set.IsProtected("/proj/.envx"); ok {
		t.Errorf("IsProtected(/proj/.envx) = %q, true; want not protected", rule)
	}

	set = newSet(false)
	for path := range otherSpellings {
		if rule, ok := set.IsProtected(path); ok {
			t.Errorf("case-sensitive disk: IsProtected(%q) = %q, true; want not protected", path, rule)
		}
	}
}

func TestProtectedPathSetNameRuleIgnoresLetterCaseOfTheFolder(t *testing.T) {
	setDenyByName(t, true)
	scan := &ProtectedScan{ByNameRoots: []string{"/proj/big"}, builtinNames: []string{".env"}}
	set := newProtectedPathSet(&sandboxprofile.Profile{}, true)
	set.AddLaunchScan(scan)

	if rule, ok := set.IsProtected("/Proj/BIG/deep/.env"); !ok || rule != sandboxdeny.RuleBuiltinName {
		t.Errorf("IsProtected = %q, %v; want %q, true", rule, ok, sandboxdeny.RuleBuiltinName)
	}
}

// Many tools report the resolved path of the current folder, so a file
// found below a symlinked workdir is asked about in either spelling.
func TestProtectedPathSetReportsLaunchMatchInBothSpellingsOfASymlinkedFolder(t *testing.T) {
	target, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	writeNamedFiles(t, target, ".env")
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	prof := &sandboxprofile.Profile{Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite}}
	scan, err := ScanProtected(prof, link, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	set := NewProtectedPathSet(prof)
	set.AddLaunchScan(scan)

	for _, path := range []string{filepath.Join(link, ".env"), filepath.Join(target, ".env")} {
		if rule, ok := set.IsProtected(path); !ok || rule != sandboxdeny.RuleBuiltinName {
			t.Errorf("IsProtected(%q) = %q, %v; want %q, true", path, rule, ok, sandboxdeny.RuleBuiltinName)
		}
	}
}
