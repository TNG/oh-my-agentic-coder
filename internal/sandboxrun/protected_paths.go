// Package sandboxrun builds and launches the platform kernel sandbox.
//
// This file provides ProtectedPathSet — a read-only snapshot of the
// resolved protected paths that the facade (running in the parent
// process) consults to answer "is this path protected?" queries from
// the agent. The grants themselves are resolved inside the child
// (`omac sandbox run`). The parent derives the path entries from the
// profile file and takes the files protected by name from its own
// launch scan (AddLaunchScan).
package sandboxrun

import (
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/TNG/oh-my-agentic-coder/internal/sandboxdeny"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

// ProtectedPathSet answers whether a given absolute path lies under any
// protected path. It is the facade-side counterpart to the Grants
// computed by ResolveGrants. The entries derived from the profile are
// immutable; AddLaunchScan and the mid-session watch (Add) append the
// rest. Safe for concurrent use.
type ProtectedPathSet struct {
	// ignoreCase is set where the disk treats /proj/.ENV and /proj/.env
	// as the same file, as a default macOS disk does. Entries are then
	// stored lower-cased.
	ignoreCase bool

	profileEntries []protectedEntry

	mu          sync.Mutex
	nameRules   []nameRule
	lateEntries []protectedEntry
}

// protectedEntry protects path and everything below it. The rule is one
// of the sandboxdeny.Rule* values.
type protectedEntry struct {
	path, rule string
}

// nameRule matches the paths the sandbox hides below one folder that was
// too large to scan.
type nameRule struct {
	matches *regexp.Regexp
	rule    string
}

// NewProtectedPathSet derives the protected set from a resolved profile.
// It re-derives the baseline + user deny paths the same way
// ResolveGrants does, but skips existence filtering. Files protected by
// their name need a walk of the workdir and granted trees; AddLaunchScan
// adds those.
func NewProtectedPathSet(p *sandboxprofile.Profile) *ProtectedPathSet {
	return newProtectedPathSet(p, runtime.GOOS == "darwin")
}

func newProtectedPathSet(p *sandboxprofile.Profile, ignoreCase bool) *ProtectedPathSet {
	base := sandboxprofile.PlatformBaseline()
	set := &ProtectedPathSet{ignoreCase: ignoreCase}
	for _, pp := range sandboxprofile.EffectiveProtectedPaths(base, p.Filesystem.OverrideDeny) {
		if exp, err := sandboxprofile.ExpandPath(pp); err == nil {
			set.profileEntries = append(set.profileEntries, set.entry(exp, sandboxdeny.RuleBuiltinPath))
		}
	}
	// Shared with ResolveGrants via pathFormDenies so both agree on which
	// paths count as explicitly denied.
	for _, exp := range pathFormDenies(p.Filesystem.Deny, nil) {
		set.profileEntries = append(set.profileEntries, set.entry(exp, sandboxdeny.RuleProfilePath))
	}
	for _, lit := range literalDenies(p) {
		set.profileEntries = append(set.profileEntries, set.entry(lit, sandboxdeny.RuleProfilePath))
	}
	return set
}

// UnrestrictedProtectedPathSet returns a set that protects nothing — the
// facade-side counterpart to Grants.withUnrestrictedFilesystem, which learn
// mode (`omac serve --learn`) uses to drop every protected path and grant
// "/". Reporting the profile's static set during a learn session would tell
// the agent that a genuinely missing file was blocked by the sandbox, which
// is the confusion GET /sandbox/denied exists to remove.
func UnrestrictedProtectedPathSet() *ProtectedPathSet {
	return &ProtectedPathSet{ignoreCase: runtime.GOOS == "darwin"}
}

func (s *ProtectedPathSet) entry(path, rule string) protectedEntry {
	return protectedEntry{path: s.comparable(path), rule: rule}
}

func (s *ProtectedPathSet) comparable(path string) string {
	path = filepath.Clean(path)
	if s.ignoreCase {
		return strings.ToLower(path)
	}
	return path
}

func (e protectedEntry) covers(comparablePath string) bool {
	return comparablePath == e.path || strings.HasPrefix(comparablePath, e.path+string(filepath.Separator))
}

// AddLaunchScan records what the launch scan found: the files and
// folders the sandbox hides because of their name, and the folders it
// hides by a name rule because they were too large to scan. Nil-safe.
func (s *ProtectedPathSet) AddLaunchScan(scan *ProtectedScan) {
	if s == nil || scan == nil {
		return
	}
	nameRules := s.nameRulesFor(scan)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, match := range scan.Matches {
		rule := scan.nameRuleOf(filepath.Base(match))
		if rule == "" {
			// A filesystem.deny entry with a path, which the scan lists
			// among its matches as well.
			rule = sandboxdeny.RuleProfilePath
		}
		// Many tools report the resolved path of a symlinked folder.
		for _, spelling := range pathForms(match) {
			s.lateEntries = append(s.lateEntries, s.entry(spelling, rule))
		}
	}
	s.nameRules = append(s.nameRules, nameRules...)
}

// nameRulesFor compiles the expressions the sandbox itself hides paths
// with, built-in names first so that they win over a profile entry for
// the same name.
func (s *ProtectedPathSet) nameRulesFor(scan *ProtectedScan) []nameRule {
	// (?s): the sandbox's "." also matches a newline in a name.
	flags := "(?s)"
	if s.ignoreCase {
		flags = "(?si)"
	}
	var rules []nameRule
	for _, names := range []struct {
		globs []string
		rule  string
	}{
		{scan.builtinNames, sandboxdeny.RuleBuiltinName},
		{scan.profileNames, sandboxdeny.RuleProfileName},
	} {
		for _, root := range scan.ByNameRoots {
			for _, form := range pathForms(root) {
				exprs, err := sbplNameRegex(form, names.globs)
				if err != nil {
					continue
				}
				for _, expr := range exprs {
					if re, err := regexp.Compile(flags + expr); err == nil {
						rules = append(rules, nameRule{matches: re, rule: names.rule})
					}
				}
			}
		}
	}
	return rules
}

// Add records a protected-pattern path discovered while the session runs
// (the mid-session watch). The kernel mask was fixed at launch, so the
// path is NOT blocked — the rule tag (RuleMidSession) is what makes the
// facade report it honestly. Nil-safe.
func (s *ProtectedPathSet) Add(absPath, rule string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lateEntries = append(s.lateEntries, s.entry(absPath, rule))
}

// IsProtected reports whether absPath lies under (or equals) any
// protected entry, and the rule that protects it. The path is compared
// as written, without following symlinks.
func (s *ProtectedPathSet) IsProtected(absPath string) (rule string, ok bool) {
	if s == nil {
		return "", false
	}
	path := s.comparable(absPath)
	for _, e := range s.profileEntries {
		if e.covers(path) {
			return e.rule, true
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// A name rule also hides files created during the session, so it
	// outranks a mid-session report for the same path.
	for _, r := range s.nameRules {
		if r.matches.MatchString(path) {
			return r.rule, true
		}
	}
	// The latest report about a path wins: a file reported mid-session is
	// readable, whatever the launch scan found at that path.
	for _, e := range slices.Backward(s.lateEntries) {
		if e.covers(path) {
			return e.rule, true
		}
	}
	return "", false
}
