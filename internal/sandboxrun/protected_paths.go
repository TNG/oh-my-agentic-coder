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
	"sync/atomic"

	"github.com/TNG/oh-my-agentic-coder/internal/sandboxdeny"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

// ProtectedPathSet answers whether a given absolute path lies under any
// protected path. It is the facade-side counterpart to the Grants
// computed by ResolveGrants. The entries derived from the profile are
// immutable; AddLaunchScan and the mid-session watch (Add) append the
// rest. Safe for concurrent use.
type ProtectedPathSet struct {
	// entries are the expanded protected paths (absolute).
	entries []string
	// rule tags which layer each entry came from, parallel to entries.
	// "baseline" for the platform default set, "profile" for user deny
	// entries. This is a coarse tag — the goal is "tell the agent which
	// knob to turn," not a full audit trail.
	rules []string
	// dyn* hold the entries added after construction: the launch scan's
	// matches and the protected-pattern matches created after launch.
	// nameRules match the paths hidden below a folder that was too
	// large to scan. All guarded by dynMu.
	dynMu      sync.Mutex
	dynEntries []string
	dynRules   []string
	nameRules  []*regexp.Regexp
}

// ignorePathCase reports whether the disk treats /proj/.ENV and
// /proj/.env as the same file, as a default macOS disk does. Tests
// switch it to cover both behaviors on every platform.
var ignorePathCase atomic.Bool

func init() { ignorePathCase.Store(runtime.GOOS == "darwin") }

func atOrBelow(path, entry string) bool {
	if ignorePathCase.Load() {
		path, entry = strings.ToLower(path), strings.ToLower(entry)
	}
	return path == entry || strings.HasPrefix(path, entry+string(filepath.Separator))
}

// NewProtectedPathSet derives the protected set from a resolved profile.
// It re-derives the baseline + user deny paths the same way
// ResolveGrants does, but skips existence filtering. Files protected by
// their name need a walk of the workdir and granted trees; AddLaunchScan
// adds those.
func NewProtectedPathSet(p *sandboxprofile.Profile) *ProtectedPathSet {
	base := sandboxprofile.PlatformBaseline()
	protected := sandboxprofile.EffectiveProtectedPaths(base, p.Filesystem.OverrideDeny)

	set := &ProtectedPathSet{}
	for _, pp := range protected {
		if exp, err := sandboxprofile.ExpandPath(pp); err == nil {
			set.entries = append(set.entries, exp)
			set.rules = append(set.rules, "baseline")
		}
	}
	// User path-form denies. Shared with ResolveGrants via pathFormDenies
	// so both agree on which paths count as explicitly denied.
	for _, exp := range pathFormDenies(p.Filesystem.Deny, nil) {
		set.entries = append(set.entries, exp)
		set.rules = append(set.rules, "profile")
	}
	for _, lit := range literalDenies(p) {
		set.entries = append(set.entries, lit)
		set.rules = append(set.rules, "profile")
	}
	return set
}

// UnrestrictedProtectedPathSet returns a set that protects nothing — the
// facade-side counterpart to Grants.withUnrestrictedFilesystem, which learn
// mode (`omac serve --learn`) uses to drop every protected path and grant
// "/". Reporting the profile's static set during a learn session would tell
// the agent that a genuinely missing file was blocked by the sandbox, which
// is the confusion GET /sandbox/denied exists to remove.
func UnrestrictedProtectedPathSet() *ProtectedPathSet { return &ProtectedPathSet{} }

// AddLaunchScan records what the launch scan found: the files and
// folders the sandbox hides because of their name, and the folders it
// hides by a name rule because they were too large to scan. Nil-safe.
func (s *ProtectedPathSet) AddLaunchScan(scan *ProtectedScan) {
	if s == nil || scan == nil {
		return
	}
	var nameRules []*regexp.Regexp
	for _, root := range scan.ByNameRoots {
		for _, form := range pathForms(root) {
			// The sandbox hides these paths with the same expressions.
			exprs, err := sbplNameRegex(form, scan.globs)
			if err != nil {
				continue
			}
			for _, expr := range exprs {
				// (?s): the sandbox's "." also matches a newline in a name.
				flags := "(?s)"
				if ignorePathCase.Load() {
					flags = "(?si)"
				}
				if re, err := regexp.Compile(flags + expr); err == nil {
					nameRules = append(nameRules, re)
				}
			}
		}
	}
	s.dynMu.Lock()
	defer s.dynMu.Unlock()
	for _, match := range scan.Matches {
		s.dynEntries = append(s.dynEntries, filepath.Clean(match))
		s.dynRules = append(s.dynRules, launchMatchRule(match, scan.globs))
	}
	s.nameRules = append(s.nameRules, nameRules...)
}

// launchMatchRule tells a file found by its name from a filesystem.deny
// entry with a path, which the scan lists among its matches as well.
func launchMatchRule(match string, globs []string) string {
	for _, g := range globs {
		if ok, _ := filepath.Match(g, filepath.Base(match)); ok {
			return sandboxdeny.RuleProtectedName
		}
	}
	return "profile"
}

// Add records a protected-pattern path discovered while the session runs
// (the mid-session watch). The kernel mask was fixed at launch, so the
// path is NOT blocked — the rule tag (RuleMidSession) is what makes the
// facade report it honestly. Nil-safe.
func (s *ProtectedPathSet) Add(absPath, rule string) {
	if s == nil {
		return
	}
	s.dynMu.Lock()
	defer s.dynMu.Unlock()
	s.dynEntries = append(s.dynEntries, filepath.Clean(absPath))
	s.dynRules = append(s.dynRules, rule)
}

// IsProtected reports whether absPath lies under (or equals) any
// protected entry. Returns the rule tag of the first match.
func (s *ProtectedPathSet) IsProtected(absPath string) (rule string, ok bool) {
	if s == nil {
		return "", false
	}
	// Normalize: clean the path but don't follow symlinks (the agent
	// queries with the path it tried; we match lexically).
	absPath = filepath.Clean(absPath)
	for i, entry := range s.entries {
		if atOrBelow(absPath, filepath.Clean(entry)) {
			return s.rules[i], true
		}
	}
	s.dynMu.Lock()
	defer s.dynMu.Unlock()
	// A name rule also hides files created during the session, so it
	// outranks a mid-session report for the same path.
	for _, re := range s.nameRules {
		if re.MatchString(absPath) {
			return sandboxdeny.RuleProtectedName, true
		}
	}
	// The latest report about a path wins: a file reported mid-session is
	// readable, whatever the launch scan found at that path.
	for i, entry := range slices.Backward(s.dynEntries) {
		if atOrBelow(absPath, entry) {
			return s.dynRules[i], true
		}
	}
	return "", false
}
