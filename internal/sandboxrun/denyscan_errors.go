package sandboxrun

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
)

// IncompleteScanError reports that the .env scan of Roots stopped at Limit
// entries and the parent process did not approve an incomplete start, so the
// sandbox was not started. The caller adds the command prefix.
type IncompleteScanError struct {
	Roots           []string
	Limit           int64
	ProfilePath     string // "" renders as "your sandbox profile"
	GrewDuringStart bool
	// NameRuleNote says why the macOS name rule could not cover the folder;
	// empty when it does not apply.
	NameRuleNote string
	// Workdir names the working directory, so the message can say when a
	// refused root is it and that skip_dir_names cannot drop it while the
	// profile grants the workdir access. Empty when unknown.
	Workdir string
}

func (e *IncompleteScanError) Error() string {
	roots := strings.Join(e.Roots, ", ")
	profile := profileName(e.ProfilePath)
	limit := formatCount(e.Limit)
	if e.GrewDuringStart {
		return fmt.Sprintf(`%s grew past %s entries while omac was starting
(files were added during the .env scan), so nothing was started.
Start again. If this keeps happening, raise "filesystem.deny_scan.max_entries"
in %s.`, roots, limit, profile)
	}
	// skip_dir_names cannot drop the working directory while it joins
	// the scan. When every refused root is the workdir the advice fits
	// nothing and is replaced; otherwise it stays and the workdir gets
	// its own note.
	workdirRefused, workdirOnly := e.workdirRefused()
	fixes := fmt.Sprintf(`  - raise the limit:            "filesystem": {"deny_scan": {"max_entries": %s}}`, strconv.FormatInt(2*e.Limit, 10))
	if !workdirOnly {
		fixes += "\n  - or skip folders that hold no secrets, such as build output:\n" +
			`                                "filesystem": {"deny_scan": {"skip_dir_names": ["build-gradle"]}}`
	}
	if workdirRefused {
		fixes += fmt.Sprintf("\n%s is your working directory, which the .env scan covers while the profile grants the workdir access; skip_dir_names cannot drop it in that case, so raising the limit is the fix.", e.Workdir)
	}
	return fmt.Sprintf(`the .env scan of %s stopped after %s entries%s.
omac cannot ask whether to continue because there is no terminal, so nothing was started.
Fix it in %s, then start again:
%s
To find the right limit, run `+"`omac start`"+` in a terminal once and choose "continue";
omac prints the value it needed when the session ends.`,
		roots, limit, e.NameRuleNote, profile, fixes)
}

// workdirRefused reports whether the working directory is among the
// refused roots, and whether it is the only one.
func (e *IncompleteScanError) workdirRefused() (refused, only bool) {
	if e.Workdir == "" {
		return false, false
	}
	only = true
	for _, root := range e.Roots {
		if rootListed(root, []string{e.Workdir}) || sameFile(root, e.Workdir) {
			refused = true
		} else {
			only = false
		}
	}
	return refused, refused && only
}

func profileName(path string) string {
	if path == "" {
		return "your sandbox profile"
	}
	return path
}

func formatCount(n int64) string {
	digits := strconv.FormatInt(n, 10)
	for i := len(digits) - 3; i > 0; i -= 3 {
		digits = digits[:i] + "," + digits[i:]
	}
	return digits
}

// splitAcceptedRoots separates the incomplete roots the parent process
// approved from the ones that must refuse the start.
func splitAcceptedRoots(incomplete []rootScan, accepted []string) (approved, refused []rootScan) {
	for _, scan := range incomplete {
		if rootListed(scan.root, accepted) {
			approved = append(approved, scan)
		} else {
			refused = append(refused, scan)
		}
	}
	return approved, refused
}

func rootListed(root string, list []string) bool {
	for _, rf := range pathForms(root) {
		for _, item := range list {
			if slices.Contains(pathForms(item), rf) {
				return true
			}
		}
	}
	return false
}

// sameFile reports whether a and b name the same file or folder:
// os.SameFile over both stats, false when either path cannot be
// stat'ed. Case-variant spellings of one folder compare unequal as
// strings on macOS's case-insensitive filesystem.
func sameFile(a, b string) bool {
	ia, err := os.Stat(a)
	if err != nil {
		return false
	}
	ib, err := os.Stat(b)
	if err != nil {
		return false
	}
	return os.SameFile(ia, ib)
}

func newIncompleteScanError(refused []rootScan, limit int64, decided bool, globs, overrideDeny []string, workdir string) *IncompleteScanError {
	e := &IncompleteScanError{Limit: limit, GrewDuringStart: decided, Workdir: workdir}
	for _, scan := range refused {
		e.Roots = append(e.Roots, scan.root)
		if _, reason := canDenyByName(scan.root, globs, overrideDeny); e.NameRuleNote == "" {
			e.NameRuleNote = reason
		}
	}
	return e
}
