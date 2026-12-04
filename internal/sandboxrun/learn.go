package sandboxrun

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/intent"
	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

// learnSampleInterval is how often the recorder samples open fds.
const learnSampleInterval = 2 * time.Second

// learnRecorder samples the open file descriptors of the sandboxed
// process group while a learn-mode session runs and aggregates the
// directories seen. fd sampling is approximate (short-lived opens can
// be missed) — learn mode is a convenience for building the
// allowlist, not an enforcement mechanism.
type learnRecorder struct {
	mu      sync.Mutex
	seen    map[string]bool // directories observed
	stop    chan struct{}
	stopped sync.WaitGroup

	excluded   []string // expanded: granted + baseline-read/write roots
	protected  []string // expanded protected paths (never offered)
	home       string
	intentBase string // OMAC_BASE for HTTP intent lookup; "" = no lookup
}

// newLearnRecorder builds the exclusion sets from the effective grants.
// intentBase, when non-empty, is the facade URL for looking up
// agent-declared intents at session end.
func newLearnRecorder(g *Grants, intentBase string) *learnRecorder {
	home, _ := os.UserHomeDir()
	r := &learnRecorder{
		seen:       map[string]bool{},
		stop:       make(chan struct{}),
		protected:  g.ProtectedPaths,
		home:       home,
		intentBase: intentBase,
	}
	r.excluded = append(r.excluded, g.ReadPaths...)
	r.excluded = append(r.excluded, g.WritePaths...)
	r.excluded = append(r.excluded, g.AllowPaths...)
	r.excluded = append(r.excluded, g.Workdir)
	// Never offer temp dirs or omac's own state and config dirs.
	r.excluded = append(r.excluded,
		os.TempDir(), "/tmp", "/private/tmp", "/private/var/folders", "/var/folders")
	if home != "" {
		r.excluded = append(r.excluded, filepath.Join(home, ".local", "state", "omac"))
	}
	if stateHome := os.Getenv("XDG_STATE_HOME"); stateHome != "" {
		r.excluded = append(r.excluded, filepath.Join(stateHome, "omac"))
	}
	if dir, err := pathutil.ConfigDir(); err == nil {
		r.excluded = append(r.excluded, dir)
	}
	if legacy := pathutil.LegacyConfigDir(); legacy != "" {
		r.excluded = append(r.excluded, legacy)
	}
	return r
}

// Start begins sampling the process group of pid.
func (r *learnRecorder) Start(pid int) {
	r.stopped.Add(1)
	go func() {
		defer r.stopped.Done()
		ticker := time.NewTicker(learnSampleInterval)
		defer ticker.Stop()
		for {
			select {
			case <-r.stop:
				return
			case <-ticker.C:
				for _, dir := range sampleOpenDirs(pid) {
					r.record(dir)
				}
			}
		}
	}()
}

// Stop ends sampling and returns the aggregated candidate folders.
func (r *learnRecorder) Stop() []string {
	close(r.stop)
	r.stopped.Wait()
	return r.candidates()
}

// record notes one observed path (file or dir; files are reduced to
// their directory).
func (r *learnRecorder) record(path string) {
	if path == "" || !filepath.IsAbs(path) {
		return
	}
	r.mu.Lock()
	r.seen[path] = true
	r.mu.Unlock()
}

// candidates aggregates the raw observations: exclude granted/
// baseline/temp/protected paths, reduce to project-level directories,
// collapse descendants into ancestors.
func (r *learnRecorder) candidates() []string {
	r.mu.Lock()
	raw := make([]string, 0, len(r.seen))
	for p := range r.seen {
		raw = append(raw, p)
	}
	r.mu.Unlock()

	var kept []string
	for _, p := range raw {
		observed := resolvedForm(p)
		if r.isExcluded(observed) || r.isProtected(observed) {
			continue
		}
		candidate := r.projectRoot(p)
		if r.isProtected(candidate) {
			continue
		}
		kept = append(kept, candidate)
	}
	return collapseAncestors(dedupe(kept))
}

// resolvedForm returns path with symlinks resolved when possible, and the
// lexical path otherwise (a path may not exist yet).
func resolvedForm(path string) string {
	if resolved := canonicalPath(path); resolved != "" {
		return resolved
	}
	return path
}

func (r *learnRecorder) isExcluded(path string) bool {
	for _, ex := range r.excluded {
		if path == ex || strings.HasPrefix(path, ex+string(filepath.Separator)) {
			return true
		}
	}
	// System trees are baseline-granted in restricted mode; never offer them.
	for _, sys := range []string{"/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/System", "/Library", "/opt", "/Applications", "/dev", "/proc", "/sys", "/run", "/private/etc", "/private/var"} {
		if path == sys || strings.HasPrefix(path, sys+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func (r *learnRecorder) isProtected(path string) bool {
	for _, prot := range r.protected {
		if sameOrWithin(path, prot) {
			return true
		}
	}
	return false
}

// sameOrWithin reports whether a and b are the same path or one lies
// below the other, comparing both their lexical and resolved forms. It
// rejects ancestors too: offering a parent would implicitly cover a
// protected path below it.
func sameOrWithin(a, b string) bool {
	for _, af := range pathForms(a) {
		for _, bf := range pathForms(b) {
			if isUnder(af, bf) || isUnder(bf, af) {
				return true
			}
		}
	}
	return false
}

// projectRoot reduces an observed path to a sensible grant root:
// directories directly under $HOME (or under two levels of grouping
// like ~/Files/projects/<name>) map to the deepest directory that is
// at most three levels below $HOME; everything else maps to itself.
func (r *learnRecorder) projectRoot(path string) string {
	if r.home == "" {
		return path
	}
	rel, err := filepath.Rel(r.home, path)
	if err != nil || strings.HasPrefix(rel, "..") {
		return path
	}
	parts := strings.Split(rel, string(filepath.Separator))
	// Keep at most 3 components below home (~/Files/projects/<name>).
	if len(parts) > 3 {
		parts = parts[:3]
	}
	return filepath.Join(append([]string{r.home}, parts...)...)
}

// collapseAncestors removes entries already covered by another entry.
func collapseAncestors(paths []string) []string {
	sort.Strings(paths)
	var out []string
	for _, p := range paths {
		covered := false
		for _, kept := range out {
			if p == kept || strings.HasPrefix(p, kept+string(filepath.Separator)) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, p)
		}
	}
	return out
}

// intentLookupParallelism bounds concurrent intent lookups during the
// learn-mode teardown review. A small pool keeps an unreachable facade
// from turning N candidates into N serial 2s stalls while not flooding
// the loopback facade.
const intentLookupParallelism = 4

// lookupIntentLines returns, per candidate (in order), the display line
// describing any agent-declared intent for that folder. Lookups run with
// bounded concurrency so session teardown can't stall for 2s × N when the
// facade is wedged. Each goroutine writes a distinct index, so no locking
// is needed.
func lookupIntentLines(intentBase string, candidates []string) []string {
	lines := make([]string, len(candidates))
	for i := range lines {
		lines[i] = "(no intent declared)"
	}
	if intentBase == "" {
		return lines
	}
	sem := make(chan struct{}, intentLookupParallelism)
	var wg sync.WaitGroup
	for i, c := range candidates {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, c string) {
			defer wg.Done()
			defer func() { <-sem }()
			// Subtree lookup: the candidate is a reduced ancestor of the
			// specific paths the agent declared, so an exact match would miss.
			if reason, ok := intent.LookupSubtreeOverHTTP(intentBase, c); ok {
				lines[i] = fmt.Sprintf("agent said: %q", reason)
			}
		}(i, c)
	}
	wg.Wait()
	return lines
}

// OfferLearnedFolders presents the candidates on the terminal and asks
// whether to append them to the profile's filesystem.allow list. It
// rewrites the profile pretty-printed on confirmation. in/out default
// to the controlling terminal so the prompt works after a TUI session.
// intentBase, when non-empty, is the facade URL for looking up
// agent-declared intents shown next to each candidate.
func OfferLearnedFolders(profilePath string, candidates []string, in io.Reader, out io.Writer, intentBase string) error {
	if len(candidates) == 0 {
		fmt.Fprintln(out, "omac sandbox: learn mode: no new folders observed")
		return nil
	}
	fmt.Fprintln(out, "\nomac sandbox: learn mode observed these folders outside the current profile:")
	intentLines := lookupIntentLines(intentBase, candidates)
	for i, c := range candidates {
		display := sanitizePath(c)
		if target := canonicalPath(c); target != "" && target != c {
			display += " -> " + sanitizePath(target)
		}
		fmt.Fprintf(out, "  %-40s — %s\n", display, intentLines[i])
	}
	fmt.Fprintf(out, "Add them to filesystem.allow in %s? [y/N] ", profilePath)
	reader := bufio.NewReader(in)
	answer, _ := reader.ReadString('\n')
	answer = strings.ToLower(strings.TrimSpace(answer))
	if answer != "y" && answer != "yes" {
		fmt.Fprintln(out, "omac sandbox: profile unchanged")
		return nil
	}
	data, err := os.ReadFile(profilePath)
	if err != nil {
		return fmt.Errorf("learn mode: read profile: %w", err)
	}
	profile, err := sandboxprofile.Parse(data)
	if err != nil {
		return fmt.Errorf("learn mode: %w", err)
	}
	existing := map[string]bool{}
	for _, a := range profile.Filesystem.Allow {
		existing[a] = true
	}
	added := 0
	for _, c := range candidates {
		entry := abbreviateHome(c)
		if existing[entry] {
			continue
		}
		profile.Filesystem.Allow = append(profile.Filesystem.Allow, entry)
		added++
	}
	if added == 0 {
		fmt.Fprintln(out, "omac sandbox: all folders already present; profile unchanged")
		return nil
	}
	if err := sandboxprofile.WriteProfile(profilePath, profile); err != nil {
		return fmt.Errorf("learn mode: write profile: %w", err)
	}
	fmt.Fprintf(out, "omac sandbox: added %d folder(s) to %s\n", added, profilePath)
	return nil
}

// sanitizePath replaces terminal control bytes in path with '?' so an
// adversarially crafted path cannot repaint the operator's terminal.
func sanitizePath(p string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, p)
}

// abbreviateHome renders /Users/u/x as ~/x for nicer profile entries.
func abbreviateHome(path string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return path
	}
	if path == home {
		return "~"
	}
	if strings.HasPrefix(path, home+string(filepath.Separator)) {
		return "~" + path[len(home):]
	}
	return path
}
