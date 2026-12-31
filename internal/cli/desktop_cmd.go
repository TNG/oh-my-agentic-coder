package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/opencodestate"
)

// runDesktop implements `omac desktop`: maintenance of the servers
// `omac serve --for-opencode-desktop` lists in OpenCode Desktop.
func runDesktop(args []string, env *Env) int {
	if len(args) == 0 {
		printDesktopUsage(env.Stderr)
		return ExitMisuse
	}
	verb, rest := args[0], args[1:]
	switch verb {
	case "cleanup":
		return runDesktopCleanup(rest, env)
	case "remove":
		return runDesktopRemove(rest, env)
	case "--help", "-h":
		printDesktopUsage(env.Stdout)
		return ExitOK
	default:
		fmt.Fprintf(env.Stderr, "omac desktop: unknown verb %q\n", verb)
		printDesktopUsage(env.Stderr)
		return ExitMisuse
	}
}

func printDesktopUsage(w io.Writer) {
	fmt.Fprintln(w, `omac desktop — manage the servers omac lists in OpenCode Desktop

Usage:
  omac desktop cleanup [--dry-run] [--all]
  omac desktop remove [dir]

cleanup reconciles servers listed by omac serve --for-opencode-desktop:
  - In Desktop 2.6.4+, cleanly stopped servers for existing folders are kept
    so open session tabs survive restarts. Entries whose folder no longer
    exists are removed, and crashed entries whose folder still exists are
    marked cleanly stopped (clearing leftover passwords). Pass --all to remove
    every entry that is not running: stopped ones and crashed ones whose folder
    still exists.
  - In Desktop versions up to 2.5, dead entries are removed.
  - An entry whose port still answers but has not been renewed for over 45
    seconds is kept with a warning: stop that OpenCode process, then run
    cleanup again. Entries you added yourself are never touched.
  - --dry-run only reports.

remove unregisters the stopped or crashed Desktop 2.6.4+ entry for dir
(defaulting to the current folder).`)
}

func runDesktopCleanup(args []string, env *Env) int {
	dryRun := false
	all := false
	for _, a := range args {
		switch a {
		case "--dry-run":
			dryRun = true
		case "--all":
			all = true
		case "--help", "-h":
			printDesktopUsage(env.Stdout)
			return ExitOK
		default:
			fmt.Fprintf(env.Stderr, "omac desktop cleanup: unknown argument %q\n", a)
			printDesktopUsage(env.Stderr)
			return ExitMisuse
		}
	}
	client := &http.Client{Timeout: 3 * time.Second}
	if err := cleanupDesktopServers(context.Background(), client, dryRun, all, env.Stdout); err != nil {
		fmt.Fprintln(env.Stderr, "omac desktop cleanup:", err)
		return ExitIOError
	}
	return ExitOK
}

func runDesktopRemove(args []string, env *Env) int {
	var rawDir string
	for _, a := range args {
		switch a {
		case "--help", "-h":
			printDesktopUsage(env.Stdout)
			return ExitOK
		default:
			if rawDir != "" || (len(a) > 0 && a[0] == '-') {
				fmt.Fprintf(env.Stderr, "omac desktop remove: unknown argument %q\n", a)
				printDesktopUsage(env.Stderr)
				return ExitMisuse
			}
			rawDir = a
		}
	}
	dir := env.Workdir
	if rawDir != "" {
		abs, err := filepath.Abs(rawDir)
		if err != nil {
			fmt.Fprintf(env.Stderr, "omac desktop remove: %v\n", err)
			return ExitIOError
		}
		dir = resolveExistingParent(abs)
	}
	client := &http.Client{Timeout: 3 * time.Second}
	if err := removeDesktopServerForDir(context.Background(), client, dir, env.Stdout); err != nil {
		fmt.Fprintln(env.Stderr, "omac desktop remove:", err)
		return ExitIOError
	}
	return ExitOK
}

// resolveExistingParent resolves symlinks on the longest existing prefix of
// abs and re-appends any missing trailing path elements, so a deleted folder
// passed via a symlinked parent (e.g. /tmp/x vs /private/tmp/x) still matches
// the symlink-resolved path omac stored.
func resolveExistingParent(abs string) string {
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved
	}
	cur := abs
	var tail []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, resolved)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Join(parts...)
		}
	}
}

// dirMissing reports whether path is known not to exist as a directory.
// Permission or other stat errors return false so cleanup does not drop
// stopped entries for temporarily inaccessible folders.
func dirMissing(path string) bool {
	if path == "" {
		return false
	}
	fi, err := os.Stat(path)
	if err != nil {
		return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
	}
	return !fi.IsDir()
}

func removeDesktopServerForDir(ctx context.Context, client *http.Client, dir string, out io.Writer) error {
	listed, err := opencodestate.RuneDesktopServersForDir(dir)
	if err != nil {
		return err
	}
	var dead []opencodestate.ListedServer
	var stoppedEntries []opencodestate.ListedServer
	for _, s := range listed {
		if s.Stopped {
			stoppedEntries = append(stoppedEntries, s)
			continue
		}
		_, res := openCodeProjectID(ctx, client, opencodestate.DesktopServer{URL: s.URL, Password: s.Password})
		switch res {
		case probeFound:
			if s.HeartbeatStale() {
				return fmt.Errorf("its omac serve has not renewed the entry for over 45 seconds; an OpenCode process it left behind still answers at %s. Stop that process, then run omac desktop remove again", s.URL)
			}
			return fmt.Errorf("an omac server for %s is still running at %s; stop that omac serve first", dir, s.URL)
		case probeUnclear, probeNoProject:
			return fmt.Errorf("something answers for %s at %s, but not clearly enough to tell whether it is omac's server; stop that server or try again later", dir, s.URL)
		case probeNoAnswer, probeNotOurs:
			dead = append(dead, s)
		}
	}
	removed := false
	for _, s := range dead {
		ok, err := opencodestate.RemoveRuneDesktopServerForDir(dir, s.URL, s.Password)
		if err != nil {
			return err
		}
		if ok {
			removed = true
			fmt.Fprintf(out, "removed  %q (%s): dead\n", s.Name, s.URL)
		}
	}
	stoppedRemoved, err := opencodestate.RemoveStoppedDesktopServerByDir(dir)
	if err != nil {
		return err
	}
	if stoppedRemoved {
		for _, s := range stoppedEntries {
			fmt.Fprintf(out, "removed  %q (%s): stopped\n", s.Name, s.URL)
		}
	}
	if !removed && !stoppedRemoved {
		fmt.Fprintf(out, "No omac server is listed for %s in OpenCode Desktop 2.6.4 or later. Run omac desktop cleanup to remove entries whose folder no longer exists.\n", dir)
		return nil
	}
	fmt.Fprintln(out, "OpenCode Desktop 2.6.4 and later drop the removed server within seconds.")
	return nil
}

// cleanupDesktopServers reconciles omac entries in OpenCode Desktop.
// Cleanly stopped Desktop 2.6.4+ entries are kept for existing folders unless
// all is true; crashed Desktop 2.6.4+ entries whose folder still exists are
// scrubbed to cleanly stopped (clearing leftover passwords); dead entries
// without an existing folder or in legacy <= 2.5 stores are removed.
func cleanupDesktopServers(ctx context.Context, client *http.Client, dryRun, all bool, out io.Writer) error {
	servers, err := opencodestate.OmacDesktopServers()
	if len(servers) == 0 {
		if err == nil {
			fmt.Fprintln(out, "No servers listed by omac in OpenCode Desktop.")
		}
		return err
	}
	probes := make([]projectProbe, len(servers))
	runningURL := map[string]bool{}
	for i, s := range servers {
		if s.Stopped {
			continue
		}
		_, res := openCodeProjectID(ctx, client, opencodestate.DesktopServer{URL: s.URL, Password: s.Password})
		probes[i] = res
		if res == probeFound {
			runningURL[s.URL] = true
		}
	}
	removed := 0
	keptStopped := 0
	for i, s := range servers {
		if s.Stopped {
			missing := s.Directory != "" && dirMissing(s.Directory)
			if !all && !missing {
				keptStopped++
				fmt.Fprintf(out, "kept     %q (%s): stopped\n", s.Name, s.URL)
				continue
			}
			reason := "stopped"
			if missing {
				reason = "folder no longer exists"
			}
			if dryRun {
				fmt.Fprintf(out, "stale    %q (%s): %s\n", s.Name, s.URL, reason)
				continue
			}
			var rerr error
			removedNow := true
			if s.Directory != "" {
				removedNow, rerr = opencodestate.RemoveStoppedDesktopServerByDir(s.Directory)
			} else {
				rerr = opencodestate.RemoveDesktopServer(s.URL, s.Password)
			}
			if rerr != nil {
				err = errors.Join(err, rerr)
				continue
			}
			if !removedNow {
				fmt.Fprintf(out, "kept     %q (%s): restarted meanwhile\n", s.Name, s.URL)
				continue
			}
			removed++
			fmt.Fprintf(out, "removed  %q (%s): %s\n", s.Name, s.URL, reason)
			continue
		}

		res := probes[i]
		var reason string
		switch res {
		case probeFound:
			if s.HeartbeatStale() {
				fmt.Fprintf(out, "kept     %q (%s): answers, but its omac serve has not renewed the entry for over 45 seconds. omac serve may have been killed while OpenCode still runs on that port; stop that OpenCode process, then run cleanup again\n", s.Name, s.URL)
				continue
			}
			fmt.Fprintf(out, "kept     %q (%s): running\n", s.Name, s.URL)
			continue
		case probeUnclear, probeNoProject:
			fmt.Fprintf(out, "kept     %q (%s): something answers there, but not clearly enough to tell whether it is omac's server; run cleanup again later\n", s.Name, s.URL)
			continue
		case probeNoAnswer:
			reason = "nothing answers there"
		case probeNotOurs:
			if runningURL[s.URL] {
				reason = "replaced by another omac serve on that port"
			} else {
				reason = "another program answers there"
			}
		}

		// For a crashed Desktop 2.6.4+ entry whose folder still exists, scrub
		// the leftover password into a clean stopped entry unless --all was set.
		if s.FromPlugin && !all && s.Directory != "" && !dirMissing(s.Directory) {
			if dryRun {
				fmt.Fprintf(out, "stale    %q (%s): %s (would mark stopped)\n", s.Name, s.URL, reason)
				continue
			}
			if serr := opencodestate.MarkDesktopServerStopped(s.URL, s.Password); serr != nil {
				err = errors.Join(err, serr)
				continue
			}
			fmt.Fprintf(out, "marked   %q (%s): %s (marked stopped and cleared password)\n", s.Name, s.URL, reason)
			continue
		}

		if dryRun {
			fmt.Fprintf(out, "stale    %q (%s): %s\n", s.Name, s.URL, reason)
			continue
		}
		if rerr := opencodestate.RemoveDesktopServer(s.URL, s.Password); rerr != nil {
			err = errors.Join(err, rerr)
			continue
		}
		removed++
		fmt.Fprintf(out, "removed  %q (%s): %s\n", s.Name, s.URL, reason)
	}
	if keptStopped > 0 {
		fmt.Fprintln(out, "Run omac desktop remove [dir] or omac desktop cleanup --all to drop kept stopped entries.")
	}
	if removed > 0 {
		fmt.Fprintln(out, "OpenCode Desktop 2.6.4 and later drop the removed servers within seconds; in versions up to 2.5, reload the window (Cmd+R, or Ctrl+R on Linux) to see the change.")
	}
	return err
}
