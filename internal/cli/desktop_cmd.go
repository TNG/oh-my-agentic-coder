package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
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
  omac desktop cleanup [--dry-run]

cleanup removes the servers omac serve --for-opencode-desktop listed in
OpenCode Desktop whose omac serve no longer runs, e.g. after kill -9 or a
crash: nothing answers on its port, or another program does. A server that
answers slowly or with an error is kept. A server that answers whose entry
has not been renewed for over 45 seconds is kept with a warning: stop that
OpenCode process, then run cleanup again. Entries you added yourself are
never touched. --dry-run only reports.
OpenCode Desktop 2.6.4 and later drop the removed servers within seconds;
reload the window of versions up to 2.5 afterwards.`)
}

func runDesktopCleanup(args []string, env *Env) int {
	dryRun := false
	for _, a := range args {
		switch a {
		case "--dry-run":
			dryRun = true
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
	if err := cleanupDesktopServers(context.Background(), client, dryRun, env.Stdout); err != nil {
		fmt.Fprintln(env.Stderr, "omac desktop cleanup:", err)
		return ExitIOError
	}
	return ExitOK
}

// cleanupDesktopServers removes the omac entries in OpenCode Desktop whose
// server is certainly gone (see openCodeProjectID): nothing answers, or
// another program took the port. With dryRun it only reports. Removal
// matches the entry's own password, so a server that started meanwhile
// under a new password keeps its entry.
func cleanupDesktopServers(ctx context.Context, client *http.Client, dryRun bool, out io.Writer) error {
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
		_, res := openCodeProjectID(ctx, client, opencodestate.DesktopServer{URL: s.URL, Password: s.Password})
		probes[i] = res
		if res == probeFound {
			runningURL[s.URL] = true
		}
	}
	removed := 0
	for i, s := range servers {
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
	if removed > 0 {
		fmt.Fprintln(out, "OpenCode Desktop 2.6.4 and later drop the removed servers within seconds; in versions up to 2.5, reload the window (Cmd+R, or Ctrl+R on Linux) to see the change.")
	}
	return err
}
