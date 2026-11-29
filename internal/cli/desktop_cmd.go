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
	case "--help", "-h", "help":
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
crash. A server is kept while it answers with the password omac gave it.
Entries you added yourself are never touched. --dry-run only reports.
Reload the Desktop window afterwards.`)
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
// server no longer proves it is the OpenCode server omac started (see
// openCodeProjectID): nothing answers, or another program took the port.
// With dryRun it only reports. Removal matches the entry's own password, so
// a server that started meanwhile under a new password keeps its entry.
func cleanupDesktopServers(ctx context.Context, client *http.Client, dryRun bool, out io.Writer) error {
	servers, err := opencodestate.OmacDesktopServers()
	if len(servers) == 0 {
		if err == nil {
			fmt.Fprintln(out, "No servers listed by omac in OpenCode Desktop.")
		}
		return err
	}
	removed := 0
	for _, s := range servers {
		if _, res := openCodeProjectID(ctx, client, opencodestate.DesktopServer{URL: s.URL, Password: s.Password}); res == probeFound {
			fmt.Fprintf(out, "kept     %q (%s): running\n", s.Name, s.URL)
			continue
		}
		if dryRun {
			fmt.Fprintf(out, "stale    %q (%s): no omac server answers\n", s.Name, s.URL)
			continue
		}
		if rerr := opencodestate.RemoveDesktopServer(s.URL, s.Password); rerr != nil {
			err = errors.Join(err, rerr)
			continue
		}
		removed++
		fmt.Fprintf(out, "removed  %q (%s): no omac server answers\n", s.Name, s.URL)
	}
	if removed > 0 {
		fmt.Fprintln(out, "Reload the OpenCode Desktop window (Cmd+R, or Ctrl+R on Linux) to see the change.")
	}
	return err
}
