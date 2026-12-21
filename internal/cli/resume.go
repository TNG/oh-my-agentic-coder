package cli

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/TNG/oh-my-agentic-coder/internal/config"
	"github.com/TNG/oh-my-agentic-coder/internal/session"
)

// runResume implements `omac resume [harness] [flags]`: list the recent
// sessions for the current workdir, let the user pick one in an interactive
// numbered picker, and launch it inside omac via the shared start pipeline
// with the harness's "resume by id" inner flag. runLaunch lists and picks
// after it has decided the launch's data.
func runResume(args []string, env *Env) int {
	opts, code := buildResumeOpts(args, env)
	if code != ExitOK {
		return code
	}
	if opts.label == "" {
		return ExitOK // --help printed usage
	}
	h := opts.harness
	if h.Session == nil || h.Session.ResumeByIDArgs == nil {
		fmt.Fprintf(env.Stderr,
			"omac resume: harness %q does not support resuming sessions; try `omac continue %s`\n", h.Name, h.Name)
		return ExitOK
	}
	return runLaunch(env, opts)
}

// selectListedSession lets the user pick the session `omac resume` re-enters
// for harnesses whose sessions session.List reads (OpenCode has
// selectOpenCodeSession). It reports whether the launch goes on.
func selectListedSession(env *Env, opts *launchOpts) (launch bool, code int) {
	h := opts.harness
	if opts.label != "resume" || readsOpenCodeDB(h) {
		return true, ExitOK
	}
	sessions, err := session.List(h, env.Workdir)
	if errors.Is(err, session.ErrUnsupported) {
		fmt.Fprintf(env.Stderr,
			"omac resume: listing sessions is not supported for harness %q; try `omac continue %s`\n", h.Name, h.Name)
		return false, ExitOK
	}
	if err != nil {
		fmt.Fprintln(env.Stderr, "omac resume: list sessions:", err)
		return false, ExitIOError
	}
	if len(sessions) == 0 {
		fmt.Fprintf(env.Stdout, "No resumable sessions for this directory (%s).\n", env.Workdir)
		return false, ExitOK
	}

	idx, ok := pickSession(env, h.Name, sessions)
	if !ok {
		return false, ExitOK // cancelled, or non-interactive stdin
	}

	// Record the picked id so the post-exit continue hint advertises this exact
	// session rather than whichever sibling was most-recently-updated (#141).
	opts.sessionID = sessions[idx].ID
	opts.innerArgs = buildResumeInnerArgs(h.Session, sessions[idx].ID, opts.innerArgs)
	return true, ExitOK
}

// buildResumeOpts parses the resume command line using the shared start-family
// flag surface. Keeping this separate from session selection ensures every
// launch option, including cache mode, reaches runLaunch unchanged.
func buildResumeOpts(args []string, env *Env) (launchOpts, int) {
	opts, code := parseLaunchArgs("resume", args, env)
	if code != ExitOK {
		return launchOpts{}, code
	}
	if opts.label == "" {
		return launchOpts{}, ExitOK // --help printed usage
	}
	return opts, ExitOK
}

// buildResumeInnerArgs puts the harness's resume-by-id flag first, then any
// user-supplied inner args. For harnesses that use a positional form
// (e.g. ["resume", id] rather than ["--flag", id]), a "--" separator is
// inserted before the id so a dash-prefixed id cannot be parsed as a flag
// by the harness's own argument parser.
func buildResumeInnerArgs(sess *config.HarnessSession, id string, userInner []string) []string {
	args := sess.ResumeByIDArgs(id)
	// Detect positional form: the id is the last token and the token before
	// it does not start with "--" (it is a subcommand, not a flag name).
	if len(args) >= 2 && !strings.HasPrefix(args[len(args)-2], "--") {
		// Insert "--" before the id to prevent flag injection.
		fenced := make([]string, 0, len(args)+1)
		fenced = append(fenced, args[:len(args)-1]...)
		fenced = append(fenced, "--", id)
		args = fenced
	}
	return append(append([]string(nil), args...), userInner...)
}

// pickSession renders the session list and reads a 1-based selection from
// stdin. It returns the chosen 0-based index and true, or false when the user
// cancels (empty line / EOF / Ctrl-C), enters an invalid choice, or the
// session is not interactive (in which case the list is still printed with a
// hint). Interactivity requires BOTH stdin and stdout to be a TTY.
func pickSession(env *Env, harnessName string, sessions []session.Session) (int, bool) {
	st := newStyler(env.Stdout)
	renderSessions(env, st, harnessName, sessions)

	if !term.IsTerminal(int(env.Stdin.Fd())) || !term.IsTerminal(int(env.Stdout.Fd())) {
		fmt.Fprintln(env.Stderr,
			"\nomac resume: run in an interactive terminal to select a session "+
				"(or use `omac continue`).")
		return 0, false
	}

	fmt.Fprintf(env.Stdout, "\nSelect a session [1-%d] (Enter to cancel): ", len(sessions))

	// Treat Ctrl-C during the prompt as cancel (exit OK), not a process kill.
	// We intercept SIGINT only for the duration of the read; the default
	// handler is restored on return via signal.Stop.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	defer signal.Stop(sigCh)

	lineCh := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(env.Stdin).ReadString('\n')
		lineCh <- line
	}()

	select {
	case <-sigCh:
		fmt.Fprintln(env.Stdout) // finish the prompt line the ^C interrupted
		return 0, false
	case line := <-lineCh:
		idx, ok := parseSelection(line, len(sessions))
		if !ok && strings.TrimSpace(line) != "" {
			fmt.Fprintf(env.Stderr, "omac resume: invalid selection %q\n", strings.TrimSpace(line))
		}
		return idx, ok
	}
}

// parseSelection interprets a picker input line against a list of n items. It
// returns the 0-based index and true for a valid 1..n choice; an empty line
// (cancel) or any out-of-range/non-numeric input returns false.
func parseSelection(line string, n int) (int, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return 0, false
	}
	v, err := strconv.Atoi(line)
	if err != nil || v < 1 || v > n {
		return 0, false
	}
	return v - 1, true
}

// renderSessions prints a numbered, styled list of sessions (index, relative
// time, title) under a header naming the workdir and harness.
func renderSessions(env *Env, st styler, harnessName string, sessions []session.Session) {
	fmt.Fprintf(env.Stdout, "Recent sessions for %s (%s):\n\n",
		st.bold(env.Workdir), harnessName)
	// Column widths for alignment: index and (variable-length) session id.
	idxWidth := len(strconv.Itoa(len(sessions)))
	idWidth := 0
	for _, s := range sessions {
		if len(s.ID) > idWidth {
			idWidth = len(s.ID)
		}
	}
	for i, s := range sessions {
		num := fmt.Sprintf("%*d", idxWidth, i+1)
		when := fmt.Sprintf("%-8s", relativeTime(s.When))
		id := fmt.Sprintf("%-*s", idWidth, stripControlChars(s.ID))
		fmt.Fprintf(env.Stdout, "  %s  %s  %s  %s\n",
			st.cyan(num), st.gray(when), st.gray(id), stripControlChars(s.Title))
	}
}

// relativeTime renders t as a compact "time ago" string (e.g. "2h", "3d").
// A zero time renders as "unknown".
func relativeTime(t time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	d := time.Since(t)
	switch {
	case d < 0:
		return "just now"
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}
