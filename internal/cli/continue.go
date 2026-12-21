package cli

import "fmt"

// runContinue implements `omac continue [harness] [flags] [-- inner args...]`:
// re-launch the most recent session for the current workdir by appending the
// harness's "continue" inner flag to the shared start pipeline.
func runContinue(args []string, env *Env) int {
	opts, code := buildContinueOpts(args, env)
	if code != ExitOK {
		return code
	}
	if opts.label == "" {
		return ExitOK // --help printed usage
	}
	return runLaunch(env, opts)
}

// buildContinueOpts parses the continue command line (the same surface as
// start) and prepends the resolved harness's continue flag to the inner args.
// OpenCode gets no flag here: runLaunch picks its session in the launch's
// database and passes the id. It returns the assembled opts and ExitOK, or a
// non-OK exit code (with a message already written to stderr) on error.
func buildContinueOpts(args []string, env *Env) (launchOpts, int) {
	opts, code := parseLaunchArgs("continue", args, env)
	if code != ExitOK {
		return launchOpts{}, code
	}
	if opts.label == "" {
		return launchOpts{}, ExitOK // --help printed usage
	}
	sess := opts.harness.Session
	if sess == nil || len(sess.ContinueArgs) == 0 {
		fmt.Fprintf(env.Stderr,
			"omac continue: harness %q does not support continuing sessions\n", opts.harness.Name)
		return launchOpts{}, ExitMisuse
	}
	// A specific session id (--session/-s) routes through the harness's
	// resume-by-id flag (opencode --session <id>, claude --resume <id>).
	// Without one we fall back to the bare continue flag (--continue),
	// which re-enters the most recent session for this workdir.
	if opts.sessionID != "" && sess.ResumeByIDArgs == nil {
		fmt.Fprintf(env.Stderr,
			"omac continue: harness %q does not support resuming a specific session id\n", opts.harness.Name)
		return launchOpts{}, ExitMisuse
	}
	if readsOpenCodeDB(opts.harness) {
		return opts, ExitOK
	}
	inner := append([]string(nil), sess.ContinueArgs...)
	if opts.sessionID != "" {
		inner = buildResumeInnerArgs(sess, opts.sessionID, nil)
	}
	// Put the continue/resume flag first, then any user-supplied inner
	// args, so a trailing user positional (if any) is not mistaken for the
	// flag's value.
	opts.innerArgs = append(inner, opts.innerArgs...)
	return opts, ExitOK
}
