// Package sandbox expands the argv template in a SandboxProfile into a
// concrete argv ready for exec.
//
// Placeholders:
//
//	{{socket}}              absolute socket path
//	{{socket_dir}}          directory containing the socket
//	{{workdir}}             absolute workdir
//	{{skills_csv}}          comma-separated list of registered skill mounts
//	{{tmpdir}}              host temp dir exported as TMPDIR (scalar)
//	{{tmpdir_flags}}        --read <tmpdir> --write <tmpdir>, or nothing
//	                        when no temp dir is set (splats in place)
//	{{inner_cmd}}           first element of inner argv
//	{{inner_args}}          remaining inner argv (splats in place)
//	{{per_skill_env_flags}} --env OMAC_<SKILL>_BASE=... flags (splats)
//	{{self}}                absolute path of the running omac binary
//	                        (lets the builtin profile re-exec omac as
//	                        `omac sandbox run ...`)
package sandbox

import (
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/config"
)

// Inputs captures everything needed to expand a sandbox profile.
type Inputs struct {
	Workdir  string
	Socket   string   // bridge.sock path (Unix transport)
	TCPPort  int      // bound 127.0.0.1 port (TCP transport); 0 disables {{tcp_port}}
	Mounts   []string // skill mount names
	InnerCmd []string // [cmd, args...] — InnerCmd[0] is {{inner_cmd}}; rest is {{inner_args}}
	// TmpDir is a host directory that omac grants the sandbox read+write
	// access to and exports as TMPDIR for the inner command. Bun-built
	// harnesses (opencode) extract an embedded runtime into TMPDIR at
	// startup; without a writable, sandbox-granted temp dir the extraction
	// fails. Expanded as the {{tmpdir}} placeholder. Empty leaves the
	// placeholder resolving to "".
	TmpDir string
}

// Expand applies the profile template to Inputs and returns the resulting argv.
func Expand(profile config.SandboxProfile, in Inputs) ([]string, error) {
	if len(profile.Command) == 0 {
		return nil, fmt.Errorf("sandbox profile has no command")
	}
	innerCmd := ""
	var innerArgs []string
	switch {
	case len(in.InnerCmd) == 0 && len(profile.InnerCmd) == 0:
		return nil, fmt.Errorf("no inner_cmd provided")
	case len(in.InnerCmd) == 0:
		innerCmd = profile.InnerCmd[0]
		innerArgs = profile.InnerCmd[1:]
	default:
		innerCmd = in.InnerCmd[0]
		innerArgs = in.InnerCmd[1:]
	}
	skillsCSV := strings.Join(in.Mounts, ",")

	perSkillFlags := make([]string, 0, 2*len(in.Mounts))
	for _, m := range in.Mounts {
		perSkillFlags = append(perSkillFlags, "--env", perSkillEnv(m, in.Socket))
	}

	// tmpdir_flags grants the sandbox read+write on the host temp dir that
	// omac exports as TMPDIR. We splat it as a list so the flags vanish
	// entirely when no temp dir is configured (rather than emitting
	// `--read "" --write ""` with empty paths).
	var tmpdirFlags []string
	if in.TmpDir != "" {
		tmpdirFlags = []string{"--read", in.TmpDir, "--write", in.TmpDir}
	}

	self, err := os.Executable()
	if err != nil {
		self = "omac" // PATH fallback; better than failing the launch
	}
	scalar := map[string]string{
		"socket":     in.Socket,
		"socket_dir": filepath.Dir(in.Socket),
		"workdir":    in.Workdir,
		"skills_csv": skillsCSV,
		"inner_cmd":  innerCmd,
		"tcp_port":   fmt.Sprintf("%d", in.TCPPort),
		"tmpdir":     in.TmpDir,
		"self":       self,
	}
	list := map[string][]string{
		"inner_args":          innerArgs,
		"per_skill_env_flags": perSkillFlags,
		"tmpdir_flags":        tmpdirFlags,
	}

	out := make([]string, 0, len(profile.Command))
	for _, token := range profile.Command {
		if name, ok := splatToken(token); ok {
			if v, isList := list[name]; isList {
				out = append(out, v...)
				continue
			}
			if v, isScalar := scalar[name]; isScalar {
				out = append(out, v)
				continue
			}
			return nil, fmt.Errorf("unknown placeholder {{%s}}", name)
		}
		// Embedded scalar placeholders (partial substitution).
		expanded, err := substituteScalars(token, scalar, list)
		if err != nil {
			return nil, err
		}
		out = append(out, expanded)
	}
	return out, nil
}

// splatToken returns the inner name if token is exactly "{{name}}".
func splatToken(tok string) (string, bool) {
	if len(tok) < 5 || !strings.HasPrefix(tok, "{{") || !strings.HasSuffix(tok, "}}") {
		return "", false
	}
	name := tok[2 : len(tok)-2]
	name = strings.TrimSpace(name)
	if name == "" {
		return "", false
	}
	return name, true
}

// substituteScalars replaces {{name}} occurrences inside a larger string.
// List placeholders are not allowed in this mode.
func substituteScalars(tok string, scalar map[string]string, list map[string][]string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(tok); {
		if i+1 < len(tok) && tok[i] == '{' && tok[i+1] == '{' {
			end := strings.Index(tok[i+2:], "}}")
			if end >= 0 {
				name := strings.TrimSpace(tok[i+2 : i+2+end])
				if _, isList := list[name]; isList {
					return "", fmt.Errorf("list placeholder {{%s}} must stand alone", name)
				}
				v, ok := scalar[name]
				if !ok {
					return "", fmt.Errorf("unknown placeholder {{%s}}", name)
				}
				b.WriteString(v)
				i += 2 + end + 2
				continue
			}
		}
		b.WriteByte(tok[i])
		i++
	}
	return b.String(), nil
}

// perSkillEnv returns "OMAC_<SKILL>_BASE=http+unix://.../<mount>".
func perSkillEnv(mount, socket string) string {
	return OmacEnvName(mount) + "=" + OmacEnvValue(mount, socket)
}

// OmacEnvName maps a mount like "himalaya-email" to "OMAC_HIMALAYA_EMAIL_BASE".
// This is the flat (single-workdir / start-mode) form.
func OmacEnvName(mount string) string {
	return "OMAC_" + envIdent(mount) + "_BASE"
}

// OmacDirEnvName maps a (dir-token, mount) to the serve-mode workdir-local
// form "OMAC_D_<TOKEN>_<MOUNT>_BASE" (docs/contributing/serve-spec.md).
func OmacDirEnvName(dirToken, mount string) string {
	return "OMAC_D_" + envIdent(dirToken) + "_" + envIdent(mount) + "_BASE"
}

// OmacGlobalEnvName maps a mount to the serve-mode global (shared) form
// "OMAC_G_<MOUNT>_BASE" (docs/contributing/serve-spec.md).
func OmacGlobalEnvName(mount string) string {
	return "OMAC_G_" + envIdent(mount) + "_BASE"
}

// envIdent upper-cases an identifier and replaces every non-alphanumeric
// rune with '_', matching the historical OmacEnvName behaviour.
func envIdent(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteByte(byte(r) - 32)
		case r >= 'A' && r <= 'Z':
			b.WriteRune(r)
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

// OmacSocketEnvName maps a mount like "himalaya-email" to
// "OMAC_HIMALAYA_EMAIL_SOCKET_BASE" — the env var carrying the
// http+unix:// URL form. The TCP form lives under OmacEnvName, which
// is the default (TCP works in every sandboxing mode, including
// environments whose network filter blocks AF_UNIX connect).
func OmacSocketEnvName(mount string) string {
	// Strip the trailing "_BASE" we'd get from OmacEnvName and append
	// "_SOCKET_BASE" instead, so the two forms have parallel suffixes.
	return strings.TrimSuffix(OmacEnvName(mount), "_BASE") + "_SOCKET_BASE"
}

// OmacEnvValue returns the http+unix URL for the given mount.
func OmacEnvValue(mount, socket string) string {
	return "http+unix://" + url.PathEscape(socket) + "/" + mount
}

// OmacTCPEnvValue returns the http://127.0.0.1:<port>/<mount> URL.
// This is the transport-robust form for sandboxed clients in
// environments that block AF_UNIX connect.
func OmacTCPEnvValue(mount string, port int) string {
	return fmt.Sprintf("http://127.0.0.1:%d/%s", port, mount)
}

// OmacTCPEnvValueNS returns the http://127.0.0.1:<port>/<namespace>/<mount>
// URL for serve-mode namespaced routes (dir token or "__global__"). An
// empty namespace falls back to the flat form.
func OmacTCPEnvValueNS(namespace, mount string, port int) string {
	if namespace == "" {
		return OmacTCPEnvValue(mount, port)
	}
	return fmt.Sprintf("http://127.0.0.1:%d/%s/%s", port, namespace, mount)
}

// OmacEnvValueNS returns the http+unix URL for a serve-mode namespaced
// route. An empty namespace falls back to the flat form.
func OmacEnvValueNS(namespace, mount, socket string) string {
	if namespace == "" {
		return OmacEnvValue(mount, socket)
	}
	return "http+unix://" + url.PathEscape(socket) + "/" + namespace + "/" + mount
}

// Exec runs the argv as a child process and waits for it, forwarding stdio
// and signals.
//
// Signal handling:
//   - When omac runs attached to a terminal, the child is placed in its own
//     process group AND that group is made the terminal's foreground group
//     (tcsetpgrp), so Ctrl-C from the keyboard is delivered by the kernel
//     directly to the child instead of to omac. omac itself temporarily
//     ignores SIGTTIN/SIGTTOU during this dance and SIGINT/SIGTERM during
//     the lifetime of the child (it forwards them explicitly; see below).
//   - When omac is signalled directly (e.g. `kill -INT <omac-pid>`, or in a
//     non-tty / CI context), the installed handler forwards the signal to
//     the child's process group so the entire sandbox tree exits cleanly.
//   - On clean child exit, omac restores the original foreground pgid and
//     uninstalls its signal handlers.
//
// Returns the child's exit code in 0..255. A signal-killed child maps to
// 128+signum, matching shell convention.
func Exec(argv []string, extraEnv map[string]string) (int, error) {
	return ExecWithReady(argv, extraEnv, nil)
}

// ExecWithReady is like Exec but invokes onReady (if non-nil) on a
// background goroutine immediately after the child has been started (and
// the terminal handed over), then blocks waiting for the child exactly as
// Exec does. This lets serve mode run its control plane / activation loop
// concurrently with `opencode serve` while preserving the signal- and
// terminal-handling contract of Exec (docs/contributing/serve-spec.md).
//
// onReady must not block indefinitely on its own; it should spin up its
// goroutines and return. Any teardown it needs to do on child exit should
// be wired via the caller's own defers (the caller still owns the facade
// and supervisor).
func ExecWithReady(argv []string, extraEnv map[string]string, onReady func()) (int, error) {
	var hook func(int)
	if onReady != nil {
		hook = func(int) { onReady() }
	}
	return ExecWithReadyPID(argv, extraEnv, hook)
}

// ExecWithReadyPID is ExecWithReady with the child's pid (also its process
// group id) passed to onReady.
func ExecWithReadyPID(argv []string, extraEnv map[string]string, onReady func(pid int)) (int, error) {
	return ExecWithReadyPIDIn(argv, extraEnv, "", onReady)
}

// ExecWithReadyPIDIn is ExecWithReadyPID with the child started in workdir
// and PWD set to it; an empty workdir inherits the caller's cwd and PWD.
func ExecWithReadyPIDIn(argv []string, extraEnv map[string]string, workdir string, onReady func(int)) (int, error) {
	// Inherit host env, then overlay extras. Appending can leave a key twice
	// (an inherited value and an extra); os/exec keeps only the last value of
	// a duplicate key, so the extra wins and the child sees a single entry.
	env := os.Environ()
	for k, v := range extraEnv {
		env = append(env, k+"="+v)
	}
	if workdir != "" {
		env = append(env, "PWD="+workdir)
	}
	return ExecWithEnv(argv, env, workdir, onReady)
}

// newChildCmd builds the child command with its stdio, environment and
// working directory wired. workdir sets the child's cwd; when empty the
// caller's cwd is inherited (ExecWithReady's behavior). On Linux bwrap
// re-chdirs inside the namespace via --chdir, but Seatbelt has no such
// flag, so this is the only place the macOS child's cwd is established —
// without it a relative command like ./gradlew from --workdir won't resolve.
func newChildCmd(argv []string, env []string, workdir string) *exec.Cmd {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = env
	if workdir != "" {
		cmd.Dir = workdir
	}
	// Place the child in its own process group. We will (a) forward signals
	// we receive to that group, and (b) when stdin is a tty, hand the
	// terminal foreground over to it so Ctrl-C is delivered directly.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return cmd
}

// ExecWithEnv is like ExecWithReady but takes the child environment
// verbatim (no host-env inheritance), sets the child's working directory
// to workdir (empty inherits the caller cwd), and passes the child pid to
// the onReady hook (the learn-mode recorder samples the child's process
// group). Used by `omac sandbox run`, which builds the child env from
// scratch (env_clear semantics with blocklist/allowlist filtering).
func ExecWithEnv(argv []string, env []string, workdir string, onReady func(pid int)) (int, error) {
	return execChild(argv, env, workdir, onReady, false)
}

// ExecDetachedSession is ExecWithEnv for a child that leaves the terminal
// session (Linux bwrap --new-session calls setsid before starting the inner
// command). Such a child has no controlling terminal, so the kernel never
// sends it SIGWINCH when the window is resized. What differs from
// ExecWithEnv to make up for that:
//
//   - The child stays in omac's process group and omac keeps the terminal
//     foreground. The kernel sends SIGWINCH to the foreground group only, so
//     this is how omac learns about a resize at all. The child (bwrap's
//     outer process) stays in the foreground too, so it can still print its
//     own errors when the terminal has `stty tostop` set.
//   - SIGWINCH is relayed to the new session's process group, found via the
//     child's direct children (for bwrap: the process that called setsid,
//     whose group the inner command shares).
//   - Signals are forwarded to the child's pid rather than its group, which
//     is now omac's own.
//   - omac does not stop on SIGTSTP. The confined program shares the
//     terminal and can turn on signal keys (e.g. make "q" send SIGTSTP). If
//     that stopped omac, a job-control shell would take the terminal back
//     while the sandbox kept reading it, so the sandbox could read what the
//     user types into the shell. omac resumes the child instead.
//
// Example: the user resizes the window from 172x42 to 242x62. The kernel
// signals omac, omac signals the sandboxed TUI, and the TUI reads the new
// size with TIOCGWINSZ and redraws.
func ExecDetachedSession(argv []string, env []string, workdir string, onReady func(pid int)) (int, error) {
	return execChild(argv, env, workdir, onReady, true)
}

// snapshotTerminal is saveTerminal, swappable in tests.
var snapshotTerminal = saveTerminal

func execChild(argv []string, env []string, workdir string, onReady func(pid int), detached bool) (int, error) {
	if len(argv) == 0 {
		return 1, fmt.Errorf("empty argv")
	}
	cmd := newChildCmd(argv, env, workdir)
	if detached {
		cmd.SysProcAttr.Setpgid = false
	}

	// CRITICAL: install our own signal handlers BEFORE we fork+exec the
	// child. POSIX execve(2) preserves SIG_IGN through exec, but converts
	// any explicitly-installed handler to SIG_DFL. So if the parent
	// shell launched omac with SIGINT ignored (e.g. omac in a background
	// job, or any non-interactive bash which masks SIGINT for async
	// children), and we did NOT pre-install a handler, the inherited
	// SIG_IGN would survive the fork+exec into bash/opencode/etc., and
	// our pgroup-wide kill(-pgid, SIGINT) would be silently ignored.
	//
	// signal.Notify here installs a Go-runtime handler (sa_handler, not
	// SIG_IGN). After cmd.Start fork+execs, the child resets to SIG_DFL,
	// which is what we want: SIGINT terminates by default.
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh,
		syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT,
		syscall.SIGWINCH)
	if detached {
		signal.Notify(sigCh, syscall.SIGTSTP)
	}
	defer signal.Stop(sigCh)

	// Snapshot the terminal before the child can change it, and put it back
	// once the child is gone, so a TUI that died without cleaning up does
	// not leave the shell in raw mode with mouse reports turned on. Deferred
	// before claimTerminalFor's restore so it runs after it: by then omac is
	// the terminal's foreground group again. If the sandbox process cannot
	// be started, nothing is written.
	restoreTerminal := snapshotTerminal(os.Stdin, os.Stdout)
	childStarted := false
	defer func() {
		if childStarted {
			restoreTerminal()
		}
	}()

	if err := cmd.Start(); err != nil {
		return 1, fmt.Errorf("exec %s: %w", argv[0], err)
	}
	childStarted = true

	pid := cmd.Process.Pid
	pgid, err := syscall.Getpgid(pid)
	if err != nil {
		// Setpgid races with cmd.Start sometimes; on darwin/linux this
		// almost always succeeds, but if it doesn't we fall back to using
		// the pid as the pgid (kill(2) accepts that as a single-process
		// target, which is degraded but not broken).
		pgid = pid
	}
	// kill(target, sig) reaches the child: its process group normally, its
	// pid alone when it shares omac's group.
	target := -pgid
	if detached {
		target = pid
	}

	// If we have a controlling terminal, give it to the child's pgid so the
	// kernel's terminal-driver-driven SIGINT goes there. Ignore SIGTTOU
	// during tcsetpgrp itself; otherwise we get suspended on the syscall
	// because we are no longer the foreground group.
	// A detached child cannot use the terminal for job control anyway, and
	// omac must stay in the foreground to receive SIGWINCH (see
	// ExecDetachedSession).
	if !detached {
		_, restoreTTY := claimTerminalFor(pgid)
		defer restoreTTY()
	}
	done := make(chan struct{})
	go func() {
		// Escalation policy when omac itself receives a termination signal:
		//   1. Forward the original signal to target.
		//   2. If the child is still alive after 2s, send SIGTERM.
		//   3. If still alive after another 3s, send SIGKILL.
		// This makes us robust to children that inherited SIG_IGN for the
		// signal we forwarded (which can happen when omac was launched
		// from a non-interactive parent that masked SIGINT for async
		// children — POSIX execve preserves SIG_IGN).
		var first bool
		for {
			select {
			case <-done:
				return
			case s := <-sigCh:
				if ss, ok := s.(syscall.Signal); ok {
					if ss == syscall.SIGTSTP {
						// Detached only (see ExecDetachedSession). The
						// terminal stopped the child as well; resume it.
						_ = syscall.Kill(pid, syscall.SIGCONT)
						continue
					}
					_ = syscall.Kill(target, ss)
					// SIGWINCH is a resize notification, not a termination
					// request; forward it but do not start the kill escalation.
					if ss == syscall.SIGWINCH {
						if detached {
							for _, g := range detachedSessionGroups(pid) {
								_ = syscall.Kill(-g, ss)
							}
						}
						continue
					}
					if !first {
						first = true
						go func() {
							select {
							case <-done:
								return
							case <-time.After(2 * time.Second):
							}
							_ = syscall.Kill(target, syscall.SIGTERM)
							select {
							case <-done:
								return
							case <-time.After(3 * time.Second):
							}
							_ = syscall.Kill(target, syscall.SIGKILL)
						}()
					}
				}
			}
		}
	}()

	// The child is up and (when interactive) owns the terminal foreground.
	// Kick off the caller's concurrent work (serve's control plane,
	// learn-mode recorder).
	if onReady != nil {
		go onReady(pid)
	}

	waitErr := cmd.Wait()
	close(done)

	if waitErr != nil {
		if ee, ok := waitErr.(*exec.ExitError); ok {
			if ws, ok := ee.Sys().(syscall.WaitStatus); ok {
				if ws.Exited() {
					return ws.ExitStatus(), nil
				}
				if ws.Signaled() {
					return 128 + int(ws.Signal()), nil
				}
			}
			return ee.ExitCode(), nil
		}
		return 1, waitErr
	}
	return 0, nil
}
