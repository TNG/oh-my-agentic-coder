package sandboxrun

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
	"golang.org/x/term"
)

// diagSink decides where runtime diagnostics go. Fatal errors always
// go to stderr; everything that can fire *after* the inner TUI has
// taken over the terminal (proxy decisions, prompt notices, path-skip
// notices) goes to a log file when stderr is a terminal, so the
// sandbox never corrupts the harness's TUI drawing.
type diagSink struct {
	mu     sync.Mutex
	w      io.Writer
	file   *os.File // non-nil when logging to a file
	path   string   // log file path ("" when writing to stderr)
	stderr io.Writer
}

// newDiagSink picks the diagnostics destination. When stderr is not a
// terminal (CI, pipes, tests) diagnostics stay on stderr. When it is a
// terminal, they go to the sandbox log in omac's state directory
// ($XDG_STATE_HOME/omac/sandbox.log, default ~/.local/state/omac/sandbox.log;
// created with O_APPEND so concurrent sandboxes interleave whole lines).
// When the log path cannot be resolved or the file cannot be opened, a
// warning goes to stderr before the inner harness takes over the
// terminal, and diagnostics stay on the terminal.
func newDiagSink(stderr io.Writer) *diagSink {
	return newDiagSinkWithLog(stderr, "")
}

// newDiagSinkWithLog is newDiagSink with the log path decided by the
// caller: an empty path keeps the default resolution. The launch parent
// passes the host state dir's path explicitly, so a pinned
// XDG_STATE_HOME in this process's env (the opencode v2 service pin)
// cannot drag the session log into the per-launch tmp the parent
// removes on exit.
func newDiagSinkWithLog(stderr io.Writer, logPath string) *diagSink {
	f, isFile := stderr.(*os.File)
	return newDiagSinkForTTYPath(stderr, isFile && term.IsTerminal(int(f.Fd())), logPath)
}

// newDiagSinkForTTY is newDiagSinkForTTYPath with the default log path,
// so tests can drive the logging paths (and their fallback warnings)
// without a real controlling terminal.
func newDiagSinkForTTY(stderr io.Writer, isTTY bool) *diagSink {
	return newDiagSinkForTTYPath(stderr, isTTY, "")
}

// newDiagSinkForTTYPath is newDiagSink with the terminal decision and the
// log path made by the caller.
func newDiagSinkForTTYPath(stderr io.Writer, isTTY bool, logPath string) *diagSink {
	d := &diagSink{w: stderr, stderr: stderr}
	if !isTTY {
		return d
	}
	path := logPath
	if path == "" {
		var err error
		if path, err = defaultDiagLogPath(); err != nil {
			warnLogFallback(stderr, "cannot resolve the sandbox log path: %v", err)
			return d
		}
	}
	lf, err := openDiagFile(path)
	if err != nil {
		warnLogFallback(stderr, "cannot open the sandbox log %s: %v", path, err)
		return d
	}
	d.w = lf
	d.file = lf
	d.path = path
	return d
}

// warnLogFallback explains, before the inner harness starts its TUI, why
// runtime notices will keep appearing on the terminal instead of the log
// `omac diagnose` points at.
func warnLogFallback(stderr io.Writer, format string, args ...any) {
	fmt.Fprintf(stderr, "omac sandbox: warning: "+format+"; runtime notices stay on this terminal\n", args...)
}

// openDiagFile creates the diagnostics log's parent dir and opens the file
// itself, isolated from newDiagSink's terminal-detection gate so a test can
// exercise the file modes directly without needing a real controlling
// terminal. O_NONBLOCK plus the regular-file check refuse a FIFO planted
// at the path — the write-side open would otherwise block until a reader
// appears, silently hanging every later launch.
func openDiagFile(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("%s is not a regular file, refusing to write it", path)
	}
	return f, nil
}

// DiagLogPath returns the path of the sandbox runtime diagnostics log
// ($XDG_STATE_HOME/omac/sandbox.log, default
// ~/.local/state/omac/sandbox.log), where per-connection allow/deny
// decisions are recorded during TTY sessions. `omac diagnose` uses it to
// point users at the raw human-readable log.
func DiagLogPath() (string, error) { return defaultDiagLogPath() }

func defaultDiagLogPath() (string, error) {
	dir, err := pathutil.StateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "sandbox.log"), nil
}

// LegacyDiagLogPath returns the sandbox log path omac resolved before
// XDG_STATE_HOME redirected the state directory. `omac diagnose` points
// there when the log at the current path does not exist yet.
func LegacyDiagLogPath() (string, error) {
	dir, err := pathutil.HomeStateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "sandbox.log"), nil
}

// Logf writes one diagnostic line (file or stderr, per sink mode),
// prefixed with a timestamp and aligned level/category columns:
//
//	2026-06-11 10:42:01 INFO  net   DENY tracker.example:443 (deny_domain)
//
// Messages from the proxy/prompt arrive with an "omac sandbox: "
// prefix and embedded category words; normalize them into columns.
func (d *diagSink) Logf(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	level, category, rest := classifyDiag(msg)
	d.mu.Lock()
	defer d.mu.Unlock()
	fmt.Fprintf(d.w, "%s %-5s %-5s %s\n",
		time.Now().Format("2006-01-02 15:04:05"), level, category, rest)
}

// classifyDiag derives (level, category, message) columns from the
// free-form diagnostic strings the subsystems emit.
func classifyDiag(msg string) (level, category, rest string) {
	rest = strings.TrimPrefix(msg, "omac sandbox: ")
	switch {
	case strings.HasPrefix(rest, "net "):
		return "INFO", "net", strings.TrimPrefix(rest, "net ")
	case strings.HasPrefix(rest, "warning: "):
		return "WARN", "core", strings.TrimPrefix(rest, "warning: ")
	case strings.HasPrefix(rest, "WARNING: "):
		return "WARN", "core", strings.TrimPrefix(rest, "WARNING: ")
	case strings.HasPrefix(rest, "notice: "):
		return "INFO", "fs", strings.TrimPrefix(rest, "notice: ")
	case strings.Contains(rest, "prompt"):
		return "INFO", "ask", rest
	default:
		return "INFO", "core", rest
	}
}

// Writer exposes the sink as an io.Writer (for ResolveGrants notices).
func (d *diagSink) Writer() io.Writer {
	return writerFunc(func(p []byte) (int, error) {
		for _, line := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			d.Logf("%s", line)
		}
		return len(p), nil
	})
}

// ScreenWriter returns the terminal when the sink logs to a file (a
// terminal launch), for pre-launch callers that mirror a notice there;
// nil when the sink already writes to stderr, where it would print twice.
func (d *diagSink) ScreenWriter() io.Writer {
	if d.path == "" {
		return nil
	}
	return d.stderr
}

// AnnouncePath prints a single pre-launch pointer to the log file on
// stderr (before the TUI starts), so users know where diagnostics go.
func (d *diagSink) AnnouncePath() {
	if d.path != "" {
		fmt.Fprintf(d.stderr, "omac sandbox: diagnostics -> %s\n", d.path)
	}
}

// Close releases the log file (if any).
func (d *diagSink) Close() {
	if d.file != nil {
		_ = d.file.Close()
	}
}

type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
