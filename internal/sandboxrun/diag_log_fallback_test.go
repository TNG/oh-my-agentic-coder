package sandboxrun

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The fallback warnings are the observable behavior of the log
// redirection: when a TTY session cannot log to the sandbox log, the
// fallback must be announced on the terminal before the inner TUI takes
// over, or the session's runtime notices disappear without explanation.

// TestDiagSinkLogsToStateFileWhenTerminal is the control: with a
// resolvable state dir the sink takes the log file and warns nothing.
func TestDiagSinkLogsToStateFileWhenTerminal(t *testing.T) {
	state := t.TempDir()
	t.Setenv("XDG_STATE_HOME", state)
	var out strings.Builder
	d := newDiagSinkForTTY(&out, true)
	defer d.file.Close()
	if d.file == nil || !strings.HasPrefix(d.path, filepath.Join(state, "omac")) {
		t.Fatalf("sink did not log to the state file: path=%q", d.path)
	}
	if out.Len() != 0 {
		t.Errorf("stderr = %q, want no warning", out.String())
	}
}

func TestDiagSinkWarnsWhenLogPathUnresolvable(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("HOME", "")
	var out strings.Builder
	d := newDiagSinkForTTY(&out, true)
	if d.file != nil || d.path != "" {
		t.Fatalf("sink logged to %q although the path cannot resolve", d.path)
	}
	got := out.String()
	if !strings.Contains(got, "omac sandbox: warning: cannot resolve the sandbox log path") ||
		!strings.Contains(got, "runtime notices stay on this terminal") {
		t.Errorf("stderr lacks the fallback warning:\n%s", got)
	}
}

func TestDiagSinkWarnsWhenLogFileUnopenable(t *testing.T) {
	// A file where the log's parent directory belongs makes MkdirAll fail,
	// so the sink cannot open the log even though its path resolves.
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("a file"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", filepath.Join(blocker, "state"))
	var out strings.Builder
	d := newDiagSinkForTTY(&out, true)
	if d.file != nil || d.path != "" {
		t.Fatalf("sink logged to %q although the file cannot open", d.path)
	}
	got := out.String()
	if !strings.Contains(got, "omac sandbox: warning: cannot open the sandbox log") ||
		!strings.Contains(got, "runtime notices stay on this terminal") {
		t.Errorf("stderr lacks the fallback warning:\n%s", got)
	}
}
