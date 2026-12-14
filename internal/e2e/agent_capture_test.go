//go:build e2e || e2e_fast

package e2e

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type captureFile struct {
	file *os.File
	path string
}

func newCaptureFile(t *testing.T, name string) *captureFile {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create %s: %v", name, err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return &captureFile{file: f, path: path}
}

// String returns everything written so far. It reads via the path rather than
// the write handle so polling never disturbs the child's file offset, and
// returns "" on a read error — callers poll it in a loop and treat an empty
// capture as "not yet".
func (c *captureFile) String() string {
	b, err := os.ReadFile(c.path)
	if err != nil {
		return ""
	}
	return string(b)
}

// runCapturedCommand runs one child command and returns its captured stdout
// and stderr.
//
// A plain io.Writer makes os/exec allocate a pipe and a copy goroutine, so
// Wait outlives the direct child for as long as any grandchild holds the write
// end. Files remove that dependency (#222). They also keep a large model
// stream out of the test process's heap.
//
// The context still kills the direct child. The sandboxed harness
// (internal/sandbox/launcher.go) and the sidecars (internal/supervisor) move
// to their own process groups, so this does not tear them down; the file
// capture, not the kill, is what bounds Wait.
func runCapturedCommand(t *testing.T, cmd *exec.Cmd) (string, string, error) {
	t.Helper()
	stdout := newCaptureFile(t, "agent-stdout.log")
	stderr := newCaptureFile(t, "agent-stderr.log")
	cmd.Stdout = stdout.file
	cmd.Stderr = stderr.file
	// Backstop for the stdin pipe os/exec creates from a strings.Reader.
	cmd.WaitDelay = 30 * time.Second

	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

// TestRunCapturedCommandDoesNotWaitForGrandchildren pins the pipe-lifetime
// property behind #222: the shell exits, but its backgrounded child inherits
// stdout/stderr and keeps them open. With a pipe-backed buffer the copy
// goroutines hold Wait until that child exits; with file capture Wait returns
// with the direct child.
func TestRunCapturedCommandDoesNotWaitForGrandchildren(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "sh", "-c", "sleep 10 & echo pid=$!; echo started")
	cmd.Stdin = strings.NewReader("")

	start := time.Now()
	stdout, stderr, err := runCapturedCommand(t, cmd)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("runCapturedCommand: %v\nSTDOUT:\n%s\nSTDERR:\n%s", err, stdout, stderr)
	}
	if elapsed > 5*time.Second {
		t.Errorf("runCapturedCommand waited %v for the backgrounded grandchild; a pipe-backed buffer would hold Wait until it exits", elapsed)
	}
	if !strings.Contains(stdout, "started") {
		t.Errorf("stdout not captured: %q", stdout)
	}
	if line, _, _ := strings.Cut(stdout, "\n"); strings.HasPrefix(line, "pid=") {
		if pid, err := strconv.Atoi(strings.TrimPrefix(line, "pid=")); err == nil {
			t.Cleanup(func() {
				if p, err := os.FindProcess(pid); err == nil {
					_ = p.Kill()
				}
			})
		}
	}
}
