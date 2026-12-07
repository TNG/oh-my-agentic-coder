package sandboxrun

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// withinDeadline runs call and fails the test if it does not return within
// the deadline; the FIFO test exists because the unguarded open blocks
// forever, so a regressed guard must fail promptly instead of hanging the
// suite.
func withinDeadline(t *testing.T, name string, call func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- call() }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("%s still blocked after 5s: the nonblocking/FIFO guard is gone", name)
		return nil
	}
}

// TestSecurityDiagnosticsLogRefusesPlantedSymlink asserts that the sandbox
// log's open does not follow a symlink planted at its path, which would
// append the sandbox's per-connection allow/deny history into any host
// file the user can write.
func TestSecurityDiagnosticsLogRefusesPlantedSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "host-file")
	if err := os.WriteFile(target, []byte("host content"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "sandbox.log")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	f, err := openDiagFile(path)
	if err == nil {
		f.Close()
		t.Fatal("openDiagFile followed a symlink planted at the sandbox log path")
	}
	got, rerr := os.ReadFile(target)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if string(got) != "host content" {
		t.Errorf("the host file was appended to through the link: %q", got)
	}
}

// TestSecurityDiagnosticsLogRefusesPlantedFIFO asserts that a FIFO at the
// sandbox log path is refused instead of hanging: opening a FIFO for
// writing blocks until a reader appears, so one planted FIFO would hang
// every later launch at the log sink.
func TestSecurityDiagnosticsLogRefusesPlantedFIFO(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sandbox.log")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	err := withinDeadline(t, "openDiagFile", func() error {
		f, err := openDiagFile(path)
		if err == nil {
			f.Close()
		}
		return err
	})
	if err == nil {
		t.Fatal("openDiagFile accepted a FIFO as the sandbox log")
	}
}
