package audit

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// withinDeadline runs call and fails the test if it does not return within
// the deadline. The FIFO tests exist because the unguarded open blocks
// forever, so a regressed guard must fail the test promptly instead of
// hanging the whole suite until its timeout.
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

// TestSecurityAuditSinkRefusesPlantedSymlink asserts that the sink's open
// does not follow a symlink at the audit path. XDG_STATE_HOME can move the
// log into a sandbox-writable tree; a link planted there would otherwise
// append audit lines into any host file the user can write.
func TestSecurityAuditSinkRefusesPlantedSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "host-file")
	if err := os.WriteFile(target, []byte("host content"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "audit.jsonl")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	sink, err := openFileSink(path)
	if err == nil {
		sink.close()
		t.Fatal("openFileSink followed a symlink planted at the audit path")
	}
	got, rerr := os.ReadFile(target)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if string(got) != "host content" {
		t.Errorf("the host file was appended to through the link: %q", got)
	}
}

// TestSecurityAuditSinkRefusesPlantedFIFO asserts that a FIFO at the audit
// path is refused instead of hanging the launch: opening a FIFO for
// writing blocks until a reader appears, so without O_NONBLOCK one planted
// FIFO turns every later omac start/serve into a silent hang.
func TestSecurityAuditSinkRefusesPlantedFIFO(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	err := withinDeadline(t, "openFileSink", func() error {
		sink, err := openFileSink(path)
		if err == nil {
			sink.close()
		}
		return err
	})
	if err == nil {
		t.Fatal("openFileSink accepted a FIFO as the audit log")
	}
}

// TestSecurityAuditReadRefusesPlantedSymlink asserts the read side of the
// same guard: `omac diagnose` must not decode a host file a planted link
// points at.
func TestSecurityAuditReadRefusesPlantedSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "host-file")
	if err := os.WriteFile(target, []byte("not a trail"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "audit.jsonl")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(path); err == nil {
		t.Fatal("ReadFile followed a symlink planted at the audit path")
	}
}

// TestSecurityAuditReadRefusesPlantedFIFO asserts that reading refuses a
// FIFO instead of blocking the open until a writer appears, which would
// hang `omac diagnose` on a trail it can never read.
func TestSecurityAuditReadRefusesPlantedFIFO(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	err := withinDeadline(t, "ReadFile", func() error {
		_, err := ReadFile(path)
		return err
	})
	if err == nil {
		t.Fatal("ReadFile accepted a FIFO as the audit trail")
	}
}
