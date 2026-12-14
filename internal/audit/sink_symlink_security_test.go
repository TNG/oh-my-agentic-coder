package audit

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/sectest"
)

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
	err := sectest.WithinDeadline(t, "openFileSink", func() error {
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

// TestSecurityAuditSinkRefusesFIFOWithReaderHeldOpen is the decisive FIFO
// case: with a read end held open the write-side open itself succeeds, so
// only the regular-file refusal keeps the audit trail from being diverted
// into the attacker's pipe.
func TestSecurityAuditSinkRefusesFIFOWithReaderHeldOpen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	reader, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()

	err = sectest.WithinDeadline(t, "openFileSink", func() error {
		sink, err := openFileSink(path)
		if err == nil {
			sink.close()
		}
		return err
	})
	if err == nil {
		t.Fatal("openFileSink accepted a FIFO with a reader as the audit log")
	}
	// The refusal must fire before any write, so nothing reaches the
	// pipe. FIFOs support no read deadlines, but the read end is
	// O_NONBLOCK, so this returns immediately instead of hanging.
	var buf [1]byte
	if n, _ := reader.Read(buf[:]); n > 0 {
		t.Errorf("%d byte(s) reached the FIFO although the open was refused", n)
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
	err := sectest.WithinDeadline(t, "ReadFile", func() error {
		_, err := ReadFile(path)
		return err
	})
	if err == nil {
		t.Fatal("ReadFile accepted a FIFO as the audit trail")
	}
}
