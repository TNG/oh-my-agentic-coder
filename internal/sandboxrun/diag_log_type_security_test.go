package sandboxrun

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/sectest"
)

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
	err := sectest.WithinDeadline(t, "openDiagFile", func() error {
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

// TestSecurityDiagnosticsLogRefusesFIFOWithReaderHeldOpen is the decisive
// FIFO case: with a read end held open the write-side open itself
// succeeds, so only the regular-file refusal keeps the log's record
// stream out of the attacker's pipe.
func TestSecurityDiagnosticsLogRefusesFIFOWithReaderHeldOpen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sandbox.log")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	reader, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()

	err = sectest.WithinDeadline(t, "openDiagFile", func() error {
		f, err := openDiagFile(path)
		if err == nil {
			f.Close()
		}
		return err
	})
	if err == nil {
		t.Fatal("openDiagFile accepted a FIFO with a reader as the sandbox log")
	}
	// The refusal must fire before any write, so nothing reaches the
	// pipe. FIFOs support no read deadlines, but the read end is
	// O_NONBLOCK, so this returns immediately instead of hanging.
	var buf [1]byte
	if n, _ := reader.Read(buf[:]); n > 0 {
		t.Errorf("%d byte(s) reached the FIFO although the open was refused", n)
	}
}
