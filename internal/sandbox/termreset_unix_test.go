//go:build darwin || linux || freebsd || netbsd || openbsd || dragonfly

package sandbox

import (
	"errors"
	"io"
	"strings"
	"testing"

	"golang.org/x/term"
)

// fakeTerminal records what saveTerminalWith does to a pretend terminal.
type fakeTerminal struct {
	terminal   map[int]bool
	foreground bool
	getErr     error
	restoreErr error
	restored   int
}

func (f *fakeTerminal) ops() terminalOps {
	return terminalOps{
		isTerminal:   func(fd int) bool { return f.terminal[fd] },
		getState:     func(int) (*term.State, error) { return &term.State{}, f.getErr },
		restore:      func(int, *term.State) error { f.restored++; return f.restoreErr },
		isForeground: func(int) bool { return f.foreground },
	}
}

func TestSaveTerminalRestoresModesAndResetsTUIState(t *testing.T) {
	f := &fakeTerminal{terminal: map[int]bool{0: true, 1: true}, foreground: true}
	var out strings.Builder
	saveTerminalWith(f.ops(), 0, &out, 1, io.Discard)()

	if f.restored != 1 {
		t.Fatalf("termios restored %d times, want 1", f.restored)
	}
	if out.String() != terminalResetSeq {
		t.Fatalf("wrote %q, want %q", out.String(), terminalResetSeq)
	}
}

func TestSaveTerminalSkipsWhenNotInteractive(t *testing.T) {
	cases := map[string]map[int]bool{
		"stdin redirected":  {1: true},
		"stdout redirected": {0: true},
	}
	for name, ttys := range cases {
		t.Run(name, func(t *testing.T) {
			f := &fakeTerminal{terminal: ttys, foreground: true}
			var out strings.Builder
			saveTerminalWith(f.ops(), 0, &out, 1, io.Discard)()
			if f.restored != 0 || out.Len() != 0 {
				t.Fatalf("touched a non-interactive terminal: restored=%d wrote=%q", f.restored, out.String())
			}
		})
	}
}

func TestSaveTerminalSkipsWhenStateUnreadable(t *testing.T) {
	f := &fakeTerminal{terminal: map[int]bool{0: true, 1: true}, foreground: true, getErr: errors.New("ioctl")}
	var out strings.Builder
	saveTerminalWith(f.ops(), 0, &out, 1, io.Discard)()
	if f.restored != 0 || out.Len() != 0 {
		t.Fatalf("restored=%d wrote=%q, want nothing", f.restored, out.String())
	}
}

func TestSaveTerminalTellsHowToRecoverWhenRestoreFails(t *testing.T) {
	f := &fakeTerminal{terminal: map[int]bool{0: true, 1: true}, foreground: true, restoreErr: errors.New("input/output error")}
	var out, warn strings.Builder
	saveTerminalWith(f.ops(), 0, &out, 1, &warn)()

	for _, want := range []string{"omac: warning: ", "input/output error", "stty sane"} {
		if !strings.Contains(warn.String(), want) {
			t.Fatalf("warning %q does not mention %q", warn.String(), want)
		}
	}
	if out.String() != terminalResetSeq {
		t.Fatalf("wrote %q, want the reset %q also after a failed restore", out.String(), terminalResetSeq)
	}
	if !strings.HasSuffix(warn.String(), "\r\n") {
		t.Fatalf("warning %q must end with \\r\\n to stay readable in raw mode", warn.String())
	}
}

func TestSaveTerminalStaysQuietWhenRestoreWorks(t *testing.T) {
	f := &fakeTerminal{terminal: map[int]bool{0: true, 1: true}, foreground: true}
	var out, warn strings.Builder
	saveTerminalWith(f.ops(), 0, &out, 1, &warn)()
	if warn.Len() != 0 {
		t.Fatalf("unexpected warning %q", warn.String())
	}
}

// A backgrounded omac does not restore the terminal.
func TestSaveTerminalSkipsWhenNotForeground(t *testing.T) {
	f := &fakeTerminal{terminal: map[int]bool{0: true, 1: true}, foreground: false}
	var out strings.Builder
	saveTerminalWith(f.ops(), 0, &out, 1, io.Discard)()
	if f.restored != 0 || out.Len() != 0 {
		t.Fatalf("restored=%d wrote=%q, want nothing", f.restored, out.String())
	}
}

// Each mode a TUI leaves on must be switched off. The alternate screen is
// left alone, because leaving it can move the cursor.
func TestTerminalResetSeqSwitchesOffEveryReportMode(t *testing.T) {
	for _, mode := range []string{"?1000l", "?1002l", "?1003l", "?1005l", "?1006l", "?1015l", "?1004l", "?2004l", "?2031l", "?25h"} {
		if !strings.Contains(terminalResetSeq, "\x1b["+mode) {
			t.Errorf("reset does not send %s", mode)
		}
	}
	for _, mode := range []string{"?1049", "?1047"} {
		if strings.Contains(terminalResetSeq, mode) {
			t.Errorf("reset touches the alternate screen (%s)", mode)
		}
	}
}
