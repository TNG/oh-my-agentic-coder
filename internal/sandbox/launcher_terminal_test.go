//go:build darwin || linux || freebsd || netbsd || openbsd || dragonfly

package sandbox

import (
	"os"
	"testing"
)

func TestExecChildRestoresTerminalOnlyAfterChildStarted(t *testing.T) {
	cases := []struct {
		name         string
		argv         []string
		wantErr      bool
		wantRestores int
	}{
		{name: "child cannot be started", argv: []string{"/nonexistent/omac-test-binary"}, wantErr: true, wantRestores: 0},
		{name: "child ran and exited", argv: []string{"true"}, wantErr: false, wantRestores: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snapshots, restores := 0, 0
			original := snapshotTerminal
			snapshotTerminal = func(_, _ *os.File) func() {
				snapshots++
				return func() { restores++ }
			}
			t.Cleanup(func() { snapshotTerminal = original })

			_, err := execChild(tc.argv, os.Environ(), t.TempDir(), nil, false)

			if (err != nil) != tc.wantErr {
				t.Fatalf("execChild error = %v, want error: %v", err, tc.wantErr)
			}
			if snapshots != 1 {
				t.Fatalf("terminal snapshot taken %d times, want 1", snapshots)
			}
			if restores != tc.wantRestores {
				t.Fatalf("terminal restored %d times, want %d", restores, tc.wantRestores)
			}
		})
	}
}
