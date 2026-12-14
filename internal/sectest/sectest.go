// Security tests must fail loudly when the environment cannot exercise the
// property — a silent skip in a security test reads as "property holds",
// which is the one outcome that must never be faked.
package sectest

import (
	"testing"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/testenv"
)

// RequireLoopbackListener fails when the environment forbids binding or
// connecting to a loopback port. Tests that drive a real facade, control plane,
// or sidecar need one, and net/http/httptest panics rather than reporting the
// problem.
func RequireLoopbackListener(tb testing.TB) {
	tb.Helper()
	testenv.RequireLoopbackStrict(tb)
}

// RequireUnixSocket fails when the environment forbids binding or connecting
// to an AF_UNIX socket.
func RequireUnixSocket(tb testing.TB) {
	tb.Helper()
	testenv.RequireUnixSocketStrict(tb)
}

// WithinDeadline runs call and fails the test if it does not return within
// the deadline. The FIFO guard tests exist because the unguarded open
// blocks forever, so a regressed guard must fail the test promptly
// instead of hanging the whole suite until its timeout.
func WithinDeadline(tb testing.TB, name string, call func() error) error {
	tb.Helper()
	done := make(chan error, 1)
	go func() { done <- call() }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		tb.Fatalf("%s still blocked after 5s: the nonblocking/FIFO guard is gone", name)
		return nil
	}
}
