// Security tests must fail loudly when the environment cannot exercise the
// property — a silent skip in a security test reads as "property holds",
// which is the one outcome that must never be faked.
package sectest

import (
	"testing"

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
