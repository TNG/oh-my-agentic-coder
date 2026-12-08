package testenv

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/osinfo"
)

// SkipOrFailCI skips a test locally but fails it under GitHub Actions. CI is
// expected to offer the probed capability; a skip there would turn a broken
// runner into a green run with no coverage.
func SkipOrFailCI(tb testing.TB, format string, args ...any) {
	tb.Helper()
	msg := fmt.Sprintf(format, args...)
	if os.Getenv("GITHUB_ACTIONS") == "true" {
		tb.Fatal(msg)
	}
	tb.Skip(msg)
}

// RequireLoopback skips the test when the process may not bind and connect to
// 127.0.0.1. Some sandboxes permit the bind but deny the connect, so a test
// that listens successfully still cannot talk to its own listener. Security
// tests must use sectest.RequireLoopbackListener instead: a skip there would
// read as the property holding.
func RequireLoopback(tb testing.TB) {
	tb.Helper()
	if err := probeLoopback(); err != nil {
		SkipOrFailCI(tb, "%v", err)
	}
}

// RequireLoopbackStrict fails, never skips, when loopback is unavailable.
// Security tests use it so a missing capability cannot read as the property
// holding.
func RequireLoopbackStrict(tb testing.TB) {
	tb.Helper()
	if err := probeLoopback(); err != nil {
		tb.Fatalf("%v: this test needs a working loopback; run the security suite outside a sandbox that forbids it", err)
	}
}

func probeLoopback() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("cannot bind a loopback listener (%w)", err)
	}
	defer ln.Close()
	c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		return fmt.Errorf("cannot connect to a loopback listener (%w)", err)
	}
	c.Close()
	return nil
}

// RequireUnixSocket skips the test when the process may not bind and connect
// to an AF_UNIX socket. The probe lives in the working directory because some
// environments allow sockets there and nowhere else. Security tests must use
// sectest.RequireUnixSocket instead: a skip there would read as the property
// holding.
func RequireUnixSocket(tb testing.TB) {
	tb.Helper()
	if err := probeUnixSocket(); err != nil {
		SkipOrFailCI(tb, "%v", err)
	}
}

// RequireUnixSocketStrict fails when the environment denies AF_UNIX sockets,
// or when the filesystem cannot host them. Security tests use it so neither
// case can read as the property holding. The one exception is WSL: its CI job
// checks out on a DrvFs mount where no probe can succeed, so that host skips
// with a reason instead of failing permanently.
func RequireUnixSocketStrict(tb testing.TB) {
	tb.Helper()
	err := probeUnixSocket()
	if err == nil {
		return
	}
	if unixSocketUnsupported(err) && osinfo.Detect() == osinfo.WSL {
		tb.Skipf("%v: this filesystem cannot host AF_UNIX sockets here, so the property is untested", err)
	}
	tb.Fatalf("%v: this test needs a working AF_UNIX socket; run the security suite on a filesystem that can host one", err)
}

func probeUnixSocket() error {
	dir, err := os.MkdirTemp(".", "omac-probe-")
	if err != nil {
		return fmt.Errorf("cannot create a socket probe dir (%w)", err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "p.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		return fmt.Errorf("cannot bind an AF_UNIX socket (%w)", err)
	}
	defer ln.Close()
	c, err := net.Dial("unix", socket)
	if err != nil {
		return fmt.Errorf("cannot connect to an AF_UNIX socket (%w)", err)
	}
	c.Close()
	return nil
}
