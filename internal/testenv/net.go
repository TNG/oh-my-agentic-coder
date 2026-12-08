package testenv

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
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
// that listens successfully still cannot talk to its own listener.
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

// RequireUnixSocket is RequireLoopback for AF_UNIX sockets. The probe lives in
// the working directory because some environments allow sockets there and
// nowhere else.
func RequireUnixSocket(tb testing.TB) {
	tb.Helper()
	dir, err := os.MkdirTemp(".", "omac-probe-")
	if err != nil {
		SkipOrFailCI(tb, "mkdir temp: %v", err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "p.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		SkipOrFailCI(tb, "unix listen not permitted: %v", err)
	}
	defer ln.Close()
	c, err := net.Dial("unix", socket)
	if err != nil {
		SkipOrFailCI(tb, "unix dial not permitted: %v", err)
	}
	c.Close()
}
