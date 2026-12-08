//go:build unix

package testenv

import (
	"fmt"
	"syscall"
	"testing"
)

func TestUnixSocketUnsupported(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.EOPNOTSUPP, syscall.ENOTSUP} {
		if !unixSocketUnsupported(fmt.Errorf("listen: %w", errno)) {
			t.Errorf("%v should count as unsupported", errno)
		}
	}
	for _, errno := range []syscall.Errno{syscall.EPERM, syscall.EAFNOSUPPORT, syscall.EPROTONOSUPPORT} {
		if unixSocketUnsupported(fmt.Errorf("listen: %w", errno)) {
			t.Errorf("%v is a denial, not an unsupported filesystem", errno)
		}
	}
}
