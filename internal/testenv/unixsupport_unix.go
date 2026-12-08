//go:build unix

package testenv

import (
	"errors"
	"syscall"
)

// unixSocketUnsupported reports whether the platform or filesystem cannot host
// AF_UNIX sockets at all, as opposed to an environment denying access to a path
// that could host one.
// unixSocketUnsupported reports whether the filesystem cannot host AF_UNIX
// sockets, as opposed to an environment denying access to a path that could.
// EAFNOSUPPORT and EPROTONOSUPPORT are deliberately absent: a seccomp or LSM
// profile that forbids AF_UNIX returns them, and that denial must stay fatal.
func unixSocketUnsupported(err error) bool {
	return errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.ENOTSUP)
}
