//go:build unix

package testenv

import (
	"errors"
	"syscall"
)

// unixSocketUnsupported reports whether the filesystem cannot host AF_UNIX
// sockets, as opposed to an environment denying access to a path that could.
// EAFNOSUPPORT and EPROTONOSUPPORT are deliberately absent: a seccomp or LSM
// profile that forbids AF_UNIX returns them, and that denial must stay fatal.
// EOPNOTSUPP is accepted because that is what a Windows drive mounted into WSL
// returns; a profile could return it too, which is why the caller still fails
// under GitHub Actions.
func unixSocketUnsupported(err error) bool {
	return errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.ENOTSUP)
}
