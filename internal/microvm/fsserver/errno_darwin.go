//go:build darwin

package fsserver

import (
	"errors"
	"syscall"

	"github.com/hugelgupf/p9/linux"
	"golang.org/x/sys/unix"
)

// darwinToLinux maps macOS error numbers above 34, where the two
// systems disagree, to the Linux numbers the guest kernel expects.
var darwinToLinux = map[syscall.Errno]linux.Errno{
	unix.EAGAIN:       linux.EAGAIN,
	unix.ELOOP:        linux.ELOOP,
	unix.ENAMETOOLONG: linux.ENAMETOOLONG,
	unix.ENOTEMPTY:    linux.ENOTEMPTY,
	unix.EDQUOT:       linux.EDQUOT,
	unix.ESTALE:       linux.ESTALE,
	unix.ENOLCK:       linux.ENOLCK,
	unix.ENOSYS:       linux.ENOSYS,
	unix.EOVERFLOW:    linux.EOVERFLOW,
	unix.ECANCELED:    linux.ECANCELED,
	unix.EILSEQ:       linux.EILSEQ,
	unix.ENOATTR:      linux.ENODATA,
	unix.ENOTSUP:      linux.EOPNOTSUPP,
	unix.EOPNOTSUPP:   linux.EOPNOTSUPP,
	unix.ETIMEDOUT:    linux.ETIMEDOUT,
	unix.EFTYPE:       linux.ELOOP, // open(O_NOFOLLOW) on a symlink
}

// errno converts a host error into the Linux errno the guest sees.
func errno(err error) error {
	if err == nil {
		return nil
	}
	var le linux.Errno
	if errors.As(err, &le) {
		return le
	}
	var se syscall.Errno
	if !errors.As(err, &se) {
		return linux.EIO
	}
	if se <= 34 {
		return linux.Errno(se)
	}
	if le, ok := darwinToLinux[se]; ok {
		return le
	}
	return linux.EIO
}
