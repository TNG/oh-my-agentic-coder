// Package safeio opens well-known local files without following a final
// symlink and without accepting anything but a regular file. Both guards
// exist because the paths involved (the audit trail, the sandbox log,
// OpenCode's model state) can sit in trees a confined agent can write: a
// planted link would steer omac's reads or appends at another host file,
// a planted FIFO would hang a blocking open, and a FIFO with a reader
// held open would silently divert a record stream into a pipe.
package safeio

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// OpenRegularFile opens path with flags plus O_NOFOLLOW and O_NONBLOCK,
// and refuses anything that is not a regular file. Callers pass their own
// create/append/read flags; the caller closes the returned file.
func OpenRegularFile(path string, flags int, perm fs.FileMode) (*os.File, error) {
	f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, perm)
	if err != nil {
		// O_NOFOLLOW fails the open with ELOOP (EMLINK on some systems);
		// name the attack instead of the kernel's phrasing.
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK) {
			return nil, fmt.Errorf("%s is a symlink, refusing to follow it", path)
		}
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("%s is not a regular file, refusing to open it", path)
	}
	return f, nil
}
