package pathutil

import (
	"bytes"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// OnDiskSpelling returns the absolute path of an existing folder, without
// symlinks and in the letter case stored on disk, or path itself when the
// folder cannot be opened. The
// default macOS file system finds a folder under any letter case, and
// filepath.EvalSymlinks keeps the case it was given.
func OnDiskSpelling(path string) string {
	dir, err := os.Open(path)
	if err != nil {
		return path
	}
	defer dir.Close()
	var buf [unix.PathMax]byte
	if _, _, errno := unix.Syscall(unix.SYS_FCNTL, dir.Fd(), unix.F_GETPATH, uintptr(unsafe.Pointer(&buf[0]))); errno != 0 {
		return path
	}
	name, _, _ := bytes.Cut(buf[:], []byte{0})
	if stored := string(name); sameDirectory(path, stored) {
		return stored
	}
	return path
}
