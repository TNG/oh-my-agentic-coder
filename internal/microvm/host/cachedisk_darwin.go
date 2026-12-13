//go:build darwin

package host

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// CacheDiskInUseError reports that another session holds the cache disk.
type CacheDiskInUseError struct {
	Path string
	PID  int // 0 when unknown
}

func (e *CacheDiskInUseError) Error() string {
	who := "another omac session"
	if e.PID > 0 {
		who = fmt.Sprintf("another omac session (process %d)", e.PID)
	}
	return fmt.Sprintf("the VM cache disk %s is in use by %s; end that session, or set sandbox.microvm.cache_conflict: temporary to use a fresh disk instead", e.Path, who)
}

// CacheDisk is a locked, persistent cache disk image.
type CacheDisk struct {
	Path string
	lock *os.File
}

// OpenCacheDisk creates the sparse image at path if it does not exist
// (the guest formats it on first use) and locks it for this process.
// The lock goes with the process, so a crashed session never blocks the
// next one.
func OpenCacheDisk(path string, sizeGiB int) (*CacheDisk, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, &CacheDiskInUseError{Path: path, PID: readPID(path + ".lock")}
		}
		return nil, err
	}
	if err := lock.Truncate(0); err == nil {
		lock.WriteAt([]byte(strconv.Itoa(os.Getpid())+"\n"), 0)
	}
	if err := createSparse(path, sizeGiB); err != nil {
		lock.Close()
		return nil, err
	}
	return &CacheDisk{Path: path, lock: lock}, nil
}

// LockFile is the open lock; whoever holds it open holds the disk.
func (d *CacheDisk) LockFile() *os.File { return d.lock }

// Close releases the lock.
func (d *CacheDisk) Close() error {
	d.lock.Truncate(0)
	return d.lock.Close()
}

// createSparse makes an empty sparse file of sizeGiB at path unless one
// exists. An existing disk keeps its size.
func createSparse(path string, sizeGiB int) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := f.Truncate(int64(sizeGiB) << 30); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

func readPID(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return pid
}
