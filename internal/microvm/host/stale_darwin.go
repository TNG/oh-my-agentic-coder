//go:build darwin

package host

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// sessionDirPattern matches the session folders Run creates.
const sessionDirPattern = "/tmp/omac-vm-*"

// ownerFile in a session folder records omac's and vfkit's process IDs.
const ownerFile = "owner"

func writeOwner(dir string, vfkitPID int) error {
	return os.WriteFile(filepath.Join(dir, ownerFile), []byte(fmt.Sprintf("%d %d\n", os.Getpid(), vfkitPID)), 0o600)
}

// CleanupStaleSessions stops the VMs of omac sessions that ended without
// stopping them (omac was killed), and removes their session folders, so
// a stray VM neither keeps running nor keeps writing to a cache disk the
// next session attaches. Call it before opening a cache disk.
func CleanupStaleSessions() {
	dirs, _ := filepath.Glob(sessionDirPattern)
	for _, dir := range dirs {
		cleanupStaleSession(dir, processAlive, processName, func(pid int) { syscall.Kill(pid, syscall.SIGKILL) })
	}
}

func cleanupStaleSession(dir string, alive func(int) bool, name func(int) string, kill func(int)) {
	var omacPID, vfkitPID int
	b, err := os.ReadFile(filepath.Join(dir, ownerFile))
	if err != nil {
		// A session still starting has no owner file yet; only folders
		// left over for long are removed.
		if fi, serr := os.Stat(dir); serr == nil && time.Since(fi.ModTime()) > 24*time.Hour {
			os.RemoveAll(dir)
		}
		return
	}
	if _, err := fmt.Sscan(string(b), &omacPID, &vfkitPID); err != nil || alive(omacPID) {
		return
	}
	if vfkitPID > 0 && alive(vfkitPID) && name(vfkitPID) == "vfkit" {
		kill(vfkitPID)
	}
	os.RemoveAll(dir)
}

func processAlive(pid int) bool {
	return pid > 0 && syscall.Kill(pid, 0) != syscall.ESRCH
}

func processName(pid int) string {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return ""
	}
	n := kp.Proc.P_comm[:]
	for i, c := range n {
		if c == 0 {
			n = n[:i]
			break
		}
	}
	return string(n)
}
