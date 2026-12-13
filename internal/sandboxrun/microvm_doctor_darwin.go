//go:build darwin

package sandboxrun

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// MicroVMDoctor reports whether the microvm runtime can start: the guest
// bundle and vfkit. It returns the report lines and whether all is well.
func MicroVMDoctor(workdir string) ([]string, bool) {
	var lines []string
	ok := true
	settings, err := resolveMicroVMSettings(workdir)
	if err != nil {
		return []string{fmt.Sprintf("[fail] microvm settings: %v", err)}, false
	}
	dir := settings.ImageDir
	var missing []string
	for _, name := range []string{guestKernel, guestInitramfs, guestRootDisk} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		ok = false
		lines = append(lines, fmt.Sprintf("[fail] microvm guest bundle: %s lacks %v; run scripts/guest-image/build.sh", dir, missing))
	} else {
		lines = append(lines, "[ok] microvm guest bundle: "+dir)
		if self, err := os.Executable(); err == nil {
			if a, b := statTime(self), statTime(filepath.Join(dir, guestInitramfs)); a != 0 && b != 0 && a > b {
				lines = append(lines, "[warn] microvm guest bundle: the initramfs is older than this omac; rebuild it with scripts/guest-image/build.sh --initramfs-only")
			}
		}
	}
	vfkit := settings.Vfkit
	if path, err := exec.LookPath(vfkit); err != nil {
		ok = false
		lines = append(lines, fmt.Sprintf("[fail] microvm runner: %s not found; install it with `brew install vfkit`", vfkit))
	} else {
		lines = append(lines, "[ok] microvm runner: "+path)
	}
	return lines, ok
}

func statTime(path string) int64 {
	fi, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return fi.ModTime().UnixNano()
}
