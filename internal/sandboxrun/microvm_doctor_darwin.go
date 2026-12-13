//go:build darwin

package sandboxrun

import (
	"fmt"
	"os"
	"os/exec"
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
	bundle, err := resolveGuestBundle(settings)
	if err != nil {
		ok = false
		lines = append(lines, fmt.Sprintf("[fail] microvm guest image: %v", err))
	} else {
		lines = append(lines, fmt.Sprintf("[ok] microvm guest image: %s (%s)", bundle.Dir, bundle.Source))
		if self, err := os.Executable(); err == nil && bundle.Source == "local build" {
			if a, b := statTime(self), statTime(bundle.Initramfs); a != 0 && b != 0 && a > b {
				lines = append(lines, "[warn] microvm guest image: the initramfs is older than this omac; rebuild it with scripts/guest-image/build.sh --initramfs-only")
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
