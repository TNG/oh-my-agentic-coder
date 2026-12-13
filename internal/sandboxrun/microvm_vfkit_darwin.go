//go:build darwin

package sandboxrun

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
)

// vfkitConfinement returns the command prefix that runs vfkit under
// Seatbelt (design D9): no IP networking, and no access to user folders
// (/Users, /Volumes) beyond vfkit itself, the image folder (read-only)
// and the cache disk. Everything else follows the shape the spike booted
// a VM with (allow by default, then deny); a deny-by-default list for
// Virtualization.framework is still open. vfkit needs no user files: the
// file server serves them.
func vfkitConfinement(vfkit, imageDir, cacheDisk string) ([]string, error) {
	path, err := exec.LookPath(vfkit)
	if err != nil {
		return nil, fmt.Errorf("vfkit not found (%s); install it with `brew install vfkit`", vfkit)
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	b.WriteString("(version 1)\n(allow default)\n")
	b.WriteString("(deny network-outbound (remote ip))\n(deny network-inbound (local ip))\n")
	b.WriteString("(deny file-read* file-write* (subpath \"/Users\") (subpath \"/Volumes\"))\n")
	for _, p := range pathForms(path) {
		fmt.Fprintf(&b, "(allow file-read* (literal %s))\n", sbplQuote(p))
	}
	for _, p := range pathForms(imageDir) {
		fmt.Fprintf(&b, "(allow file-read* (subpath %s))\n", sbplQuote(p))
	}
	if cacheDisk != "" {
		for _, p := range pathForms(cacheDisk) {
			fmt.Fprintf(&b, "(allow file-read* file-write* (literal %s))\n", sbplQuote(p))
		}
	}
	return []string{sandboxExecPath, "-p", b.String(), path}, nil
}
