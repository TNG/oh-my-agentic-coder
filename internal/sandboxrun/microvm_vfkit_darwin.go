//go:build darwin

package sandboxrun

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
)

// vfkit sandbox modes ($OMAC_MICROVM_VFKIT_SANDBOX).
const (
	vfkitSandboxStrict = "strict" // default: deny everything not listed
	vfkitSandboxCompat = "compat" // allow by default, deny network and user folders
	vfkitSandboxOff    = "off"
)

// vfkitServices are the Mach services vfkit may look up: the
// virtualization framework's own XPC services, which run the VM, and the
// system services every process uses (logging, notifications,
// preferences, user lookups).
var vfkitServices = []string{
	"com.apple.analyticsd",
	"com.apple.cfprefsd.agent",
	"com.apple.cfprefsd.daemon",
	"com.apple.diagnosticd",
	"com.apple.logd",
	"com.apple.system.logger",
	"com.apple.system.notification_center",
	"com.apple.system.opendirectoryd.libinfo",
}

// vfkitSystemReads are the system locations vfkit reads: libraries, the
// shared library cache, time zones, and the random devices.
var vfkitSystemReads = []string{
	`(subpath "/System")`,
	`(subpath "/usr/lib")`,
	`(subpath "/usr/share")`,
	`(subpath "/Library/Apple")`,
	`(subpath "/private/var/db/dyld")`,
	`(subpath "/private/var/db/timezone")`,
	`(literal "/private/etc/localtime")`,
	`(literal "/dev/null")`,
	`(literal "/dev/random")`,
	`(literal "/dev/urandom")`,
}

// vfkitConfinement returns a function that builds the command running
// vfkit under Seatbelt for a session folder (design D9), or nil for mode
// "off". vfkit needs no user files: the file server serves them.
func vfkitConfinement(mode, vfkit, imageDir, cacheDisk string) (func(sessionDir string) []string, error) {
	if mode == vfkitSandboxOff {
		return nil, nil
	}
	path, err := exec.LookPath(vfkit)
	if err != nil {
		return nil, fmt.Errorf("vfkit not found (%s); install it with `brew install vfkit`", vfkit)
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	var profile func(string) string
	switch mode {
	case "", vfkitSandboxStrict:
		profile = func(dir string) string { return strictVfkitProfile(path, imageDir, cacheDisk, dir) }
	case vfkitSandboxCompat:
		profile = func(string) string { return compatVfkitProfile(path, imageDir, cacheDisk) }
	default:
		return nil, fmt.Errorf("OMAC_MICROVM_VFKIT_SANDBOX: %q is not %s, %s or %s", mode, vfkitSandboxStrict, vfkitSandboxCompat, vfkitSandboxOff)
	}
	return func(sessionDir string) []string {
		return []string{sandboxExecPath, "-p", profile(sessionDir), path}
	}, nil
}

func strictVfkitProfile(vfkit, imageDir, cacheDisk, sessionDir string) string {
	var b strings.Builder
	b.WriteString("(version 1)\n(deny default)\n(import \"system.sb\")\n")
	b.WriteString("(allow file-read-metadata)\n(allow sysctl-read)\n(allow signal (target self))\n(allow user-preference-read)\n")
	for _, p := range pathForms(vfkit) {
		fmt.Fprintf(&b, "(allow process-exec file-read* (literal %s))\n", sbplQuote(p))
	}
	fmt.Fprintf(&b, "(allow file-read* %s)\n", strings.Join(vfkitSystemReads, " "))
	for _, p := range pathForms(imageDir) {
		fmt.Fprintf(&b, "(allow file-read* (subpath %s))\n", sbplQuote(p))
	}
	for _, p := range pathForms(sessionDir) {
		fmt.Fprintf(&b, "(allow file-read* file-write* (subpath %s))\n", sbplQuote(p))
		for _, sock := range []string{"files.sock", "session.sock"} {
			fmt.Fprintf(&b, "(allow network-outbound (remote unix-socket (path-literal %s)))\n", sbplQuote(filepath.Join(p, sock)))
		}
	}
	if cacheDisk != "" {
		for _, p := range pathForms(cacheDisk) {
			fmt.Fprintf(&b, "(allow file-read* file-write* (literal %s))\n", sbplQuote(p))
		}
	}
	b.WriteString("(allow file-write-data (literal \"/dev/null\"))\n")
	b.WriteString("(allow mach-lookup (xpc-service-name-regex #\"^com\\.apple\\.Virtualization\\.\"))\n")
	quoted := make([]string, len(vfkitServices))
	for i, s := range vfkitServices {
		quoted[i] = sbplQuote(s)
	}
	fmt.Fprintf(&b, "(allow mach-lookup (global-name %s))\n", strings.Join(quoted, " "))
	b.WriteString("(allow ipc-posix-shm-read-data (ipc-posix-name \"apple.shm.notification_center\"))\n")
	return b.String()
}

// compatVfkitProfile is the shape the spike booted a VM with: allow by
// default, then deny IP networking and user folders except what vfkit
// uses.
func compatVfkitProfile(vfkit, imageDir, cacheDisk string) string {
	var b strings.Builder
	b.WriteString("(version 1)\n(allow default)\n")
	b.WriteString("(deny network-outbound (remote ip))\n(deny network-inbound (local ip))\n")
	b.WriteString("(deny file-read* file-write* (subpath \"/Users\") (subpath \"/Volumes\"))\n")
	for _, p := range pathForms(vfkit) {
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
	return b.String()
}
