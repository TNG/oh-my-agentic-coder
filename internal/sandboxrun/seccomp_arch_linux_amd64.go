//go:build linux && amd64

package sandboxrun

import "golang.org/x/sys/unix"

const (
	nativeAuditArch = unix.AUDIT_ARCH_X86_64
	nativeHasX32ABI = true
)
