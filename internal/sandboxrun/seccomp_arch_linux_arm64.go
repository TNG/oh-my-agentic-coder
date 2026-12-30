//go:build linux && arm64

package sandboxrun

import "golang.org/x/sys/unix"

const (
	nativeAuditArch = unix.AUDIT_ARCH_AARCH64
	nativeHasX32ABI = false
)
