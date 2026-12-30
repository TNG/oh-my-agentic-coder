//go:build linux && !amd64 && !arm64

package sandboxrun

// Zero means omac has no seccomp filter for this architecture; see
// socketFilterSupported.
const (
	nativeAuditArch = 0
	nativeHasX32ABI = false
)
