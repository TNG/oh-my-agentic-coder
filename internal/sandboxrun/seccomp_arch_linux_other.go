//go:build linux && !amd64 && !arm64

package sandboxrun

// Zero makes applyDatagramSeccomp refuse to install a filter it cannot bind
// to one ABI.
const (
	nativeAuditArch = 0
	nativeHasX32ABI = false
)
