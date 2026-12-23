//go:build !darwin

package pathutil

// OnDiskSpelling returns path unchanged. On a volume that ignores letter case,
// such as a Windows drive in WSL2, each spelling of a folder stays distinct.
func OnDiskSpelling(path string) string { return path }
