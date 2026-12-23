//go:build !darwin

package pathutil

// OnDiskSpelling returns path: elsewhere a folder has one spelling.
func OnDiskSpelling(path string) string { return path }
