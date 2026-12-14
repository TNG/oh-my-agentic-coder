//go:build !unix

package testenv

func unixSocketUnsupported(error) bool { return false }
