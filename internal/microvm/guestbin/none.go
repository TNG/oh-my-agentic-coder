//go:build !microvm_guest

package guestbin

// Binary returns nil: this build embeds no Linux omac.
func Binary() []byte { return nil }
