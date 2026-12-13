//go:build microvm_guest

package guestbin

import _ "embed"

//go:embed omac-linux-arm64
var binary []byte

// Binary returns the embedded Linux omac.
func Binary() []byte { return binary }
