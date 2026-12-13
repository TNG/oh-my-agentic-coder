package guestbin

import (
	"os"
	"strings"
	"testing"
)

// The release build must write the Linux omac where the macOS build
// embeds it, and compile the macOS arm64 binary with the tag that embeds
// it; otherwise released Macs cannot boot the downloaded image.
func TestReleaseBuildEmbedsTheGuestBinary(t *testing.T) {
	cfg, err := os.ReadFile("../../../.goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	s := string(cfg)
	if !strings.Contains(s, "-o internal/microvm/guestbin/"+FileName+" ./cmd/omac") {
		t.Error(".goreleaser.yaml does not build the Linux omac into internal/microvm/guestbin/" + FileName)
	}
	if !strings.Contains(s, "goos: darwin\n        goarch: arm64\n        tags: [microvm_guest]") {
		t.Error(".goreleaser.yaml does not build darwin/arm64 with the microvm_guest tag")
	}
}
