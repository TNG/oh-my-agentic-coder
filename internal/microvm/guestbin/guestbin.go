// Package guestbin holds omac's Linux arm64 build for the microVM guest.
// Release builds for macOS embed it (build tag microvm_guest), so the
// guest runs exactly the host's omac version without a separate download.
// Other builds have none; the guest image then comes from
// scripts/guest-image/build.sh.
package guestbin

// FileName is the embedded file, written by the release build before it
// compiles the macOS binaries.
const FileName = "omac-linux-arm64"
