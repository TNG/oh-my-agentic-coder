//go:build darwin

package sandboxrun

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/microvm/image"
)

func writeImageFiles(t *testing.T, dir string, names ...string) {
	t.Helper()
	os.MkdirAll(dir, 0o755)
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(n), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGuestBundlePrefersALocalBuild(t *testing.T) {
	s := microVMSettings{ImageDir: t.TempDir(), DownloadsDir: t.TempDir()}
	writeImageFiles(t, s.ImageDir, guestKernel, guestInitramfs, guestRootDisk)
	b, err := chooseGuestBundle(s, image.Manifest{}, nil)
	if err != nil || b.Source != "local build" || b.Kernel != filepath.Join(s.ImageDir, guestKernel) {
		t.Fatalf("got %+v, %v", b, err)
	}
}

func TestGuestBundleNamesTheWayOut(t *testing.T) {
	s := microVMSettings{ImageDir: t.TempDir(), DownloadsDir: t.TempDir()}
	if _, err := chooseGuestBundle(s, image.Manifest{}, nil); err == nil || !strings.Contains(err.Error(), "build.sh") {
		t.Fatalf("no image anywhere: %v", err)
	}
	s.ImageExplicit = true
	if _, err := chooseGuestBundle(s, image.Manifest{}, nil); err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("explicit incomplete image: %v", err)
	}
}

func TestGuestBundleUsesTheDownloadedImageWithTheEmbeddedOmac(t *testing.T) {
	s := microVMSettings{ImageDir: t.TempDir(), DownloadsDir: t.TempDir()}
	sum := sha256.Sum256(nil)
	m := image.Manifest{Version: "img-1", BaseURL: "https://example.invalid", Files: []image.File{
		{Name: guestKernel, Download: guestKernel, SHA256: hex.EncodeToString(sum[:]), Size: 1},
		{Name: guestRootDisk, Download: "rootfs.img.gz", SHA256: hex.EncodeToString(sum[:]), Size: 1},
	}}
	if _, err := chooseGuestBundle(s, m, []byte("linux omac")); err == nil || !strings.Contains(err.Error(), "omac setup --microvm") {
		t.Fatalf("not downloaded: %v", err)
	}
	dir := filepath.Join(s.DownloadsDir, m.ID())
	writeImageFiles(t, dir, guestKernel, guestRootDisk)
	os.WriteFile(filepath.Join(dir, ".verified"), []byte(m.ID()+"\n"), 0o644)

	if _, err := chooseGuestBundle(s, m, nil); err == nil || !strings.Contains(err.Error(), "no Linux omac") {
		t.Fatalf("development build with a downloaded image: %v", err)
	}
	b, err := chooseGuestBundle(s, m, []byte("linux omac"))
	if err != nil {
		t.Fatal(err)
	}
	if b.Dir != dir || !strings.HasPrefix(filepath.Base(b.Initramfs), "initramfs-") {
		t.Fatalf("bundle %+v", b)
	}
	if data, _ := os.ReadFile(b.Initramfs); !strings.Contains(string(data), "linux omac") {
		t.Fatal("the initramfs does not hold the embedded omac")
	}
}
