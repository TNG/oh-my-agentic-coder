//go:build darwin

package sandboxrun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"github.com/TNG/oh-my-agentic-coder/internal/microvm/guestbin"
	"github.com/TNG/oh-my-agentic-coder/internal/microvm/image"
	"github.com/TNG/oh-my-agentic-coder/internal/microvm/initramfs"
)

// guestBundle is the guest a session boots.
type guestBundle struct {
	// Dir is the image folder vfkit reads the kernel and root disk from.
	Dir                         string
	Kernel, Initramfs, RootDisk string
	// Source says where the image comes from, for omac doctor.
	Source string
}

// resolveGuestBundle picks the guest image: the folder the config or
// OMAC_MICROVM_IMAGE names; else a local build.sh image; else the image
// this omac release pins, downloaded by `omac setup --microvm`, with an
// initramfs made from the Linux omac this build embeds.
func resolveGuestBundle(s microVMSettings) (guestBundle, error) {
	m, err := image.Embedded()
	if err != nil {
		return guestBundle{}, err
	}
	return chooseGuestBundle(s, m, guestbin.Binary())
}

// chooseGuestBundle is resolveGuestBundle for a given manifest and
// embedded Linux omac (nil when the build has none).
func chooseGuestBundle(s microVMSettings, m image.Manifest, guestOmac []byte) (guestBundle, error) {
	local := guestBundle{
		Dir: s.ImageDir, Kernel: filepath.Join(s.ImageDir, guestKernel),
		Initramfs: filepath.Join(s.ImageDir, guestInitramfs), RootDisk: filepath.Join(s.ImageDir, guestRootDisk),
		Source: "local build",
	}
	missing := local.missing()
	if s.ImageExplicit || missing == "" {
		if missing != "" {
			return guestBundle{}, fmt.Errorf("guest image incomplete: %s is missing; build it with scripts/guest-image/build.sh, or point sandbox.microvm.image or OMAC_MICROVM_IMAGE at a complete one", missing)
		}
		return local, nil
	}

	if !m.Published() {
		return guestBundle{}, fmt.Errorf("no VM image: this omac build pins no published image, and %s is missing; build one with scripts/guest-image/build.sh", missing)
	}
	dir := filepath.Join(s.DownloadsDir, m.ID())
	if !m.Complete(dir) {
		return guestBundle{}, fmt.Errorf("the VM image %s is not downloaded yet; run `omac setup --microvm`", m.Version)
	}
	init, err := releaseInitramfs(dir, guestOmac)
	if err != nil {
		return guestBundle{}, err
	}
	return guestBundle{
		Dir: dir, Kernel: filepath.Join(dir, guestKernel), Initramfs: init,
		RootDisk: filepath.Join(dir, guestRootDisk), Source: "image " + m.Version,
	}, nil
}

func (b guestBundle) missing() string {
	for _, p := range []string{b.Kernel, b.Initramfs, b.RootDisk} {
		if _, err := os.Stat(p); err != nil {
			return p
		}
	}
	return ""
}

// releaseInitramfs returns the initramfs holding the Linux omac this
// build embeds, writing it into dir on first use. Its name carries the
// binary's hash, so omac updates never boot an older guest.
func releaseInitramfs(dir string, bin []byte) (string, error) {
	if bin == nil {
		return "", errors.New("this omac build has no Linux omac for the guest; use a release build, or build the image with scripts/guest-image/build.sh")
	}
	sum := sha256.Sum256(bin)
	path := filepath.Join(dir, "initramfs-"+hex.EncodeToString(sum[:6])+".cpio")
	if _, err := os.Stat(path); err == nil {
		return path, nil
	}
	if err := initramfs.WriteFile(path, bin); err != nil {
		return "", fmt.Errorf("write the initramfs: %w", err)
	}
	return path, nil
}

// SetupMicroVMImage prepares the guest image for `omac setup --microvm`:
// it downloads and verifies the image this release pins, unless a local
// or configured image is in use, and writes the initramfs.
func SetupMicroVMImage(ctx context.Context, workdir string, client *http.Client, out io.Writer) error {
	s, err := resolveMicroVMSettings(workdir)
	if err != nil {
		return err
	}
	if b, err := resolveGuestBundle(s); err == nil {
		fmt.Fprintf(out, "[ok] VM image: %s (%s)\n", b.Dir, b.Source)
		return nil
	}
	if s.ImageExplicit {
		_, err := resolveGuestBundle(s)
		return err
	}
	m, err := image.Embedded()
	if err != nil {
		return err
	}
	if !m.Published() {
		return errors.New("this omac build pins no published VM image; build one with scripts/guest-image/build.sh")
	}
	dir := filepath.Join(s.DownloadsDir, m.ID())
	if !m.Complete(dir) {
		fmt.Fprintf(out, "VM image %s into %s\n", m.Version, dir)
		if err := m.Fetch(ctx, client, dir, out); err != nil {
			return err
		}
	}
	b, err := resolveGuestBundle(s)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "[ok] VM image: %s (%s)\n", b.Dir, b.Source)
	return nil
}
