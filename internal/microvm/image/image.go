// Package image downloads the microVM guest image (kernel and root disk)
// that this omac build pins by SHA-256 in manifest.json, and verifies it.
package image

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

//go:embed manifest.json
var manifestJSON []byte

// Manifest lists the guest image files of one image release.
type Manifest struct {
	// Version names the image release, e.g. "microvm-image-1".
	Version string `json:"version"`
	// BaseURL is where the files are: BaseURL + "/" + File.Download.
	BaseURL string `json:"base_url"`
	Files   []File `json:"files"`
}

// File is one file of the image.
type File struct {
	// Name is the file in the image folder: Image or rootfs.img.
	Name string `json:"name"`
	// Download is the published file; ".gz" ones are unpacked, sparse.
	Download string `json:"download"`
	// SHA256 is the hash of the published (downloaded) bytes.
	SHA256 string `json:"sha256"`
	// Size is the size of the published file in bytes.
	Size int64 `json:"size"`
}

// Embedded returns the manifest compiled into this build. A build with
// no published image has a manifest without files.
func Embedded() (Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(manifestJSON, &m); err != nil {
		return Manifest{}, fmt.Errorf("embedded image manifest: %w", err)
	}
	return m, m.validate()
}

// Published reports whether the manifest names an image to download.
func (m Manifest) Published() bool { return len(m.Files) > 0 }

// ID names the image by the hash of its manifest, so different image
// releases never share a folder.
func (m Manifest) ID() string {
	b, _ := json.Marshal(m)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:6])
}

func (m Manifest) validate() error {
	if !m.Published() {
		return nil
	}
	if !strings.HasPrefix(m.BaseURL, "https://") {
		return fmt.Errorf("image manifest: base_url %q is not https", m.BaseURL)
	}
	for _, f := range m.Files {
		if f.Name == "" || strings.ContainsAny(f.Name, "/\\") || f.Download == "" || strings.ContainsAny(f.Download, "/\\") {
			return fmt.Errorf("image manifest: bad file entry %+v", f)
		}
		if b, err := hex.DecodeString(f.SHA256); err != nil || len(b) != sha256.Size {
			return fmt.Errorf("image manifest: %s has no valid sha256", f.Name)
		}
	}
	return nil
}

// verifiedMark records in an image folder that every file was verified
// against the manifest with this ID, so later launches need not hash
// gigabytes again.
const verifiedMark = ".verified"

// Complete reports whether dir holds every file of m, verified.
func (m Manifest) Complete(dir string) bool {
	b, err := os.ReadFile(filepath.Join(dir, verifiedMark))
	if err != nil || strings.TrimSpace(string(b)) != m.ID() {
		return false
	}
	for _, f := range m.Files {
		if _, err := os.Stat(filepath.Join(dir, f.Name)); err != nil {
			return false
		}
	}
	return true
}

// Fetch downloads every file of m into dir and verifies its SHA-256. A
// file whose hash does not match is deleted and fails the fetch: nothing
// unverified is ever left under its final name. progress receives one
// line per file.
func (m Manifest) Fetch(ctx context.Context, client *http.Client, dir string, progress io.Writer) error {
	if !m.Published() {
		return errors.New("this omac build names no published VM image")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(dir, verifiedMark))
	for _, f := range m.Files {
		fmt.Fprintf(progress, "downloading %s (%d MB)\n", f.Download, (f.Size+(1<<20)-1)>>20)
		if err := m.fetchFile(ctx, client, dir, f); err != nil {
			return fmt.Errorf("%s: %w", f.Download, err)
		}
	}
	return os.WriteFile(filepath.Join(dir, verifiedMark), []byte(m.ID()+"\n"), 0o644)
}

func (m Manifest) fetchFile(ctx context.Context, client *http.Client, dir string, f File) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.BaseURL+"/"+f.Download, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download: %s", resp.Status)
	}
	part := filepath.Join(dir, f.Name+".part")
	out, err := os.OpenFile(part, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer os.Remove(part)

	hash := sha256.New()
	body := io.TeeReader(resp.Body, hash)
	if strings.HasSuffix(f.Download, ".gz") {
		err = unpackSparse(out, body)
	} else {
		_, err = io.Copy(out, body)
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if got := hex.EncodeToString(hash.Sum(nil)); got != f.SHA256 {
		return fmt.Errorf("SHA-256 mismatch: got %s, want %s; the download was deleted", got, f.SHA256)
	}
	return os.Rename(part, filepath.Join(dir, f.Name))
}

// unpackSparse gunzips r into out, skipping blocks of zeros, so a mostly
// empty disk image takes only the space of its data.
func unpackSparse(out *os.File, r io.Reader) error {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer zr.Close()
	const block = 64 << 10
	buf := make([]byte, block)
	zero := make([]byte, block)
	var size int64
	for {
		n, err := io.ReadFull(zr, buf)
		if n > 0 {
			if bytes.Equal(buf[:n], zero[:n]) {
				if _, serr := out.Seek(int64(n), io.SeekCurrent); serr != nil {
					return serr
				}
			} else if _, werr := out.Write(buf[:n]); werr != nil {
				return werr
			}
			size += int64(n)
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			break
		}
		if err != nil {
			return err
		}
	}
	// Drain the rest of the compressed stream, so the hash covers every
	// downloaded byte.
	if _, err := io.Copy(io.Discard, r); err != nil {
		return err
	}
	return out.Truncate(size)
}
