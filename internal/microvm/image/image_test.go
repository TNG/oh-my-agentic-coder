package image

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// serveFiles answers requests from memory, by the last path element.
func serveFiles(files map[string][]byte) *http.Client {
	return &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		body, ok := files[filepath.Base(r.URL.Path)]
		if !ok {
			return &http.Response{StatusCode: 404, Status: "404 Not Found", Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		return &http.Response{StatusCode: 200, Status: "200 OK", Body: io.NopCloser(bytes.NewReader(body))}, nil
	})}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func gz(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

func TestFetchVerifiesAndUnpacks(t *testing.T) {
	kernel := []byte("kernel image")
	disk := append(bytes.Repeat([]byte{0}, 256<<10), []byte("data at the end")...)
	diskGz := gz(t, disk)
	m := Manifest{Version: "test", BaseURL: "https://example.invalid/img", Files: []File{
		{Name: "Image", Download: "Image", SHA256: sum(kernel), Size: int64(len(kernel))},
		{Name: "rootfs.img", Download: "rootfs.img.gz", SHA256: sum(diskGz), Size: int64(len(diskGz))},
	}}
	if err := m.validate(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	client := serveFiles(map[string][]byte{"Image": kernel, "rootfs.img.gz": diskGz})
	if err := m.Fetch(context.Background(), client, dir, io.Discard); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "Image")); !bytes.Equal(b, kernel) {
		t.Fatal("kernel differs")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "rootfs.img")); !bytes.Equal(b, disk) {
		t.Fatalf("disk differs: %d bytes, want %d", len(b), len(disk))
	}
	if !m.Complete(dir) {
		t.Fatal("a verified folder is not complete")
	}
}

func TestFetchRejectsAMismatchAndLeavesNothing(t *testing.T) {
	m := Manifest{Version: "test", BaseURL: "https://example.invalid/img", Files: []File{
		{Name: "Image", Download: "Image", SHA256: sum([]byte("expected")), Size: 8},
	}}
	dir := t.TempDir()
	err := m.Fetch(context.Background(), serveFiles(map[string][]byte{"Image": []byte("tampered")}), dir, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("err = %v", err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("left behind: %v", entries)
	}
	if m.Complete(dir) {
		t.Fatal("folder reported complete")
	}
}

func TestManifestValidation(t *testing.T) {
	good := File{Name: "Image", Download: "Image", SHA256: sum(nil)}
	for _, m := range []Manifest{
		{BaseURL: "http://example.org", Files: []File{good}},
		{BaseURL: "https://example.org", Files: []File{{Name: "../x", Download: "x", SHA256: sum(nil)}}},
		{BaseURL: "https://example.org", Files: []File{{Name: "Image", Download: "Image", SHA256: "abc"}}},
	} {
		if m.validate() == nil {
			t.Errorf("accepted %+v", m)
		}
	}
}

// The manifest compiled into omac must parse and be valid: a release
// that publishes a broken one fails here, not on users' Macs.
func TestEmbeddedManifestIsValid(t *testing.T) {
	m, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	if m.Published() {
		for _, f := range m.Files {
			if f.Size <= 0 {
				t.Errorf("%s has no size", f.Name)
			}
		}
	}
}
