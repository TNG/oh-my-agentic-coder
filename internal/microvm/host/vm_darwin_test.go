//go:build darwin

package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestVfkitArgsHaveNoNetworkDeviceOrSharedFolder(t *testing.T) {
	args, err := vfkitArgs(VMConfig{Kernel: "/k/Image", Initramfs: "/k/initramfs", CacheDisk: "/c/cache.img", CPUs: 4, MemoryMiB: 6144}, "/tmp/omac-vm-1")
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, forbidden := range []string{"virtio-net", "virtio-fs", "rosetta", "nat"} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("vfkit arguments contain %q: %s", forbidden, joined)
		}
	}
	for _, want := range []string{
		"--cpus 4", "--memory 6144",
		`linux,kernel=/k/Image,initrd=/k/initramfs,cmdline="console=hvc0 -- guest init"`,
		"virtio-blk,path=/tmp/omac-vm-1/root.img --device virtio-blk,path=/c/cache.img",
		"virtio-vsock,port=1024,socketURL=/tmp/omac-vm-1/files.sock",
		"virtio-vsock,port=1025,socketURL=/tmp/omac-vm-1/session.sock",
		"virtio-rng",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("vfkit arguments lack %q: %s", want, joined)
		}
	}
	if slices.Contains(args, "listen") || strings.Contains(joined, ",connect") {
		t.Errorf("vsock devices must use vfkit's default mode (guest connects): %s", joined)
	}
}

func TestVfkitArgsRejectPathsItCannotQuote(t *testing.T) {
	if _, err := vfkitArgs(VMConfig{Kernel: "/a,b/Image", Initramfs: "/i"}, "/tmp/x"); err == nil {
		t.Fatal("kernel path with a comma accepted")
	}
}

func TestCloneFileCopiesContent(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "base.img")
	if err := os.WriteFile(src, []byte("disk"), 0o644); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "clone.img")
	if err := cloneFile(src, dst); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("changed"), 0o644); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(src); string(b) != "disk" {
		t.Fatalf("writing the clone changed the base: %q", b)
	}
}

func TestWatchConsoleSeesPanic(t *testing.T) {
	console := filepath.Join(t.TempDir(), "console.log")
	os.WriteFile(console, []byte("[ 0.1] booting\n"), 0o644)
	panicked := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go watchConsole(ctx, console, panicked)
	select {
	case <-panicked:
		t.Fatal("reported a panic before one happened")
	case <-time.After(300 * time.Millisecond):
	}
	f, _ := os.OpenFile(console, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("[ 12.3] Kernel panic - not syncing: kernel stack overflow\n")
	f.Close()
	select {
	case <-panicked:
	case <-time.After(2 * time.Second):
		t.Fatal("panic not detected")
	}
}

func TestDiagnosticsShowsLastLines(t *testing.T) {
	dir := t.TempDir()
	console := filepath.Join(dir, "console.log")
	var lines []string
	for i := 0; i < 30; i++ {
		lines = append(lines, "line "+strings.Repeat("x", i))
	}
	os.WriteFile(console, []byte(strings.Join(lines, "\n")), 0o644)
	got := diagnostics(console, filepath.Join(dir, "missing.log"))
	if strings.Contains(got, "line \n") || !strings.Contains(got, lines[29]) || strings.Contains(got, "vfkit ---") {
		t.Fatalf("diagnostics:\n%s", got)
	}
}

func TestCacheDiskIsCreatedSparseAndLockedForOneSession(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scope", "cache.img")
	d, err := OpenCacheDisk(path, 64)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Size() != 64<<30 {
		t.Fatalf("disk: %v, %v", fi, err)
	}
	_, err = OpenCacheDisk(path, 64)
	var inUse *CacheDiskInUseError
	if !errors.As(err, &inUse) || inUse.PID != os.Getpid() {
		t.Fatalf("second open: %v", err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	d2, err := OpenCacheDisk(path, 8)
	if err != nil {
		t.Fatalf("open after release: %v", err)
	}
	defer d2.Close()
	if fi, _ := os.Stat(path); fi.Size() != 64<<30 {
		t.Fatalf("reopening resized the disk to %d", fi.Size())
	}
}
