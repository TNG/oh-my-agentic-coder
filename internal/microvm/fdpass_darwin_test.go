//go:build darwin

package microvm

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/hugelgupf/p9/p9"
	"golang.org/x/sys/unix"

	"github.com/TNG/oh-my-agentic-coder/internal/microvm/fsserver"
	"github.com/TNG/oh-my-agentic-coder/internal/testbuild"
)

func socketPair(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	return os.NewFile(uintptr(fds[0]), "a"), os.NewFile(uintptr(fds[1]), "b")
}

// TestReceivedDescriptorIsServed passes one end of a guest connection
// over a control socket, as a VM runner does, and checks that a file
// server child serves it. The child runs unconfined here; the Seatbelt
// side is covered by TestIntegrationSeatbeltAloneDeniesProtectedFiles.
func TestReceivedDescriptorIsServed(t *testing.T) {
	omac := testbuild.Omac(t)
	wd, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wd, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := json.Marshal(FileServerConfig{
		Exports: []fsserver.Export{{Name: "ws", HostPath: wd, Access: fsserver.ReadWrite}},
	})
	if err != nil {
		t.Fatal(err)
	}
	argv := []string{omac, "sandbox", "fs-server", "--config", string(cfg)}

	ctlRunner, ctlOmac := socketPair(t)
	omacConn, err := net.FileConn(ctlOmac)
	if err != nil {
		t.Fatal(err)
	}
	ctlOmac.Close()
	go receiveFDs(omacConn.(*net.UnixConn), argv, wd, io.Discard)

	guest, server := socketPair(t)
	defer guest.Close()
	rights := unix.UnixRights(int(server.Fd()))
	if err := unix.Sendmsg(int(ctlRunner.Fd()), []byte{0}, rights, nil, 0); err != nil {
		t.Fatal(err)
	}
	server.Close()
	defer ctlRunner.Close()

	if _, err := guest.Write([]byte("ws\n")); err != nil {
		t.Fatal(err)
	}
	client, err := p9.NewClient(guest)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	root, err := client.Attach("")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := read(root, "main.go"); err != nil || got != "package main\n" {
		t.Fatalf("read main.go = %q, %v", got, err)
	}
}
