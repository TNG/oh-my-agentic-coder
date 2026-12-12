//go:build darwin

package microvm

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hugelgupf/p9/p9"

	"github.com/TNG/oh-my-agentic-coder/internal/microvm/fsserver"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxrun"
	"github.com/TNG/oh-my-agentic-coder/internal/testbuild"
)

// TestIntegrationSeatbeltAloneDeniesProtectedFiles runs the file server
// under the Seatbelt profile from FileServerConfinement with the
// server's own policy switched off, so only the kernel layer stands
// between the guest and .env.
func TestIntegrationSeatbeltAloneDeniesProtectedFiles(t *testing.T) {
	omac := testbuild.Omac(t)
	wd, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for rel, content := range map[string]string{
		"main.go":    "package main\n",
		".env":       "TOKEN=secret\n",
		"sub/readme": "hi\n",
	} {
		p := filepath.Join(wd, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	profile := &sandboxprofile.Profile{
		Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Network: sandboxprofile.Network{Mode: sandboxprofile.ModeBlocked},
	}
	grants, err := sandboxrun.ResolveGrants(profile, wd, os.Stderr)
	if err != nil {
		t.Fatal(err)
	}
	argv, _, err := sandboxrun.FileServerConfinement(profile, grants, []string{wd}, []string{omac, "sandbox", "fs-server"})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := json.Marshal(FileServerConfig{
		Exports: []fsserver.Export{{Name: "ws", HostPath: wd, Access: fsserver.ReadWrite}},
	})
	if err != nil {
		t.Fatal(err)
	}
	argv = append(argv, "--config", string(cfg))

	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	guest := os.NewFile(uintptr(fds[0]), "guest")
	host := os.NewFile(uintptr(fds[1]), "host")
	var stderr bytes.Buffer
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = host, host, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	host.Close()
	t.Cleanup(func() {
		guest.Close()
		done := make(chan struct{})
		go func() { cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			cmd.Process.Kill()
		}
	})

	if _, err := guest.Write([]byte("ws\n")); err != nil {
		t.Fatal(err)
	}
	client, err := p9.NewClient(guest)
	if err != nil {
		cmd.Wait()
		if strings.Contains(stderr.String(), "sandbox_apply: Operation not permitted") {
			t.Skip("Seatbelt cannot be nested here (running inside a sandbox); run this test on the host")
		}
		t.Fatalf("connect: %v\n%s", err, stderr.String())
	}
	defer client.Close()
	root, err := client.Attach("")
	if err != nil {
		t.Fatalf("attach: %v\n%s", err, stderr.String())
	}

	if got, err := read(root, "main.go"); err != nil || got != "package main\n" {
		t.Fatalf("read main.go = %q, %v\n%s", got, err, stderr.String())
	}
	if got, err := read(root, ".env"); err == nil {
		t.Fatalf("read .env through Seatbelt alone succeeded: %q", got)
	}

	// Created on the host after the server started: only the name rule
	// on the export root can catch it.
	if err := os.WriteFile(filepath.Join(wd, "sub", ".env"), []byte("late\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := read(root, "sub", ".env"); err == nil {
		t.Fatalf("read late sub/.env through Seatbelt alone succeeded: %q", got)
	}
	if _, _, _, err := root.Create(".env", p9.WriteOnly, 0o644, 0, 0); err == nil {
		t.Fatal("creating .env through Seatbelt alone succeeded")
	}
}

func read(root p9.File, names ...string) (string, error) {
	_, f, err := root.Walk(names)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if _, _, err := f.Open(p9.ReadOnly); err != nil {
		return "", err
	}
	buf := make([]byte, 4096)
	n, err := f.ReadAt(buf, 0)
	return string(buf[:n]), err
}
