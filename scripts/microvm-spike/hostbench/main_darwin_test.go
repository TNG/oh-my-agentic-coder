//go:build darwin

package main

import (
	"net"
	"path/filepath"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/microvm/fsserver"
)

func TestRun9PAgainstFileServer(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s, err := fsserver.New([]fsserver.Export{{Name: "ws", HostPath: dir, Access: fsserver.ReadWrite}}, fsserver.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	guest, host := net.Pipe()
	go s.ServeConn(host)
	if err := run9P(guest, "ws"); err != nil {
		t.Fatal(err)
	}
}
