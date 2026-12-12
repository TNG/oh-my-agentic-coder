//go:build darwin

package microvm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"

	"github.com/TNG/oh-my-agentic-coder/internal/microvm/fsserver"
)

// FileServerConfig is what one confined file-server process serves.
type FileServerConfig struct {
	Exports []fsserver.Export `json:"exports"`
	Policy  fsserver.Policy   `json:"policy"`
}

type stdio struct {
	io.Reader
	io.Writer
}

func (stdio) Close() error { return nil }

// ServeStdio serves one guest connection on stdin and stdout. It runs
// in the confined child, which has no other way to reach the guest.
func ServeStdio(cfg FileServerConfig) error {
	s, err := fsserver.New(cfg.Exports, cfg.Policy)
	if err != nil {
		return err
	}
	defer s.Close()
	return s.ServeConn(stdio{os.Stdin, os.Stdout})
}

// ServeUnix accepts guest connections on ln and hands each one, as
// stdin and stdout, to a new process started from childArgv. The child
// is the confined file server; this process never touches the files.
func ServeUnix(ctx context.Context, ln *net.UnixListener, childArgv []string, stderr io.Writer) error {
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		if err := startChild(conn, childArgv, stderr); err != nil {
			fmt.Fprintln(stderr, "omac microvm: file server:", err)
		}
	}
}

func startChild(conn *net.UnixConn, childArgv []string, stderr io.Writer) error {
	defer conn.Close()
	f, err := conn.File()
	if err != nil {
		return err
	}
	defer f.Close()
	cmd := exec.Command(childArgv[0], childArgv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = f, f, stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}
