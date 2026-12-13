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

	"golang.org/x/sys/unix"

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
//
// It opens only the export the guest names in the connection header, so
// a grant the server cannot open fails that one mount, not every mount.
func ServeStdio(cfg FileServerConfig) error {
	name, err := fsserver.ReadHeader(os.Stdin)
	if errors.Is(err, io.EOF) {
		// The guest gave up on the connection before naming an export.
		return nil
	}
	if err != nil {
		return err
	}
	var selected []fsserver.Export
	for _, e := range cfg.Exports {
		if e.Name == name {
			selected = append(selected, e)
		}
	}
	if len(selected) == 0 {
		return fmt.Errorf("the guest asked for unknown export %q", name)
	}
	s, err := fsserver.New(selected, cfg.Policy)
	if err != nil {
		return err
	}
	defer s.Close()
	s.OnDenied(func(path string, write bool) {
		os.Stderr.Write(DenialLine(Denial{Path: path, Write: write}))
	})
	return s.ServeExport(name, stdio{os.Stdin, os.Stdout})
}

// ChildCommand prepares the confined file-server process for one guest
// connection on conn. Its working folder is dir, which must be granted
// by the child's Seatbelt profile: omac resolves its working folder at
// startup and exits if it cannot.
func ChildCommand(childArgv []string, dir string, conn *os.File, stderr io.Writer) *exec.Cmd {
	cmd := exec.Command(childArgv[0], childArgv[1:]...)
	cmd.Dir = dir
	cmd.Stdin, cmd.Stdout, cmd.Stderr = conn, conn, stderr
	return cmd
}

// ServeUnix accepts guest connections on ln and hands each one, as
// stdin and stdout, to a new process started from childArgv in dir. The
// child is the confined file server; this process never touches the
// files.
func ServeUnix(ctx context.Context, ln *net.UnixListener, childArgv []string, dir string, stderr io.Writer) error {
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
		if err := startChild(conn, childArgv, dir, stderr); err != nil {
			fmt.Fprintln(stderr, "omac microvm: file server:", err)
		}
	}
}

// ServeFDs accepts connections from a local VM runner on ln. Over each,
// the runner passes guest connections as file descriptors (SCM_RIGHTS);
// each one is handed, as stdin and stdout, to a new confined child. No
// process relays file-server bytes between the guest and the child.
func ServeFDs(ctx context.Context, ln *net.UnixListener, childArgv []string, dir string, stderr io.Writer) error {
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
		go receiveFDs(conn, childArgv, dir, stderr)
	}
}

func receiveFDs(conn *net.UnixConn, childArgv []string, dir string, stderr io.Writer) {
	defer conn.Close()
	buf := make([]byte, 1)
	oob := make([]byte, unix.CmsgSpace(4))
	for {
		_, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
		if err != nil {
			return
		}
		msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
		if err != nil {
			fmt.Fprintln(stderr, "omac microvm: file server: control message:", err)
			continue
		}
		for _, m := range msgs {
			fds, err := unix.ParseUnixRights(&m)
			if err != nil {
				continue
			}
			for _, fd := range fds {
				f := os.NewFile(uintptr(fd), "guest")
				if err := startChildOn(f, childArgv, dir, stderr); err != nil {
					fmt.Fprintln(stderr, "omac microvm: file server:", err)
				}
				f.Close()
			}
		}
	}
}

func startChildOn(f *os.File, childArgv []string, dir string, stderr io.Writer) error {
	childStderr := stderr
	closeStderr := func() {}
	if cs, ok := stderr.(ChildStderr); ok {
		w := cs.ForChild()
		childStderr, closeStderr = w, func() { w.Close() }
	}
	cmd := ChildCommand(childArgv, dir, f, childStderr)
	if err := cmd.Start(); err != nil {
		closeStderr()
		return err
	}
	go func() {
		cmd.Wait()
		closeStderr()
	}()
	return nil
}

func startChild(conn *net.UnixConn, childArgv []string, dir string, stderr io.Writer) error {
	defer conn.Close()
	f, err := conn.File()
	if err != nil {
		return err
	}
	defer f.Close()
	return startChildOn(f, childArgv, dir, stderr)
}
