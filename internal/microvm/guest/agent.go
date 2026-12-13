// Package guest is the agent that runs as PID 1 in the microVM: it applies
// the host's configuration, makes the host's services reachable inside
// the guest, and runs the harness.
package guest

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/microvm/mux"
	"github.com/TNG/oh-my-agentic-coder/internal/microvm/protocol"
)

// Platform is what the agent needs from the guest operating system.
type Platform interface {
	SetClock(unixSeconds int64) error
	SetHostname(name string) error
	Mount(m protocol.Mount, cache string) error
	PrepareUser(u protocol.User) error
	StartDocker(proxyURL string, u protocol.User) error
	// SetupProxyClients makes tools without HTTP proxy support use the
	// proxy: SSH gets `omac guest connect` as its ProxyCommand.
	SetupProxyClients(proxyURL string) error
	// InstallHarness installs h's package unless this version is installed
	// already, and returns the folder holding its program. progress tells
	// the user about a slow install.
	InstallHarness(h protocol.Harness, proxyURL string, progress func(string)) (binDir string, err error)
	// KeepGuestOnly backs each of h.GuestOnly with a file on the cache disk.
	KeepGuestOnly(h protocol.Harness, u protocol.User) error
	// MountCacheDisk mounts the cache disk at protocol.CacheDiskPath,
	// formatting a blank one, and gives u its tools folder. When it cannot
	// (*CacheDiskUnavailable), the tools folder is on the root disk and
	// the session goes on.
	MountCacheDisk(u protocol.User) error
	Start(s protocol.Start, u protocol.User, tty io.ReadWriter) (Process, error)
}

// Process is the running harness.
type Process interface {
	Resize(rows, cols uint16) error
	Signal(name string) error
	// Wait returns the exit code.
	Wait() (int, error)
}

// Agent serves one session with the host.
type Agent struct {
	Session  *mux.Session
	Platform Platform
	// Root is where the harness's file system is mounted; Unix sockets for
	// the harness are created below it.
	Root   string
	Listen func(network, addr string) (net.Listener, error)
	Dial   func(network, addr string) (net.Conn, error)
	Log    io.Writer
	// StreamTimeout bounds the wait for the host's control and tty streams.
	StreamTimeout time.Duration
	// MountTimeout bounds each mount (default 30s). A mount whose file
	// server failed on the host can block forever in the kernel.
	MountTimeout time.Duration

	// harnessBin is the installed harness's program folder, put first on
	// the harness's PATH.
	harnessBin string
}

func (a *Agent) logf(format string, args ...any) {
	if a.Log != nil {
		fmt.Fprintf(a.Log, "omac guest: "+format+"\n", args...)
	}
}

func (a *Agent) listen(network, addr string) (net.Listener, error) {
	if a.Listen != nil {
		return a.Listen(network, addr)
	}
	return net.Listen(network, addr)
}

func (a *Agent) dial(network, addr string) (net.Conn, error) {
	if a.Dial != nil {
		return a.Dial(network, addr)
	}
	return net.Dial(network, addr)
}

// Run serves the session until the harness exits and returns its exit
// code. An error means the guest could not do what the host asked; it has
// been reported to the host when possible.
func (a *Agent) Run() (int, error) {
	if a.StreamTimeout == 0 {
		a.StreamTimeout = 30 * time.Second
	}
	control := make(chan *mux.Stream, 1)
	tty := make(chan *mux.Stream, 1)
	go a.acceptHostStreams(control, tty)

	var ctrl *mux.Stream
	select {
	case ctrl = <-control:
	case <-time.After(a.StreamTimeout):
		return 1, errors.New("the host did not open the control stream")
	case <-a.Session.Done():
		return 1, mux.ErrSessionClosed
	}
	c := protocol.NewConn(ctrl)
	fail := func(err error) (int, error) {
		_ = c.Send(protocol.Message{Type: protocol.TypeError, Message: err.Error()})
		return 1, err
	}

	m, err := c.Receive()
	if err != nil {
		return 1, err
	}
	if m.Type != protocol.TypeConfig || m.Config == nil {
		return fail(fmt.Errorf("expected config, got %q", m.Type))
	}
	cfg := *m.Config
	progress := func(message string) {
		a.logf("%s", message)
		_ = c.Send(protocol.Message{Type: protocol.TypeProgress, Message: message})
	}
	warnings, err := a.apply(cfg, progress)
	if err != nil {
		return fail(err)
	}
	if err := c.Send(protocol.Message{Type: protocol.TypeReady, Message: strings.Join(warnings, "\n")}); err != nil {
		return 1, err
	}

	m, err = c.Receive()
	if err != nil {
		return 1, err
	}
	if m.Type != protocol.TypeStart || m.Start == nil {
		return fail(fmt.Errorf("expected start, got %q", m.Type))
	}
	var term *mux.Stream
	select {
	case term = <-tty:
	case <-time.After(a.StreamTimeout):
		return fail(errors.New("the host did not open the tty stream"))
	}
	defer term.Close()
	start := *m.Start
	if a.harnessBin != "" {
		start.Env = prependPath(start.Env, a.harnessBin)
	}
	proc, err := a.Platform.Start(start, cfg.User, term)
	if err != nil {
		return fail(fmt.Errorf("start %v: %w", m.Start.Argv, err))
	}
	if err := c.Send(protocol.Message{Type: protocol.TypeStarted}); err != nil {
		return 1, err
	}
	go a.followControl(c, proc)

	code, err := proc.Wait()
	if err != nil {
		return fail(err)
	}
	_ = c.Send(protocol.Message{Type: protocol.TypeExit, Code: code})
	return code, nil
}

// acceptHostStreams routes the streams the host opens.
func (a *Agent) acceptHostStreams(control, tty chan<- *mux.Stream) {
	for {
		st, err := a.Session.Accept()
		if err != nil {
			return
		}
		service := st.Service()
		switch {
		case service == protocol.ServiceControl:
			deliverOnce(control, st)
		case service == protocol.ServiceTTY:
			deliverOnce(tty, st)
		default:
			port, ok := protocol.ParseForwardService(service)
			if !ok {
				a.logf("refusing stream for unknown service %q", service)
				st.Close()
				continue
			}
			go a.forward(st, port)
		}
	}
}

func deliverOnce(ch chan<- *mux.Stream, st *mux.Stream) {
	select {
	case ch <- st:
	default:
		st.Close()
	}
}

func (a *Agent) forward(st *mux.Stream, port int) {
	defer st.Close()
	c, err := a.dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return
	}
	defer c.Close()
	relay(c, st)
}

func (a *Agent) followControl(c *protocol.Conn, proc Process) {
	for {
		m, err := c.Receive()
		if err != nil {
			return
		}
		switch m.Type {
		case protocol.TypeResize:
			_ = proc.Resize(m.Rows, m.Cols)
		case protocol.TypeSignal:
			_ = proc.Signal(m.Signal)
		}
	}
}

// apply sets the guest up as cfg describes.
func (a *Agent) apply(cfg protocol.Config, progress func(string)) (warnings []string, err error) {
	if cfg.Time > 0 {
		if err := a.Platform.SetClock(cfg.Time); err != nil {
			return nil, fmt.Errorf("set clock: %w", err)
		}
	}
	if cfg.Hostname != "" {
		if err := a.Platform.SetHostname(cfg.Hostname); err != nil {
			return nil, fmt.Errorf("set hostname: %w", err)
		}
	}
	a.logf("preparing user %s", cfg.User.Name)
	if err := a.Platform.PrepareUser(cfg.User); err != nil {
		return nil, fmt.Errorf("prepare user %s: %w", cfg.User.Name, err)
	}
	for _, m := range cfg.Mounts {
		a.logf("mounting %s", m.Path)
		if err := a.mount(m, cfg.Cache); err != nil {
			return nil, fmt.Errorf("mount %s at %s: %w", m.Export, m.Path, err)
		}
	}
	if cfg.CacheDisk {
		a.logf("mounting the cache disk")
		var unavailable *CacheDiskUnavailable
		if err := a.Platform.MountCacheDisk(cfg.User); errors.As(err, &unavailable) {
			a.logf("%v", err)
			warnings = append(warnings, err.Error())
		} else if err != nil {
			return nil, fmt.Errorf("cache disk: %w", err)
		}
	}
	if cfg.ProxyURL != "" {
		if err := a.Platform.SetupProxyClients(cfg.ProxyURL); err != nil {
			return nil, fmt.Errorf("set up proxy clients: %w", err)
		}
	}
	if cfg.ProxyPort > 0 {
		// Every guest address, so containers reach it at the bridge address.
		if err := a.serveLocal("tcp", net.JoinHostPort("0.0.0.0", strconv.Itoa(cfg.ProxyPort)), protocol.ServiceProxy); err != nil {
			return nil, err
		}
	}
	if cfg.FacadePort > 0 {
		if err := a.serveLocal("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.FacadePort)), protocol.ServiceFacade); err != nil {
			return nil, err
		}
	}
	if cfg.FacadeSocket != "" {
		path := filepath.Join(a.Root, cfg.FacadeSocket)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return nil, err
		}
		_ = os.Remove(path)
		if err := a.serveLocal("unix", path, protocol.ServiceFacadeUnix); err != nil {
			return nil, err
		}
		if err := os.Chmod(path, 0o666); err != nil {
			return nil, err
		}
	}
	for _, p := range cfg.OpenPorts {
		if err := a.serveLocal("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p)), protocol.OpenPortService(p)); err != nil {
			return nil, err
		}
	}
	if h := cfg.Harness; h != nil {
		installProxy := ""
		if cfg.ProxyURL != "" {
			local, stop, err := a.authProxy(cfg.ProxyURL)
			if err != nil {
				return nil, fmt.Errorf("proxy for the install: %w", err)
			}
			defer stop()
			installProxy = local
		}
		bin, err := a.Platform.InstallHarness(*h, installProxy, progress)
		if err != nil {
			return nil, fmt.Errorf("install %s (%s) in the VM: %w", h.Name, h.Package, err)
		}
		a.harnessBin = bin
		if err := a.Platform.KeepGuestOnly(*h, cfg.User); err != nil {
			return nil, fmt.Errorf("keep %s's login in the VM: %w", h.Name, err)
		}
	}
	if cfg.Docker {
		a.logf("starting Docker")
		var unavailable *DockerUnavailable
		if err := a.Platform.StartDocker(cfg.ProxyURL, cfg.User); errors.As(err, &unavailable) {
			a.logf("%v", err)
			warnings = append(warnings, err.Error())
		} else if err != nil {
			return nil, fmt.Errorf("start docker: %w", err)
		}
	}
	return warnings, nil
}

// serveLocal listens at addr in the guest and carries every connection to
// the host as a stream for service.
func (a *Agent) serveLocal(network, addr, service string) error {
	ln, err := a.listen(network, addr)
	if err != nil {
		return fmt.Errorf("listen on %s for %s: %w", addr, service, err)
	}
	go func() {
		defer ln.Close()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				st, err := a.Session.Open(service)
				if err != nil {
					return
				}
				defer st.Close()
				relay(c, st)
			}()
		}
	}()
	return nil
}

// relay copies both ways until one direction ends.
func relay(a, b io.ReadWriter) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(a, b); done <- struct{}{} }()
	go func() { io.Copy(b, a); done <- struct{}{} }()
	<-done
}

// mount runs Platform.Mount with a time limit. On timeout the mount call
// stays blocked in the background, but the session fails with a message
// instead of hanging.
func (a *Agent) mount(m protocol.Mount, cache string) error {
	timeout := a.MountTimeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	done := make(chan error, 1)
	go func() { done <- a.Platform.Mount(m, cache) }()
	select {
	case err := <-done:
		return err
	case <-time.After(timeout):
		return fmt.Errorf("no answer from the host's file server within %v; see the file server's error on the Mac", timeout)
	}
}

// CacheDiskUnavailable means the session runs without its cache disk:
// the tool caches then live on the session's root disk and are lost.
type CacheDiskUnavailable struct{ Reason string }

func (e *CacheDiskUnavailable) Error() string {
	return "no cache disk for this session (" + e.Reason + "); package caches are not kept"
}

// DockerUnavailable means the session runs without Docker.
type DockerUnavailable struct{ Reason string }

func (e *DockerUnavailable) Error() string {
	return "Docker is not available in this session: " + e.Reason
}

// prependPath puts dir first on env's PATH.
func prependPath(env []string, dir string) []string {
	out := make([]string, 0, len(env)+1)
	found := false
	for _, kv := range env {
		if value, ok := strings.CutPrefix(kv, "PATH="); ok {
			kv, found = "PATH="+dir+":"+value, true
		}
		out = append(out, kv)
	}
	if !found {
		out = append(out, "PATH="+dir)
	}
	return out
}
