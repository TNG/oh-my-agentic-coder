// Package host runs the host side of a microVM session: it boots the VM,
// connects the streams the guest opens to the targets omac chose, forwards
// host ports into the guest and relays the harness's terminal.
package host

import (
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/microvm/mux"
	"github.com/TNG/oh-my-agentic-coder/internal/microvm/protocol"
)

// Targets are the host endpoints behind the services the guest may open.
// An empty field means the service is refused.
type Targets struct {
	Proxy      string // host:port of omac's filtering proxy
	Facade     string // host:port of the facade
	FacadeUnix string // path of the facade's Unix socket
	OpenPorts  []int  // host loopback ports the guest may reach
}

// SessionConfig is one session's setup.
type SessionConfig struct {
	Guest    protocol.Config
	Start    protocol.Start
	Targets  Targets
	Forwards []int // host loopback ports carried to the same guest port

	Listen func(network, addr string) (net.Listener, error)
	Dial   func(network, addr string) (net.Conn, error)
	Logf   func(format string, args ...any)
	// Warn shows the user a problem the guest worked around.
	Warn func(message string)
	// Progress shows the user what a slow setup step does.
	Progress func(message string)
	// Refused is told about every stream the guest opened for a service
	// that has no target (for the audit trail).
	Refused func(service string)
	// SetupTimeout bounds each step before the harness runs.
	SetupTimeout time.Duration
}

// Terminal is where the harness's terminal is relayed to.
type Terminal struct {
	In  io.Reader
	Out io.Writer
	// Resize delivers new terminal sizes as rows, cols.
	Resize <-chan [2]uint16
	// Signals delivers signals to pass to the harness (INT, TERM, HUP, KILL).
	Signals <-chan string
}

// GuestError is a failure the guest reported.
type GuestError struct{ Message string }

func (e *GuestError) Error() string { return "guest: " + e.Message }

func (cfg *SessionConfig) logf(format string, args ...any) {
	if cfg.Logf != nil {
		cfg.Logf(format, args...)
	}
}

func (cfg *SessionConfig) listen(network, addr string) (net.Listener, error) {
	if cfg.Listen != nil {
		return cfg.Listen(network, addr)
	}
	return net.Listen(network, addr)
}

func (cfg *SessionConfig) dial(network, addr string) (net.Conn, error) {
	if cfg.Dial != nil {
		return cfg.Dial(network, addr)
	}
	return net.DialTimeout(network, addr, 10*time.Second)
}

// RunSession sets the guest up, runs the harness and relays its terminal
// until it exits. It returns the harness's exit code.
func RunSession(sess *mux.Session, cfg SessionConfig, term Terminal) (int, error) {
	if cfg.SetupTimeout == 0 {
		cfg.SetupTimeout = 2 * time.Minute
	}
	go routeGuestStreams(sess, &cfg)
	closeForwards, err := forwardPorts(sess, &cfg)
	if err != nil {
		return 1, err
	}
	defer closeForwards()

	ctrl, err := sess.Open(protocol.ServiceControl)
	if err != nil {
		return 1, err
	}
	defer ctrl.Close()
	c := protocol.NewConn(ctrl)
	messages := make(chan protocol.Message, 16)
	go func() {
		defer close(messages)
		for {
			m, err := c.Receive()
			if err != nil {
				return
			}
			messages <- m
		}
	}()
	// expect waits for want. Progress messages are shown and give a slow
	// step (installing the harness) up to installTimeout.
	expect := func(want string) error {
		timeout := cfg.SetupTimeout
		for {
			select {
			case m, ok := <-messages:
				if !ok {
					return errors.New("the guest closed the control stream")
				}
				switch m.Type {
				case protocol.TypeError:
					return &GuestError{Message: m.Message}
				case protocol.TypeProgress:
					if cfg.Progress != nil {
						cfg.Progress(m.Message)
					}
					timeout = max(timeout, installTimeout)
					continue
				case want:
				default:
					return fmt.Errorf("guest sent %q, expected %q", m.Type, want)
				}
				if m.Message != "" && cfg.Warn != nil {
					for _, line := range strings.Split(m.Message, "\n") {
						cfg.Warn(line)
					}
				}
				return nil
			case <-time.After(timeout):
				return fmt.Errorf("no %q from the guest within %v", want, timeout)
			}
		}
	}

	guestCfg := cfg.Guest
	if err := c.Send(protocol.Message{Type: protocol.TypeConfig, Config: &guestCfg}); err != nil {
		return 1, err
	}
	if err := expect(protocol.TypeReady); err != nil {
		return 1, err
	}
	tty, err := sess.Open(protocol.ServiceTTY)
	if err != nil {
		return 1, err
	}
	defer tty.Close()
	start := cfg.Start
	if err := c.Send(protocol.Message{Type: protocol.TypeStart, Start: &start}); err != nil {
		return 1, err
	}
	if err := expect(protocol.TypeStarted); err != nil {
		return 1, err
	}

	if term.In != nil {
		go io.Copy(tty, term.In)
	}
	outputDone := make(chan struct{})
	go func() {
		out := term.Out
		if out == nil {
			out = io.Discard
		}
		io.Copy(out, tty)
		close(outputDone)
	}()

	for {
		select {
		case size := <-term.Resize:
			_ = c.Send(protocol.Message{Type: protocol.TypeResize, Rows: size[0], Cols: size[1]})
		case sig := <-term.Signals:
			_ = c.Send(protocol.Message{Type: protocol.TypeSignal, Signal: sig})
		case m, ok := <-messages:
			if !ok {
				return 1, errors.New("the guest closed the control stream before the harness exited")
			}
			switch m.Type {
			case protocol.TypeExit:
				select {
				case <-outputDone:
				case <-time.After(2 * time.Second):
				}
				return m.Code, nil
			case protocol.TypeError:
				return 1, &GuestError{Message: m.Message}
			}
		case <-sess.Done():
			return 1, errors.New("the guest disconnected")
		}
	}
}

// routeGuestStreams connects every stream the guest opens to the target
// configured for its service, and refuses the rest.
func routeGuestStreams(sess *mux.Session, cfg *SessionConfig) {
	for {
		st, err := sess.Accept()
		if err != nil {
			return
		}
		network, addr := target(st.Service(), cfg.Targets)
		if addr == "" {
			cfg.logf("refused a guest stream for service %q", st.Service())
			if cfg.Refused != nil {
				cfg.Refused(st.Service())
			}
			st.Close()
			continue
		}
		go func() {
			defer st.Close()
			c, err := cfg.dial(network, addr)
			if err != nil {
				cfg.logf("service %q: %v", st.Service(), err)
				return
			}
			defer c.Close()
			relay(c, st)
		}()
	}
}

// target returns where a guest-opened service connects; addr is empty
// for services that have no target. It never takes an address from the
// guest: open ports are checked against the configured list.
func target(service string, t Targets) (network, addr string) {
	switch service {
	case protocol.ServiceProxy:
		return "tcp", t.Proxy
	case protocol.ServiceFacade:
		return "tcp", t.Facade
	case protocol.ServiceFacadeUnix:
		return "unix", t.FacadeUnix
	}
	if port, ok := protocol.ParseOpenPortService(service); ok && slices.Contains(t.OpenPorts, port) {
		return "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	}
	return "", ""
}

// forwardPorts listens on host loopback for each forwarded port and
// carries every connection to the same port in the guest.
func forwardPorts(sess *mux.Session, cfg *SessionConfig) (func(), error) {
	var listeners []net.Listener
	closeAll := func() {
		for _, ln := range listeners {
			ln.Close()
		}
	}
	for _, port := range cfg.Forwards {
		ln, err := cfg.listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			closeAll()
			return nil, fmt.Errorf("forward port %d: %w", port, err)
		}
		listeners = append(listeners, ln)
		go func(port int) {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					st, err := sess.Open(protocol.ForwardService(port))
					if err != nil {
						return
					}
					defer st.Close()
					relay(c, st)
				}()
			}
		}(port)
	}
	return closeAll, nil
}

// relay copies both ways until one direction ends.
func relay(a, b io.ReadWriter) {
	var once sync.Once
	done := make(chan struct{})
	finish := func() { once.Do(func() { close(done) }) }
	go func() { io.Copy(a, b); finish() }()
	go func() { io.Copy(b, a); finish() }()
	<-done
}

// installTimeout bounds setup once the guest reports a slow step, such as
// a first install of the harness through the proxy.
const installTimeout = 15 * time.Minute
