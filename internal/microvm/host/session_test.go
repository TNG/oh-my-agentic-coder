package host

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/microvm/guest"
	"github.com/TNG/oh-my-agentic-coder/internal/microvm/memnet"
	"github.com/TNG/oh-my-agentic-coder/internal/microvm/mux"
	"github.com/TNG/oh-my-agentic-coder/internal/microvm/protocol"
)

// fakePlatform's harness is scripted by its argv: "echo" copies the
// terminal's input back until it reads "bye", "exit N" exits with N, and
// "dial ADDR" connects to ADDR in the guest and writes what it reads to
// the terminal.
type fakePlatform struct {
	guestNet *memnet.Net
	failOn   string
}

func (p *fakePlatform) SetClock(int64) error                    { return nil }
func (p *fakePlatform) SetHostname(string) error                { return nil }
func (p *fakePlatform) PrepareUser(protocol.User) error         { return nil }
func (p *fakePlatform) StartDocker(string, protocol.User) error { return nil }
func (p *fakePlatform) SetupProxyClients(string) error          { return nil }
func (p *fakePlatform) InstallHarness(protocol.Harness, string, func(string)) (string, error) {
	return "", nil
}
func (p *fakePlatform) KeepGuestOnly(protocol.Harness, protocol.User) error { return nil }
func (p *fakePlatform) MountCacheDisk(protocol.User) error {
	if p.failOn == "cache disk" {
		return &guest.CacheDiskUnavailable{Reason: "no mkfs.ext4"}
	}
	return nil
}
func (p *fakePlatform) Mount(m protocol.Mount, _ string) error {
	if m.Export == p.failOn {
		return errors.New("refused by test")
	}
	return nil
}

func (p *fakePlatform) Start(s protocol.Start, _ protocol.User, tty io.ReadWriter) (guest.Process, error) {
	proc := &fakeProcess{done: make(chan int, 1), signals: make(chan string, 1)}
	switch s.Argv[0] {
	case "echo":
		go func() {
			buf := make([]byte, 64)
			for {
				n, err := tty.Read(buf)
				if err != nil {
					proc.done <- 1
					return
				}
				tty.Write(buf[:n])
				if strings.Contains(string(buf[:n]), "bye") {
					proc.done <- 0
					return
				}
			}
		}()
	case "exit":
		code, _ := strconv.Atoi(s.Argv[1])
		proc.done <- code
	case "dial":
		go func() {
			c, err := p.guestNet.Dial("tcp", s.Argv[1])
			if err != nil {
				fmt.Fprintf(tty, "dial: %v", err)
				proc.done <- 2
				return
			}
			b, _ := io.ReadAll(c)
			tty.Write(b)
			proc.done <- 0
		}()
	case "wait-signal":
		go func() { fmt.Fprint(tty, <-proc.signals); proc.done <- 130 }()
	default:
		return nil, fmt.Errorf("unknown harness %q", s.Argv[0])
	}
	return proc, nil
}

type fakeProcess struct {
	done    chan int
	signals chan string
}

func (f *fakeProcess) Resize(uint16, uint16) error { return nil }
func (f *fakeProcess) Signal(name string) error {
	select {
	case f.signals <- name:
	default:
	}
	return nil
}
func (f *fakeProcess) Wait() (int, error) { return <-f.done, nil }

type rig struct {
	hostSess  *mux.Session
	guestNet  *memnet.Net
	hostNet   *memnet.Net
	cfg       SessionConfig
	refusedMu sync.Mutex
	refused   []string
}

func newRig(t *testing.T, plat *fakePlatform) *rig {
	t.Helper()
	a, b := net.Pipe()
	r := &rig{hostSess: mux.Server(a), guestNet: memnet.New(), hostNet: memnet.New()}
	plat.guestNet = r.guestNet
	agent := &guest.Agent{
		Session: mux.Client(b), Platform: plat, Root: t.TempDir(),
		Listen: r.guestNet.Listen, Dial: r.guestNet.Dial, StreamTimeout: 2 * time.Second,
	}
	go agent.Run()
	t.Cleanup(func() { r.hostSess.Close(); agent.Session.Close() })
	r.cfg = SessionConfig{
		Guest: protocol.Config{
			Mounts:    []protocol.Mount{{Export: "ws", Path: "/Users/me/app"}},
			ProxyPort: 3128, FacadePort: 7000, OpenPorts: []int{5432},
			User: protocol.User{Name: "me", UID: 501, GID: 20, Home: "/Users/me"},
		},
		Targets: Targets{Proxy: "127.0.0.1:49152", Facade: "127.0.0.1:7000", OpenPorts: []int{5432}},
		Listen:  r.hostNet.Listen,
		Dial:    r.hostNet.Dial,
		Refused: func(s string) {
			r.refusedMu.Lock()
			r.refused = append(r.refused, s)
			r.refusedMu.Unlock()
		},
		SetupTimeout: 2 * time.Second,
	}
	return r
}

func (r *rig) run(t *testing.T, argv []string, term Terminal) (int, error) {
	t.Helper()
	r.cfg.Start = protocol.Start{Argv: argv, TTY: true}
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, err := RunSession(r.hostSess, r.cfg, term)
		done <- result{code, err}
	}()
	select {
	case res := <-done:
		return res.code, res.err
	case <-time.After(5 * time.Second):
		t.Fatal("session did not end")
		return 0, nil
	}
}

func TestTerminalIsRelayedAndExitCodeReturned(t *testing.T) {
	r := newRig(t, &fakePlatform{})
	in, inW := io.Pipe()
	var out strings.Builder
	var outMu sync.Mutex
	go inW.Write([]byte("hi bye"))
	code, err := r.run(t, []string{"echo"}, Terminal{In: in, Out: writerFunc(func(p []byte) (int, error) {
		outMu.Lock()
		defer outMu.Unlock()
		return out.Write(p)
	})})
	if err != nil || code != 0 {
		t.Fatalf("RunSession = %d, %v", code, err)
	}
	outMu.Lock()
	defer outMu.Unlock()
	if out.String() != "hi bye" {
		t.Fatalf("terminal output %q", out.String())
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestExitCodeIsPassedOn(t *testing.T) {
	r := newRig(t, &fakePlatform{})
	if code, err := r.run(t, []string{"exit", "7"}, Terminal{}); err != nil || code != 7 {
		t.Fatalf("RunSession = %d, %v", code, err)
	}
}

func TestSignalReachesHarness(t *testing.T) {
	r := newRig(t, &fakePlatform{})
	signals := make(chan string, 1)
	signals <- "TERM"
	var out strings.Builder
	code, err := r.run(t, []string{"wait-signal"}, Terminal{Out: &out, Signals: signals})
	if err != nil || code != 130 {
		t.Fatalf("RunSession = %d, %v", code, err)
	}
}

// The guest's proxy connection reaches the host proxy, its facade
// connection the facade; a port the profile does not list is refused.
func TestGuestServicesReachConfiguredTargets(t *testing.T) {
	r := newRig(t, &fakePlatform{})
	for _, tc := range []struct {
		guestAddr, hostAddr, reply string
	}{
		{"0.0.0.0:3128", "127.0.0.1:49152", "proxy"},
		{"127.0.0.1:7000", "127.0.0.1:7000", "facade"},
		{"127.0.0.1:5432", "127.0.0.1:5432", "database"},
	} {
		ln, err := r.hostNet.Listen("tcp", tc.hostAddr)
		if err != nil {
			t.Fatal(err)
		}
		go func(reply string) {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte(reply))
			c.Close()
		}(tc.reply)
		var out strings.Builder
		code, err := r.run(t, []string{"dial", tc.guestAddr}, Terminal{Out: &out})
		ln.Close()
		if err != nil || code != 0 || out.String() != tc.reply {
			t.Fatalf("%s: code %d, err %v, output %q", tc.guestAddr, code, err, out.String())
		}
		r = newRig(t, &fakePlatform{})
	}
}

func TestUnlistedPortIsRefusedAndReported(t *testing.T) {
	r := newRig(t, &fakePlatform{})
	if _, err := r.hostNet.Listen("tcp", "127.0.0.1:22"); err != nil {
		t.Fatal(err)
	}
	// The guest only listens on configured ports, so open the stream the
	// way a compromised guest would: directly on the session.
	st, err := guestSideOpen(t, r)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(st); len(b) != 0 {
		t.Fatalf("refused stream delivered %q", b)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		r.refusedMu.Lock()
		got := strings.Join(r.refused, ",")
		r.refusedMu.Unlock()
		if got == "port/22" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("refusal not reported: %v", r.refused)
}

// guestSideOpen opens a stream from a second guest-side session over a
// fresh pipe, routed by the same host logic.
func guestSideOpen(t *testing.T, r *rig) (*mux.Stream, error) {
	a, b := net.Pipe()
	hostSess := mux.Server(a)
	guestSess := mux.Client(b)
	t.Cleanup(func() { hostSess.Close(); guestSess.Close() })
	cfg := r.cfg
	go routeGuestStreams(hostSess, &cfg)
	return guestSess.Open(protocol.OpenPortService(22))
}

func TestGuestSetupFailureEndsSession(t *testing.T) {
	r := newRig(t, &fakePlatform{failOn: "ws"})
	_, err := r.run(t, []string{"exit", "0"}, Terminal{})
	var gerr *GuestError
	if !errors.As(err, &gerr) || !strings.Contains(gerr.Message, "mount ws") {
		t.Fatalf("err = %v", err)
	}
}

func TestForwardedPortReachesGuest(t *testing.T) {
	r := newRig(t, &fakePlatform{})
	r.cfg.Forwards = []int{4096}
	gl, err := r.guestNet.Listen("tcp", "127.0.0.1:4096")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		c, err := gl.Accept()
		if err != nil {
			return
		}
		c.Write([]byte("guest server"))
		c.Close()
	}()
	in, inW := io.Pipe()
	defer inW.Close()
	done := make(chan struct{})
	cfg := r.cfg
	cfg.Start = protocol.Start{Argv: []string{"echo"}, TTY: true}
	go func() {
		RunSession(r.hostSess, cfg, Terminal{In: in, Out: io.Discard})
		close(done)
	}()
	var c net.Conn
	for i := 0; i < 100; i++ {
		if c, err = r.hostNet.Dial("tcp", "127.0.0.1:4096"); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(c)
	if string(b) != "guest server" {
		t.Fatalf("forward: %q", b)
	}
	inW.Write([]byte("bye"))
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("session did not end")
	}
}

func TestGuestWarningsReachTheUser(t *testing.T) {
	r := newRig(t, &fakePlatform{failOn: "cache disk"})
	r.cfg.Guest.CacheDisk = true
	var warnings []string
	r.cfg.Warn = func(m string) { warnings = append(warnings, m) }
	if code, err := r.run(t, []string{"exit", "0"}, Terminal{}); err != nil || code != 0 {
		t.Fatalf("RunSession = %d, %v", code, err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "no mkfs.ext4") {
		t.Fatalf("warnings = %q", warnings)
	}
}
