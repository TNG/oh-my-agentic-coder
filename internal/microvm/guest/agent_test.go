package guest

import (
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/microvm/memnet"
	"github.com/TNG/oh-my-agentic-coder/internal/microvm/mux"
	"github.com/TNG/oh-my-agentic-coder/internal/microvm/protocol"
)

// fakePlatform records calls; its harness writes "hello <argv1>" to the
// terminal and exits with the code given as the last argument.
type fakePlatform struct {
	mu      sync.Mutex
	calls   []string
	resized chan [2]uint16
	failOn  string
}

func (p *fakePlatform) record(call string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, call)
	if call == p.failOn {
		return errors.New("refused by test")
	}
	return nil
}

func (p *fakePlatform) SetClock(s int64) error     { return p.record(fmt.Sprintf("clock %d", s)) }
func (p *fakePlatform) SetHostname(h string) error { return p.record("hostname " + h) }
func (p *fakePlatform) Mount(m protocol.Mount, cache string) error {
	if m.Export == "hangs" {
		select {}
	}
	return p.record(fmt.Sprintf("mount %s %s ro=%v cache=%s", m.Export, m.Path, m.ReadOnly, cache))
}
func (p *fakePlatform) PrepareUser(u protocol.User) error {
	return p.record(fmt.Sprintf("user %s %d", u.Name, u.UID))
}
func (p *fakePlatform) StartDocker(proxyURL string, u protocol.User) error {
	if p.failOn == "docker unavailable" {
		return &DockerUnavailable{Reason: "dockerd exited: no cgroups"}
	}
	return p.record("docker " + proxyURL)
}
func (p *fakePlatform) MountCacheDisk(u protocol.User) error {
	if p.failOn == "cache disk unavailable" {
		return &CacheDiskUnavailable{Reason: "no mkfs.ext4"}
	}
	return p.record("cache disk")
}
func (p *fakePlatform) InstallHarness(h protocol.Harness, proxyURL string, progress func(string)) (string, error) {
	if p.failOn == "install" {
		return "", errors.New("npm ERR! 404 Not Found")
	}
	progress("installing " + h.Package)
	return "/var/cache/omac/harness/" + h.Name + "/bin", p.record("install " + h.Package)
}
func (p *fakePlatform) KeepGuestOnly(h protocol.Harness, u protocol.User) error {
	return p.record(fmt.Sprintf("guest-only %v", h.GuestOnly))
}
func (p *fakePlatform) SetupProxyClients(proxyURL string) error {
	return p.record("proxy clients " + proxyURL)
}

func (p *fakePlatform) Start(s protocol.Start, u protocol.User, tty io.ReadWriter) (Process, error) {
	if err := p.record("start " + s.Argv[0]); err != nil {
		return nil, err
	}
	code, _ := strconv.Atoi(s.Argv[len(s.Argv)-1])
	proc := &fakeProcess{code: code, resized: p.resized, done: make(chan struct{})}
	go func() {
		fmt.Fprintf(tty, "hello %s", s.Argv[1])
		close(proc.done)
	}()
	return proc, nil
}

type fakeProcess struct {
	code    int
	resized chan [2]uint16
	done    chan struct{}
}

func (f *fakeProcess) Resize(rows, cols uint16) error {
	if f.resized != nil {
		f.resized <- [2]uint16{rows, cols}
	}
	return nil
}
func (f *fakeProcess) Signal(string) error { return nil }
func (f *fakeProcess) Wait() (int, error) {
	<-f.done
	time.Sleep(50 * time.Millisecond) // let a resize arrive first
	return f.code, nil
}

type testRig struct {
	host *mux.Session
	net  *memnet.Net
	plat *fakePlatform
	done chan struct{}
	code int
	err  error
}

func startAgent(t *testing.T, plat *fakePlatform) *testRig {
	t.Helper()
	return startAgentWith(t, plat, func(*Agent) {})
}

func startAgentWith(t *testing.T, plat *fakePlatform, adjust func(*Agent)) *testRig {
	t.Helper()
	a, b := net.Pipe()
	r := &testRig{host: mux.Server(a), net: memnet.New(), plat: plat, done: make(chan struct{})}
	agent := &Agent{
		Session:       mux.Client(b),
		Platform:      plat,
		Root:          t.TempDir(),
		Listen:        r.net.Listen,
		Dial:          r.net.Dial,
		StreamTimeout: 2 * time.Second,
	}
	adjust(agent)
	t.Cleanup(func() { r.host.Close(); agent.Session.Close() })
	go func() {
		r.code, r.err = agent.Run()
		close(r.done)
	}()
	return r
}

func baseConfig() protocol.Config {
	return protocol.Config{
		Time: 1700000000, Hostname: "omac", Cache: "mmap",
		Mounts:    []protocol.Mount{{Export: "ws", Path: "/Users/me/app"}},
		ProxyPort: 3128, FacadePort: 7000, OpenPorts: []int{5432},
		User: protocol.User{Name: "me", UID: 501, GID: 20, Home: "/Users/me"},
	}
}

func TestSessionRunsHarnessAndReportsExit(t *testing.T) {
	plat := &fakePlatform{resized: make(chan [2]uint16, 1)}
	r := startAgent(t, plat)

	ctrl, err := r.host.Open(protocol.ServiceControl)
	if err != nil {
		t.Fatal(err)
	}
	c := protocol.NewConn(ctrl)
	cfg := baseConfig()
	if err := c.Send(protocol.Message{Type: protocol.TypeConfig, Config: &cfg}); err != nil {
		t.Fatal(err)
	}
	if m, err := c.Receive(); err != nil || m.Type != protocol.TypeReady {
		t.Fatalf("after config: %+v, %v", m, err)
	}
	tty, err := r.host.Open(protocol.ServiceTTY)
	if err != nil {
		t.Fatal(err)
	}
	start := protocol.Start{Argv: []string{"harness", "world", "3"}, TTY: true}
	if err := c.Send(protocol.Message{Type: protocol.TypeStart, Start: &start}); err != nil {
		t.Fatal(err)
	}
	if m, err := c.Receive(); err != nil || m.Type != protocol.TypeStarted {
		t.Fatalf("after start: %+v, %v", m, err)
	}
	if err := c.Send(protocol.Message{Type: protocol.TypeResize, Rows: 40, Cols: 120}); err != nil {
		t.Fatal(err)
	}
	if got := <-plat.resized; got != [2]uint16{40, 120} {
		t.Fatalf("resize = %v", got)
	}
	buf := make([]byte, len("hello world"))
	if _, err := io.ReadFull(tty, buf); err != nil || string(buf) != "hello world" {
		t.Fatalf("tty: %q, %v", buf, err)
	}
	m, err := c.Receive()
	if err != nil || m.Type != protocol.TypeExit || m.Code != 3 {
		t.Fatalf("exit message: %+v, %v", m, err)
	}
	<-r.done
	if r.err != nil || r.code != 3 {
		t.Fatalf("Run = %d, %v", r.code, r.err)
	}
	// The user comes before the mounts: it owns the folders made for them.
	want := []string{"clock 1700000000", "hostname omac", "user me 501", "mount ws /Users/me/app ro=false cache=mmap", "start harness"}
	if fmt.Sprint(plat.calls) != fmt.Sprint(want) {
		t.Fatalf("calls = %v, want %v", plat.calls, want)
	}
}

func TestProxyClientsAreSetUpWhenThereIsAProxy(t *testing.T) {
	plat := &fakePlatform{}
	r := startAgent(t, plat)
	cfg := baseConfig()
	cfg.ProxyURL = "http://omac:t@127.0.0.1:3128"
	configure(t, r, cfg)
	plat.mu.Lock()
	defer plat.mu.Unlock()
	if !slices.Contains(plat.calls, "proxy clients http://omac:t@127.0.0.1:3128") {
		t.Fatalf("calls = %v", plat.calls)
	}
}

// configure runs the agent through config and returns the control conn.
func configure(t *testing.T, r *testRig, cfg protocol.Config) *protocol.Conn {
	t.Helper()
	ctrl, err := r.host.Open(protocol.ServiceControl)
	if err != nil {
		t.Fatal(err)
	}
	c := protocol.NewConn(ctrl)
	if err := c.Send(protocol.Message{Type: protocol.TypeConfig, Config: &cfg}); err != nil {
		t.Fatal(err)
	}
	if m, err := c.Receive(); err != nil || m.Type != protocol.TypeReady {
		t.Fatalf("after config: %+v, %v", m, err)
	}
	return c
}

// Guest connections to the proxy, facade and open ports reach the host as
// streams named for the service, never for an address.
func TestGuestListenersOpenNamedStreams(t *testing.T) {
	r := startAgent(t, &fakePlatform{})
	configure(t, r, baseConfig())

	for addr, service := range map[string]string{
		"0.0.0.0:3128":   protocol.ServiceProxy,
		"127.0.0.1:7000": protocol.ServiceFacade,
		"127.0.0.1:5432": protocol.OpenPortService(5432),
	} {
		c, err := r.net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("%s: %v", addr, err)
		}
		st, err := r.host.Accept()
		if err != nil {
			t.Fatal(err)
		}
		if st.Service() != service {
			t.Fatalf("%s: stream for %q, want %q", addr, st.Service(), service)
		}
		go c.Write([]byte("ping"))
		buf := make([]byte, 4)
		if _, err := io.ReadFull(st, buf); err != nil || string(buf) != "ping" {
			t.Fatalf("%s: %q, %v", addr, buf, err)
		}
		c.Close()
		st.Close()
	}
}

func TestHostForwardReachesGuestPort(t *testing.T) {
	r := startAgent(t, &fakePlatform{})
	configure(t, r, baseConfig())
	ln, err := r.net.Listen("tcp", "127.0.0.1:4096")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.Copy(c, c)
	}()
	st, err := r.host.Open(protocol.ForwardService(4096))
	if err != nil {
		t.Fatal(err)
	}
	go st.Write([]byte("pong"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(st, buf); err != nil || string(buf) != "pong" {
		t.Fatalf("forward: %q, %v", buf, err)
	}
}

func TestUnknownHostServiceIsRefused(t *testing.T) {
	r := startAgent(t, &fakePlatform{})
	st, err := r.host.Open("shell")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(st); err != nil {
		t.Fatalf("read: %v", err)
	}
}

func TestSetupFailureIsReported(t *testing.T) {
	r := startAgent(t, &fakePlatform{failOn: "mount ws /Users/me/app ro=false cache=mmap"})
	ctrl, err := r.host.Open(protocol.ServiceControl)
	if err != nil {
		t.Fatal(err)
	}
	c := protocol.NewConn(ctrl)
	cfg := baseConfig()
	c.Send(protocol.Message{Type: protocol.TypeConfig, Config: &cfg})
	m, err := c.Receive()
	if err != nil || m.Type != protocol.TypeError {
		t.Fatalf("got %+v, %v", m, err)
	}
	<-r.done
	if r.err == nil {
		t.Fatal("Run succeeded although the mount failed")
	}
}

func TestHangingMountFailsTheSessionWithAMessage(t *testing.T) {
	r := startAgentWith(t, &fakePlatform{}, func(a *Agent) { a.MountTimeout = 100 * time.Millisecond })
	ctrl, err := r.host.Open(protocol.ServiceControl)
	if err != nil {
		t.Fatal(err)
	}
	c := protocol.NewConn(ctrl)
	cfg := baseConfig()
	cfg.Mounts = []protocol.Mount{{Export: "hangs", Path: "/Users/me/app"}}
	if err := c.Send(protocol.Message{Type: protocol.TypeConfig, Config: &cfg}); err != nil {
		t.Fatal(err)
	}
	m, err := c.Receive()
	if err != nil || m.Type != protocol.TypeError || !strings.Contains(m.Message, "file server") {
		t.Fatalf("got %+v, %v", m, err)
	}
}

func TestMissingCacheDiskIsAWarningNotAFailure(t *testing.T) {
	r := startAgent(t, &fakePlatform{failOn: "cache disk unavailable"})
	ctrl, err := r.host.Open(protocol.ServiceControl)
	if err != nil {
		t.Fatal(err)
	}
	c := protocol.NewConn(ctrl)
	cfg := baseConfig()
	cfg.CacheDisk = true
	if err := c.Send(protocol.Message{Type: protocol.TypeConfig, Config: &cfg}); err != nil {
		t.Fatal(err)
	}
	m, err := c.Receive()
	if err != nil || m.Type != protocol.TypeReady || !strings.Contains(m.Message, "no mkfs.ext4") {
		t.Fatalf("got %+v, %v", m, err)
	}
}

func TestDockerThatDoesNotStartIsAWarning(t *testing.T) {
	r := startAgent(t, &fakePlatform{failOn: "docker unavailable"})
	ctrl, err := r.host.Open(protocol.ServiceControl)
	if err != nil {
		t.Fatal(err)
	}
	c := protocol.NewConn(ctrl)
	cfg := baseConfig()
	cfg.Docker = true
	if err := c.Send(protocol.Message{Type: protocol.TypeConfig, Config: &cfg}); err != nil {
		t.Fatal(err)
	}
	m, err := c.Receive()
	if err != nil || m.Type != protocol.TypeReady || !strings.Contains(m.Message, "no cgroups") {
		t.Fatalf("got %+v, %v", m, err)
	}
}

func TestHarnessIsInstalledAndPutFirstOnPath(t *testing.T) {
	plat := &fakePlatform{}
	r := startAgent(t, plat)
	cfg := baseConfig()
	cfg.Harness = &protocol.Harness{Name: "codex", Package: "@openai/codex@0.142.5", Command: "codex", GuestOnly: []string{"/Users/me/.codex/x"}}
	ctrl, err := r.host.Open(protocol.ServiceControl)
	if err != nil {
		t.Fatal(err)
	}
	c := protocol.NewConn(ctrl)
	if err := c.Send(protocol.Message{Type: protocol.TypeConfig, Config: &cfg}); err != nil {
		t.Fatal(err)
	}
	m, err := c.Receive()
	if err != nil || m.Type != protocol.TypeProgress || !strings.Contains(m.Message, "@openai/codex@0.142.5") {
		t.Fatalf("progress: %+v, %v", m, err)
	}
	if m, err := c.Receive(); err != nil || m.Type != protocol.TypeReady {
		t.Fatalf("ready: %+v, %v", m, err)
	}
	plat.mu.Lock()
	calls := fmt.Sprint(plat.calls)
	plat.mu.Unlock()
	if !strings.Contains(calls, "install @openai/codex@0.142.5") || !strings.Contains(calls, "guest-only [/Users/me/.codex/x]") {
		t.Fatalf("calls = %s", calls)
	}
}

func TestFailedHarnessInstallNamesTheHarness(t *testing.T) {
	r := startAgent(t, &fakePlatform{failOn: "install"})
	cfg := baseConfig()
	cfg.Harness = &protocol.Harness{Name: "pi", Package: "@earendil-works/pi-coding-agent@0.80.6", Command: "pi"}
	ctrl, err := r.host.Open(protocol.ServiceControl)
	if err != nil {
		t.Fatal(err)
	}
	c := protocol.NewConn(ctrl)
	c.Send(protocol.Message{Type: protocol.TypeConfig, Config: &cfg})
	m, err := c.Receive()
	if err != nil || m.Type != protocol.TypeError || !strings.Contains(m.Message, "install pi") || !strings.Contains(m.Message, "404") {
		t.Fatalf("got %+v, %v", m, err)
	}
}

func TestPrependPath(t *testing.T) {
	got := prependPath([]string{"HOME=/h", "PATH=/usr/bin"}, "/opt/h/bin")
	if fmt.Sprint(got) != "[HOME=/h PATH=/opt/h/bin:/usr/bin]" {
		t.Fatalf("got %v", got)
	}
	if got := prependPath([]string{"HOME=/h"}, "/b"); fmt.Sprint(got) != "[HOME=/h PATH=/b]" {
		t.Fatalf("no PATH: %v", got)
	}
}
