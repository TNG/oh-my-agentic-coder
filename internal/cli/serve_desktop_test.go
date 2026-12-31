package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/config"
	"github.com/TNG/oh-my-agentic-coder/internal/opencodestate"
	"github.com/TNG/oh-my-agentic-coder/internal/osinfo"
	"github.com/TNG/oh-my-agentic-coder/internal/plugin"
	"github.com/TNG/oh-my-agentic-coder/internal/registry"
)

func mustHarness(t *testing.T, name string) config.Harness {
	t.Helper()
	h, ok := config.LookupHarness(name)
	if !ok {
		t.Fatalf("unknown harness %s", name)
	}
	return h
}

func TestNewDesktopServeRejectsMisuse(t *testing.T) {
	oc := mustHarness(t, "opencode")
	launch, err := filepath.EvalSymlinks(t.TempDir()) // Env.Workdir is symlink-resolved
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(launch, link); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		h       config.Harness
		noInner bool
		workdir string
		roots   []string
		want    string
	}{
		{"plain", oc, false, "", nil, ""},
		{"workdir is the launch dir", oc, false, launch, nil, ""},
		{"workdir is a symlink to the launch dir", oc, false, link, nil, ""},
		{"other harness", mustHarness(t, "claude-code"), false, "", nil, "only with the opencode harness"},
		{"no inner server", oc, true, "", nil, "--no-inner"},
		{"other workdir", oc, false, t.TempDir(), nil, "run omac from there"},
		{"roots", oc, false, "", []string{launch}, "--root"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, err := newDesktopServe(makeEnv(launch), tc.h, tc.noInner, tc.workdir, tc.roots)
			if tc.want == "" {
				if err != nil || d.folder() != launch {
					t.Errorf("newDesktopServe = %v, %v; want the launch folder", d.folder(), err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("newDesktopServe error = %v, want %q", err, tc.want)
			}
		})
	}
}

// runServe must check desktop misuse before it touches any state, and pass
// the flags it checks.
func TestRunServeRejectsDesktopMisuse(t *testing.T) {
	for _, args := range [][]string{
		{"opencode", "--for-opencode-desktop", "--no-inner"},
		{"opencode", "--for-opencode-desktop", "--root", "/"},
		{"claude-code", "--for-opencode-desktop"},
	} {
		env, stderr := launchTestEnv(t, t.TempDir())
		if code := runServe(args, env); code != ExitMisuse {
			t.Errorf("runServe(%v) = %d, want ExitMisuse\n%s", args, code, stderr())
		}
	}
}

// Outside desktop mode runServe calls the same methods on a nil value, and
// OMAC_SERVE_PASSWORD wins; desktop mode makes up a password otherwise,
// and its errors name the flag, never a password to set elsewhere.
func TestDesktopServePassword(t *testing.T) {
	var none *desktopServe
	inner, err := none.prepareInner([]string{"opencode", "serve"}, mustHarness(t, "opencode"), "pw")
	if err != nil || len(inner) != 2 || none.folder() != "" || none.servedDirs() != nil {
		t.Errorf("nil desktopServe changed something: %v, %v", inner, err)
	}
	none.releasePort()
	none.start()
	none.stop()

	for _, d := range []*desktopServe{none, {}} {
		if pw, src, _ := d.resolvePassword("mine"); pw != "mine" || src.name != passwordFromEnv.name {
			t.Errorf("OMAC_SERVE_PASSWORD not kept: %q, %v", pw, src.name)
		}
	}
	d := &desktopServe{}
	a, src, err := d.resolvePassword("")
	b, _, _ := d.resolvePassword("")
	if err != nil || src.name != passwordFromDesktop.name || len(a) < 40 || a == b {
		t.Errorf("generated passwords %q, %q (%v, %v)", a, b, src.name, err)
	}
	_, err = prepareServeAuthEnv(a, src, mustHarness(t, "opencode"), sandboxPlan{Name: "ext-sandbox"}, false)
	if err == nil || !strings.Contains(err.Error(), "--for-opencode-desktop") || strings.Contains(err.Error(), "yourself") || strings.Contains(err.Error(), "OMAC_SERVE_PASSWORD") {
		t.Errorf("error = %v", err)
	}
}

// The picked port stays bound until releasePort, so a second pick (another
// omac starting at the same time) gets another one; ports of the host
// OpenCode service and of Desktop entries someone else added are skipped.
func TestPickDesktopServePort(t *testing.T) {
	first, hold, err := pickDesktopServePort(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Close()
	if first < desktopServePortFirst || first > desktopServePortLast {
		t.Fatalf("port %d outside %d-%d", first, desktopServePortFirst, desktopServePortLast)
	}
	second, hold2, err := pickDesktopServePort(nil, nil)
	if err != nil || second == first {
		t.Fatalf("held port %d picked again: %d, %v", first, second, err)
	}
	hold2.Close()
	third, hold3, err := pickDesktopServePort(map[string]bool{desktopServerURL(second): true}, map[int]string{second + 1: "is the host service's port"})
	if err != nil || third == second || third == second+1 || third == first {
		t.Fatalf("picked %d although %d is someone else's Desktop entry and %d the host service's port (%v)", third, second, second+1, err)
	}
	hold3.Close()
}

func TestDesktopServePrepareInner(t *testing.T) {
	isolateHome(t)
	oc := mustHarness(t, "opencode")
	newServe := func() *desktopServe {
		return &desktopServe{env: makeEnv(t.TempDir()), dir: "/work/proj"}
	}

	d := newServe()
	inner, err := d.prepareInner([]string{"opencode", "serve"}, oc, "pw")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"opencode", "serve", "--port", strconv.Itoa(d.port)}; !slices.Equal(inner, want) || d.hold == nil {
		t.Errorf("inner = %v (held: %v), want %v", inner, d.hold != nil, want)
	}
	if d.server.URL != desktopServerURL(d.port) || d.server.Name != "omac: proj" || d.server.Password != "pw" {
		t.Errorf("Desktop entry = %+v", d.server)
	}
	d.stop() // never started: only frees the port

	// A free port the user passed after -- is kept, reserved and listed.
	given := d.port
	d = newServe()
	inner, err = d.prepareInner([]string{"opencode", "serve", "--port=" + strconv.Itoa(given)}, oc, "pw")
	if err != nil || len(inner) != 3 || d.port != given || d.hold == nil {
		t.Errorf("given free port: inner %v, port %d, %v", inner, d.port, err)
	}
	defer d.stop()

	// While that one holds the port, passing it again is refused, and so is
	// a port flag without a usable value (rather than shadowed by a second
	// --port omac appends).
	for _, args := range [][]string{{"--port", strconv.Itoa(given)}, {"--port", "0"}, {"--port=x"}} {
		if _, err := newServe().prepareInner(append([]string{"opencode", "serve"}, args...), oc, "pw"); err == nil {
			t.Errorf("prepareInner accepted %v", args)
		}
	}
}

// A port the user passes is refused when it is the host OpenCode service's
// or someone else's Desktop entry uses it, and the message names the fix.
func TestReserveGivenPortRefusesTakenPorts(t *testing.T) {
	d := &desktopServe{host: map[int]string{4150: "is the port of the OpenCode service on this host"}}
	for _, tc := range []struct {
		port    int
		foreign map[string]bool
		want    string
	}{
		{4150, nil, "OpenCode service"},
		{4151, map[string]bool{desktopServerURL(4151): true}, "omac did not add"},
	} {
		err := d.reserveGivenPort(tc.port, tc.foreign)
		if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "-- --port") || d.hold != nil {
			t.Errorf("reserveGivenPort(%d) = %v (held: %v)", tc.port, err, d.hold != nil)
		}
	}
}

// testServerName is the name omac lists the server of dir under.
func testServerName(dir string) string {
	return opencodestate.DesktopServerNamePrefix + filepath.Base(dir)
}

// fakeServer is a fake OpenCode server (see fakeOpenCode). Its client hands
// each request straight to the handler, so the tests also run where a
// sandbox denies loopback connections.
type fakeServer struct {
	URL    string
	Client *http.Client
	down   atomic.Bool
}

func (f *fakeServer) Close() { f.down.Store(true) }

// errConnRefused is what a client gets when nothing listens on a port.
var errConnRefused = &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}

type handlerTransport struct {
	f *fakeServer
	h http.Handler
}

func (t handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if t.f.down.Load() {
		return nil, errConnRefused
	}
	rec := httptest.NewRecorder()
	t.h.ServeHTTP(rec, r)
	return rec.Result(), nil
}

// fakeOpenCode answers like an OpenCode server of the given major version
// (0: one that never reports a project, 5: one that fails with 503, 9: one
// reporting a malformed ID)
// that knows dir ("": its own folder, asked for without a folder) as project
// prj_dir and checks password ("": no password check, as OpenCode 1.x
// without one).
func fakeOpenCode(t *testing.T, major int, password, dir string) *fakeServer {
	t.Helper()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if major == 5 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if major == 2 && !strings.HasPrefix(r.URL.Path, "/api/") {
			_, _ = w.Write([]byte("<!doctype html>")) // 2.x serves its web app here, before asking for the password
			return
		}
		if user, pw, _ := r.BasicAuth(); password != "" && (user != "opencode" || pw != password) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case major == 1 && r.URL.Path == "/project/current" && r.URL.Query().Get("directory") == dir:
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "prj_dir", "worktree": dir})
		case major == 9 && r.URL.Path == "/project/current":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": strings.Repeat("<script>", 100)})
		case major == 2 && r.URL.Path == "/api/location" && r.URL.Query().Get("location[directory]") == dir:
			_ = json.NewEncoder(w).Encode(map[string]any{"directory": dir, "project": map[string]any{"id": "prj_dir"}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	f := &fakeServer{URL: "http://127.0.0.1:4097"}
	f.Client = &http.Client{Transport: handlerTransport{f: f, h: h}}
	return f
}

// openCodeProjectID serves registration (with the folder) and omac desktop
// cleanup (without): probeFound proves the server is ours.
func TestOpenCodeProjectID(t *testing.T) {
	cases := []struct {
		name           string
		major          int
		dir            string
		serverPassword string // "" serves without checking passwords
		password       string // what omac sends
		closed         bool
		wantID         string
		want           projectProbe
	}{
		{"v1", 1, "/work/my project", "pw", "pw", false, "prj_dir", probeFound},
		{"v2", 2, "/work/my project", "pw", "pw", false, "prj_dir", probeFound},
		{"v1 without folder", 1, "", "pw", "pw", false, "prj_dir", probeFound},
		{"v2 without folder", 2, "", "pw", "pw", false, "prj_dir", probeFound},
		{"v1 refuses omac's password", 1, "/w", "pw", "other", false, "", probeNotOurs},
		{"v2 refuses omac's password", 2, "/w", "pw", "other", false, "", probeNotOurs},
		{"v1 accepts any password", 1, "/w", "", "pw", false, "", probeNotOurs},
		{"v2 accepts any password", 2, "", "", "pw", false, "", probeNotOurs},
		{"no project reported", 0, "/w", "pw", "pw", false, "", probeNoProject},
		{"malformed ID is dropped", 9, "/w", "pw", "pw", false, "", probeFound},
		{"nothing listening", 2, "/w", "pw", "pw", true, "", probeNoAnswer},
		{"server error", 5, "/w", "pw", "pw", false, "", probeUnclear},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := fakeOpenCode(t, tc.major, tc.serverPassword, tc.dir)
			if tc.closed {
				srv.Close()
			}
			s := opencodestate.DesktopServer{URL: srv.URL, Password: tc.password, Directory: tc.dir}
			if id, got := openCodeProjectID(t.Context(), srv.Client, s); id != tc.wantID || got != tc.want {
				t.Errorf("openCodeProjectID = %q, %v; want %q, %v", id, got, tc.wantID, tc.want)
			}
		})
	}
}

// A request that gets no answer, other than a refused connection, says
// nothing about whose server it is: the probe is unclear, not "not ours".
func TestOpenCodeProjectIDUnclear(t *testing.T) {
	srv := fakeOpenCode(t, 2, "pw", "/w")
	s := opencodestate.DesktopServer{URL: srv.URL, Password: "pw", Directory: "/w"}
	for name, fail := range map[string]func(r *http.Request) bool{
		"first request times out":        func(*http.Request) bool { return true },
		"wrong-password check times out": func(r *http.Request) bool { _, pw, _ := r.BasicAuth(); return pw != "pw" },
	} {
		t.Run(name, func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if fail(r) {
					return nil, context.DeadlineExceeded
				}
				return srv.Client.Transport.RoundTrip(r)
			})}
			if _, got := openCodeProjectID(t.Context(), client, s); got != probeUnclear {
				t.Errorf("openCodeProjectID = %v, want probeUnclear", got)
			}
		})
	}
}

// desktopV1Store creates an empty Desktop 1.x store under an isolated HOME.
func desktopV1Store(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	file := filepath.Join(home, "Library", "Application Support", "ai.opencode.desktop", "opencode.global.dat")
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

// listingServe is a desktopServe whose server (the "pw" password, folder
// dir) answers through client; stderr collects its messages.
func listingServe(t *testing.T, client *http.Client, dir string) (*desktopServe, *bytes.Buffer) {
	t.Helper()
	var stderr bytes.Buffer
	d := &desktopServe{
		env:        makeEnv(dir),
		stderr:     &stderr,
		dir:        dir,
		client:     client,
		poll:       time.Millisecond,
		removeWait: 10 * time.Second,
		server:     opencodestate.DesktopServer{URL: "http://127.0.0.1:4097", Password: "pw", Name: testServerName(dir), Directory: dir},
	}
	return d, &stderr
}

// waitDone waits for the listing goroutine of d to end.
func waitDone(t *testing.T, d *desktopServe) {
	t.Helper()
	select {
	case <-d.done:
	case <-time.After(10 * time.Second):
		t.Fatal("listing still waiting after 10s")
	}
}

// waitRemoved waits for the removal stop started, also one it gave up on.
func waitRemoved(t *testing.T, d *desktopServe) {
	t.Helper()
	if d.removed == nil {
		t.Fatal("stop started no removal")
	}
	select {
	case <-d.removed:
	case <-time.After(10 * time.Second):
		t.Fatal("removal still running after 10s")
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestDesktopServeListsAndRemovesServer(t *testing.T) {
	file := desktopV1Store(t)
	dir := t.TempDir()
	d, stderr := listingServe(t, fakeOpenCode(t, 2, "pw", dir).Client, dir)
	d.start()
	waitDone(t, d)
	data := readFile(t, file)
	for _, want := range []string{d.server.URL, `\"password\":\"pw\"`, testServerName(dir), "prj_dir"} {
		if !strings.Contains(data, want) {
			t.Errorf("store lacks %s after registration: %s", want, data)
		}
	}
	d.stop()
	if data := readFile(t, file); strings.Contains(data, d.server.URL) {
		t.Errorf("server still listed after stop: %s", data)
	}
	if !strings.Contains(stderr.String(), "removed") {
		t.Errorf("stderr = %s", stderr.String())
	}
}

// A process holding the port is not the server omac started when it
// refuses omac's password, or accepts any password; it is never listed.
func TestDesktopServeSkipsOtherServer(t *testing.T) {
	for name, serverPassword := range map[string]string{"refuses omac's password": "someone-else", "accepts any password": ""} {
		t.Run(name, func(t *testing.T) {
			file := desktopV1Store(t)
			dir := t.TempDir()
			d, stderr := listingServe(t, fakeOpenCode(t, 1, serverPassword, dir).Client, dir)
			d.start()
			waitDone(t, d)
			d.stop()
			if data := readFile(t, file); data != "{}" {
				t.Errorf("listed another server: %s", data)
			}
			if !strings.Contains(stderr.String(), "another program answers on") {
				t.Errorf("stderr = %s", stderr.String())
			}
		})
	}
}

// A wrong-password check that fails once does not stop the listing: the
// server is listed on a later try.
func TestDesktopServeListsAfterFailedCheck(t *testing.T) {
	file := desktopV1Store(t)
	dir := t.TempDir()
	srv := fakeOpenCode(t, 2, "pw", dir)
	var failed atomic.Bool
	d, stderr := listingServe(t, &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if _, pw, _ := r.BasicAuth(); pw != "pw" && failed.CompareAndSwap(false, true) {
			return nil, context.DeadlineExceeded
		}
		return srv.Client.Transport.RoundTrip(r)
	})}, dir)
	d.start()
	waitDone(t, d)
	defer d.stop()
	if !failed.Load() || !strings.Contains(readFile(t, file), d.server.URL) {
		t.Errorf("not listed after one failed check (failed: %v); stderr:\n%s", failed.Load(), stderr.String())
	}
}

// A server that answers but never reports the folder's project is not
// listed, and omac says why once.
func TestDesktopServeWaitsForProject(t *testing.T) {
	file := desktopV1Store(t)
	d, stderr := listingServe(t, fakeOpenCode(t, 0, "pw", "/x").Client, "/x")
	d.quiet = 5 * time.Millisecond
	d.start()
	time.Sleep(200 * time.Millisecond)
	d.stop()
	if data := readFile(t, file); data != "{}" {
		t.Errorf("listed a server without a project: %s", data)
	}
	if n := strings.Count(stderr.String(), "does not report the project"); n != 1 {
		t.Errorf("notice printed %d times, want once:\n%s", n, stderr.String())
	}
}

// A server that stops before it answers is never listed: stop interrupts
// the probing and removes nothing it did not add.
func TestDesktopServeStopBeforeServerAnswers(t *testing.T) {
	file := desktopV1Store(t)
	probed := make(chan struct{}, 1)
	d, _ := listingServe(t, &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		select {
		case probed <- struct{}{}:
		default:
		}
		return nil, errConnRefused
	})}, "/x")
	d.start()
	<-probed
	d.stop()
	if data := readFile(t, file); data != "{}" || d.listed.Load() {
		t.Errorf("store changed (listed: %v): %s", d.listed.Load(), data)
	}
}

// A removal stuck behind another process's lock does not keep omac from
// exiting: stop gives up after removeWait and says how to clean up.
func TestDesktopServeStopDoesNotHang(t *testing.T) {
	file := desktopV1Store(t)
	dir := t.TempDir()
	d, stderr := listingServe(t, fakeOpenCode(t, 2, "pw", dir).Client, dir)
	d.removeWait = 50 * time.Millisecond
	d.start()
	waitDone(t, d)
	locked, release := make(chan struct{}), make(chan struct{})
	// A failed assertion must not leave the lock holder and the removal
	// blocked, nor the removal writing while the temp dir is removed, so
	// cleanup releases the lock and waits for the removal at the latest.
	var once sync.Once
	releaseLock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(func() {
		releaseLock()
		if d.removed != nil {
			waitRemoved(t, d)
		}
	})
	lockDir := registry.GlobalDir()
	go func() {
		_ = registry.WithLockAt(lockDir, filepath.Join(lockDir, "opencode-desktop.lock"), func() error {
			close(locked)
			<-release
			return nil
		})
	}()
	<-locked
	d.stop()
	if !strings.Contains(stderr.String(), "run omac desktop cleanup") {
		t.Errorf("stderr = %s", stderr.String())
	}
	if !strings.Contains(readFile(t, file), d.server.URL) {
		t.Error("removed despite the lock")
	}
	// The removal stop gave up on is still running and rewrites the store
	// once the lock is free; let it finish before the temp dir is removed.
	releaseLock()
	waitRemoved(t, d)
	if strings.Contains(readFile(t, file), d.server.URL) {
		t.Error("not removed after the lock was released")
	}
}

// stop can run on the main goroutine and from a strict-audit failure at the
// same time: both return only after the entry is removed, and a start after
// stop lists nothing.
func TestDesktopServeConcurrentStop(t *testing.T) {
	file := desktopV1Store(t)
	dir := t.TempDir()
	d, _ := listingServe(t, fakeOpenCode(t, 2, "pw", dir).Client, dir)
	d.start()
	waitDone(t, d)
	if !strings.Contains(readFile(t, file), d.server.URL) {
		t.Fatal("not listed")
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.stop()
			if strings.Contains(readFile(t, file), d.server.URL) {
				t.Error("stop returned before the entry was removed")
			}
		}()
	}
	wg.Wait()
	d.start()
	if d.started && !d.stopped {
		t.Error("start after stop took effect")
	}
}

// Desktop 2.6 and later: omac serve installs its Desktop plugin once, writes
// the server file the plugin lists, and marks it stopped (without password)
// when it exits cleanly so Desktop keeps open session tabs.
func TestDesktopServeListsInDesktop26(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	dataDir := filepath.Join(home, "Library", "Application Support", "rune-opencode")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	pluginDir := filepath.Join(dataDir, "plugins", plugin.DesktopPluginID)
	serversDir := filepath.Join(dataDir, "plugin-data", plugin.DesktopPluginID, "servers")
	serverFiles := func() []os.DirEntry {
		entries, _ := os.ReadDir(serversDir)
		return entries
	}

	dir := t.TempDir()
	for run := range 2 {
		d, stderr := listingServe(t, fakeOpenCode(t, 2, "pw", dir).Client, dir)
		d.start()
		waitDone(t, d)
		if _, err := os.Stat(filepath.Join(pluginDir, "plugin.toml")); err != nil {
			t.Fatalf("plugin not installed: %v", err)
		}
		installed := strings.Contains(stderr.String(), "restart OpenCode Desktop and enable the plugin")
		if installed != (run == 0) {
			t.Errorf("run %d: install message shown = %v; want it on the first run only:\n%s", run, installed, stderr)
		}
		if files := serverFiles(); len(files) != 1 {
			t.Fatalf("run %d: server files = %v, want one", run, files)
		}
		filePath := filepath.Join(serversDir, serverFiles()[0].Name())
		if data := readFile(t, filePath); !strings.Contains(data, `"password":"pw"`) || !strings.Contains(data, d.server.URL) || strings.Contains(data, `"stopped":true`) {
			t.Errorf("server file while running = %s", data)
		}
		if !strings.Contains(stderr.String(), "2.6.4 and later show it within seconds") {
			t.Errorf("stderr = %s", stderr)
		}
		d.stop()
		if files := serverFiles(); len(files) != 1 {
			t.Fatalf("run %d: server files after stop = %v, want stopped file kept", run, files)
		}
		if data := readFile(t, filePath); !strings.Contains(data, `"stopped":true`) || strings.Contains(data, `"password"`) || !strings.Contains(data, d.server.URL) {
			t.Errorf("run %d: server file after stop = %s", run, data)
		}
		if !strings.Contains(stderr.String(), "marked") || !strings.Contains(stderr.String(), "as stopped") {
			t.Errorf("run %d: stderr = %s", run, stderr)
		}
	}
}

// While omac serve runs, it keeps its Desktop 2.6+ entry's timestamp fresh,
// so the Desktop plugin does not show the server as stopped.
func TestDesktopServeRefreshesDesktop26Entry(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	dataDir := filepath.Join(home, "Library", "Application Support", "rune-opencode.stable")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	serversDir := filepath.Join(dataDir, "plugin-data", plugin.DesktopPluginID, "servers")
	readState := func() (float64, bool, string) {
		entries, _ := os.ReadDir(serversDir)
		if len(entries) != 1 {
			return 0, false, ""
		}
		var f struct {
			Updated  float64
			Stopped  bool
			Password string
		}
		_ = json.Unmarshal([]byte(readFile(t, filepath.Join(serversDir, entries[0].Name()))), &f)
		return f.Updated, f.Stopped, f.Password
	}

	dir := t.TempDir()
	d, stderr := listingServe(t, fakeOpenCode(t, 2, "pw", dir).Client, dir)
	d.heartbeat = 20 * time.Millisecond
	d.start()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if u, _, _ := readState(); u != 0 || !time.Now().Before(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	first, _, _ := readState()
	for {
		if u, _, _ := readState(); u != first || !time.Now().Before(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if u, _, _ := readState(); u <= first {
		t.Errorf("updated stayed %v; want omac serve to refresh it\n%s", first, stderr)
	}
	d.stop()
	if _, stopped, pw := readState(); !stopped || pw != "" {
		t.Errorf("after stop: stopped=%v, password=%q; want stopped=true, empty password", stopped, pw)
	}
}

// Only a Desktop 2.6+ entry needs the heartbeat; with only older Desktops,
// omac serve does not start it, so it never takes their lock or opens
// their database for nothing.
func TestDesktopServeBeatsOnlyForDesktop26(t *testing.T) {
	desktopV1Store(t)
	dir := t.TempDir()
	d, stderr := listingServe(t, nil, dir)
	if d.register() {
		t.Errorf("register asked for a heartbeat without a Desktop 2.6+:\n%s", stderr)
	}
	home, _ := os.UserHomeDir()
	if err := os.MkdirAll(filepath.Join(home, "Library", "Application Support", "rune-opencode"), 0o700); err != nil {
		t.Fatal(err)
	}
	if !d.register() {
		t.Errorf("register asked for no heartbeat with a Desktop 2.6+:\n%s", stderr)
	}
}

// A Desktop data folder that is a symlink is named as the reason the
// server is not listed, instead of asking to open the Desktop once.
func TestDesktopServeExplainsSymlinkedDataFolder(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	support := filepath.Join(home, "Library", "Application Support")
	if err := os.MkdirAll(support, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(support, "rune-opencode.stable")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	d, stderr := listingServe(t, nil, t.TempDir())
	d.register()
	if !strings.Contains(stderr.String(), link+" is a symbolic link") || strings.Contains(stderr.String(), "open OpenCode Desktop once") {
		t.Errorf("stderr = %s", stderr)
	}
}

func TestDesktopServeRejectsAlreadyServedFolder(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	runeDir := filepath.Join(home, "Library", "Application Support", "rune-opencode")
	if err := os.MkdirAll(runeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oc := mustHarness(t, "opencode")
	dir := t.TempDir()
	freePort, hold, err := pickDesktopServePort(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	hold.Close()
	freeAddr := loopbackAddr(freePort)
	freeURL := desktopServerURL(freePort)

	running := fakeOpenCode(t, 2, "alive-pw", "")
	if _, err := opencodestate.RegisterDesktopServer(opencodestate.DesktopServer{
		URL:       freeURL,
		Password:  "alive-pw",
		Name:      "omac: " + filepath.Base(dir),
		Directory: dir,
	}); err != nil {
		t.Fatal(err)
	}
	alive := true
	newServe := func() *desktopServe {
		d, _ := listingServe(t, &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if alive && r.URL.Host == freeAddr {
				return running.Client.Transport.RoundTrip(r)
			}
			return nil, errConnRefused
		})}, dir)
		d.env = makeEnv(dir)
		return d
	}

	// Fresh answering server blocks prepareInner.
	if _, err := newServe().prepareInner([]string{"opencode", "serve"}, oc, "pw"); err == nil || !strings.Contains(err.Error(), "OpenCode Desktop already lists a running omac server") || !strings.Contains(err.Error(), "omac desktop cleanup") {
		t.Fatalf("prepareInner() with fresh server = %v; want already-served error", err)
	}

	// Stale entry (>45s) whose OpenCode process still answers also refuses
	// start and keeps the file so cleanup can still see it.
	serversDir := filepath.Join(runeDir, "plugin-data", plugin.DesktopPluginID, "servers")
	entries, err := os.ReadDir(serversDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("serversDir entries = %v, %v", entries, err)
	}
	serverFile := filepath.Join(serversDir, entries[0].Name())
	staleData, _ := json.Marshal(map[string]any{
		"key":       "k1",
		"name":      "omac: " + filepath.Base(dir),
		"url":       freeURL,
		"password":  "alive-pw",
		"directory": dir,
		"updated":   time.Now().Add(-2 * time.Minute).UnixMilli(),
	})
	if err := os.WriteFile(serverFile, staleData, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newServe().prepareInner([]string{"opencode", "serve"}, oc, "pw"); err == nil || !strings.Contains(err.Error(), "not renewed the entry for over 45 seconds") || !strings.Contains(err.Error(), "stop that OpenCode process") {
		t.Fatalf("prepareInner() with stale answering server = %v; want stale-orphan refusal", err)
	}
	if _, err := os.Stat(serverFile); err != nil {
		t.Fatalf("stale answering server file was unexpectedly pruned: %v", err)
	}

	// Once the stale server stops answering, prepareInner succeeds, scrubs
	// the crashed entry to stopped (preserving its saved port), and reuses
	// the saved port.
	alive = false
	d := newServe()
	if _, err := d.prepareInner([]string{"opencode", "serve"}, oc, "pw"); err != nil {
		t.Fatalf("prepareInner() after stale server died = %v; want nil", err)
	}
	if d.port != freePort {
		t.Errorf("prepareInner() after crash picked port %d; want saved port %d", d.port, freePort)
	}
	d.stop()
	scrubbedRaw, err := os.ReadFile(filepath.Join(serversDir, "k1.json"))
	if err != nil {
		t.Fatalf("scrubbed stopped file missing: %v", err)
	}
	if !strings.Contains(string(scrubbedRaw), `"stopped":true`) || strings.Contains(string(scrubbedRaw), `"password"`) {
		t.Errorf("scrubbed file = %s; want stopped without password", scrubbedRaw)
	}
}

func TestDesktopServeExplainsWSL2(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	oldDetect := detectOS
	detectOS = func() osinfo.OS { return osinfo.WSL }
	t.Cleanup(func() { detectOS = oldDetect })

	d, stderr := listingServe(t, nil, t.TempDir())
	d.register()
	if !strings.Contains(stderr.String(), "WSL2") || !strings.Contains(stderr.String(), "OMAC_SERVE_PASSWORD") {
		t.Errorf("stderr = %s", stderr)
	}
}

func TestDesktopServeReportsFailedPluginInstall(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	runeDir := filepath.Join(home, "Library", "Application Support", "rune-opencode")
	if err := os.MkdirAll(runeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Blocking plugins with a regular file makes InstallDesktopPlugin fail while
	// RegisterDesktopServer still writes plugin-data/omac/servers.
	if err := os.WriteFile(filepath.Join(runeDir, "plugins"), []byte("not a dir"), 0o600); err != nil {
		t.Fatal(err)
	}

	d, stderr := listingServe(t, nil, t.TempDir())
	d.register()
	if !strings.Contains(stderr.String(), "installing omac's Desktop 2.6.4+ plugin failed") {
		t.Errorf("stderr missing plugin failure warning:\n%s", stderr)
	}
	if strings.Contains(stderr.String(), "2.6.4 and later show it within seconds") {
		t.Errorf("stderr unexpectedly printed normal listing success:\n%s", stderr)
	}
}

func TestDesktopServeReusesSavedPortAndFallsBackOnCollision(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	runeDir := filepath.Join(home, "Library", "Application Support", "rune-opencode.stable")
	if err := os.MkdirAll(runeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oc := mustHarness(t, "opencode")
	dirA := t.TempDir()
	dirB := t.TempDir()

	// Pick the lowest free port inside the desktop range and record a stopped
	// entry for dirA there, so dirB must skip it via the skipClaimed pass.
	savedPort, hold, err := pickDesktopServePort(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	hold.Close()
	s := opencodestate.DesktopServer{
		URL:       desktopServerURL(savedPort),
		Password:  "pw1",
		Name:      "omac: " + filepath.Base(dirA),
		Directory: dirA,
	}
	if _, err := opencodestate.RegisterDesktopServer(s); err != nil {
		t.Fatal(err)
	}
	if err := opencodestate.StopDesktopServer(s); err != nil {
		t.Fatal(err)
	}

	// Another folder (dirB) avoids stealing dirA's saved port when another port is free.
	dB := &desktopServe{env: makeEnv(dirB), dir: dirB}
	if _, err := dB.prepareInner([]string{"opencode", "serve"}, oc, "pwB"); err != nil {
		t.Fatal(err)
	}
	if dB.port == savedPort {
		t.Errorf("dirB stole dirA's saved port %d", savedPort)
	}
	dB.stop()

	// Restarting dirA reuses its saved port.
	dA := &desktopServe{env: makeEnv(dirA), dir: dirA}
	if _, err := dA.prepareInner([]string{"opencode", "serve"}, oc, "pw2"); err != nil {
		t.Fatal(err)
	}
	if dA.port != savedPort {
		t.Errorf("dirA got port %d, want saved port %d", dA.port, savedPort)
	}
	dA.stop()

	// If dirA's saved port is occupied by another listener, dirA falls back to a new free port.
	blocker, err := net.Listen("tcp", loopbackAddr(savedPort))
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()

	dAFallback := &desktopServe{env: makeEnv(dirA), dir: dirA}
	if _, err := dAFallback.prepareInner([]string{"opencode", "serve"}, oc, "pw3"); err != nil {
		t.Fatal(err)
	}
	if dAFallback.port == savedPort {
		t.Errorf("dirA picked occupied port %d", savedPort)
	}
	dAFallback.stop()
}

func TestPruneDeadStaleForDirMarksPluginEntryStopped(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	runeDir := filepath.Join(home, "Library", "Application Support", "rune-opencode.stable")
	serversDir := filepath.Join(runeDir, "plugin-data", plugin.DesktopPluginID, "servers")
	if err := os.MkdirAll(serversDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	stale, _ := json.Marshal(map[string]any{
		"key":       "deadkey123456789",
		"name":      "omac: " + filepath.Base(dir),
		"url":       "http://127.0.0.1:4107",
		"password":  "leaked",
		"directory": dir,
		"updated":   time.Now().Add(-2 * time.Minute).UnixMilli(),
	})
	if err := os.WriteFile(filepath.Join(serversDir, "deadkey123456789.json"), stale, 0o600); err != nil {
		t.Fatal(err)
	}

	d := &desktopServe{
		dir:    dir,
		client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errConnRefused })},
	}
	d.pruneDeadStaleForDir()

	port, ok := opencodestate.SavedDesktopServerPort(dir)
	if !ok || port != 4107 {
		t.Fatalf("SavedDesktopServerPort = %d, %v; want 4107, true", port, ok)
	}
	raw := readFile(t, filepath.Join(serversDir, "deadkey123456789.json"))
	if !strings.Contains(raw, `"stopped":true`) || strings.Contains(raw, `"password"`) {
		t.Errorf("scrubbed file = %s", raw)
	}
}
