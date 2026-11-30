package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// skipOrFailCI skips locally but fails in CI (GITHUB_ACTIONS=true), so a
// missing capability there reads as an infrastructure regression instead of
// a silently green run with zero coverage from the gated tests.
func skipOrFailCI(t *testing.T, format string, args ...any) {
	t.Helper()
	msg := fmt.Sprintf(format, args...)
	if os.Getenv("GITHUB_ACTIONS") == "true" {
		t.Fatal(msg)
	}
	t.Skip(msg)
}

// requireLoopbackDial skips locally when this environment forbids connecting
// to 127.0.0.1 (some sandboxes deny loopback TCP connect); in CI it fails
// the test instead.
func requireLoopbackDial(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		skipOrFailCI(t, "loopback listen not permitted: %v", err)
	}
	defer ln.Close()
	c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		skipOrFailCI(t, "loopback dial not permitted in this environment: %v", err)
	}
	c.Close()
}

func TestControlInfoRoundTrip(t *testing.T) {
	// Isolate the record directory: controlInfoDir() uses registry.GlobalDir()
	// which resolves from XDG_CONFIG_HOME or HOME.
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	if _, ok := readOneControlInfo(); ok {
		t.Fatal("expected no control-info before write")
	}
	if err := writeControlInfo("http://127.0.0.1:12345", "test-token", nil); err != nil {
		t.Fatalf("writeControlInfo: %v", err)
	}
	ci, ok := readOneControlInfo()
	if !ok {
		t.Fatal("expected control-info after write")
	}
	if ci.ControlBase != "http://127.0.0.1:12345" {
		t.Errorf("ControlBase = %q", ci.ControlBase)
	}
	if ci.PID != os.Getpid() {
		t.Errorf("PID = %d, want %d", ci.PID, os.Getpid())
	}

	// removeControlInfo only removes our own (PID matches here).
	removeControlInfo()
	if _, ok := readOneControlInfo(); ok {
		t.Error("expected control-info removed")
	}
}

func TestNotifyReloadNoServe(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	ok, msg := notifyReload("/some/dir")
	if ok {
		t.Error("expected notify to fail with no serve running")
	}
	if msg != noRunningOmac {
		t.Errorf("unexpected msg: %q", msg)
	}
}

func TestNotifyReloadHitsControlPlane(t *testing.T) {
	requireLoopbackDial(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	var gotDir string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/__omac__/reload" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		// Echo back so we can assert the dir was forwarded.
		buf := make([]byte, r.ContentLength)
		r.Body.Read(buf)
		gotDir = string(buf)
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"state":"active","skills":[]}`))
	}))
	defer srv.Close()

	if err := writeControlInfo(srv.URL, "test-token", nil); err != nil {
		t.Fatalf("writeControlInfo: %v", err)
	}
	ok, msg := notifyReload("/proj/x")
	if !ok {
		t.Fatalf("notify failed: %s", msg)
	}
	if !strings.Contains(gotDir, "/proj/x") {
		t.Errorf("control plane did not receive dir; body=%q", gotDir)
	}
}

func TestReloadTargetSelection(t *testing.T) {
	start := controlInfo{PID: 1, Dirs: []string{"/a"}}
	desktop := controlInfo{PID: 2, Dirs: []string{"/b"}}
	newestServe := controlInfo{PID: 3}
	olderServe := controlInfo{PID: 4}
	all := []controlInfo{newestServe, start, desktop, olderServe} // newest first
	pids := func(infos []controlInfo) []int {
		var out []int
		for _, ci := range infos {
			out = append(out, ci.PID)
		}
		return out
	}
	if got := pids(servingFolder(all, "/a")); !slices.Equal(got, []int{1}) {
		t.Errorf("folder of omac start: %v", got)
	}
	if got := pids(servingFolder(all, "/b/")); !slices.Equal(got, []int{2}) {
		t.Errorf("folder of a desktop serve: %v", got)
	}
	if got := pids(servingFolder(append(all, controlInfo{PID: 5, Dirs: []string{"/a"}}), "/a")); !slices.Equal(got, []int{1, 5}) {
		t.Errorf("two processes serving the folder: %v", got)
	}
	if got := pids(servingAnyFolder(all)); !slices.Equal(got, []int{3, 4}) {
		t.Errorf("plain serves, newest first: %v", got)
	}
}

// Records are ordered by start time, also across the formats omac wrote
// (RFC 3339 with and without fractional seconds).
func TestControlInfoOrderUsesStartTime(t *testing.T) {
	infos := []controlInfo{
		{PID: 1, StartedAt: "2026-11-29T10:00:00Z"},
		{PID: 2, StartedAt: "2026-11-29T10:00:00.3Z"},
		{PID: 3},
	}
	sortNewestFirst(infos)
	if infos[0].PID != 2 || infos[2].PID != 3 {
		t.Errorf("order = %+v", infos)
	}
}

// Several omac processes keep separate records, so a second one does not
// hide the first; the record omac versions before serve-control/ wrote is
// read too, as a process serving any folder.
func TestReadControlInfosKeepsEveryProcess(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if err := writeControlInfo("http://127.0.0.1:1111", "tok", []string{"/a"}); err != nil {
		t.Fatal(err)
	}
	legacy, err := json.Marshal(controlInfo{ControlBase: "http://127.0.0.1:2222", PID: os.Getpid(), Dirs: []string{"/ignored"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyControlInfoPath(), legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	// A record whose content names another pid than its file is ignored.
	mismatch, _ := json.Marshal(controlInfo{ControlBase: "http://127.0.0.1:3333", PID: os.Getpid()})
	if err := os.WriteFile(filepath.Join(controlInfoDir(), "1.json"), mismatch, 0o600); err != nil {
		t.Fatal(err)
	}

	infos := readControlInfos()
	bases := map[string][]string{}
	for _, ci := range infos {
		bases[ci.ControlBase] = ci.Dirs
	}
	if len(infos) != 2 || !slices.Equal(bases["http://127.0.0.1:1111"], []string{"/a"}) {
		t.Errorf("records = %+v", infos)
	}
	if dirs, ok := bases["http://127.0.0.1:2222"]; !ok || dirs != nil {
		t.Errorf("legacy record missing or not treated as any folder: %+v", infos)
	}
}

// Writing a record removes those of processes that ended without cleaning
// up, so the directory does not grow.
func TestWriteControlInfoPrunesDeadProcesses(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Skipf("no true binary to obtain a dead pid: %v", err)
	}
	dead := filepath.Join(controlInfoDir(), strconv.Itoa(cmd.Process.Pid)+".json")
	if err := os.MkdirAll(controlInfoDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dead, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeControlInfo("http://127.0.0.1:1111", "tok", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dead); !os.IsNotExist(err) {
		t.Errorf("record of dead process still present: %v", err)
	}
	removeControlInfo()
	if _, err := os.Stat(controlInfoPath()); !os.IsNotExist(err) {
		t.Errorf("own record still present after removeControlInfo: %v", err)
	}
}

// roundTripFunc answers control-plane requests in-process.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// With several omac processes running, a folder's reload reaches every
// process serving it and nothing else; a global reload reaches all.
func TestNotifyReloadReachesProcessesServingTheFolder(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	// This test's own pid is the only live one available, so the second
	// record is planted as the legacy file (a process serving any folder).
	if err := writeControlInfo("http://127.0.0.1:1111", "start-token", []string{"/a"}); err != nil {
		t.Fatal(err)
	}
	legacy, _ := json.Marshal(controlInfo{ControlBase: "http://127.0.0.1:2222", ControlToken: "serve-token", PID: os.Getpid()})
	if err := os.WriteFile(legacyControlInfoPath(), legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	var hits []string
	controlTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		hits = append(hits, r.URL.Host+r.URL.Path+" "+r.Header.Get("X-Omac-Control-Token"))
		rec := httptest.NewRecorder()
		rec.WriteHeader(http.StatusOK)
		return rec.Result(), nil
	})
	t.Cleanup(func() { controlTransport = nil })

	check := func(name string, notify func() (bool, string), want []string) {
		t.Helper()
		hits = nil
		if ok, msg := notify(); !ok {
			t.Errorf("%s: not notified: %s", name, msg)
		}
		slices.Sort(hits)
		if !slices.Equal(hits, want) {
			t.Errorf("%s: requests %v, want %v", name, hits, want)
		}
	}
	check("folder of omac start", func() (bool, string) { return notifyReload("/a") },
		[]string{"127.0.0.1:1111/__omac__/reload start-token"})
	check("other folder", func() (bool, string) { return notifyReload("/c") },
		[]string{"127.0.0.1:2222/__omac__/reload serve-token"})
	check("global", notifyReloadGlobal,
		[]string{"127.0.0.1:1111/__omac__/reload-global start-token", "127.0.0.1:2222/__omac__/reload-global serve-token"})
}

// A newer plain serve that is gone (its pid was reused) or does not serve
// the folder (400) does not keep the reload from reaching an older one.
func TestNotifyReloadFallsBackPastNewerRecord(t *testing.T) {
	for name, newer := range map[string]func() (*http.Response, error){
		"stale record": func() (*http.Response, error) { return nil, errors.New("connection refused") },
		"other root": func() (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusBadRequest)
			return rec.Result(), nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			if err := writeControlInfo("http://127.0.0.1:1111", "newer-token", nil); err != nil {
				t.Fatal(err)
			}
			older, _ := json.Marshal(controlInfo{ControlBase: "http://127.0.0.1:2222", ControlToken: "serve-token", PID: os.Getpid(), StartedAt: "2020-01-01T00:00:00Z"})
			if err := os.WriteFile(legacyControlInfoPath(), older, 0o600); err != nil {
				t.Fatal(err)
			}
			var hits []string
			controlTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				hits = append(hits, r.URL.Host)
				if r.URL.Host == "127.0.0.1:1111" {
					return newer()
				}
				rec := httptest.NewRecorder()
				rec.WriteHeader(http.StatusOK)
				return rec.Result(), nil
			})
			t.Cleanup(func() { controlTransport = nil })
			if ok, msg := notifyReload("/c"); !ok {
				t.Errorf("not notified: %s", msg)
			}
			if !slices.Equal(hits, []string{"127.0.0.1:1111", "127.0.0.1:2222"}) {
				t.Errorf("requests went to %v", hits)
			}
		})
	}
}

// The record omac wrote before serve-control/ is removed once its process
// is gone.
func TestWriteControlInfoPrunesDeadLegacyRecord(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Skipf("no true binary to obtain a dead pid: %v", err)
	}
	legacy, _ := json.Marshal(controlInfo{ControlBase: "http://127.0.0.1:2222", PID: cmd.Process.Pid})
	if err := os.MkdirAll(filepath.Dir(legacyControlInfoPath()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyControlInfoPath(), legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeControlInfo("http://127.0.0.1:1111", "tok", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(legacyControlInfoPath()); !os.IsNotExist(err) {
		t.Errorf("dead legacy record still present: %v", err)
	}
	removeControlInfo()
}
