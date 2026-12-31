package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/opencodestate"
	"github.com/TNG/oh-my-agentic-coder/internal/plugin"
)

func TestDesktopCommandRegistered(t *testing.T) {
	cmd, ok := commands()["desktop"]
	if !ok || cmd.Run == nil {
		t.Fatal("commands() lacks a runnable 'desktop' entry")
	}
	env, _ := captureEnv(t, t.TempDir())
	if code := cmd.Run([]string{"bogus"}, env); code != ExitMisuse {
		t.Errorf("unknown verb: exit %d, want ExitMisuse", code)
	}
}

// After a kill, the dead server's entry goes; a running omac server's
// entry, one whose server is slow or fails, and the user's own entry stay.
// --dry-run changes nothing.
func TestCleanupDesktopServers(t *testing.T) {
	file := desktopV1Store(t)
	entry := func(url, password, name string) map[string]any {
		conn := map[string]any{"url": url}
		if password != "" {
			conn["password"] = password
		}
		return map[string]any{"type": "http", "http": conn, "displayName": name}
	}
	rec, _ := json.Marshal(map[string]any{"list": []any{
		entry("http://127.0.0.1:4097", "alive", "omac: running"),
		entry("http://127.0.0.1:4098", "dead", "omac: killed"),
		entry("http://127.0.0.1:4099", "", "my server"),
		entry("http://127.0.0.1:4100", "slow", "omac: slow"),
		entry("http://127.0.0.1:4101", "failing", "omac: failing"),
	}})
	top, _ := json.Marshal(map[string]string{"server": string(rec)})
	store := string(top)
	if err := os.WriteFile(file, []byte(store), 0o600); err != nil {
		t.Fatal(err)
	}
	running := fakeOpenCode(t, 2, "alive", "")
	failing := fakeOpenCode(t, 5, "failing", "")
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "127.0.0.1:4097":
			return running.Client.Transport.RoundTrip(r)
		case "127.0.0.1:4100":
			return nil, context.DeadlineExceeded
		case "127.0.0.1:4101":
			return failing.Client.Transport.RoundTrip(r)
		}
		return nil, errConnRefused
	})}

	var out bytes.Buffer
	if err := cleanupDesktopServers(t.Context(), client, true, false, &out); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(file); string(data) != store {
		t.Errorf("--dry-run changed the store: %s", data)
	}
	if !strings.Contains(out.String(), `stale    "omac: killed"`) || !strings.Contains(out.String(), `kept     "omac: running"`) {
		t.Errorf("dry-run output:\n%s", out.String())
	}

	out.Reset()
	if err := cleanupDesktopServers(t.Context(), client, false, false, &out); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(file)
	for _, want := range []string{"4097", "4099", "4100", "4101"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("entry at %s removed: %s", want, data)
		}
	}
	if strings.Contains(string(data), "4098") {
		t.Errorf("stale entry kept: %s", data)
	}
	for _, want := range []string{`removed  "omac: killed"`, `kept     "omac: slow"`, `kept     "omac: failing"`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %s:\n%s", want, out.String())
		}
	}
}

func TestCleanupDesktopServersNothingListed(t *testing.T) {
	desktopV1Store(t)
	var out bytes.Buffer
	if err := cleanupDesktopServers(t.Context(), http.DefaultClient, false, false, &out); err != nil || !strings.Contains(out.String(), "No servers") {
		t.Errorf("got %q, %v", out.String(), err)
	}
}

// Desktop 2.6.4 and later:
// - running servers stay
// - cleanly stopped servers for existing folders stay unless --all is passed
// - stopped or crashed servers for deleted folders are removed
// - crashed servers for existing folders are scrubbed to cleanly stopped
func TestCleanupDesktopServersInDesktop26(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	servers := filepath.Join(home, "Library", "Application Support", "rune-opencode", "plugin-data", plugin.DesktopPluginID, "servers")
	if err := os.MkdirAll(servers, 0o700); err != nil {
		t.Fatal(err)
	}
	existingStoppedDir := t.TempDir()
	existingCrashedDir := t.TempDir()
	write := func(file string, v map[string]any) {
		data, _ := json.Marshal(v)
		if err := os.WriteFile(filepath.Join(servers, file), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("running.json", map[string]any{"name": "omac: running", "url": "http://127.0.0.1:4097", "password": "alive", "directory": "/work/running"})
	write("gone.json", map[string]any{"name": "omac: gone", "url": "http://127.0.0.1:4098", "password": "dead", "directory": "/nonexistent/gone"})
	write("stopped-keep.json", map[string]any{"name": "omac: keep", "url": "http://127.0.0.1:4099", "directory": existingStoppedDir, "stopped": true})
	write("stopped-gone.json", map[string]any{"name": "omac: stopped-gone", "url": "http://127.0.0.1:4100", "directory": "/nonexistent/stopped-gone", "stopped": true})
	write("crashed-exists.json", map[string]any{"key": "crashedkey", "name": "omac: crashed", "url": "http://127.0.0.1:4101", "password": "leaked", "directory": existingCrashedDir})

	running := fakeOpenCode(t, 2, "alive", "")
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "127.0.0.1:4097" {
			return running.Client.Transport.RoundTrip(r)
		}
		return nil, errConnRefused
	})}

	var out bytes.Buffer
	if err := cleanupDesktopServers(t.Context(), client, false, false, &out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(servers, "gone.json")); !os.IsNotExist(err) {
		t.Errorf("dead missing-folder file kept: %v\n%s", err, out.String())
	}
	if _, err := os.Stat(filepath.Join(servers, "stopped-gone.json")); !os.IsNotExist(err) {
		t.Errorf("stopped missing-folder file kept: %v\n%s", err, out.String())
	}
	if _, err := os.Stat(filepath.Join(servers, "running.json")); err != nil {
		t.Errorf("running server's file removed: %v\n%s", err, out.String())
	}
	if _, err := os.Stat(filepath.Join(servers, "stopped-keep.json")); err != nil {
		t.Errorf("cleanly stopped existing-folder file removed: %v\n%s", err, out.String())
	}
	scrubbedRaw, err := os.ReadFile(filepath.Join(servers, "crashedkey.json"))
	if err != nil {
		t.Fatalf("crashed existing-folder file not scrubbed to crashedkey.json: %v\n%s", err, out.String())
	}
	if !strings.Contains(string(scrubbedRaw), `"stopped":true`) || strings.Contains(string(scrubbedRaw), `"password"`) {
		t.Errorf("scrubbed file = %s", scrubbedRaw)
	}
	if !strings.Contains(out.String(), "2.6.4 and later drop the removed servers within seconds; in versions up to 2.5, reload") {
		t.Errorf("output does not limit the reload to older Desktops:\n%s", out.String())
	}

	// --all removes all stopped entries while keeping the running server.
	out.Reset()
	if err := cleanupDesktopServers(t.Context(), client, false, true, &out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(servers, "stopped-keep.json")); !os.IsNotExist(err) {
		t.Errorf("--all kept stopped-keep.json: %v\n%s", err, out.String())
	}
	if _, err := os.Stat(filepath.Join(servers, "crashedkey.json")); !os.IsNotExist(err) {
		t.Errorf("--all kept crashedkey.json: %v\n%s", err, out.String())
	}
	if _, err := os.Stat(filepath.Join(servers, "running.json")); err != nil {
		t.Errorf("--all removed running.json: %v", err)
	}
}

func TestDesktopRemoveServerForDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	runeDir := filepath.Join(home, "Library", "Application Support", "rune-opencode.stable")
	if err := os.MkdirAll(runeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	s := opencodestate.DesktopServer{
		URL:       "http://127.0.0.1:4105",
		Password:  "alive",
		Name:      "omac: " + filepath.Base(dir),
		Directory: dir,
	}
	if _, err := opencodestate.RegisterDesktopServer(s); err != nil {
		t.Fatal(err)
	}
	running := fakeOpenCode(t, 2, "alive", "")
	probeMode := "alive"
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "127.0.0.1:4105" {
			switch probeMode {
			case "alive":
				return running.Client.Transport.RoundTrip(r)
			case "unclear":
				return nil, context.DeadlineExceeded
			}
		}
		return nil, errConnRefused
	})}

	var out bytes.Buffer
	if err := removeDesktopServerForDir(t.Context(), client, dir, &out); err == nil || !strings.Contains(err.Error(), "still running") {
		t.Fatalf("remove while running = %v; want refusal", err)
	}

	probeMode = "unclear"
	out.Reset()
	if err := removeDesktopServerForDir(t.Context(), client, dir, &out); err == nil || !strings.Contains(err.Error(), "not clearly enough") {
		t.Fatalf("remove on unclear probe = %v; want refusal", err)
	}
	if _, ok := opencodestate.SavedDesktopServerPort(dir); !ok {
		t.Fatal("entry was removed despite unclear probe")
	}

	probeMode = "dead"
	if err := opencodestate.StopDesktopServer(s); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := removeDesktopServerForDir(t.Context(), client, dir, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "removed  ") {
		t.Errorf("output = %s", out.String())
	}
	if _, ok := opencodestate.SavedDesktopServerPort(dir); ok {
		t.Error("entry still present after remove")
	}

	// Removing a dead non-stopped entry for dir must only remove dir's Rune
	// file and leave other folders sharing the same URL+password untouched.
	otherDir := t.TempDir()
	sharedDead := opencodestate.DesktopServer{
		URL:       "http://127.0.0.1:4106",
		Password:  "shared-pw",
		Name:      "omac: " + filepath.Base(dir),
		Directory: dir,
	}
	otherEntry := opencodestate.DesktopServer{
		URL:       "http://127.0.0.1:4106",
		Password:  "shared-pw",
		Name:      "omac: " + filepath.Base(otherDir),
		Directory: otherDir,
	}
	if _, err := opencodestate.RegisterDesktopServer(sharedDead); err != nil {
		t.Fatal(err)
	}
	if _, err := opencodestate.RegisterDesktopServer(otherEntry); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := removeDesktopServerForDir(t.Context(), client, dir, &out); err != nil {
		t.Fatal(err)
	}
	if _, ok := opencodestate.SavedDesktopServerPort(dir); ok {
		t.Error("dead entry for dir still present after remove")
	}
	if port, ok := opencodestate.SavedDesktopServerPort(otherDir); !ok || port != 4106 {
		t.Errorf("otherDir entry was unexpectedly removed: %d, %v", port, ok)
	}
}

func TestCleanupDesktopServersDryRunInDesktop26(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	servers := filepath.Join(home, "Library", "Application Support", "rune-opencode", "plugin-data", plugin.DesktopPluginID, "servers")
	if err := os.MkdirAll(servers, 0o700); err != nil {
		t.Fatal(err)
	}
	stoppedDir := t.TempDir()
	crashedDir := t.TempDir()
	stoppedRaw, _ := json.Marshal(map[string]any{"key": "sk1", "name": "omac: stopped", "url": "http://127.0.0.1:4121", "directory": stoppedDir, "stopped": true})
	crashedRaw, _ := json.Marshal(map[string]any{"key": "ck1", "name": "omac: crashed", "url": "http://127.0.0.1:4122", "password": "secret", "directory": crashedDir})
	if err := os.WriteFile(filepath.Join(servers, "sk1.json"), stoppedRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(servers, "ck1.json"), crashedRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errConnRefused
	})}

	// Default --dry-run reports would mark stopped without clearing password.
	var out bytes.Buffer
	if err := cleanupDesktopServers(t.Context(), client, true, false, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "would mark stopped") {
		t.Errorf("dry-run output missing 'would mark stopped':\n%s", out.String())
	}
	gotCrashed, err := os.ReadFile(filepath.Join(servers, "ck1.json"))
	if err != nil || !strings.Contains(string(gotCrashed), `"password":"secret"`) {
		t.Errorf("dry-run modified crashed file: %s, %v", gotCrashed, err)
	}

	// --dry-run --all reports stale without deleting files.
	out.Reset()
	if err := cleanupDesktopServers(t.Context(), client, true, true, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `stale    "omac: stopped"`) || !strings.Contains(out.String(), `stale    "omac: crashed"`) {
		t.Errorf("dry-run --all output missing stale lines:\n%s", out.String())
	}
	if _, err := os.Stat(filepath.Join(servers, "sk1.json")); err != nil {
		t.Errorf("dry-run --all deleted stopped file: %v", err)
	}
}

func TestRunDesktopRemoveAndCleanupCLI(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	runeDir := filepath.Join(home, "Library", "Application Support", "rune-opencode.stable")
	if err := os.MkdirAll(runeDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Extra arg and unknown flag return ExitMisuse.
	env := makeEnv(t.TempDir())
	if code := runDesktopRemove([]string{"a", "b"}, env); code != ExitMisuse {
		t.Errorf("runDesktopRemove extra arg = %d, want %d", code, ExitMisuse)
	}
	if code := runDesktopRemove([]string{"--bogus"}, env); code != ExitMisuse {
		t.Errorf("runDesktopRemove unknown flag = %d, want %d", code, ExitMisuse)
	}

	// Default current folder removes stopped entry.
	curDir := t.TempDir()
	s := opencodestate.DesktopServer{URL: "http://127.0.0.1:4130", Password: "pw", Name: "omac: cur", Directory: curDir}
	if _, err := opencodestate.RegisterDesktopServer(s); err != nil {
		t.Fatal(err)
	}
	if err := opencodestate.StopDesktopServer(s); err != nil {
		t.Fatal(err)
	}
	if code := runDesktopRemove(nil, makeEnv(curDir)); code != ExitOK {
		t.Fatalf("runDesktopRemove(nil) = %d, want %d", code, ExitOK)
	}
	if _, ok := opencodestate.SavedDesktopServerPort(curDir); ok {
		t.Error("default current-folder entry still present after runDesktopRemove")
	}

	// Deleted folder passed through a symlinked parent still matches and removes.
	realParent := t.TempDir()
	linkParent := filepath.Join(t.TempDir(), "parent-link")
	if err := os.Symlink(realParent, linkParent); err != nil {
		t.Fatal(err)
	}
	deletedDir := filepath.Join(realParent, "gone-proj")
	if err := os.Mkdir(deletedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	resolvedDeleted, err := filepath.EvalSymlinks(deletedDir)
	if err != nil {
		t.Fatal(err)
	}
	sDel := opencodestate.DesktopServer{URL: "http://127.0.0.1:4131", Password: "pw", Name: "omac: gone", Directory: resolvedDeleted}
	if _, err := opencodestate.RegisterDesktopServer(sDel); err != nil {
		t.Fatal(err)
	}
	if err := opencodestate.StopDesktopServer(sDel); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(deletedDir); err != nil {
		t.Fatal(err)
	}
	if code := runDesktopRemove([]string{filepath.Join(linkParent, "gone-proj")}, makeEnv(t.TempDir())); code != ExitOK {
		t.Fatalf("runDesktopRemove deleted via symlink = %d, want %d", code, ExitOK)
	}
	if _, ok := opencodestate.SavedDesktopServerPort(resolvedDeleted); ok {
		t.Error("deleted-folder entry still present after symlinked-parent remove")
	}

	// Second remove prints the omac desktop cleanup hint and exits 0.
	outFile := filepath.Join(t.TempDir(), "out.txt")
	f, err := os.Create(outFile)
	if err != nil {
		t.Fatal(err)
	}
	hintEnv := makeEnv(t.TempDir())
	hintEnv.Stdout = f
	if code := runDesktopRemove([]string{filepath.Join(linkParent, "gone-proj")}, hintEnv); code != ExitOK {
		t.Fatalf("second runDesktopRemove = %d, want %d", code, ExitOK)
	}
	f.Close()
	hintOut, _ := os.ReadFile(outFile)
	if !strings.Contains(string(hintOut), "omac desktop cleanup") {
		t.Errorf("nothing-found output missing cleanup hint: %s", hintOut)
	}

	// User-path runDesktopCleanup --all removes a stopped existing-folder entry.
	allDir := t.TempDir()
	sAll := opencodestate.DesktopServer{URL: "http://127.0.0.1:4132", Password: "pw", Name: "omac: all", Directory: allDir}
	if _, err := opencodestate.RegisterDesktopServer(sAll); err != nil {
		t.Fatal(err)
	}
	if err := opencodestate.StopDesktopServer(sAll); err != nil {
		t.Fatal(err)
	}
	if code := runDesktopCleanup([]string{"--all"}, makeEnv(t.TempDir())); code != ExitOK {
		t.Fatalf("runDesktopCleanup --all = %d, want %d", code, ExitOK)
	}
	if _, ok := opencodestate.SavedDesktopServerPort(allDir); ok {
		t.Error("stopped entry still present after runDesktopCleanup --all")
	}
}

func TestCleanupDesktopServersWarnsOnStaleHeartbeat(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	servers := filepath.Join(home, "Library", "Application Support", "rune-opencode", "plugin-data", plugin.DesktopPluginID, "servers")
	if err := os.MkdirAll(servers, 0o700); err != nil {
		t.Fatal(err)
	}
	staleUpdated := time.Now().Add(-2 * time.Minute).UnixMilli()
	data, _ := json.Marshal(map[string]any{
		"name":      "omac: orphan",
		"url":       "http://127.0.0.1:4097",
		"password":  "orphan-pw",
		"directory": "/work/orphan",
		"updated":   staleUpdated,
	})
	if err := os.WriteFile(filepath.Join(servers, "orphan.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	running := fakeOpenCode(t, 2, "orphan-pw", "")
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "127.0.0.1:4097" {
			return running.Client.Transport.RoundTrip(r)
		}
		return nil, errConnRefused
	})}

	var out bytes.Buffer
	if err := cleanupDesktopServers(t.Context(), client, false, false, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "not renewed the entry for over 45 seconds") || !strings.Contains(out.String(), "stop that OpenCode process") {
		t.Errorf("output did not warn about stale entry:\n%s", out.String())
	}
	if _, err := os.Stat(filepath.Join(servers, "orphan.json")); err != nil {
		t.Errorf("answering server file was removed: %v", err)
	}
}

func TestCleanupDesktopServersReportsReplacedSamePort(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	servers := filepath.Join(home, "Library", "Application Support", "rune-opencode", "plugin-data", plugin.DesktopPluginID, "servers")
	if err := os.MkdirAll(servers, 0o700); err != nil {
		t.Fatal(err)
	}
	nowMs := time.Now().UnixMilli()
	writeEntry := func(file, name, pw string) {
		data, _ := json.Marshal(map[string]any{
			"name":     name,
			"url":      "http://127.0.0.1:4097",
			"password": pw,
			"updated":  nowMs,
		})
		if err := os.WriteFile(filepath.Join(servers, file), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeEntry("old.json", "omac: old", "old-pw")
	writeEntry("new.json", "omac: new", "new-pw")

	running := fakeOpenCode(t, 2, "new-pw", "")
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "127.0.0.1:4097" {
			return running.Client.Transport.RoundTrip(r)
		}
		return nil, errConnRefused
	})}

	var out bytes.Buffer
	if err := cleanupDesktopServers(t.Context(), client, false, false, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "replaced by another omac serve on that port") {
		t.Errorf("output did not report same-port replacement:\n%s", out.String())
	}
	if _, err := os.Stat(filepath.Join(servers, "old.json")); !os.IsNotExist(err) {
		t.Errorf("replaced server file still exists: %v", err)
	}
	if _, err := os.Stat(filepath.Join(servers, "new.json")); err != nil {
		t.Errorf("running server file was removed: %v", err)
	}
}

func TestDirMissingTreatsPermissionErrorAsNotMissing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permission checks")
	}
	parent := t.TempDir()
	child := filepath.Join(parent, "proj")
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0o700) })

	if dirMissing(child) {
		t.Fatalf("dirMissing(%q) = true on permission error; want false", child)
	}
	if !dirMissing(filepath.Join(t.TempDir(), "does-not-exist")) {
		t.Fatal("dirMissing on missing path = false; want true")
	}
}
