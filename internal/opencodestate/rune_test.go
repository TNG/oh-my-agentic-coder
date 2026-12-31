package opencodestate

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/plugin"
	"github.com/TNG/oh-my-agentic-coder/internal/registry"
)

// runeHome isolates HOME and returns a Desktop 2.6+ data dir in it.
func runeHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	dir := filepath.Join(home, "Library", "Application Support", "rune-opencode")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func runeServersDir(dataDir string) string {
	return filepath.Join(dataDir, "plugin-data", plugin.DesktopPluginID, "servers")
}

// readServerFiles returns the server files by name, decoded.
func readServerFiles(t *testing.T, dataDir string) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	entries, err := os.ReadDir(runeServersDir(dataDir))
	if os.IsNotExist(err) {
		return out
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(runeServersDir(dataDir), e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var v map[string]any
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = v
	}
	return out
}

// fixClock sets the clock that stamps server files to ms.
func fixClock(t *testing.T, ms int64) {
	t.Helper()
	old := now
	now = func() time.Time { return time.UnixMilli(ms) }
	t.Cleanup(func() { now = old })
}

func TestRegisterDesktopServerWritesRuneServerFile(t *testing.T) {
	dataDir := runeHome(t)
	fixClock(t, 1_000)
	listing, err := RegisterDesktopServer(testServer("/work/proj"))
	if err != nil || !reflect.DeepEqual(listing, Listing{Stores: []string{runeServersDir(dataDir)}, Plugin: true}) {
		t.Fatalf("RegisterDesktopServer = %+v, %v", listing, err)
	}
	files := readServerFiles(t, dataDir)
	name := runeServerKey(testServer("/work/proj")) + ".json"
	// assets/desktop/servers.js reads exactly these fields.
	want := map[string]any{"key": runeServerKey(testServer("/work/proj")), "name": DesktopServerNamePrefix + "proj", "url": testURL, "password": "pw", "directory": "/work/proj", "project": "prj_1", "updated": float64(1_000)}
	if !reflect.DeepEqual(files, map[string]map[string]any{name: want}) {
		t.Fatalf("server files = %v, want %s: %v", files, name, want)
	}
	if fi, err := os.Stat(filepath.Join(runeServersDir(dataDir), name)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("server file mode = %v, %v; want 0600, as it holds the password", fi.Mode(), err)
	}

	if foreign, err := ForeignDesktopServers(); err != nil || len(foreign) != 0 {
		t.Errorf("ForeignDesktopServers = %v, %v; want none", foreign, err)
	}
	listed, err := OmacDesktopServers()
	if err != nil || !reflect.DeepEqual(listed, []ListedServer{{URL: testURL, Password: "pw", Name: DesktopServerNamePrefix + "proj", Directory: "/work/proj", Updated: 1_000, FromPlugin: true}}) {
		t.Errorf("OmacDesktopServers = %+v, %v", listed, err)
	}

	if err := RemoveDesktopServer(testURL, "other"); err != nil || len(readServerFiles(t, dataDir)) != 1 {
		t.Errorf("removal with another password: err %v, files %v; want the file kept", err, readServerFiles(t, dataDir))
	}
	if err := RemoveDesktopServer(testURL, "pw"); err != nil || len(readServerFiles(t, dataDir)) != 0 {
		t.Errorf("removal: err %v, files %v; want none", err, readServerFiles(t, dataDir))
	}
}

// A folder keeps its key, and so its place in the Desktop, when omac
// serves it on another port the next time; another folder gets another.
func TestRuneServerKeyFollowsTheFolder(t *testing.T) {
	first := testServer("/work/proj")
	again := first
	again.URL = "http://127.0.0.1:4099"
	if runeServerKey(first) != runeServerKey(again) {
		t.Error("the key changed with the port")
	}
	if runeServerKey(first) == runeServerKey(testServer("/work/other")) {
		t.Error("two folders share a key")
	}
}

// Each served folder has its own file (<key>.json): two different folders
// write independent files, and a later run in the same folder replaces its
// own file (and drops any legacy <instance>.json file with the same key).
func TestRuneServerFilePerFolder(t *testing.T) {
	dataDir := runeHome(t)
	fixClock(t, 1_000)
	folderA := testServer("/work/a")
	keyA := runeServerKey(folderA)
	// Simulate a legacy <instance>.json file for /work/a.
	if err := os.MkdirAll(runeServersDir(dataDir), 0o700); err != nil {
		t.Fatal(err)
	}
	legacyData, _ := json.Marshal(runeServerFile{Key: keyA, Name: folderA.Name, URL: testURL, Password: "old", Directory: "/work/a", Updated: 500})
	if err := os.WriteFile(filepath.Join(runeServersDir(dataDir), "legacy-inst.json"), legacyData, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RegisterDesktopServer(folderA); err != nil {
		t.Fatal(err)
	}
	fixClock(t, 2_000)
	folderB := testServer("/work/b")
	folderB.Password = "pw2"
	keyB := runeServerKey(folderB)
	if _, err := RegisterDesktopServer(folderB); err != nil {
		t.Fatal(err)
	}
	files := readServerFiles(t, dataDir)
	if len(files) != 2 || files[keyA+".json"] == nil || files[keyB+".json"] == nil {
		t.Fatalf("server files = %v, want only %s.json and %s.json", files, keyA, keyB)
	}
	if files[keyA+".json"]["key"] == files[keyB+".json"]["key"] {
		t.Error("two folders served on one port share a key")
	}

	// Restarting /work/a on a new port replaces <keyA>.json without touching /work/b.
	fixClock(t, 3_000)
	folderARestart := testServer("/work/a")
	folderARestart.URL = "http://127.0.0.1:4098"
	if _, err := RegisterDesktopServer(folderARestart); err != nil {
		t.Fatal(err)
	}
	files = readServerFiles(t, dataDir)
	if len(files) != 2 || files[keyA+".json"]["url"] != "http://127.0.0.1:4098" || files[keyB+".json"]["updated"] != float64(2_000) {
		t.Fatalf("server files after restart = %v", files)
	}

	if err := RemoveDesktopServer(folderB.URL, folderB.Password); err != nil {
		t.Fatal(err)
	}
	if files := readServerFiles(t, dataDir); len(files) != 1 || files[keyB+".json"] != nil {
		t.Errorf("server files after removing one = %v; want the other kept", files)
	}
}

// A server file that cannot be read hides neither the other servers nor
// stops their refresh.
func TestRuneStoreSkipsUnreadableFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any file")
	}
	dataDir := runeHome(t)
	fixClock(t, 1_000)
	s := testServer("/work/proj")
	if _, err := RegisterDesktopServer(s); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runeServersDir(dataDir), "locked.json"), []byte("{}"), 0o000); err != nil {
		t.Fatal(err)
	}
	if listed, err := OmacDesktopServers(); err != nil || len(listed) != 1 {
		t.Errorf("OmacDesktopServers = %+v, %v; want the readable server", listed, err)
	}
	fixClock(t, 5_000)
	if err := RefreshDesktopServer(s); err != nil {
		t.Fatal(err)
	}
	if got := readReadableServerFiles(t, dataDir)[runeServerKey(s)+".json"]["updated"]; got != float64(5_000) {
		t.Errorf("updated = %v, want 5000", got)
	}
}

// readReadableServerFiles is readServerFiles that skips files it cannot
// read or parse.
func readReadableServerFiles(t *testing.T, dataDir string) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	entries, _ := os.ReadDir(runeServersDir(dataDir))
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(runeServersDir(dataDir), e.Name()))
		if err != nil {
			continue
		}
		var v map[string]any
		if json.Unmarshal(raw, &v) == nil {
			out[e.Name()] = v
		}
	}
	return out
}

// The heartbeat takes no lock, so another omac process holding the
// Desktop lock cannot hold up omac serve's heartbeat.
func TestRefreshDesktopServerTakesNoLock(t *testing.T) {
	runeHome(t)
	s := testServer("/work/proj")
	if _, err := RegisterDesktopServer(s); err != nil {
		t.Fatal(err)
	}
	dir := registry.GlobalDir()
	locked, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	go func() {
		_ = registry.WithLockAt(dir, filepath.Join(dir, "opencode-desktop.lock"), func() error {
			close(locked)
			<-release
			return nil
		})
	}()
	<-locked
	done := make(chan error, 1)
	go func() { done <- RefreshDesktopServer(s) }()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RefreshDesktopServer waits for the Desktop lock")
	}
}

func TestRuneStoreRefusesSymlinkedFolders(t *testing.T) {
	dataDir := runeHome(t)
	elsewhere := t.TempDir()
	if err := os.Symlink(elsewhere, filepath.Join(dataDir, "plugin-data")); err != nil {
		t.Fatal(err)
	}
	if _, err := RegisterDesktopServer(testServer("/work/proj")); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("RegisterDesktopServer error = %v, want a refusal", err)
	}
	if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
		t.Errorf("wrote through the link: %v", entries)
	}
}

func TestInstallDesktopPlugin(t *testing.T) {
	dataDir := runeHome(t)
	dir := filepath.Join(dataDir, "plugins", plugin.DesktopPluginID)
	installed, err := InstallDesktopPlugin()
	if err != nil || !reflect.DeepEqual(installed, []string{dir}) {
		t.Fatalf("InstallDesktopPlugin = %v, %v", installed, err)
	}
	for name, data := range plugin.DesktopPluginFiles() {
		if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || !bytes.Equal(got, data) {
			t.Errorf("%s: %v, content differs: %v", name, err, !bytes.Equal(got, data))
		}
	}
	if installed, err := InstallDesktopPlugin(); err != nil || len(installed) != 0 {
		t.Errorf("second InstallDesktopPlugin = %v, %v; want nothing written", installed, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte("// edited"), 0o644); err != nil {
		t.Fatal(err)
	}
	if installed, err := InstallDesktopPlugin(); err != nil || len(installed) != 1 {
		t.Errorf("InstallDesktopPlugin after an edit = %v, %v; want the plugin restored", installed, err)
	}
}

// A plugin that could be written only in part is reported by its error,
// not as installed and ready to enable.
func TestInstallDesktopPluginHalfWritten(t *testing.T) {
	dataDir := runeHome(t)
	dir := filepath.Join(dataDir, "plugins", plugin.DesktopPluginID)
	if err := os.MkdirAll(filepath.Join(dir, "app.js"), 0o755); err != nil {
		t.Fatal(err) // a folder in place of a file, which no write replaces
	}
	installed, err := InstallDesktopPlugin()
	if err == nil || len(installed) != 0 {
		t.Errorf("InstallDesktopPlugin = %v, %v; want an error and nothing installed", installed, err)
	}
}

func TestNoRuneDataDirNoWrites(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	if installed, err := InstallDesktopPlugin(); err != nil || len(installed) != 0 {
		t.Errorf("InstallDesktopPlugin = %v, %v", installed, err)
	}
	if entries, _ := os.ReadDir(home); len(entries) != 0 {
		t.Errorf("created %v without a Desktop 2.6+ data dir", entries)
	}
}

func TestExistingRuneDirs(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	xdgData := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdgData)
	t.Setenv("XDG_CONFIG_HOME", "")
	want := []string{
		filepath.Join(home, "Library", "Application Support", "rune-opencode"), // macOS
		filepath.Join(xdgData, "rune-opencode"),                                // Linux, XDG_DATA_HOME
		filepath.Join(home, ".config", "rune-opencode"),                        // Linux, config dir
		filepath.Join(home, "Library", "Application Support", "rune-opencode.stable"),
		filepath.Join(home, ".local", "share", "rune-opencode.beta"),
	}
	for _, dir := range want {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, ".local", "share", "rune-opencode"), nil, 0o600); err != nil {
		t.Fatal(err) // a file, not a data dir
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(home, ".local", "share", "rune-opencode.stable")); err != nil {
		t.Fatal(err) // a link to a folder, not a data dir
	}
	if got := existingRuneDirs(home); !reflect.DeepEqual(got, want) {
		t.Errorf("existingRuneDirs = %v, want %v", got, want)
	}
}

func TestInstallDesktopPluginReplacesMatchingSymlink(t *testing.T) {
	dataDir := runeHome(t)
	pluginDir := filepath.Join(dataDir, "plugins", plugin.DesktopPluginID)
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ext := filepath.Join(t.TempDir(), "ext_app.js")
	if err := os.WriteFile(ext, plugin.DesktopPluginFiles()["app.js"], 0o644); err != nil {
		t.Fatal(err)
	}
	appPath := filepath.Join(pluginDir, "app.js")
	if err := os.Symlink(ext, appPath); err != nil {
		t.Fatal(err)
	}
	written, err := InstallDesktopPlugin()
	if err != nil {
		t.Fatalf("InstallDesktopPlugin: %v", err)
	}
	if len(written) != 1 {
		t.Fatalf("written = %v, want 1", written)
	}
	fi, err := os.Lstat(appPath)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.Mode().IsRegular() {
		t.Errorf("app.js mode = %v, want regular file (symlink should be replaced)", fi.Mode())
	}
}

func TestExistingRuneDirsDeduplicatesSymlinkedXDG(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	realShare := filepath.Join(home, ".local", "share")
	if err := os.MkdirAll(filepath.Join(realShare, "rune-opencode.stable"), 0o700); err != nil {
		t.Fatal(err)
	}
	linkShare := filepath.Join(t.TempDir(), "xdg-data")
	if err := os.Symlink(realShare, linkShare); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_DATA_HOME", linkShare)
	t.Setenv("XDG_CONFIG_HOME", "")
	if got := existingRuneDirs(home); len(got) != 1 {
		t.Errorf("existingRuneDirs = %v, want 1 deduplicated store", got)
	}
}

// A machine that has had every Desktop generation gets the server in each,
// and loses it from each when omac serve stops.
func TestRegisterDesktopServerInEveryGeneration(t *testing.T) {
	electronDir := desktopHome(t)
	home := filepath.Dir(filepath.Dir(filepath.Dir(electronDir)))
	runeDir := filepath.Join(home, "Library", "Application Support", "rune-opencode")
	if err := os.MkdirAll(runeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	v1File, _ := writeV1Record(t, electronDir, map[string]any{})
	db := createStateDB(t, filepath.Join(electronDir, desktopV2Database))

	listing, err := RegisterDesktopServer(testServer("/work/proj"))
	want := Listing{Stores: []string{runeServersDir(runeDir), filepath.Join(electronDir, desktopV2Database), v1File}, Plugin: true}
	if err != nil || !reflect.DeepEqual(listing, want) {
		t.Fatalf("RegisterDesktopServer = %+v, %v; want %+v", listing, err, want)
	}
	rec, _ := readJSONFileRecord(t, v1File)
	assertRegistered(t, rec, "/work/proj")
	assertRegistered(t, stateValue(t, db), "/work/proj")
	if files := readServerFiles(t, runeDir); len(files) != 1 {
		t.Errorf("Desktop 2.6+ server files = %v, want one", files)
	}
	if listed, err := OmacDesktopServers(); err != nil || len(listed) != 1 {
		t.Errorf("OmacDesktopServers = %+v, %v; want the server once", listed, err)
	}

	if err := RemoveDesktopServer(testURL, "pw"); err != nil {
		t.Fatal(err)
	}
	if rec, _ := readJSONFileRecord(t, v1File); len(rec["list"].([]any)) != 0 {
		t.Errorf("Desktop 1.x still lists %v", rec["list"])
	}
	if rec := stateValue(t, db); len(rec["list"].([]any)) != 0 {
		t.Errorf("Desktop 2.x still lists %v", rec["list"])
	}
	if files := readServerFiles(t, runeDir); len(files) != 0 {
		t.Errorf("Desktop 2.6+ server files = %v, want none", files)
	}
}

// A store that fails does not keep the server from the other Desktops.
func TestRegisterDesktopServerDespiteABrokenStore(t *testing.T) {
	electronDir := desktopHome(t)
	home := filepath.Dir(filepath.Dir(filepath.Dir(electronDir)))
	runeDir := filepath.Join(home, "Library", "Application Support", "rune-opencode")
	if err := os.MkdirAll(runeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(electronDir, desktopNamespace), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	listing, err := RegisterDesktopServer(testServer("/work/proj"))
	if err == nil || !strings.Contains(err.Error(), desktopNamespace) {
		t.Errorf("error = %v, want one naming the broken store", err)
	}
	if !reflect.DeepEqual(listing.Stores, []string{runeServersDir(runeDir)}) || len(readServerFiles(t, runeDir)) != 1 {
		t.Errorf("listing = %+v; want the Desktop 2.6+ store", listing)
	}
}

// The server file is one line of JSON, so a person reading it sees one record.
func TestRuneServerFileIsOneLine(t *testing.T) {
	dataDir := runeHome(t)
	s := testServer("/work/proj")
	s.Name = "omac: a\nb"
	if _, err := RegisterDesktopServer(s); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(runeServersDir(dataDir))
	raw, err := os.ReadFile(filepath.Join(runeServersDir(dataDir), entries[0].Name()))
	if err != nil || bytes.ContainsAny(raw, "\n\x00") {
		t.Errorf("server file = %q, %v", raw, err)
	}
}

// Keys have the shape the plugin accepts (assets/desktop/servers.js: KEY, FILE).
func TestRuneServerKeyShape(t *testing.T) {
	for _, s := range []DesktopServer{{Directory: "/work/proj"}, {URL: testURL}, {}} {
		if key := runeServerKey(s); len(key) != 16 || strings.Trim(key, "0123456789abcdef") != "" {
			t.Errorf("runeServerKey(%+v) = %q", s, key)
		}
	}
}

// omac serve refreshes only its own file's timestamp; another server's
// file stays as it is.
func TestRefreshDesktopServer(t *testing.T) {
	dataDir := runeHome(t)
	fixClock(t, 1_000)
	other := testServer("/work/other")
	other.URL = "http://127.0.0.1:4098"
	for _, s := range []DesktopServer{testServer("/work/proj"), other} {
		if _, err := RegisterDesktopServer(s); err != nil {
			t.Fatal(err)
		}
	}
	fixClock(t, 5_000)
	if err := RefreshDesktopServer(testServer("/work/proj")); err != nil {
		t.Fatal(err)
	}
	updated := map[string]float64{}
	for _, f := range readServerFiles(t, dataDir) {
		updated[f["url"].(string)] = f["updated"].(float64)
	}
	if want := map[string]float64{testURL: 5_000, other.URL: 1_000}; !reflect.DeepEqual(updated, want) {
		t.Errorf("updated = %v, want %v", updated, want)
	}
}

// A refresh never brings back a file that omac desktop cleanup removed.
func TestRefreshDesktopServerAfterRemoval(t *testing.T) {
	dataDir := runeHome(t)
	if _, err := RegisterDesktopServer(testServer("/work/proj")); err != nil {
		t.Fatal(err)
	}
	if err := RemoveDesktopServer(testURL, "pw"); err != nil {
		t.Fatal(err)
	}
	if err := RefreshDesktopServer(testServer("/work/proj")); err != nil {
		t.Fatal(err)
	}
	if files := readServerFiles(t, dataDir); len(files) != 0 {
		t.Errorf("server files = %v, want none", files)
	}
}

func TestListedServerHeartbeatStale(t *testing.T) {
	fixClock(t, 100_000)
	if (ListedServer{Updated: 0}).HeartbeatStale() {
		t.Error("Updated=0 (Desktop up to 2.5) should not be stale")
	}
	if (ListedServer{Updated: 100_000 - RuneServerStaleAfter.Milliseconds()}).HeartbeatStale() {
		t.Error("entry right at RuneServerStaleAfter should not be stale")
	}
	if !(ListedServer{Updated: 100_000 - RuneServerStaleAfter.Milliseconds() - 1}).HeartbeatStale() {
		t.Error("entry older than RuneServerStaleAfter should be stale")
	}
	if (ListedServer{Updated: 1, Stopped: true}).HeartbeatStale() {
		t.Error("cleanly stopped entry should not report stale heartbeat")
	}
}

func TestOmacDesktopServersKeepsNewestMetadataOnSharedURLAndPassword(t *testing.T) {
	runeHome(t)
	fixClock(t, 1_000)
	stale := testServer("/work/old")
	stale.Name = DesktopServerNamePrefix + "old"
	if _, err := RegisterDesktopServer(stale); err != nil {
		t.Fatal(err)
	}
	fixClock(t, 100_000)
	fresh := testServer("/work/new")
	fresh.Name = DesktopServerNamePrefix + "new"
	if _, err := RegisterDesktopServer(fresh); err != nil {
		t.Fatal(err)
	}
	listed, err := OmacDesktopServers()
	if err != nil {
		t.Fatal(err)
	}
	want := []ListedServer{{
		URL:        testURL,
		Password:   "pw",
		Name:       DesktopServerNamePrefix + "new",
		Directory:  "/work/new",
		Updated:    100_000,
		FromPlugin: true,
	}}
	if !reflect.DeepEqual(listed, want) {
		t.Errorf("OmacDesktopServers = %+v, want %+v", listed, want)
	}
}

func TestStopDesktopServerMarksStoppedInRuneAndRemovesInLegacy(t *testing.T) {
	electronDir := desktopHome(t)
	v1File := filepath.Join(electronDir, desktopNamespace)
	if err := os.WriteFile(v1File, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	home := filepath.Dir(filepath.Dir(filepath.Dir(electronDir)))
	runeDir := filepath.Join(home, "Library", "Application Support", "rune-opencode")
	if err := os.MkdirAll(runeDir, 0o700); err != nil {
		t.Fatal(err)
	}

	fixClock(t, 1_000)
	s := testServer("/work/proj")
	if _, err := RegisterDesktopServer(s); err != nil {
		t.Fatal(err)
	}

	fixClock(t, 5_000)
	if err := StopDesktopServer(s); err != nil {
		t.Fatal(err)
	}
	if rec, _ := readJSONFileRecord(t, v1File); len(rec["list"].([]any)) != 0 {
		t.Errorf("Desktop 1.x still lists %v", rec["list"])
	}
	files := readServerFiles(t, runeDir)
	name := runeServerKey(s) + ".json"
	want := map[string]any{
		"key":       runeServerKey(s),
		"name":      s.Name,
		"url":       s.URL,
		"directory": "/work/proj",
		"project":   "prj_1",
		"updated":   float64(5_000),
		"stopped":   true,
	}
	if !reflect.DeepEqual(files, map[string]map[string]any{name: want}) {
		t.Fatalf("server files after stop = %v, want %s: %v", files, name, want)
	}
	// Refresh after stop must not revive the stopped entry.
	fixClock(t, 9_000)
	if err := RefreshDesktopServer(s); err != nil {
		t.Fatal(err)
	}
	if files := readServerFiles(t, runeDir); files[name]["stopped"] != true || files[name]["password"] != nil {
		t.Errorf("RefreshDesktopServer revived stopped file: %v", files[name])
	}
	// OmacDesktopServers includes the cleanly stopped entry.
	listed, err := OmacDesktopServers()
	if err != nil || !reflect.DeepEqual(listed, []ListedServer{{
		URL:        s.URL,
		Name:       s.Name,
		Directory:  "/work/proj",
		Updated:    5_000,
		Stopped:    true,
		FromPlugin: true,
	}}) {
		t.Errorf("OmacDesktopServers = %+v, %v", listed, err)
	}
}

func TestSavedDesktopServerPortAcrossChannels(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	stable := filepath.Join(home, "Library", "Application Support", "rune-opencode.stable")
	beta := filepath.Join(home, "Library", "Application Support", "rune-opencode.beta")
	for _, d := range []string{stable, beta} {
		if err := os.MkdirAll(runeServersDir(d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	key := runeServerKey(DesktopServer{Directory: dir})
	write := func(channelDir, url string, updated int64) {
		raw, _ := json.Marshal(runeServerFile{Key: key, Name: "omac: p", URL: url, Directory: dir, Updated: updated, Stopped: true})
		if err := os.WriteFile(filepath.Join(runeServersDir(channelDir), key+".json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(stable, "http://127.0.0.1:4101", 1_000)
	write(beta, "http://127.0.0.1:4102", 2_000)

	port, ok := SavedDesktopServerPort(dir)
	if !ok || port != 4102 {
		t.Errorf("SavedDesktopServerPort = %d, %v; want 4102, true", port, ok)
	}
	ports := SavedDesktopServerPorts()
	if ports[4101] != dir || ports[4102] != dir {
		t.Errorf("SavedDesktopServerPorts = %v", ports)
	}
	removed, err := RemoveStoppedDesktopServerByDir(dir)
	if err != nil || !removed {
		t.Fatalf("RemoveStoppedDesktopServerByDir = %v, %v; want true, nil", removed, err)
	}
	if _, ok := SavedDesktopServerPort(dir); ok {
		t.Error("SavedDesktopServerPort still found a port after RemoveStoppedDesktopServerByDir")
	}

	// A live (non-stopped) entry for the same dir must not be removed.
	live := DesktopServer{URL: "http://127.0.0.1:4103", Password: "pw", Name: DesktopServerNamePrefix + "p", Directory: dir}
	if _, err := RegisterDesktopServer(live); err != nil {
		t.Fatalf("RegisterDesktopServer: %v", err)
	}
	removed, err = RemoveStoppedDesktopServerByDir(dir)
	if err != nil || removed {
		t.Fatalf("RemoveStoppedDesktopServerByDir on live entry = %v, %v; want false, nil", removed, err)
	}
	if port, ok := SavedDesktopServerPort(dir); !ok || port != 4103 {
		t.Errorf("live entry lost after RemoveStoppedDesktopServerByDir: %d, %v", port, ok)
	}
}

func TestMarkDesktopServerStoppedScrubsLegacyFile(t *testing.T) {
	dataDir := runeHome(t)
	if err := os.MkdirAll(runeServersDir(dataDir), 0o700); err != nil {
		t.Fatal(err)
	}
	key := runeServerKey(DesktopServer{Directory: "/work/proj"})
	legacy, _ := json.Marshal(runeServerFile{
		Key:       key,
		Name:      "omac: proj",
		URL:       "http://127.0.0.1:4105",
		Password:  "leaked",
		Directory: "/work/proj",
		Updated:   1_000,
	})
	if err := os.WriteFile(filepath.Join(runeServersDir(dataDir), "old-inst.json"), legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	fixClock(t, 5_000)
	if err := MarkDesktopServerStopped("http://127.0.0.1:4105", "leaked"); err != nil {
		t.Fatal(err)
	}
	files := readServerFiles(t, dataDir)
	if len(files) != 1 || files[key+".json"] == nil {
		t.Fatalf("files = %v, want only %s.json", files, key)
	}
	if files[key+".json"]["stopped"] != true || files[key+".json"]["password"] != nil {
		t.Errorf("scrubbed file = %v", files[key+".json"])
	}
}

func TestMarkDesktopServerStoppedRejectsTraversalKeyAndPreservesNewerAndCleansLegacyStore(t *testing.T) {
	electronDir := desktopHome(t)
	v1File := filepath.Join(electronDir, desktopNamespace)
	if err := os.WriteFile(v1File, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	home := filepath.Dir(filepath.Dir(filepath.Dir(electronDir)))
	runeDir := filepath.Join(home, "Library", "Application Support", "rune-opencode")
	if err := os.MkdirAll(runeServersDir(runeDir), 0o700); err != nil {
		t.Fatal(err)
	}

	// Register a dual-store entry, then simulate a crafted traversal key in a legacy file.
	fixClock(t, 1_000)
	s := testServer("/work/proj")
	if _, err := RegisterDesktopServer(s); err != nil {
		t.Fatal(err)
	}
	escapeTarget := filepath.Join(runeDir, "escaped.json")
	crafted, _ := json.Marshal(runeServerFile{
		Key:       "../../../escaped",
		Name:      "omac: bad",
		URL:       "http://127.0.0.1:4106",
		Password:  "badpw",
		Directory: "/work/bad",
		Updated:   1_000,
	})
	if err := os.WriteFile(filepath.Join(runeServersDir(runeDir), "crafted.json"), crafted, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MarkDesktopServerStopped("http://127.0.0.1:4106", "badpw"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(escapeTarget); !os.IsNotExist(err) {
		t.Fatalf("traversal key wrote outside servers dir: %v", err)
	}

	// A stale legacy file for /work/proj must not overwrite the live <key>.json.
	key := runeServerKey(s)
	oldLegacy, _ := json.Marshal(runeServerFile{
		Key:       key,
		Name:      s.Name,
		URL:       "http://127.0.0.1:4107",
		Password:  "stale-pw",
		Directory: "/work/proj",
		Updated:   500,
	})
	if err := os.WriteFile(filepath.Join(runeServersDir(runeDir), "stale-inst.json"), oldLegacy, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MarkDesktopServerStopped("http://127.0.0.1:4107", "stale-pw"); err != nil {
		t.Fatal(err)
	}
	files := readServerFiles(t, runeDir)
	if files[key+".json"]["url"] != s.URL || files[key+".json"]["stopped"] != nil {
		t.Fatalf("legacy scrub overwrote live entry: %v", files[key+".json"])
	}
	if files["stale-inst.json"] != nil {
		t.Errorf("stale-inst.json not removed: %v", files)
	}

	// MarkDesktopServerStopped also removes the dead entry from Desktop <=2.5.
	if err := MarkDesktopServerStopped(s.URL, s.Password); err != nil {
		t.Fatal(err)
	}
	if rec, _ := readJSONFileRecord(t, v1File); len(rec["list"].([]any)) != 0 {
		t.Errorf("Desktop <=2.5 still lists dead entry after MarkDesktopServerStopped: %v", rec["list"])
	}
}

func TestRuneTouchAndStopRefuseSymlink(t *testing.T) {
	dataDir := runeHome(t)
	if err := os.MkdirAll(runeServersDir(dataDir), 0o700); err != nil {
		t.Fatal(err)
	}
	s := testServer("/work/sym")
	target := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(target, []byte(`{"url":"http://127.0.0.1:4097","password":"pw"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(runeServersDir(dataDir), runeServerKey(s)+".json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := RefreshDesktopServer(s); err == nil {
		t.Error("RefreshDesktopServer followed symlink; want error")
	}
	if err := StopDesktopServer(s); err == nil {
		t.Error("StopDesktopServer followed symlink; want error")
	}
}

func TestRunePutReplacesAliasFileForSameFolder(t *testing.T) {
	dataDir := runeHome(t)
	realDir := t.TempDir()
	aliasDir := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(realDir, aliasDir); err != nil {
		t.Fatal(err)
	}
	fixClock(t, 1_000)
	s1 := testServer(realDir)
	if _, err := RegisterDesktopServer(s1); err != nil {
		t.Fatal(err)
	}
	if err := StopDesktopServer(s1); err != nil {
		t.Fatal(err)
	}
	fixClock(t, 2_000)
	s2 := testServer(aliasDir)
	s2.Password = "pw2"
	if _, err := RegisterDesktopServer(s2); err != nil {
		t.Fatal(err)
	}
	files := readServerFiles(t, dataDir)
	wantName := runeServerKey(s2) + ".json"
	if len(files) != 1 || files[wantName] == nil {
		t.Fatalf("files = %v, want only %s", files, wantName)
	}
}

func writeRuneStateDB(t *testing.T, dbPath, serverJSON string) {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE state (name text NOT NULL, key text NOT NULL, value text NOT NULL, updated_at integer NOT NULL, PRIMARY KEY (name, key))`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO state (name, key, value, updated_at) VALUES (?, ?, ?, ?)`,
		desktopNamespace, desktopServerKey, serverJSON, int64(1000)); err != nil {
		t.Fatal(err)
	}
}

func TestRunePutUnhidesInOpencodeSQLite(t *testing.T) {
	dataDir := runeHome(t)
	s := testServer("/work/hidden-proj")
	entryID := plugin.DesktopPluginID + ":" + runeServerKey(s)
	dbPath := filepath.Join(dataDir, runeDesktopDatabase)
	writeRuneStateDB(t, dbPath, `{"hidden":{"`+entryID+`":true,"omac:other":true,"http://127.0.0.1:9999":true},"usedProjectIDs":{"`+entryID+`":["p1"]}}`)

	// Seed a boot snapshot row (Desktop 2.7+ reads boot before state on launch).
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE boot (id INTEGER PRIMARY KEY, data BLOB NOT NULL); INSERT INTO boot (id, data) VALUES (1, X'0102');`); err != nil {
		db.Close()
		t.Fatal(err)
	}
	db.Close()

	fixClock(t, 2_000)
	if _, err := RegisterDesktopServer(s); err != nil {
		t.Fatalf("RegisterDesktopServer: %v", err)
	}

	rec, err := (sqliteStore{path: dbPath}).read()
	if err != nil {
		t.Fatal(err)
	}
	hidden, _ := rec["hidden"].(map[string]any)
	if _, exists := hidden[entryID]; exists {
		t.Errorf("%s still hidden after RegisterDesktopServer: %v", entryID, hidden)
	}
	if hidden["omac:other"] != true || hidden["http://127.0.0.1:9999"] != true {
		t.Errorf("other hidden entries were modified: %v", hidden)
	}
	if _, ok := rec["usedProjectIDs"]; !ok {
		t.Errorf("unrelated state fields were dropped: %v", rec)
	}

	db, err = sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var bootRows int
	if err := db.QueryRow(`SELECT count(*) FROM boot`).Scan(&bootRows); err != nil {
		t.Fatal(err)
	}
	if bootRows != 0 {
		t.Errorf("boot snapshot was not invalidated: %d rows remain", bootRows)
	}
}

func TestRunePutIgnoresLockedOrSymlinkOpencodeSQLite(t *testing.T) {
	dataDir := runeHome(t)
	s := testServer("/work/locked-proj")
	entryID := plugin.DesktopPluginID + ":" + runeServerKey(s)
	dbPath := filepath.Join(dataDir, runeDesktopDatabase)
	writeRuneStateDB(t, dbPath, `{"hidden":{"`+entryID+`":true}}`)

	// Hold an exclusive write lock on opencode.sqlite to simulate a running Desktop.
	locker, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer locker.Close()
	if _, err := locker.Exec(`BEGIN EXCLUSIVE`); err != nil {
		t.Fatal(err)
	}
	defer locker.Exec(`ROLLBACK`)

	if _, err := RegisterDesktopServer(s); err != nil {
		t.Fatalf("RegisterDesktopServer failed while opencode.sqlite locked: %v", err)
	}
	files := readServerFiles(t, dataDir)
	if files[runeServerKey(s)+".json"] == nil {
		t.Fatalf("server file was not written while opencode.sqlite locked")
	}

	// A symlinked opencode.sqlite must also be ignored without error or modification.
	symHome := runeHome(t)
	targetDB := filepath.Join(t.TempDir(), "outside.sqlite")
	writeRuneStateDB(t, targetDB, `{"hidden":{"`+entryID+`":true}}`)
	if err := os.Symlink(targetDB, filepath.Join(symHome, runeDesktopDatabase)); err != nil {
		t.Fatal(err)
	}
	if _, err := RegisterDesktopServer(s); err != nil {
		t.Fatalf("RegisterDesktopServer failed on symlinked opencode.sqlite: %v", err)
	}
	rec, err := (sqliteStore{path: targetDB}).read()
	if err != nil {
		t.Fatal(err)
	}
	if hidden, _ := rec["hidden"].(map[string]any); hidden[entryID] != true {
		t.Errorf("unhide followed symlinked opencode.sqlite: %v", hidden)
	}
}

func TestRuneTouchDoesNotUnhideOrInvalidateBoot(t *testing.T) {
	dataDir := runeHome(t)
	s := testServer("/work/heartbeat-proj")
	entryID := plugin.DesktopPluginID + ":" + runeServerKey(s)
	dbPath := filepath.Join(dataDir, runeDesktopDatabase)

	fixClock(t, 1_000)
	if _, err := RegisterDesktopServer(s); err != nil {
		t.Fatalf("RegisterDesktopServer: %v", err)
	}

	// Simulate the user hiding the server and Desktop writing a boot snapshot
	// after startup; heartbeats (RefreshDesktopServer) must not touch SQLite.
	writeRuneStateDB(t, dbPath, `{"hidden":{"`+entryID+`":true}}`)
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE boot (id INTEGER PRIMARY KEY, data BLOB NOT NULL); INSERT INTO boot (id, data) VALUES (1, X'0102');`); err != nil {
		db.Close()
		t.Fatal(err)
	}
	db.Close()

	fixClock(t, 16_000)
	if err := RefreshDesktopServer(s); err != nil {
		t.Fatalf("RefreshDesktopServer: %v", err)
	}
	files := readServerFiles(t, dataDir)
	if got := files[runeServerKey(s)+".json"]["updated"]; got != float64(16_000) {
		t.Fatalf("heartbeat did not update timestamp: got %v, want 16000", got)
	}
	rec, err := (sqliteStore{path: dbPath}).read()
	if err != nil {
		t.Fatal(err)
	}
	if hidden, _ := rec["hidden"].(map[string]any); hidden[entryID] != true {
		t.Errorf("heartbeat modified hidden state: %v", hidden)
	}
	db, err = sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var bootRows int
	if err := db.QueryRow(`SELECT count(*) FROM boot`).Scan(&bootRows); err != nil {
		t.Fatal(err)
	}
	if bootRows != 1 {
		t.Errorf("heartbeat modified boot table: got %d rows, want 1", bootRows)
	}
}

func TestRuneUnhideEdgeCases(t *testing.T) {
	// Case 1: boot table absent (e.g. Desktop 2.6.x) still unhides state.
	dataDir := runeHome(t)
	s := testServer("/work/no-boot-proj")
	entryID := plugin.DesktopPluginID + ":" + runeServerKey(s)
	dbPath := filepath.Join(dataDir, runeDesktopDatabase)
	writeRuneStateDB(t, dbPath, `{"hidden":{"`+entryID+`":true}}`)

	if _, err := RegisterDesktopServer(s); err != nil {
		t.Fatalf("RegisterDesktopServer without boot table: %v", err)
	}
	rec, err := (sqliteStore{path: dbPath}).read()
	if err != nil {
		t.Fatal(err)
	}
	if hidden, _ := rec["hidden"].(map[string]any); hidden[entryID] != nil {
		t.Errorf("entry still hidden when boot table absent: %v", hidden)
	}

	// Case 2: entry not hidden must not rewrite state or clear boot.
	dataDir2 := runeHome(t)
	s2 := testServer("/work/not-hidden-proj")
	dbPath2 := filepath.Join(dataDir2, runeDesktopDatabase)
	writeRuneStateDB(t, dbPath2, `{"hidden":{"omac:other":true}}`)
	db, err := sql.Open("sqlite", dbPath2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE boot (id INTEGER PRIMARY KEY, data BLOB NOT NULL); INSERT INTO boot (id, data) VALUES (1, X'0102');`); err != nil {
		db.Close()
		t.Fatal(err)
	}
	db.Close()

	fixClock(t, 9_999)
	if _, err := RegisterDesktopServer(s2); err != nil {
		t.Fatalf("RegisterDesktopServer when not hidden: %v", err)
	}
	db, err = sql.Open("sqlite", dbPath2)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var updatedAt int64
	if err := db.QueryRow(`SELECT updated_at FROM state WHERE name = ? AND key = ?`, desktopNamespace, desktopServerKey).Scan(&updatedAt); err != nil {
		t.Fatal(err)
	}
	if updatedAt != 1000 {
		t.Errorf("state updated_at changed when entry was not hidden: got %d, want 1000", updatedAt)
	}
	var bootRows int
	if err := db.QueryRow(`SELECT count(*) FROM boot`).Scan(&bootRows); err != nil {
		t.Fatal(err)
	}
	if bootRows != 1 {
		t.Errorf("boot rows cleared when entry was not hidden: got %d, want 1", bootRows)
	}
}
