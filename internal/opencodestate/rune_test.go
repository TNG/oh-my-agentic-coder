package opencodestate

import (
	"bytes"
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
	name := "inst-1.json"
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
	if err != nil || !reflect.DeepEqual(listed, []ListedServer{{URL: testURL, Password: "pw", Name: DesktopServerNamePrefix + "proj", Directory: "/work/proj", Updated: 1_000}}) {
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

// Each omac serve writes only its own file: a later one on the same port,
// as after a crash or a reboot left the first one's file behind, or in the
// same folder, neither takes over nor changes the earlier file.
func TestRuneServerFilePerInstance(t *testing.T) {
	dataDir := runeHome(t)
	fixClock(t, 1_000)
	crashed := testServer("/work/a")
	if _, err := RegisterDesktopServer(crashed); err != nil {
		t.Fatal(err)
	}
	fixClock(t, 2_000)
	samePort := testServer("/work/b")
	samePort.Instance, samePort.Password = "inst-2", "pw2"
	sameFolder := testServer("/work/a")
	sameFolder.Instance, sameFolder.URL = "inst-3", "http://127.0.0.1:4098"
	for _, s := range []DesktopServer{samePort, sameFolder} {
		if _, err := RegisterDesktopServer(s); err != nil {
			t.Fatal(err)
		}
	}
	files := readServerFiles(t, dataDir)
	if len(files) != 3 {
		t.Fatalf("server files = %v, want one per omac serve", files)
	}
	if f := files["inst-1.json"]; f["directory"] != "/work/a" || f["updated"] != float64(1_000) || f["key"] != runeServerKey(crashed) {
		t.Errorf("the first file changed: %v", f)
	}
	if files["inst-2.json"]["key"] == files["inst-1.json"]["key"] {
		t.Error("two folders served on one port share a key")
	}
	if files["inst-3.json"]["key"] != files["inst-1.json"]["key"] {
		t.Error("two omac serve runs in one folder got different keys")
	}

	if err := RemoveDesktopServer(samePort.URL, samePort.Password); err != nil {
		t.Fatal(err)
	}
	if files := readServerFiles(t, dataDir); len(files) != 2 || files["inst-2.json"] != nil {
		t.Errorf("server files after removing one = %v; want the others kept", files)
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
	if got := readReadableServerFiles(t, dataDir)["inst-1.json"]["updated"]; got != float64(5_000) {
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
	installed, err := InstallDesktopPlugin("0.17.0")
	if err != nil || !reflect.DeepEqual(installed, []string{dir}) {
		t.Fatalf("InstallDesktopPlugin = %v, %v", installed, err)
	}
	for name, data := range plugin.DesktopPluginFiles("0.17.0") {
		if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || !bytes.Equal(got, data) {
			t.Errorf("%s: %v, content differs: %v", name, err, !bytes.Equal(got, data))
		}
	}
	if installed, err := InstallDesktopPlugin("0.17.0"); err != nil || len(installed) != 0 {
		t.Errorf("second InstallDesktopPlugin = %v, %v; want nothing written", installed, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte("// edited"), 0o644); err != nil {
		t.Fatal(err)
	}
	if installed, err := InstallDesktopPlugin("0.17.0"); err != nil || len(installed) != 1 {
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
	installed, err := InstallDesktopPlugin("0.17.0")
	if err == nil || len(installed) != 0 {
		t.Errorf("InstallDesktopPlugin = %v, %v; want an error and nothing installed", installed, err)
	}
}

func TestNoRuneDataDirNoWrites(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	if installed, err := InstallDesktopPlugin("0.17.0"); err != nil || len(installed) != 0 {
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
	if err := os.WriteFile(ext, plugin.DesktopPluginFiles("0.17.0")["app.js"], 0o644); err != nil {
		t.Fatal(err)
	}
	appPath := filepath.Join(pluginDir, "app.js")
	if err := os.Symlink(ext, appPath); err != nil {
		t.Fatal(err)
	}
	written, err := InstallDesktopPlugin("0.17.0")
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

// Keys and instances have the shape the plugin accepts
// (assets/desktop/servers.js: KEY, FILE); another instance is refused, so
// it cannot name a file outside the servers folder.
func TestRuneServerKeyAndInstanceShape(t *testing.T) {
	for _, s := range []DesktopServer{{Directory: "/work/proj"}, {URL: testURL}, {}} {
		if key := runeServerKey(s); len(key) != 16 || strings.Trim(key, "0123456789abcdef") != "" {
			t.Errorf("runeServerKey(%+v) = %q", s, key)
		}
	}
	instance, err := NewDesktopInstance()
	if err != nil || !runeInstancePattern.MatchString(instance) {
		t.Errorf("NewDesktopInstance = %q, %v", instance, err)
	}
	if other, _ := NewDesktopInstance(); other == instance {
		t.Error("NewDesktopInstance returned the same instance twice")
	}
	dataDir := runeHome(t)
	for _, bad := range []string{"", "../x", "a/b", "a.b"} {
		s := testServer("/work/proj")
		s.Instance = bad
		if _, err := RegisterDesktopServer(s); err == nil {
			t.Errorf("instance %q accepted", bad)
		}
	}
	if entries, _ := os.ReadDir(filepath.Join(dataDir, "plugin-data", plugin.DesktopPluginID)); len(entries) > 1 {
		t.Errorf("wrote %v", entries)
	}
}

// omac serve refreshes only its own file's timestamp; another server's
// file stays as it is.
func TestRefreshDesktopServer(t *testing.T) {
	dataDir := runeHome(t)
	fixClock(t, 1_000)
	other := testServer("/work/other")
	other.URL, other.Instance = "http://127.0.0.1:4098", "inst-2"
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

func TestRuneStorePrunesStaleSameKeyFiles(t *testing.T) {
	dataDir := runeHome(t)
	fixClock(t, 1_000)
	crashed := testServer("/work/a")
	otherFolder := testServer("/work/b")
	otherFolder.Instance, otherFolder.URL = "inst-other", "http://127.0.0.1:4098"
	for _, s := range []DesktopServer{crashed, otherFolder} {
		if _, err := RegisterDesktopServer(s); err != nil {
			t.Fatal(err)
		}
	}

	// Registering a new run for /work/a after >45s prunes the stale /work/a file
	// without touching /work/b.
	fixClock(t, 100_000)
	replacement := testServer("/work/a")
	replacement.Instance, replacement.URL, replacement.Password = "inst-2", "http://127.0.0.1:4099", "pw2"
	if _, err := RegisterDesktopServer(replacement); err != nil {
		t.Fatal(err)
	}
	files := readServerFiles(t, dataDir)
	if files["inst-1.json"] != nil {
		t.Errorf("stale same-key file was not pruned on put: %v", files)
	}
	if files["inst-2.json"] == nil || files["inst-other.json"] == nil {
		t.Errorf("unexpected pruning on put: %v", files)
	}

	// Removing a run also prunes a same-key file that became stale while it ran.
	fixClock(t, 200_000)
	first := testServer("/work/c")
	first.Instance, first.URL, first.Password = "inst-3", "http://127.0.0.1:4100", "pw3"
	if _, err := RegisterDesktopServer(first); err != nil {
		t.Fatal(err)
	}
	fixClock(t, 210_000)
	second := testServer("/work/c")
	second.Instance, second.URL, second.Password = "inst-4", "http://127.0.0.1:4101", "pw4"
	if _, err := RegisterDesktopServer(second); err != nil {
		t.Fatal(err)
	}
	fixClock(t, 260_000)
	if err := RemoveDesktopServer(second.URL, second.Password); err != nil {
		t.Fatal(err)
	}
	files = readServerFiles(t, dataDir)
	if files["inst-3.json"] != nil || files["inst-4.json"] != nil {
		t.Errorf("stale same-key file was not pruned on remove: %v", files)
	}
}

func TestOmacDesktopServersKeepsNewestMetadataOnSharedURLAndPassword(t *testing.T) {
	runeHome(t)
	fixClock(t, 1_000)
	stale := testServer("/work/old")
	stale.Instance, stale.Name = "a-stale", DesktopServerNamePrefix+"old"
	if _, err := RegisterDesktopServer(stale); err != nil {
		t.Fatal(err)
	}
	fixClock(t, 100_000)
	fresh := testServer("/work/new")
	fresh.Instance, fresh.Name = "z-fresh", DesktopServerNamePrefix+"new"
	if _, err := RegisterDesktopServer(fresh); err != nil {
		t.Fatal(err)
	}
	listed, err := OmacDesktopServers()
	if err != nil {
		t.Fatal(err)
	}
	want := []ListedServer{{
		URL:       testURL,
		Password:  "pw",
		Name:      DesktopServerNamePrefix + "new",
		Directory: "/work/new",
		Updated:   100_000,
	}}
	if !reflect.DeepEqual(listed, want) {
		t.Errorf("OmacDesktopServers = %+v, want %+v", listed, want)
	}
}
