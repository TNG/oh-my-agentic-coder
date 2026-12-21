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
	written, err := RegisterDesktopServer(testServer("/work/proj"))
	if err != nil || !reflect.DeepEqual(written, []string{runeServersDir(dataDir)}) {
		t.Fatalf("RegisterDesktopServer = %v, %v", written, err)
	}
	files := readServerFiles(t, dataDir)
	name := runeServerID(runeServerFile{Directory: "/work/proj"}) + ".json"
	// assets/desktop/servers.js reads exactly these fields.
	want := map[string]any{"name": DesktopServerNamePrefix + "proj", "url": testURL, "password": "pw", "directory": "/work/proj", "project": "prj_1", "updated": float64(1_000)}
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
	if err != nil || !reflect.DeepEqual(listed, []ListedServer{{URL: testURL, Password: "pw", Name: DesktopServerNamePrefix + "proj"}}) {
		t.Errorf("OmacDesktopServers = %+v, %v", listed, err)
	}

	if err := RemoveDesktopServer(testURL, "other"); err != nil || len(readServerFiles(t, dataDir)) != 1 {
		t.Errorf("removal with another password: err %v, files %v; want the file kept", err, readServerFiles(t, dataDir))
	}
	if err := RemoveDesktopServer(testURL, "pw"); err != nil || len(readServerFiles(t, dataDir)) != 0 {
		t.Errorf("removal: err %v, files %v; want none", err, readServerFiles(t, dataDir))
	}
}

// A folder keeps its file, and so its place in the Desktop, when omac
// serves it on another port the next time.
func TestRuneServerFileFollowsTheFolder(t *testing.T) {
	dataDir := runeHome(t)
	first := testServer("/work/proj")
	other := testServer("/work/other")
	other.URL = "http://127.0.0.1:4098"
	for _, s := range []DesktopServer{first, other} {
		if _, err := RegisterDesktopServer(s); err != nil {
			t.Fatal(err)
		}
	}
	if err := RemoveDesktopServer(first.URL, first.Password); err != nil {
		t.Fatal(err)
	}
	again := first
	again.URL = "http://127.0.0.1:4099"
	if _, err := RegisterDesktopServer(again); err != nil {
		t.Fatal(err)
	}
	files := readServerFiles(t, dataDir)
	name := runeServerID(runeServerFile{Directory: "/work/proj"}) + ".json"
	if len(files) != 2 || files[name]["url"] != again.URL {
		t.Errorf("server files = %v; want %s at %s beside the other folder's", files, name, again.URL)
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

	written, err := RegisterDesktopServer(testServer("/work/proj"))
	want := []string{filepath.Join(electronDir, desktopV2Database), v1File, runeServersDir(runeDir)}
	if err != nil || !reflect.DeepEqual(written, want) {
		t.Fatalf("RegisterDesktopServer = %v, %v; want %v", written, err, want)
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
	written, err := RegisterDesktopServer(testServer("/work/proj"))
	if err == nil || !strings.Contains(err.Error(), desktopNamespace) {
		t.Errorf("error = %v, want one naming the broken store", err)
	}
	if !reflect.DeepEqual(written, []string{runeServersDir(runeDir)}) || len(readServerFiles(t, runeDir)) != 1 {
		t.Errorf("written = %v; want the Desktop 2.6+ store", written)
	}
}

// The server file is one line of JSON, so a person reading it, and the
// plugin's /bin/sh reader on Desktop 2.6.0-2.6.3, see one record.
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

// The ids name files the plugin accepts (assets/desktop/servers.js: FILE).
func TestRuneServerIDShape(t *testing.T) {
	for _, f := range []runeServerFile{{Directory: "/work/proj"}, {URL: testURL}, {}} {
		id := runeServerID(f)
		if len(id) != 16 || strings.Trim(id, "0123456789abcdef") != "" {
			t.Errorf("runeServerID(%+v) = %q", f, id)
		}
	}
}

// omac serve refreshes only its own entry's timestamp; another server's
// file, and a server with another password, stay as they are.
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
	if err := RefreshDesktopServer(testURL, "pw"); err != nil {
		t.Fatal(err)
	}
	if err := RefreshDesktopServer(other.URL, "not its password"); err != nil {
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
	if err := RefreshDesktopServer(testURL, "pw"); err != nil {
		t.Fatal(err)
	}
	if files := readServerFiles(t, dataDir); len(files) != 0 {
		t.Errorf("server files = %v, want none", files)
	}
}
