package opencodestate

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

const testURL = "http://127.0.0.1:4097"

func testServer(dir string) DesktopServer {
	return DesktopServer{URL: testURL, Password: "pw", Name: DesktopServerNamePrefix + "proj", Directory: dir, ProjectID: "prj_1", Instance: "inst-1"}
}

// desktopHome isolates HOME and returns the stable Desktop data dir in it.
func desktopHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	dir := filepath.Join(home, "Library", "Application Support", "ai.opencode.desktop")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// otherServerRecord is a record as a Desktop leaves it: a server the user
// added, a project under it, and a field omac does not know.
func otherServerRecord(t *testing.T) string {
	return mustJSON(t, map[string]any{
		"list":     []any{map[string]any{"type": "http", "http": map[string]any{"url": "http://example.test:4096"}}},
		"projects": map[string]any{"http://example.test:4096": []any{map[string]any{"worktree": "/srv/app"}}},
		"future":   json.Number("12345678901234567890"),
	})
}

// entry is a Desktop server list entry; password "" leaves it out.
func entry(url, password, name string) map[string]any {
	conn := map[string]any{"url": url}
	if password != "" {
		conn["password"] = password
	}
	return map[string]any{"type": "http", "http": conn, "displayName": name}
}

// writeV1Record writes rec as the double-encoded record of a Desktop 1.x
// store in dir and returns the file and its content.
func writeV1Record(t *testing.T, dir string, rec any) (file, content string) {
	t.Helper()
	file = filepath.Join(dir, desktopNamespace)
	content = mustJSON(t, map[string]any{"server": mustJSON(t, rec)})
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return file, content
}

func readJSONFileRecord(t *testing.T, path string) (map[string]any, map[string]json.RawMessage) {
	t.Helper()
	st := jsonFileStore{path: path}
	top, rec, _, err := st.load()
	if err != nil {
		t.Fatal(err)
	}
	return rec, top
}

func assertRegistered(t *testing.T, rec map[string]any, dir string) {
	t.Helper()
	var found map[string]any
	for _, e := range rec["list"].([]any) {
		if serverURL(e) == testURL {
			found = e.(map[string]any)
		}
	}
	if found == nil {
		t.Fatalf("server %s not listed: %v", testURL, rec["list"])
	}
	if serverPassword(found) != "pw" || found["displayName"] != DesktopServerNamePrefix+"proj" || found["type"] != "http" {
		t.Errorf("entry = %v", found)
	}
	projects := rec["projects"].(map[string]any)[testURL].([]any)
	if len(projects) != 1 || projects[0].(map[string]any)["worktree"] != dir {
		t.Errorf("projects[%s] = %v, want %s", testURL, projects, dir)
	}
	if got := rec["usedProjectIDs"].(map[string]any)[testURL]; !reflect.DeepEqual(got, []any{"prj_1"}) {
		t.Errorf("usedProjectIDs = %v", got)
	}
}

func assertRemoved(t *testing.T, rec map[string]any) {
	t.Helper()
	list := rec["list"].([]any)
	if len(list) != 1 || serverURL(list[0]) != "http://example.test:4096" {
		t.Errorf("list = %v, want only the user's server", list)
	}
	for _, name := range serverScopedFields {
		if m, ok := rec[name].(map[string]any); ok {
			if _, ok := m[testURL]; ok {
				t.Errorf("%s still holds %s: %v", name, testURL, m)
			}
		}
	}
	if _, ok := rec["projects"].(map[string]any)["http://example.test:4096"]; !ok {
		t.Error("the user's project under another server was removed")
	}
	if n, ok := rec["future"].(json.Number); !ok || n.String() != "12345678901234567890" {
		t.Errorf("unknown field changed: %v", rec["future"])
	}
}

// Desktop 1.x: electron-store JSON file with a double-encoded record.
func TestDesktopServerJSONFileStore(t *testing.T) {
	dir := desktopHome(t)
	file := filepath.Join(dir, desktopNamespace)
	initial := mustJSON(t, map[string]any{"server": otherServerRecord(t), "layout.page": `{"x":1}`})
	if err := os.WriteFile(file, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	listing, err := RegisterDesktopServer(testServer("/work/proj"))
	if err != nil || !reflect.DeepEqual(listing, Listing{Stores: []string{file}}) {
		t.Fatalf("RegisterDesktopServer = %+v, %v", listing, err)
	}
	rec, top := readJSONFileRecord(t, file)
	assertRegistered(t, rec, "/work/proj")
	var asString string
	if json.Unmarshal(top["server"], &asString) != nil {
		t.Error("server record must stay a JSON string, as electron-store keeps it")
	}
	if string(top["layout.page"]) != `"{\"x\":1}"` {
		t.Errorf("unrelated key changed: %s", top["layout.page"])
	}
	if fi, _ := os.Stat(file); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", fi.Mode().Perm())
	}
	if foreign, _ := ForeignDesktopServers(); !foreign["http://example.test:4096"] || foreign[testURL] {
		t.Errorf("ForeignDesktopServers = %v", foreign)
	}

	if err := RemoveDesktopServer(testURL, "pw"); err != nil {
		t.Fatal(err)
	}
	rec, _ = readJSONFileRecord(t, file)
	assertRemoved(t, rec)
}

func createStateDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(`CREATE TABLE state (name text NOT NULL, key text NOT NULL, value text NOT NULL, updated_at integer NOT NULL, PRIMARY KEY (name, key))`); err != nil {
		t.Fatal(err)
	}
	return db
}

func stateValue(t *testing.T, db *sql.DB) map[string]any {
	t.Helper()
	var raw string
	if err := db.QueryRow(`SELECT value FROM state WHERE name = ? AND key = ?`, desktopNamespace, desktopServerKey).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	rec, err := decodeRecord([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// Desktop 2.x: the state table in drafts.sqlite. The data dir path has a
// space ("Application Support"), which the database URI must escape.
func TestDesktopServerSQLiteStore(t *testing.T) {
	dir := desktopHome(t)
	db := createStateDB(t, filepath.Join(dir, desktopV2Database))
	if _, err := db.Exec(`INSERT INTO state VALUES (?, ?, ?, 1)`, desktopNamespace, desktopServerKey, otherServerRecord(t)); err != nil {
		t.Fatal(err)
	}

	if _, err := RegisterDesktopServer(testServer("/work/proj")); err != nil {
		t.Fatal(err)
	}
	rec := stateValue(t, db)
	assertRegistered(t, rec, "/work/proj")

	// What the Desktop adds once it has shown the server.
	rec["hostnames"] = map[string]any{testURL: "mac"}
	rec["hidden"].(map[string]any)[testURL] = false
	delete(rec["projects"].(map[string]any), testURL)
	if _, err := db.Exec(`UPDATE state SET value = ? WHERE name = ? AND key = ?`, mustJSON(t, rec), desktopNamespace, desktopServerKey); err != nil {
		t.Fatal(err)
	}

	if err := RemoveDesktopServer(testURL, "pw"); err != nil {
		t.Fatal(err)
	}
	assertRemoved(t, stateValue(t, db))
}

func TestDesktopServerSQLiteStoreWithoutRow(t *testing.T) {
	dir := desktopHome(t)
	db := createStateDB(t, filepath.Join(dir, desktopV2Database))
	if _, err := RegisterDesktopServer(testServer("/work/proj")); err != nil {
		t.Fatal(err)
	}
	assertRegistered(t, stateValue(t, db), "/work/proj")
}

// A drafts.sqlite without the state table belongs to Desktop 1.x, which
// keeps its drafts there but its server list in the JSON file.
func TestDesktopServerIgnoresV1DraftsDatabase(t *testing.T) {
	dir := desktopHome(t)
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, desktopV2Database))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE drafts (key text)`); err != nil {
		t.Fatal(err)
	}
	if got := desktopStores(); len(got) != 0 {
		t.Errorf("desktopStores = %v, want none", got)
	}
}

func TestDesktopServerNoDesktop(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	listing, err := RegisterDesktopServer(testServer("/work/proj"))
	if err != nil || len(listing.Stores) != 0 || listing.Plugin {
		t.Errorf("RegisterDesktopServer = %+v, %v; want nothing written", listing, err)
	}
}

// A sandbox profile that grants the Desktop data dir would let the agent
// plant a symlink there; a store replaced by one must not redirect omac's
// write.
func TestDesktopServerSkipsSymlinkedStore(t *testing.T) {
	dir := desktopHome(t)
	target := filepath.Join(t.TempDir(), "elsewhere.json")
	if err := os.WriteFile(target, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, desktopNamespace)); err != nil {
		t.Fatal(err)
	}
	if _, err := RegisterDesktopServer(testServer("/work/proj")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != `{}` {
		t.Errorf("symlink target was written: %s", b)
	}
}

// Addresses of the same server match however the user wrote them.
func TestCanonicalServerURL(t *testing.T) {
	for _, raw := range []string{"http://127.0.0.1:4097", "http://localhost:4097/", "http://[::1]:4097", "HTTP://LOCALHOST:4097"} {
		if got := canonicalServerURL(raw); got != testURL {
			t.Errorf("canonicalServerURL(%q) = %q, want %q", raw, got, testURL)
		}
	}
	if got := canonicalServerURL("http://example.test"); got != "http://example.test:80" {
		t.Errorf("default port: %q", got)
	}
}

// A 1.x record stored as a plain object (not a JSON string) stays one.
func TestJSONFileStoreKeepsObjectRecord(t *testing.T) {
	dir := desktopHome(t)
	file := filepath.Join(dir, desktopNamespace)
	if err := os.WriteFile(file, []byte(`{"server":{"list":[]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RegisterDesktopServer(testServer("/work/proj")); err != nil {
		t.Fatal(err)
	}
	_, top := readJSONFileRecord(t, file)
	if v := strings.TrimSpace(string(top["server"])); !strings.HasPrefix(v, "{") {
		t.Errorf("record turned into %s", v)
	}
}

// Two omac processes updating the 1.x file at once must not lose either
// change; the lock in omac's config dir serializes them.
func TestDesktopStoreConcurrentUpdates(t *testing.T) {
	dir := desktopHome(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	file := filepath.Join(dir, desktopNamespace)
	if err := os.WriteFile(file, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	const n = 8
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := testServer("/work/proj")
			s.URL = fmt.Sprintf("http://127.0.0.1:%d", 4100+i)
			if _, err := RegisterDesktopServer(s); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	rec, _ := readJSONFileRecord(t, file)
	if got := len(rec["list"].([]any)); got != n {
		t.Errorf("%d of %d servers listed after concurrent registration", got, n)
	}
}

// OmacDesktopServers lists omac's entries once across the 1.x file and the
// 2.x database, and skips the user's entries and password-less ones.
func TestOmacDesktopServers(t *testing.T) {
	dir := desktopHome(t)
	rec := map[string]any{"list": []any{
		entry(testURL, "pw", "omac: proj"),
		entry("http://127.0.0.1:4098", "", "omac: no password"),
		entry("http://127.0.0.1:4096", "mine", "my server"),
	}}
	writeV1Record(t, dir, rec)
	db := createStateDB(t, filepath.Join(dir, desktopV2Database))
	if _, err := db.Exec(`INSERT INTO state VALUES (?, ?, ?, 1)`, desktopNamespace, desktopServerKey, mustJSON(t, rec)); err != nil {
		t.Fatal(err)
	}
	got, err := OmacDesktopServers()
	want := []ListedServer{{URL: testURL, Password: "pw", Name: "omac: proj"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("OmacDesktopServers = %+v, %v; want %+v", got, err, want)
	}
}

// The record-level rules: a re-registration replaces omac's earlier entry
// at the URL; removal needs the entry's password, and without an entry it
// keeps what the Desktop stored for the address (e.g. history of a server
// once listed there).
func TestServerRecordEdits(t *testing.T) {
	rec := map[string]any{"list": []any{testURL + "/", map[string]any{"url": "http://other"}}}
	if err := addServer(rec, testServer("/work/proj")); err != nil {
		t.Fatal(err)
	}
	if list := rec["list"].([]any); len(list) != 2 || serverURL(list[0]) != canonicalServerURL("http://other") || serverPassword(list[1]) != "pw" {
		t.Errorf("after addServer: list = %v", list)
	}
	if changed, _ := removeServer(rec, testURL, "not-ours"); changed || rec["projects"].(map[string]any)[testURL] == nil {
		t.Errorf("removed an entry with another password: %v", rec)
	}

	// The entry and its history stored under another spelling of the URL
	// go as well.
	localhost := "http://localhost:4097"
	spelled := map[string]any{
		"list":     []any{entry(localhost, "pw", DesktopServerNamePrefix+"proj")},
		"projects": map[string]any{localhost: []any{}},
	}
	if changed, err := removeServer(spelled, testURL, "pw"); !changed || err != nil || len(spelled["projects"].(map[string]any)) != 0 {
		t.Errorf("localhost spelling: removeServer = %v, %v; record %v", changed, err, spelled)
	}

	history := map[string]any{"hostnames": map[string]any{testURL: "mac"}}
	if changed, err := removeServer(history, testURL, "pw"); changed || err != nil || history["hostnames"].(map[string]any)[testURL] != "mac" {
		t.Errorf("without an entry: removeServer = %v, %v; record %v", changed, err, history)
	}
}

// A store with the user's own entry at the URL (also written as localhost)
// or with a field omac does not understand stays byte-identical.
func TestRegisterLeavesStoreUnchanged(t *testing.T) {
	cases := []struct {
		name    string
		rec     map[string]any
		foreign bool // the error is ErrForeignServer, and the URL counts as foreign
	}{
		{"user's own entry", map[string]any{"list": []any{entry(testURL, "mine", "my server")}}, true},
		{"user's own entry as localhost", map[string]any{"list": []any{"http://localhost:4097"}}, true},
		{"list is not a list", map[string]any{"list": "not a list"}, false},
		{"projects is not an object", map[string]any{"projects": []any{"not", "an", "object"}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			file, initial := writeV1Record(t, desktopHome(t), tc.rec)
			_, err := RegisterDesktopServer(testServer("/work/proj"))
			if err == nil || tc.foreign != errors.Is(err, ErrForeignServer) {
				t.Errorf("RegisterDesktopServer error = %v", err)
			}
			if foreign, err := ForeignDesktopServers(); err != nil || tc.foreign != foreign[testURL] {
				t.Errorf("ForeignDesktopServers = %v, %v", foreign, err)
			}
			_ = RemoveDesktopServer(testURL, "pw")
			if got, _ := os.ReadFile(file); string(got) != initial {
				t.Errorf("store changed:\n%s", got)
			}
		})
	}
}

// A Desktop 1.x file holding null is an empty store, not a crash.
func TestDesktopServerJSONFileStoreNull(t *testing.T) {
	file := filepath.Join(desktopHome(t), desktopNamespace)
	if err := os.WriteFile(file, []byte("null"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RegisterDesktopServer(testServer("/work/proj")); err != nil {
		t.Fatal(err)
	}
	rec, _ := readJSONFileRecord(t, file)
	assertRegistered(t, rec, "/work/proj")
}

func TestDecodeRecordRejectsTrailingData(t *testing.T) {
	for _, raw := range []string{`{"list":[]}}`, `{"list":[]}]`, `{"list":[]} {}`} {
		if _, err := decodeRecord([]byte(raw)); err == nil {
			t.Errorf("decodeRecord(%s) accepted trailing data", raw)
		}
	}
	if _, err := decodeRecord([]byte(`{"list":[]}` + "\n")); err != nil {
		t.Errorf("trailing newline: %v", err)
	}
}

// A database omac cannot read stays a store, so the error is reported
// rather than the Desktop looking absent.
func TestDesktopServerUnreadableDatabase(t *testing.T) {
	dir := desktopHome(t)
	if err := os.WriteFile(filepath.Join(dir, desktopV2Database), []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ForeignDesktopServers(); err == nil || !strings.Contains(err.Error(), desktopV2Database) {
		t.Errorf("ForeignDesktopServers error = %v, want one naming %s", err, desktopV2Database)
	}
}

// Desktop 1.x before 2.0 keeps servers added in versions before 1.2.16 as
// plain URL strings. omac keeps them as they are, and treats one at its
// address as someone else's server.
func TestDesktopServerKeepsLegacyStringEntries(t *testing.T) {
	dir := desktopHome(t)
	file, _ := writeV1Record(t, dir, map[string]any{"list": []any{"http://example.test:4096"}})
	if _, err := RegisterDesktopServer(testServer("/work/proj")); err != nil {
		t.Fatal(err)
	}
	rec, _ := readJSONFileRecord(t, file)
	list := rec["list"].([]any)
	if len(list) != 2 || list[0] != "http://example.test:4096" {
		t.Errorf("list = %v, want the string entry kept first", list)
	}
	if err := RemoveDesktopServer(testURL, "pw"); err != nil {
		t.Fatal(err)
	}
	if rec, _ := readJSONFileRecord(t, file); !reflect.DeepEqual(rec["list"], []any{"http://example.test:4096"}) {
		t.Errorf("list after removal = %v", rec["list"])
	}

	writeV1Record(t, dir, map[string]any{"list": []any{testURL}})
	if _, err := RegisterDesktopServer(testServer("/work/proj")); !errors.Is(err, ErrForeignServer) {
		t.Errorf("RegisterDesktopServer error = %v, want ErrForeignServer for a string entry at its URL", err)
	}
	if foreign, _ := ForeignDesktopServers(); !foreign[testURL] {
		t.Errorf("ForeignDesktopServers = %v, want %s", foreign, testURL)
	}
}
