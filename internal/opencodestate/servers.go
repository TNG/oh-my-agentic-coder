package opencodestate

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/registry"

	_ "modernc.org/sqlite" // registers the "sqlite" driver
)

// Up to 2.5, the Desktop keeps its server list in the "server" entry of the
// "opencode.global.dat" storage namespace. Desktop 1.x stores each
// namespace as a JSON file of that name in its data dir, Desktop 2.x as
// rows of the "state" table in drafts.sqlite there (2.x imports and
// deletes the JSON files on startup). Both read the entry again when a
// window loads, so a written entry shows up after a reload. Desktop 2.6
// and later get the server through omac's plugin instead (see rune.go).
const (
	desktopNamespace   = "opencode.global.dat"
	desktopServerKey   = "server"
	desktopV2Database  = "drafts.sqlite"
	desktopBusyTimeout = 5 * time.Second
)

// DesktopServerNamePrefix starts the name of every server omac lists in
// the Desktop. A listed server without it was added by someone else, so
// omac does not take its address over.
const DesktopServerNamePrefix = "omac: "

// DesktopServer is a server entry omac lists in OpenCode Desktop, with
// the one project folder it serves.
type DesktopServer struct {
	URL       string // e.g. http://127.0.0.1:4097
	Password  string // basic-auth password; the Desktop's user name is "opencode"
	Name      string // shown in the Desktop; starts with DesktopServerNamePrefix
	Directory string // project folder listed under the server
	// ProjectID is the server's project ID for Directory. Desktop 2.x lists
	// projects by ID; without one it can show only a project the server
	// already knew. "" when unknown.
	ProjectID string
}

// desktopStore is one place a Desktop up to 2.5 keeps its server list.
type desktopStore interface {
	// update applies change to the "server" record and saves the record
	// when change reports a modification. A missing record is empty; on an
	// error from change the store is left unchanged.
	update(change func(rec map[string]any) (bool, error)) error
	read() (map[string]any, error)
	String() string
}

// ErrForeignServer reports that a Desktop already lists a server at the
// URL under a name omac does not use, so the entry is someone else's.
var ErrForeignServer = errors.New("OpenCode Desktop already lists a server at this address that omac did not add")

// Listing tells where RegisterDesktopServer listed a server.
type Listing struct {
	Stores []string // the stores written; none when no Desktop state exists yet
	// Plugin is set when a Desktop 2.6+ store was written, which shows the
	// server as stopped unless RefreshDesktopServer runs.
	Plugin bool
}

// RegisterDesktopServer lists s in every installed OpenCode Desktop. In a
// Desktop up to 2.5 it replaces an earlier omac entry with the same URL; a
// store that lists the URL under another name is left unchanged and
// reported with ErrForeignServer.
func RegisterDesktopServer(s DesktopServer) (Listing, error) {
	var l Listing
	var errs []error
	for _, rs := range runeStores() {
		if err := rs.put(s); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", rs, err))
			continue
		}
		l.Stores = append(l.Stores, rs.String())
		l.Plugin = true
	}
	errs = append(errs, forEachStore(func(st desktopStore) error {
		err := st.update(func(rec map[string]any) (bool, error) {
			if listsForeignServer(rec, s.URL) {
				return false, ErrForeignServer
			}
			return true, addServer(rec, s)
		})
		if err == nil {
			l.Stores = append(l.Stores, st.String())
		}
		return err
	}))
	return l, errors.Join(errs...)
}

// RemoveDesktopServer removes the server at addr, and the folders listed
// under it, from every installed OpenCode Desktop. Only an entry with
// the given password is removed, so an entry someone else added at the
// same address stays.
func RemoveDesktopServer(addr, password string) error {
	var errs []error
	for _, rs := range runeStores() {
		if err := rs.remove(addr, password); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", rs, err))
		}
	}
	errs = append(errs, forEachStore(func(st desktopStore) error {
		return st.update(func(rec map[string]any) (bool, error) {
			return removeServer(rec, addr, password)
		})
	}))
	return errors.Join(errs...)
}

// forEachStore runs fn on every store of a Desktop up to 2.5, holding a
// lock in omac's config dir: the Desktop 1.x file has no lock of its own,
// and two omac processes stopping at once (e.g. both in a closed terminal)
// would otherwise lose one removal. Errors are joined, prefixed with the
// store.
func forEachStore(fn func(desktopStore) error) error {
	run := func() error {
		var errs []error
		for _, st := range desktopStores() {
			if err := fn(st); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", st, err))
			}
		}
		return errors.Join(errs...)
	}
	dir := registry.GlobalDir()
	if dir == "" {
		return run()
	}
	return registry.WithLockAt(dir, filepath.Join(dir, "opencode-desktop.lock"), run)
}

// ForeignDesktopServers returns the URLs (see canonicalServerURL) of servers
// listed in an installed OpenCode Desktop under a name without
// DesktopServerNamePrefix, i.e. entries omac did not add. The error names
// the stores it could not read; the URLs from the others are still returned.
func ForeignDesktopServers() (map[string]bool, error) {
	out := map[string]bool{}
	entries, err := listedEntries()
	for _, entry := range entries {
		if u := serverURL(entry.raw); u != "" && !addedByOmac(entry.raw) {
			out[u] = true
		}
	}
	return out, err
}

type listedDesktopEntry struct {
	raw        any
	directory  string
	updated    int64
	stopped    bool
	fromPlugin bool
}

// listedEntries returns the server entries (see serverHTTP) of every
// Desktop store. The error names the stores it could not read; the entries
// of the others are still returned.
func listedEntries() ([]listedDesktopEntry, error) {
	var out []listedDesktopEntry
	var errs []error
	for _, st := range desktopStores() {
		rec, err := st.read()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", st, err))
			continue
		}
		list, _ := rec["list"].([]any)
		lastProject, _ := rec["lastProject"].(map[string]any)
		for _, item := range list {
			addr, _ := serverHTTP(item)["url"].(string)
			dir, _ := lastProject[addr].(string)
			out = append(out, listedDesktopEntry{raw: item, directory: dir})
		}
	}
	for _, rs := range runeStores() {
		listed, err := rs.list()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", rs, err))
			continue
		}
		for _, l := range listed {
			out = append(out, listedDesktopEntry{
				raw: map[string]any{
					"type":        "http",
					"http":        map[string]any{"url": l.file.URL, "password": l.file.Password},
					"displayName": l.file.Name,
				},
				directory:  l.file.Directory,
				updated:    l.file.Updated,
				stopped:    l.file.Stopped,
				fromPlugin: true,
			})
		}
	}
	return out, errors.Join(errs...)
}

// ListedServer is a server entry omac added to an installed OpenCode
// Desktop.
type ListedServer struct {
	URL       string // as stored, so RemoveDesktopServer matches it
	Password  string
	Name      string
	Directory string
	// Updated is the Unix-millisecond heartbeat from Desktop 2.6.4+ stores
	// (0 for Desktops up to 2.5).
	Updated int64
	// Stopped is true for a cleanly stopped Desktop 2.6.4+ entry (password cleared).
	Stopped bool
	// FromPlugin is true when the entry comes from a Desktop 2.6.4+ plugin-data file.
	FromPlugin bool
}

// HeartbeatStale reports whether s carries a Desktop 2.6.4+ renewal timestamp
// older than RuneServerStaleAfter (cleanly stopped entries are not stale).
func (s ListedServer) HeartbeatStale() bool {
	return !s.Stopped && s.Updated > 0 && now().UnixMilli()-s.Updated > RuneServerStaleAfter.Milliseconds()
}

// OmacDesktopServers returns the entries omac added (named with
// DesktopServerNamePrefix and carrying a password, or cleanly stopped in
// Desktop 2.6.4+) across all installed Desktops, deduplicated.
func OmacDesktopServers() ([]ListedServer, error) {
	var out []ListedServer
	type dedupKey struct {
		addr    string
		pw      string
		stopped bool
		dir     string
	}
	idxByKey := map[dedupKey]int{}
	entries, err := listedEntries()
	for _, entry := range entries {
		addr, _ := serverHTTP(entry.raw)["url"].(string)
		pw := serverPassword(entry.raw)
		if !addedByOmac(entry.raw) || addr == "" || (!entry.stopped && pw == "") {
			continue
		}
		key := dedupKey{addr: addr, pw: pw, stopped: entry.stopped}
		if entry.stopped {
			key.dir = entry.directory
		}
		if idx, ok := idxByKey[key]; ok {
			if entry.fromPlugin {
				out[idx].FromPlugin = true
			}
			if entry.updated > out[idx].Updated {
				out[idx].Updated = entry.updated
				if entry.directory != "" {
					out[idx].Directory = entry.directory
				}
				if name := serverDisplayName(entry.raw); name != "" {
					out[idx].Name = name
				}
			} else if out[idx].Directory == "" && entry.directory != "" {
				out[idx].Directory = entry.directory
			}
			continue
		}
		idxByKey[key] = len(out)
		out = append(out, ListedServer{
			URL:        addr,
			Password:   pw,
			Name:       serverDisplayName(entry.raw),
			Directory:  entry.directory,
			Updated:    entry.updated,
			Stopped:    entry.stopped,
			FromPlugin: entry.fromPlugin,
		})
	}
	return out, err
}

// addedByOmac reports whether a list entry carries the name omac gives
// its servers.
func addedByOmac(entry any) bool {
	return strings.HasPrefix(serverDisplayName(entry), DesktopServerNamePrefix)
}

// listsForeignServer reports whether rec lists addr under a name omac
// does not use.
func listsForeignServer(rec map[string]any, addr string) bool {
	list, _ := rec["list"].([]any)
	for _, entry := range list {
		if serverURL(entry) == canonicalServerURL(addr) && !addedByOmac(entry) {
			return true
		}
	}
	return false
}

// desktopStores returns the server-list stores of every data dir on disk
// of a Desktop up to 2.5 (see runeStores for 2.6+). A symlink in place of a
// store is skipped, so a link planted there cannot point omac's write at
// another file.
func desktopStores() []desktopStore {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	var out []desktopStore
	for _, dir := range existingDesktopDirs(home) {
		if db := filepath.Join(dir, desktopV2Database); isRegularFile(db) && hasStateTable(db) {
			out = append(out, sqliteStore{path: db})
		}
		if file := filepath.Join(dir, desktopNamespace); isRegularFile(file) {
			out = append(out, jsonFileStore{path: file})
		}
	}
	return out
}

func isRegularFile(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular()
}

// addServer adds s to a Desktop "server" record. Fields of both Desktop
// generations are written; each ignores the ones it does not know.
//   - list: the server entries, keyed by URL.
//   - projects: folders listed per server URL. 1.x shows these; 2.x
//     turns them into usedProjectIDs once the server lists the project.
//   - lastProject (1.x) / lastProjectID (2.x): the folder opened first.
//   - usedProjectIDs (2.x): projects shown for the server.
//   - hidden (2.x): servers hidden from Home.
//
// A field of an unexpected type is an error rather than replaced, so a
// record omac does not understand is never overwritten.
func addServer(rec map[string]any, s DesktopServer) error {
	list, err := listField(rec)
	if err != nil {
		return err
	}
	fields := map[string]map[string]any{}
	for _, name := range []string{"projects", "lastProject", "usedProjectIDs", "lastProjectID", "hidden"} {
		if fields[name], err = mapField(rec, name); err != nil {
			return err
		}
	}
	rec["list"] = append(withoutServer(list, s.URL, nil), map[string]any{
		"type":        "http",
		"http":        map[string]any{"url": s.URL, "password": s.Password},
		"displayName": s.Name,
	})
	fields["projects"][s.URL] = []any{map[string]any{"worktree": s.Directory, "expanded": true}}
	fields["lastProject"][s.URL] = s.Directory
	if s.ProjectID != "" {
		fields["usedProjectIDs"][s.URL] = []any{s.ProjectID}
		fields["lastProjectID"][s.URL] = s.ProjectID
	}
	delete(fields["hidden"], s.URL)
	for name, m := range fields {
		rec[name] = m
	}
	return nil
}

// serverScopedFields are the record fields keyed by server URL.
var serverScopedFields = []string{"projects", "lastProject", "recentlyClosed", "usedProjectIDs", "lastProjectID", "hostnames", "hidden"}

// removeServer removes the entry at addr with the given password and, when
// that leaves no entry for addr, everything stored per that URL. Without
// such an entry rec stays unchanged, so the history of a server someone
// else once listed at that address survives. It reports whether rec
// changed.
func removeServer(rec map[string]any, addr, password string) (bool, error) {
	list, err := listField(rec)
	if err != nil {
		return false, err
	}
	kept := withoutServer(list, addr, &password)
	if len(kept) == len(list) {
		return false, nil
	}
	rec["list"] = kept
	for _, entry := range kept {
		if serverURL(entry) == canonicalServerURL(addr) {
			return true, nil
		}
	}
	for _, name := range serverScopedFields {
		if m, ok := rec[name].(map[string]any); ok {
			for key := range m {
				if canonicalServerURL(key) == canonicalServerURL(addr) {
					delete(m, key)
				}
			}
		}
	}
	return true, nil
}

// withoutServer drops the entries for addr from list; with password set,
// only those carrying that password.
func withoutServer(list []any, addr string, password *string) []any {
	out := make([]any, 0, len(list))
	for _, entry := range list {
		if serverURL(entry) == canonicalServerURL(addr) && (password == nil || serverPassword(entry) == *password) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

// listField returns rec["list"]; missing is empty, another type an error.
func listField(rec map[string]any) ([]any, error) {
	v, ok := rec["list"]
	if !ok || v == nil {
		return nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("the server list is not a list; leaving it unchanged")
	}
	return list, nil
}

// mapField returns rec[name]; missing is empty, another type an error.
func mapField(rec map[string]any, name string) (map[string]any, error) {
	v, ok := rec[name]
	if !ok || v == nil {
		return map[string]any{}, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("the %q field is not an object; leaving the server list unchanged", name)
	}
	return m, nil
}

// serverHTTP returns the connection fields of a list entry, which the
// Desktop stores as {"type":"http","http":{"url",…}}, as a bare
// {"url",…} (older builds), or as a URL string.
func serverHTTP(entry any) map[string]any {
	switch e := entry.(type) {
	case string:
		return map[string]any{"url": e}
	case map[string]any:
		if h, ok := e["http"].(map[string]any); ok {
			return h
		}
		return e
	}
	return nil
}

// serverURL returns the entry's URL in canonical form.
func serverURL(entry any) string {
	u, _ := serverHTTP(entry)["url"].(string)
	return canonicalServerURL(u)
}

// canonicalServerURL makes addresses of the same server compare equal: the
// loopback names localhost, 127.0.0.1 and ::1 become 127.0.0.1, a missing
// port becomes the scheme's default, and trailing slashes are dropped. The
// Desktop always stores a scheme. An unparsable URL is only trimmed.
func canonicalServerURL(raw string) string {
	trimmed := strings.TrimRight(raw, "/")
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return trimmed
	}
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[strings.ToLower(u.Scheme)]
	}
	if host == "localhost" || net.ParseIP(host).IsLoopback() {
		host = "127.0.0.1"
	}
	return strings.ToLower(u.Scheme) + "://" + net.JoinHostPort(host, port) + u.Path
}

func serverPassword(entry any) string {
	p, _ := serverHTTP(entry)["password"].(string)
	return p
}

func serverDisplayName(entry any) string {
	if e, ok := entry.(map[string]any); ok {
		name, _ := e["displayName"].(string)
		return name
	}
	return ""
}

// decodeRecord parses a stored record, keeping numbers exact so values
// omac does not touch are written back unchanged.
func decodeRecord(raw []byte) (map[string]any, error) {
	rec := map[string]any{}
	if len(bytes.TrimSpace(raw)) == 0 {
		return rec, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&rec); err != nil {
		return nil, fmt.Errorf("parse the %q entry: %w", desktopServerKey, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("parse the %q entry: unexpected data after the record", desktopServerKey)
	}
	if rec == nil {
		rec = map[string]any{}
	}
	return rec, nil
}

// jsonFileStore is Desktop 1.x's electron-store file. It holds one JSON
// object; the "server" value is usually the record encoded as a JSON
// string, which is how it is written back unless it was a plain object.
type jsonFileStore struct{ path string }

func (s jsonFileStore) String() string { return s.path }

func (s jsonFileStore) load() (top map[string]json.RawMessage, rec map[string]any, asObject bool, err error) {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return nil, nil, false, err
	}
	top = map[string]json.RawMessage{}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &top); err != nil {
			return nil, nil, false, fmt.Errorf("parse: %w", err)
		}
	}
	if top == nil { // the file holds null
		top = map[string]json.RawMessage{}
	}
	v, ok := top[desktopServerKey]
	if !ok {
		return top, map[string]any{}, false, nil
	}
	asObject = bytes.HasPrefix(bytes.TrimSpace(v), []byte("{"))
	rec, err = decodeRecord(unwrapValue(v))
	return top, rec, asObject, err
}

func (s jsonFileStore) read() (map[string]any, error) {
	_, rec, _, err := s.load()
	return rec, err
}

func (s jsonFileStore) update(change func(map[string]any) (bool, error)) error {
	top, rec, asObject, err := s.load()
	if err != nil {
		return err
	}
	changed, err := change(rec)
	if err != nil || !changed {
		return err
	}
	value, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if !asObject {
		if value, err = json.Marshal(string(value)); err != nil {
			return err
		}
	}
	top[desktopServerKey] = value
	out, err := json.MarshalIndent(top, "", "\t")
	if err != nil {
		return err
	}
	return replaceFile(s.path, out)
}

// replaceFile atomically replaces the regular file at path, keeping its mode.
func replaceFile(path string, data []byte) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("not a regular file, refusing to write it")
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".omac-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(fi.Mode().Perm()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// sqliteStore is Desktop 2.x's drafts.sqlite. The record is the value of
// the state row (name "opencode.global.dat", key "server").
type sqliteStore struct{ path string }

func (s sqliteStore) String() string { return s.path }

func openDesktopDB(path string) (*sql.DB, error) {
	return openDesktopDBWithTimeout(path, desktopBusyTimeout)
}

func openDesktopDBWithTimeout(path string, busyTimeout time.Duration) (*sql.DB, error) {
	// mode=rw: never create a database the Desktop did not. An immediate
	// transaction takes the write lock before reading, so a Desktop write
	// cannot land between omac's read and write. trusted_schema=OFF: the
	// database is not omac's, so its schema may not run functions with
	// side effects.
	dsn := url.URL{
		Scheme: "file",
		Path:   path, // escaped, e.g. "Application Support" → "Application%20Support"
		RawQuery: fmt.Sprintf("mode=rw&_txlock=immediate&_pragma=busy_timeout(%d)&_pragma=trusted_schema(OFF)",
			busyTimeout.Milliseconds()),
	}
	return sql.Open("sqlite", dsn.String())
}

// hasStateTable reports whether the database has Desktop 2.x's state table.
// A database it cannot read counts as having one, so the read error shows
// up where the store is used instead of the store going unnoticed.
func hasStateTable(path string) bool {
	db, err := openDesktopDB(path)
	if err != nil {
		return true
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*desktopBusyTimeout)
	defer cancel()
	var n int
	err = db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'state'`).Scan(&n)
	return err != nil || n == 1
}

const selectServerRecord = `SELECT value FROM state WHERE name = ? AND key = ?`

// queryRecord reads the record with q; a missing row or NULL is empty.
func queryRecord(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) (map[string]any, error) {
	var raw sql.NullString
	err := q.QueryRowContext(ctx, selectServerRecord, desktopNamespace, desktopServerKey).Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	return decodeRecord([]byte(raw.String))
}

func (s sqliteStore) read() (map[string]any, error) {
	db, err := openDesktopDB(s.path)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*desktopBusyTimeout)
	defer cancel()
	return queryRecord(ctx, db)
}

func (s sqliteStore) update(change func(map[string]any) (bool, error)) error {
	db, err := openDesktopDB(s.path)
	if err != nil {
		return err
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*desktopBusyTimeout)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rec, err := queryRecord(ctx, tx)
	if err != nil {
		return err
	}
	changed, err := change(rec)
	if err != nil || !changed {
		return err
	}
	encoded, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO state (name, key, value, updated_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (name, key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		desktopNamespace, desktopServerKey, string(encoded), time.Now().UnixMilli())
	if err != nil {
		return err
	}
	return tx.Commit()
}
