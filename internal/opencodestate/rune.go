package opencodestate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/plugin"
)

// OpenCode Desktop 2.6 and later is a new app with its own data folder. It
// keeps its state in opencode.sqlite, which it locks while running, and reads
// its server list only at startup. Instead of writing servers into that
// database, omac installs a Desktop plugin (plugin.DesktopPluginID) and keeps
// one file per served folder in the plugin's data folder; the plugin polls
// those files while Desktop runs. On startup registration, omac also performs
// a best-effort unhide of its server key in opencode.sqlite when Desktop is
// closed.
var runeAppIDs = []string{"rune-opencode", "rune-opencode.stable", "rune-opencode.beta"}

// runeDataCandidates lists where Desktop 2.6+ may keep its data folder:
// ~/Library/Application Support/<id> on macOS; on Linux the XDG data dir,
// most likely first, then the XDG config dir. Every platform's candidates
// are listed, as in desktopDataCandidates. Only folders the Desktop made
// are written to, and the plugin reads the one the Desktop uses.
func runeDataCandidates(home, appID string) []string {
	dirs := []string{filepath.Join(home, "Library", "Application Support", appID)}
	if x := os.Getenv("XDG_DATA_HOME"); x != "" {
		dirs = append(dirs, filepath.Join(x, appID))
	}
	dirs = append(dirs, filepath.Join(home, ".local", "share", appID))
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		dirs = append(dirs, filepath.Join(x, appID))
	}
	return append(dirs, filepath.Join(home, ".config", appID))
}

func existingRuneDirs(home string) []string {
	return existingDirs(home, runeAppIDs, runeDataCandidates)
}

// InstallDesktopPlugin writes omac's plugin into every Desktop 2.6.4+ data
// folder on disk, replacing a copy that differs. It returns the plugin folders
// it wrote. The Desktop loads a new or changed plugin on its next start and
// asks the user to enable it first.
func InstallDesktopPlugin() ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, nil
	}
	files := plugin.DesktopPluginFiles()
	var written []string
	var errs []error
	for _, dataDir := range existingRuneDirs(home) {
		dir := filepath.Join(dataDir, "plugins", plugin.DesktopPluginID)
		changed, err := installFiles(dataDir, dir, files)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", dir, err))
		}
		// A half-written plugin is reported by its error only, not as installed.
		if changed && err == nil {
			written = append(written, dir)
		}
	}
	return written, errors.Join(errs...)
}

func installFiles(base, dir string, files map[string][]byte) (bool, error) {
	if err := realDirs(base, dir, 0o755); err != nil {
		return false, err
	}
	changed := false
	for name, data := range files {
		path := filepath.Join(dir, name)
		if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() {
			if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
				continue
			}
		}
		if err := writeFileAtomic(path, data, 0o644); err != nil {
			return changed, err
		}
		changed = true
	}
	return changed, nil
}

// realDirs checks that dir and the folders between base and it are real
// directories, not symlinks, so a link planted there cannot point omac's
// writes at another folder. With perm != 0 it creates the missing ones.
func realDirs(base, dir string, perm os.FileMode) error {
	rel, err := filepath.Rel(base, dir)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return fmt.Errorf("%s is not inside %s", dir, base)
	}
	path := base
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		path = filepath.Join(path, part)
		if perm != 0 {
			if err := os.Mkdir(path, perm); err != nil && !errors.Is(err, fs.ErrExist) {
				return err
			}
		}
		if fi, err := os.Lstat(path); err != nil {
			return err
		} else if !fi.IsDir() {
			return fmt.Errorf("%s is not a directory, refusing to write into it", path)
		}
	}
	return nil
}

// writeFileAtomic replaces path with data. A symlink at path is replaced,
// not followed.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".omac-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// runeStore is the folder of server files that omac's plugin lists, in one
// Desktop 2.6+ data folder. Each served folder has its own file,
// servers/<key>.json (see runeServerKey), written atomically. Cleanly stopped
// runs keep their file with stopped=true (and no password) so Desktop keeps
// open session tabs and the next omac serve can reuse the port.
type runeStore struct{ dataDir string }

func runeStores() []runeStore {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	var out []runeStore
	for _, dir := range existingRuneDirs(home) {
		out = append(out, runeStore{dataDir: dir})
	}
	return out
}

func (s runeStore) dir() string {
	return filepath.Join(s.dataDir, "plugin-data", plugin.DesktopPluginID, "servers")
}

func (s runeStore) String() string { return s.dir() }

// runeServerFile is one server file. Keep it in sync with
// assets/desktop/servers.js.
type runeServerFile struct {
	// Key is the plugin's id for the server (see runeServerKey). It follows
	// the folder, so the Desktop keeps a folder's sessions and pinned
	// projects under one server across omac serve runs on different ports.
	Key       string `json:"key"`
	Name      string `json:"name"`
	URL       string `json:"url"`
	Password  string `json:"password,omitempty"`
	Directory string `json:"directory,omitempty"`
	// Project is the server's project ID for Directory ("global" for a
	// folder outside any git repository; "" when unknown). The plugin's
	// window half uses it to decide how to list the folder (init.js).
	Project string `json:"project,omitempty"`
	// Updated is when omac serve last confirmed it runs (or stopped), in Unix
	// milliseconds (see RefreshDesktopServer). The plugin shows a server
	// whose file is older than its staleness limit as stopped, so one that
	// omac serve left behind after a crash does not look reachable.
	Updated int64 `json:"updated"`
	// Stopped is true after a clean omac serve exit (password cleared). The
	// plugin lists the server as stopped so Desktop keeps open session tabs.
	Stopped bool `json:"stopped,omitempty"`
}

// RuneServerStaleAfter is how old a Desktop 2.6+ server file's heartbeat
// may be before the Desktop plugin shows it as stopped (matches STALE_MS in
// assets/desktop/servers.js).
const RuneServerStaleAfter = 45 * time.Second

// now is the clock for runeServerFile.Updated; tests replace it.
var now = time.Now

// runeKeyPattern is the shape of a server file key accepted by the plugin
// (assets/desktop/servers.js: KEY), preventing path traversal when reading
// keys from disk.
var runeKeyPattern = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// readRegularFile reads path only when it is a regular file (never following symlinks).
func readRegularFile(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return os.ReadFile(path)
}

func (s runeStore) keyPath(key string) string {
	return filepath.Join(s.dir(), key+".json")
}

// writeEntry writes the running server file of sv, stamped now.
func (s runeStore) writeEntry(sv DesktopServer) (string, error) {
	if err := realDirs(s.dataDir, s.dir(), 0o700); err != nil {
		return "", err
	}
	key := runeServerKey(sv)
	data, err := json.Marshal(runeServerFile{
		Key:       key,
		Name:      sv.Name,
		URL:       sv.URL,
		Password:  sv.Password,
		Directory: sv.Directory,
		Project:   sv.ProjectID,
		Updated:   now().UnixMilli(),
	})
	if err != nil {
		return "", err
	}
	return key, writeFileAtomic(s.keyPath(key), data, 0o600)
}

// put registers sv on startup: writes <key>.json, removes any earlier alias
// file for the same folder, and performs a best-effort unhide in opencode.sqlite.
func (s runeStore) put(sv DesktopServer) error {
	key, err := s.writeEntry(sv)
	if err != nil {
		return err
	}
	s.removeOtherFilesForFolder(key, sv.Directory)
	s.unhide(key)
	return nil
}

const (
	runeDesktopDatabase   = "opencode.sqlite"
	runeUnhideBusyTimeout = 50 * time.Millisecond
)

// unhide removes "omac:<key>" from Desktop 2.6.4+'s hidden-server map in
// opencode.sqlite when the database is present and not locked. Desktop holds
// an exclusive lock while running, so this is best-effort: it silently skips
// when locked, missing, or not hidden.
func (s runeStore) unhide(key string) {
	path := filepath.Join(s.dataDir, runeDesktopDatabase)
	if !isRegularFile(path) {
		return
	}
	db, err := openDesktopDBWithTimeout(path, runeUnhideBusyTimeout)
	if err != nil {
		return
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 4*runeUnhideBusyTimeout)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer tx.Rollback()
	rec, err := queryRecord(ctx, tx)
	if err != nil {
		return
	}
	hidden, ok := rec["hidden"].(map[string]any)
	if !ok {
		return
	}
	entryID := plugin.DesktopPluginID + ":" + key
	if _, exists := hidden[entryID]; !exists {
		return
	}
	delete(hidden, entryID)
	encoded, err := json.Marshal(rec)
	if err != nil {
		return
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE state SET value = ?, updated_at = ? WHERE name = ? AND key = ?`,
		string(encoded), now().UnixMilli(), desktopNamespace, desktopServerKey,
	); err != nil {
		return
	}
	// Desktop 2.7+ caches a startup snapshot in the boot table on clean quit
	// and trusts it only while the SQLite header's application_id matches the
	// generation stamped inside boot (boot_record::unstamp). Incrementing
	// application_id forces Desktop to rebuild boot from the updated state
	// table on next launch while keeping the boot row intact (preserving
	// Kind::JournalOwner for crash-recovery draft replay).
	var gen int64
	if err := tx.QueryRowContext(ctx, `PRAGMA application_id`).Scan(&gen); err != nil {
		return
	}
	nextGen := int32(uint32(gen) + 1)
	if _, err := tx.ExecContext(ctx, fmt.Sprintf(`PRAGMA application_id = %d`, nextGen)); err != nil {
		return
	}
	_ = tx.Commit()
}

// removeOtherFilesForFolder drops any earlier file for the same folder (such
// as a legacy <instance>.json or an entry written under a different path casing
// or symlink alias), leaving <key>.json intact.
func (s runeStore) removeOtherFilesForFolder(key, dir string) {
	wantName := key + ".json"
	listed, err := s.list()
	if err != nil {
		return
	}
	for _, l := range listed {
		if l.name != wantName && (l.file.Key == key || runeFileMatchesDir(l.file, dir)) {
			_ = os.Remove(filepath.Join(s.dir(), l.name))
		}
	}
}

// touch stamps the server file of sv now. A file that is gone, stopped, or
// replaced by another run is left untouched.
func (s runeStore) touch(sv DesktopServer) error {
	if err := realDirs(s.dataDir, s.dir(), 0); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	key := runeServerKey(sv)
	path := s.keyPath(key)
	raw, err := readRegularFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	var existing runeServerFile
	if json.Unmarshal(raw, &existing) != nil {
		return nil
	}
	if existing.Stopped || canonicalServerURL(existing.URL) != canonicalServerURL(sv.URL) || existing.Password != sv.Password {
		return nil
	}
	_, err = s.writeEntry(sv)
	return err
}

func (f runeServerFile) asStopped(key string, updated int64) runeServerFile {
	return runeServerFile{
		Key:       key,
		Name:      f.Name,
		URL:       f.URL,
		Directory: f.Directory,
		Project:   f.Project,
		Updated:   updated,
		Stopped:   true,
	}
}

// stop marks sv's server file as cleanly stopped and clears its password,
// keeping the URL so the next omac serve in the same folder can reuse its
// port. A file that is gone or belongs to another run is left untouched.
func (s runeStore) stop(sv DesktopServer) error {
	if err := realDirs(s.dataDir, s.dir(), 0); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	key := runeServerKey(sv)
	path := s.keyPath(key)
	raw, err := readRegularFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	var existing runeServerFile
	if json.Unmarshal(raw, &existing) != nil {
		return nil
	}
	if existing.Stopped || canonicalServerURL(existing.URL) != canonicalServerURL(sv.URL) || existing.Password != sv.Password {
		return nil
	}
	data, err := json.Marshal(existing.asStopped(key, now().UnixMilli()))
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data, 0o600)
}

// markStopped rewrites any non-stopped server file matching (addr, password)
// into a cleanly stopped <key>.json without its password.
func (s runeStore) markStopped(addr, password string) error {
	listed, err := s.list()
	if err != nil {
		return err
	}
	var errs []error
	for _, l := range listed {
		if l.file.Stopped || canonicalServerURL(l.file.URL) != canonicalServerURL(addr) || l.file.Password != password {
			continue
		}
		key := l.file.Key
		if !runeKeyPattern.MatchString(key) {
			key = runeServerKey(DesktopServer{Directory: l.file.Directory, URL: l.file.URL})
		}
		target := s.keyPath(key)
		if l.name != key+".json" {
			if raw, rerr := readRegularFile(target); rerr == nil {
				var existing runeServerFile
				if json.Unmarshal(raw, &existing) == nil && (!existing.Stopped || existing.Updated >= l.file.Updated) {
					if err := os.Remove(filepath.Join(s.dir(), l.name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
						errs = append(errs, err)
					}
					continue
				}
			}
		}
		data, err := json.Marshal(l.file.asStopped(key, l.file.Updated))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err := writeFileAtomic(target, data, 0o600); err != nil {
			errs = append(errs, err)
			continue
		}
		if l.name != key+".json" {
			if err := os.Remove(filepath.Join(s.dir(), l.name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// runeListed is a server file and its name.
type runeListed struct {
	name string
	file runeServerFile
}

// list returns the server files. A missing folder holds none; a file that
// cannot be read, e.g. one removed meanwhile, or that is not a server file
// is left out, as the plugin does.
func (s runeStore) list() ([]runeListed, error) {
	if err := realDirs(s.dataDir, s.dir(), 0); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	entries, err := os.ReadDir(s.dir())
	if err != nil {
		return nil, err
	}
	var out []runeListed
	for _, e := range entries {
		if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(s.dir(), e.Name()))
		if err != nil {
			continue
		}
		var f runeServerFile
		if json.Unmarshal(raw, &f) != nil || f.URL == "" {
			continue
		}
		out = append(out, runeListed{name: e.Name(), file: f})
	}
	return out, nil
}

func (s runeStore) removeWhere(match func(runeServerFile) bool) (bool, error) {
	listed, err := s.list()
	if err != nil {
		return false, err
	}
	removed := false
	var errs []error
	for _, l := range listed {
		if !match(l.file) {
			continue
		}
		if err := os.Remove(filepath.Join(s.dir(), l.name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
			continue
		}
		removed = true
	}
	return removed, errors.Join(errs...)
}

// remove removes the server files for addr with the given password.
func (s runeStore) remove(addr, password string) error {
	_, err := s.removeWhere(func(f runeServerFile) bool {
		return canonicalServerURL(f.URL) == canonicalServerURL(addr) && f.Password == password
	})
	return err
}

// removeForDir removes server files in s matching dir, addr, and password.
func (s runeStore) removeForDir(dir, addr, password string) (bool, error) {
	return s.removeWhere(func(f runeServerFile) bool {
		return runeFileMatchesDir(f, dir) && canonicalServerURL(f.URL) == canonicalServerURL(addr) && f.Password == password
	})
}

// removeStoppedByDir removes every stopped server file in s for dir,
// leaving live (non-stopped) entries untouched.
func (s runeStore) removeStoppedByDir(dir string) (bool, error) {
	return s.removeWhere(func(f runeServerFile) bool {
		return f.Stopped && runeFileMatchesDir(f, dir)
	})
}

func runeFileMatchesDir(f runeServerFile, dir string) bool {
	if dir == "" {
		return false
	}
	if f.Key != "" && f.Key == runeServerKey(DesktopServer{Directory: dir}) {
		return true
	}
	if f.Directory == "" {
		return false
	}
	if f.Directory == dir {
		return true
	}
	fi1, err1 := os.Stat(f.Directory)
	fi2, err2 := os.Stat(dir)
	return err1 == nil && err2 == nil && os.SameFile(fi1, fi2)
}

func loopbackURLPort(raw string) (int, bool) {
	u, err := url.Parse(raw)
	if err != nil || strings.ToLower(u.Scheme) != "http" || u.Hostname() != "127.0.0.1" {
		return 0, false
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil || p < 1 || p > 65535 {
		return 0, false
	}
	return p, true
}

// runeServerKey is the plugin's id for sv (runeServerFile.Key): a hash of
// its folder, or of its URL when it has none.
func runeServerKey(sv DesktopServer) string {
	key := sv.Directory
	if key == "" {
		key = canonicalServerURL(sv.URL)
	}
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:8])
}

// RefreshDesktopServer records that s still runs, in every Desktop 2.6+
// store that lists it. omac serve calls it periodically while it runs;
// Desktops up to 2.5 need no such refresh. It takes no lock, so a stuck
// omac process cannot hold it up.
func RefreshDesktopServer(s DesktopServer) error {
	var errs []error
	for _, rs := range runeStores() {
		if err := rs.touch(s); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", rs, err))
		}
	}
	return errors.Join(errs...)
}

// StopDesktopServer marks s as cleanly stopped (clearing its password) in
// every Desktop 2.6+ store so open session tabs stay intact, and removes it
// from Desktops up to 2.5 (which have no stopped state).
func StopDesktopServer(s DesktopServer) error {
	var errs []error
	for _, rs := range runeStores() {
		if err := rs.stop(s); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", rs, err))
		}
	}
	errs = append(errs, forEachStore(func(st desktopStore) error {
		return st.update(func(rec map[string]any) (bool, error) {
			return removeServer(rec, s.URL, s.Password)
		})
	}))
	return errors.Join(errs...)
}

// MarkDesktopServerStopped rewrites a non-stopped Desktop 2.6+ entry matching
// (addr, password) into a cleanly stopped entry without its password, and
// removes any matching dead entry from Desktops up to 2.5.
func MarkDesktopServerStopped(addr, password string) error {
	var errs []error
	for _, rs := range runeStores() {
		if err := rs.markStopped(addr, password); err != nil {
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

// RuneDesktopServersForDir returns the Desktop 2.6+ server entries for dir
// across all installed Rune channels.
func RuneDesktopServersForDir(dir string) ([]ListedServer, error) {
	var out []ListedServer
	var errs []error
	for _, rs := range runeStores() {
		listed, err := rs.list()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", rs, err))
			continue
		}
		for _, l := range listed {
			if !runeFileMatchesDir(l.file, dir) {
				continue
			}
			out = append(out, ListedServer{
				URL:        l.file.URL,
				Password:   l.file.Password,
				Name:       l.file.Name,
				Directory:  l.file.Directory,
				Updated:    l.file.Updated,
				Stopped:    l.file.Stopped,
				FromPlugin: true,
			})
		}
	}
	return out, errors.Join(errs...)
}

// RemoveRuneDesktopServerForDir removes Desktop 2.6+ server files matching
// dir, addr, and password from every installed Rune channel without touching
// other folders or legacy Desktop <= 2.5 stores.
func RemoveRuneDesktopServerForDir(dir, addr, password string) (bool, error) {
	removed := false
	var errs []error
	for _, rs := range runeStores() {
		r, err := rs.removeForDir(dir, addr, password)
		if r {
			removed = true
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", rs, err))
		}
	}
	return removed, errors.Join(errs...)
}

// RemoveStoppedDesktopServerByDir removes stopped Desktop 2.6+ server files
// for dir from every installed Rune channel, leaving live entries untouched.
func RemoveStoppedDesktopServerByDir(dir string) (bool, error) {
	removed := false
	var errs []error
	for _, rs := range runeStores() {
		r, err := rs.removeStoppedByDir(dir)
		if r {
			removed = true
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", rs, err))
		}
	}
	return removed, errors.Join(errs...)
}

// SavedDesktopServerPort returns the port recorded for dir in any installed
// Desktop 2.6+ plugin-data folder. When multiple channels hold an entry for
// dir, the most recently updated entry wins.
func SavedDesktopServerPort(dir string) (int, bool) {
	var bestPort int
	var bestUpdated int64
	found := false
	for _, rs := range runeStores() {
		listed, err := rs.list()
		if err != nil {
			continue
		}
		for _, l := range listed {
			if !runeFileMatchesDir(l.file, dir) {
				continue
			}
			port, ok := loopbackURLPort(l.file.URL)
			if !ok {
				continue
			}
			if !found || l.file.Updated > bestUpdated {
				bestPort = port
				bestUpdated = l.file.Updated
				found = true
			}
		}
	}
	return bestPort, found
}

// SavedDesktopServerPorts returns the ports currently recorded in Desktop 2.6+
// plugin-data folders, mapped to their folder path (empty when unknown).
func SavedDesktopServerPorts() map[int]string {
	out := map[int]string{}
	for _, rs := range runeStores() {
		listed, err := rs.list()
		if err != nil {
			continue
		}
		for _, l := range listed {
			if port, ok := loopbackURLPort(l.file.URL); ok {
				if _, seen := out[port]; !seen {
					out[port] = l.file.Directory
				}
			}
		}
	}
	return out
}
