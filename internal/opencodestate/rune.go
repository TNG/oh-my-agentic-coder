package opencodestate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/plugin"
)

// OpenCode Desktop 2.6 and later is a new app with its own data folder. It
// keeps its state in a database that it locks while it runs, and it reads
// its server list only at startup, so omac cannot list a server there.
// Instead, omac installs a Desktop plugin (plugin.DesktopPluginID) into that
// folder and keeps one file per server in the plugin's data folder. The
// plugin polls these files and lists the servers while the Desktop runs.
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

// InstallDesktopPlugin writes omac's plugin into every Desktop 2.6+ data
// folder on disk, replacing a copy that differs. It returns the plugin
// folders it wrote. The Desktop loads a new or changed plugin on its next
// start and asks the user to enable it first.
func InstallDesktopPlugin() ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, nil
	}
	var written []string
	var errs []error
	for _, dataDir := range existingRuneDirs(home) {
		dir := filepath.Join(dataDir, "plugins", plugin.DesktopPluginID)
		changed, err := installFiles(dataDir, dir, plugin.DesktopPluginFiles())
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", dir, err))
		}
		if changed {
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
		if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
			continue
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
// Desktop 2.6+ data folder. It shows the files as a "server" record that
// holds only "list", so the code that edits the older Desktops' records
// edits it as well.
type runeStore struct{ dataDir string }

func (s runeStore) dir() string {
	return filepath.Join(s.dataDir, "plugin-data", plugin.DesktopPluginID, "servers")
}

func (s runeStore) String() string { return s.dir() }

// runeServerFile is one server file, servers/<id>.json; the plugin lists
// the server under <id>. Keep it in sync with assets/desktop/servers.js.
type runeServerFile struct {
	Name      string `json:"name"`
	URL       string `json:"url"`
	Password  string `json:"password,omitempty"`
	Directory string `json:"directory,omitempty"`
	// Project is the server's project ID for Directory ("global" for a
	// folder outside any git repository; "" when unknown). The plugin's
	// window half uses it to decide how to list the folder (init.js).
	Project string `json:"project,omitempty"`
	// Updated is when omac serve last confirmed it runs, in Unix
	// milliseconds (see RefreshDesktopServer). The plugin shows a server
	// whose file is older than its staleness limit as stopped, so one that
	// omac serve left behind after a crash does not look reachable.
	Updated int64 `json:"updated"`
}

// runeUpdatedKey holds a list entry's runeServerFile.Updated while the
// entry passes through the record code; an entry without it is stamped now.
const runeUpdatedKey = "omacUpdated"

// now is the clock for runeServerFile.Updated; tests replace it.
var now = time.Now

// load returns the servers as list entries and the file of each, by
// canonical URL. A missing folder holds no servers; a file that is not a
// server file is left out.
func (s runeStore) load() (list []any, files map[string]string, err error) {
	files = map[string]string{}
	if err := realDirs(s.dataDir, s.dir(), 0); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, files, nil
		}
		return nil, nil, err
	}
	entries, err := os.ReadDir(s.dir())
	if err != nil {
		return nil, nil, err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(s.dir(), e.Name()))
		if err != nil {
			return nil, nil, err
		}
		var f runeServerFile
		if json.Unmarshal(raw, &f) != nil || f.URL == "" {
			continue
		}
		files[canonicalServerURL(f.URL)] = e.Name()
		conn := map[string]any{"url": f.URL}
		if f.Password != "" {
			conn["password"] = f.Password
		}
		list = append(list, map[string]any{"type": "http", "http": conn, "displayName": f.Name, "directory": f.Directory, "project": f.Project, runeUpdatedKey: f.Updated})
	}
	return list, files, nil
}

func (s runeStore) read() (map[string]any, error) {
	list, _, err := s.load()
	if err != nil {
		return nil, err
	}
	return map[string]any{"list": list}, nil
}

func (s runeStore) update(change func(map[string]any) (bool, error)) error {
	list, files, err := s.load()
	if err != nil {
		return err
	}
	rec := map[string]any{"list": list}
	changed, err := change(rec)
	if err != nil || !changed {
		return err
	}
	list, err = listField(rec)
	if err != nil {
		return err
	}
	want := map[string][]byte{}
	for _, entry := range list {
		f := runeServerFile{
			Name:      serverDisplayName(entry),
			Password:  serverPassword(entry),
			Directory: entryField(rec, entry, "directory", "lastProject"),
			Project:   entryField(rec, entry, "project", "lastProjectID"),
			Updated:   now().UnixMilli(),
		}
		if e, ok := entry.(map[string]any); ok {
			if updated, ok := e[runeUpdatedKey].(int64); ok {
				f.Updated = updated
			}
		}
		f.URL, _ = serverHTTP(entry)["url"].(string)
		name := files[canonicalServerURL(f.URL)]
		if name == "" {
			name = runeServerID(f) + ".json"
		}
		data, err := json.Marshal(f)
		if err != nil {
			return err
		}
		want[name] = data
	}
	if len(want) > 0 {
		if err := realDirs(s.dataDir, s.dir(), 0o700); err != nil {
			return err
		}
	}
	var errs []error
	for _, name := range files {
		if _, keep := want[name]; !keep {
			if err := os.Remove(filepath.Join(s.dir(), name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
		}
	}
	for name, data := range want {
		path := filepath.Join(s.dir(), name)
		if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
			continue
		}
		if err := writeFileAtomic(path, data, 0o600); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// entryField returns field of the server file behind entry, or for a new
// entry what addServer recorded for its URL in the record field byURL
// (the folder in "lastProject", its project ID in "lastProjectID").
func entryField(rec map[string]any, entry any, field, byURL string) string {
	if e, ok := entry.(map[string]any); ok {
		if v, ok := e[field].(string); ok && v != "" {
			return v
		}
	}
	u, _ := serverHTTP(entry)["url"].(string)
	m, _ := rec[byURL].(map[string]any)
	v, _ := m[u].(string)
	return v
}

// runeServerID names a server's file and the plugin's entry for it. It
// follows the folder, so the Desktop keeps a folder's sessions and pinned
// projects under one server across omac serve runs on different ports.
func runeServerID(f runeServerFile) string {
	key := f.Directory
	if key == "" {
		key = canonicalServerURL(f.URL)
	}
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:8])
}

// RefreshDesktopServer records that the server at addr with password still
// runs, in every Desktop 2.6+ store that lists it. omac serve calls it
// periodically while it runs; Desktops up to 2.5 need no such refresh.
func RefreshDesktopServer(addr, password string) error {
	return forEachStore(func(st desktopStore) error {
		rs, ok := st.(runeStore)
		if !ok {
			return nil
		}
		return rs.update(func(rec map[string]any) (bool, error) {
			list, _ := rec["list"].([]any)
			for _, entry := range list {
				e, ok := entry.(map[string]any)
				if ok && serverURL(e) == canonicalServerURL(addr) && serverPassword(e) == password {
					delete(e, runeUpdatedKey)
					return true, nil
				}
			}
			return false, nil
		})
	})
}
