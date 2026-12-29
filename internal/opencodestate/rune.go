package opencodestate

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/plugin"
)

// OpenCode Desktop 2.6 and later is a new app with its own data folder. It
// keeps its state in a database that it locks while it runs, and it reads
// its server list only at startup, so omac cannot list a server there.
// Instead, omac installs a Desktop plugin (plugin.DesktopPluginID) into that
// folder and keeps one file per omac serve in the plugin's data folder. The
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
// folder on disk, replacing a copy that differs. version is omac's SemVer
// string written into plugin.toml (empty keeps the embedded default). It
// returns the plugin folders it wrote. The Desktop loads a new or changed
// plugin on its next start and asks the user to enable it first.
func InstallDesktopPlugin(version string) ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, nil
	}
	files := plugin.DesktopPluginFiles(version)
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
// Desktop 2.6+ data folder. Each omac serve has its own file,
// servers/<instance>.json (see DesktopServer.Instance), which only that
// omac serve writes. omac desktop cleanup removes the files of servers that
// are gone. As no two processes write the same file, no lock is needed.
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
	// Updated is when omac serve last confirmed it runs, in Unix
	// milliseconds (see RefreshDesktopServer). The plugin shows a server
	// whose file is older than its staleness limit as stopped, so one that
	// omac serve left behind after a crash does not look reachable.
	Updated int64 `json:"updated"`
}

// RuneServerStaleAfter is how old a Desktop 2.6+ server file's heartbeat
// may be before the Desktop plugin shows it as stopped (matches STALE_MS in
// assets/desktop/servers.js).
const RuneServerStaleAfter = 45 * time.Second

// now is the clock for runeServerFile.Updated; tests replace it.
var now = time.Now

func isStaleRuneFile(f runeServerFile, nowMs int64) bool {
	return f.Updated > 0 && nowMs-f.Updated > RuneServerStaleAfter.Milliseconds()
}

// runeInstancePattern is the shape of a server file's name without
// ".json" that the plugin accepts (assets/desktop/servers.js: FILE).
var runeInstancePattern = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// NewDesktopInstance returns a new random DesktopServer.Instance.
func NewDesktopInstance() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate the Desktop server file name: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func (s runeStore) path(instance string) (string, error) {
	if !runeInstancePattern.MatchString(instance) {
		return "", fmt.Errorf("invalid server instance %q", instance)
	}
	return filepath.Join(s.dir(), instance+".json"), nil
}

// put writes the server file of sv, stamped now, and prunes stale (>45s)
// server files that share sv's folder key.
func (s runeStore) put(sv DesktopServer) error {
	path, err := s.path(sv.Instance)
	if err != nil {
		return err
	}
	if err := realDirs(s.dataDir, s.dir(), 0o700); err != nil {
		return err
	}
	key := runeServerKey(sv)
	nowMs := now().UnixMilli()
	data, err := json.Marshal(runeServerFile{
		Key:       key,
		Name:      sv.Name,
		URL:       sv.URL,
		Password:  sv.Password,
		Directory: sv.Directory,
		Project:   sv.ProjectID,
		Updated:   nowMs,
	})
	if err != nil {
		return err
	}
	if err := writeFileAtomic(path, data, 0o600); err != nil {
		return err
	}
	s.pruneStaleKey(key, filepath.Base(path), nowMs)
	return nil
}

// pruneStaleKey removes stale server files for key other than keepName.
// Errors are ignored because pruning is best-effort hygiene.
func (s runeStore) pruneStaleKey(key, keepName string, nowMs int64) {
	if key == "" {
		return
	}
	listed, err := s.list()
	if err != nil {
		return
	}
	for _, l := range listed {
		if l.name == keepName || l.file.Key != key || !isStaleRuneFile(l.file, nowMs) {
			continue
		}
		_ = os.Remove(filepath.Join(s.dir(), l.name))
	}
}

// touch stamps the server file of sv now. A file that is gone, e.g.
// removed by omac desktop cleanup, stays gone.
func (s runeStore) touch(sv DesktopServer) error {
	path, err := s.path(sv.Instance)
	if err != nil {
		return err
	}
	if err := realDirs(s.dataDir, s.dir(), 0); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return s.put(sv)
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

// remove removes the server files for addr with the given password, and
// prunes any stale (>45s) files sharing the removed server's folder key so
// a crashed run does not resurface as a stopped entry after a clean stop.
func (s runeStore) remove(addr, password string) error {
	listed, err := s.list()
	if err != nil {
		return err
	}
	var errs []error
	removedKeys := map[string]bool{}
	for _, l := range listed {
		if canonicalServerURL(l.file.URL) != canonicalServerURL(addr) || l.file.Password != password {
			continue
		}
		if err := os.Remove(filepath.Join(s.dir(), l.name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
			continue
		}
		if l.file.Key != "" {
			removedKeys[l.file.Key] = true
		}
	}
	nowMs := now().UnixMilli()
	for _, l := range listed {
		if !removedKeys[l.file.Key] || !isStaleRuneFile(l.file, nowMs) {
			continue
		}
		if canonicalServerURL(l.file.URL) == canonicalServerURL(addr) && l.file.Password == password {
			continue
		}
		_ = os.Remove(filepath.Join(s.dir(), l.name))
	}
	return errors.Join(errs...)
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
