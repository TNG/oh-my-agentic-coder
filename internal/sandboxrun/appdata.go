package sandboxrun

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/TNG/oh-my-agentic-coder/internal/appdata"
	"github.com/TNG/oh-my-agentic-coder/internal/config"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

// hostAppDataNames are the folders under the host data base that the
// workdir data scope replaces with the launch's own data folder.
var hostAppDataNames = []string{"opencode", "opentui"}

const dataScopeWays = "to move all application data, set XDG_DATA_HOME before starting omac; " +
	"to use a specific database, pass --data-scope global with an OPENCODE_DB the sandbox may already access"

// dataGrant checks the data check values the launcher passed against the
// launch they describe and returns the folder to grant read-write: the
// handed data folder in the workdir scope, "" otherwise. getenv reads the
// host environment this process was started with.
func dataGrant(f *sandboxprofile.Flags, workdir string, getenv func(string) string) (string, error) {
	if f.DataDir == "" && f.DataDB == "" && f.DataWorkdir == "" && !f.DataIsolated {
		return "", nil
	}
	if !isCleanAbs(f.DataDir) || !isCleanAbs(f.DataWorkdir) {
		return "", fmt.Errorf("data checks need clean absolute --data-dir and --data-workdir, got %q and %q", f.DataDir, f.DataWorkdir)
	}
	if actual, err := filepath.EvalSymlinks(workdir); err != nil || actual != f.DataWorkdir {
		return "", fmt.Errorf("the agent would run in %s, but its data was chosen for workdir %s", workdir, f.DataWorkdir)
	}
	base, err := hostDataBase(getenv)
	if err != nil {
		return "", err
	}
	if !f.DataIsolated {
		if canonicalPath(f.DataDir) != canonicalPath(base) {
			return "", fmt.Errorf("%s is not this host's data base %s", f.DataDir, base)
		}
		return "", nil
	}
	if appdata.WorkdirDataDir(hostDataOf(f.DataDir), f.DataWorkdir) != f.DataDir {
		return "", fmt.Errorf("%s is not the data folder omac keeps for workdir %s", f.DataDir, f.DataWorkdir)
	}
	if canonicalPath(hostDataOf(f.DataDir)) != canonicalPath(base) {
		return "", fmt.Errorf("%s does not lie in this host's data base %s", f.DataDir, base)
	}
	return f.DataDir, nil
}

// hostDataBase is the data base the launcher chose the data folder in:
// XDG_DATA_HOME, else ~/.local/share.
func hostDataBase(getenv func(string) string) (string, error) {
	base := getenv("XDG_DATA_HOME")
	if base == "" && getenv("HOME") != "" {
		base = filepath.Join(getenv("HOME"), ".local", "share")
	}
	if !filepath.IsAbs(base) {
		return "", fmt.Errorf("cannot tell this host's data base: XDG_DATA_HOME=%q and HOME=%q name no absolute folder", getenv("XDG_DATA_HOME"), getenv("HOME"))
	}
	return filepath.Clean(base), nil
}

// hostDataOf returns the host data base of a folder that dataGrant
// accepted, the start of <host data>/omac/workdirs/<hash>/data.
func hostDataOf(dataDir string) string {
	return filepath.Dir(sharedDataOf(dataDir))
}

// sharedDataOf returns <host data>/omac, which holds the data of every
// workdir.
func sharedDataOf(dataDir string) string {
	return filepath.Dir(filepath.Dir(filepath.Dir(dataDir)))
}

// validateDataAccess confirms that the final grants, program folders
// included, let the agent write its own data folder and reach no other
// workdir's data and none of the host data that folder replaces, and fixes
// the data folder's spellings for the rules. The backends call it right
// before they turn the grants into rules.
func (g *Grants) validateDataAccess() error {
	own := g.DataDir
	if own == "" {
		return nil
	}
	shared := sharedDataOf(own)
	host := filepath.Dir(shared)
	for dir := own; dir != host; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil {
			return fmt.Errorf("cannot use data folder %s: %w", own, err)
		}
		if !info.IsDir() {
			return fmt.Errorf("%s is not a plain folder; omac grants the agent only its own data folder, never what a link or file there points to", dir)
		}
	}
	if !slices.Contains(g.AllowPaths, own) {
		return fmt.Errorf("the data folder %s is not granted read-write", own)
	}
	rel, err := filepath.Rel(host, own)
	if err != nil {
		return err
	}
	g.dataForms = []string{own}
	if pinned := filepath.Join(canonicalPath(host), rel); pinned != own {
		g.dataForms = append(g.dataForms, pinned)
	}
	for _, p := range g.ProtectedPaths {
		if atOrBelow(own, p) {
			return fmt.Errorf("the deny on %s also hides this workdir's data folder %s; narrow the deny or choose --data-scope global", p, own)
		}
	}
	for _, grant := range []struct {
		kind  string
		paths []string
	}{{"read", g.ReadPaths}, {"write", g.WritePaths}, {"read-write", g.AllowPaths}} {
		for _, p := range grant.paths {
			if allFormsWithin(p, own) {
				continue
			}
			if atOrBelow(shared, p) || atOrBelow(p, shared) {
				return fmt.Errorf("the %s grant on %s reaches %s, where omac keeps the data of every workdir; narrow the grant or choose --data-scope global", grant.kind, p, shared)
			}
			for _, name := range hostAppDataNames {
				if dir := filepath.Join(host, name); atOrBelow(p, dir) {
					return fmt.Errorf("the %s grant on %s exposes the host's shared %s data, which this workdir's data folder replaces; remove the grant or choose --data-scope global", grant.kind, p, dir)
				}
			}
		}
	}
	return nil
}

// atOrBelow reports whether p is root or inside it, comparing the written
// and symlink-resolved spellings of both.
func atOrBelow(p, root string) bool {
	return rootListed(p, []string{root}) || insideFolder(p, root)
}

// allFormsWithin reports whether every spelling of p, the one a backend
// resolves included, lies at or below root.
func allFormsWithin(p, root string) bool {
	for _, form := range pathForms(p) {
		if !atOrBelow(form, root) {
			return false
		}
	}
	return true
}

// validateDataEnv confirms that the program the sandbox starts, after any
// `env NAME=VALUE` prefix, gets the data home and OpenCode database the
// launcher chose. env is the final child environment.
func validateDataEnv(f *sandboxprofile.Flags, env []string) error {
	if f.DataDir == "" {
		return nil
	}
	end := envWrapperEnd(f.InnerArgv)
	for _, tok := range f.InnerArgv[:end] {
		if isEnvAssignment(tok) {
			env = append(env, tok)
		}
	}
	if end > 0 && end < len(f.InnerArgv) && strings.HasPrefix(f.InnerArgv[end], "-") {
		return fmt.Errorf("cannot tell which data folder %s uses: the env option %s changes its environment; drop the option", strings.Join(f.InnerArgv, " "), f.InnerArgv[end])
	}

	dataHome := lookupEnv(env, "XDG_DATA_HOME")
	if dataHome == "" {
		home := lookupEnv(env, "HOME")
		if home == "" {
			return fmt.Errorf("cannot tell which data folder the agent uses: neither XDG_DATA_HOME nor HOME reaches it")
		}
		dataHome = filepath.Join(home, ".local", "share")
	}
	dataHome = filepath.Clean(dataHome)
	if dataHome != f.DataDir {
		return fmt.Errorf("the agent would get XDG_DATA_HOME=%s, but this launch keeps its data in %s; %s", dataHome, f.DataDir, dataScopeWays)
	}
	if f.DataDB == "" {
		return nil
	}

	// In the workdir scope appdata accepts only the channel's default
	// database, so DataDB's base name is that default. In the global scope
	// DataDB may name another file and the default name is not handed over:
	// without OPENCODE_DB in env, a DataDB in <data home>/opencode passes.
	in := appdata.Input{
		Workdir: f.DataWorkdir, HostData: dataHome, DefaultDB: filepath.Base(f.DataDB),
		Flag: new(config.DataScopeGlobal), OpenCode: true,
	}
	if f.DataIsolated {
		in.HostData, in.Flag, in.CanIsolate = hostDataOf(f.DataDir), new(config.DataScopeWorkdir), true
	}
	setting := "OPENCODE_DB unset"
	for _, kv := range env {
		if name, value, _ := strings.Cut(kv, "="); name == "OPENCODE_DB" {
			in.OpenCodeDB, setting = &value, fmt.Sprintf("OPENCODE_DB=%q", value)
		}
	}
	src, err := appdata.Resolve(in)
	if err != nil {
		return err
	}
	if src.DBPath != f.DataDB {
		return fmt.Errorf("the agent would open the OpenCode database %q (%s), but this launch reads its sessions from %s; %s", src.DBPath, setting, f.DataDB, dataScopeWays)
	}
	return nil
}

// dataToolEnv keeps the host's uv interpreters findable after the agent's
// XDG_DATA_HOME moves: uv looks for them under the data home. It points
// uv at the host folder only when the grants already make it readable and
// the user's own UV_PYTHON_INSTALL_DIR does not reach the child.
func dataToolEnv(g *Grants, allowVars []string, getenv func(string) string) map[string]string {
	const name = "UV_PYTHON_INSTALL_DIR"
	if getenv(name) != "" && sandboxprofile.EnvVarMatches(name, allowVars) {
		return nil
	}
	dir := filepath.Join(hostDataOf(g.DataDir), "uv", "python")
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return nil
	}
	readable := slices.ContainsFunc(append(slices.Clone(g.ReadPaths), g.AllowPaths...), func(p string) bool { return atOrBelow(dir, p) })
	denied := slices.ContainsFunc(g.ProtectedPaths, func(p string) bool { return atOrBelow(dir, p) })
	if !readable || denied {
		return nil
	}
	return map[string]string{name: dir}
}

// isCleanAbs reports whether path is absolute and has a single spelling.
func isCleanAbs(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path
}
