package sandboxrun

import (
	"errors"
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
func hostAppDataNames() []string {
	var names []string
	for _, h := range config.AllHarnesses() {
		names = append(names, h.DataDirs...)
	}
	return names
}

// dataGrant checks the data check values the launcher passed against the
// launch they describe and returns the folder to grant read-write: the
// handed data folder in the workdir scope, "" otherwise. getenv reads the
// host environment this process was started with; overrideDeny is the
// profile's filesystem.override_deny.
func dataGrant(f *sandboxprofile.Flags, workdir string, overrideDeny []string, getenv func(string) string) (string, error) {
	if f.DataDir == "" && f.DataDB == "" && f.DataWorkdir == "" && !f.DataIsolated {
		return "", nil
	}
	if !appdata.IsCleanAbs(f.DataDir) || !appdata.IsCleanAbs(f.DataWorkdir) {
		return "", fmt.Errorf("data checks need clean absolute --data-dir and --data-workdir, got %q and %q", f.DataDir, f.DataWorkdir)
	}
	if actual, err := filepath.EvalSymlinks(workdir); err != nil || actual != f.DataWorkdir {
		return "", fmt.Errorf("the agent would run in %s, but its data was chosen for workdir %s", workdir, f.DataWorkdir)
	}
	base, err := appdata.HostDataBase(getenv)
	if err != nil {
		return "", err
	}
	if err := CheckWorkdirOutsideData(f.DataWorkdir, base, f.DataIsolated, overrideDeny); err != nil {
		return "", err
	}
	if !f.DataIsolated {
		if canonicalPath(f.DataDir) != canonicalPath(base) {
			return "", fmt.Errorf("%s is not this host's data base %s", f.DataDir, base)
		}
		return "", nil
	}
	if appdata.WorkdirDataDir(appdata.HostDataOf(f.DataDir), f.DataWorkdir) != f.DataDir {
		return "", fmt.Errorf("%s is not the data folder omac keeps for workdir %s", f.DataDir, f.DataWorkdir)
	}
	if canonicalPath(appdata.HostDataOf(f.DataDir)) != canonicalPath(base) {
		return "", fmt.Errorf("%s does not lie in this host's data base %s", f.DataDir, base)
	}
	return f.DataDir, nil
}

// CheckWorkdirOutsideData refuses a workdir inside a folder that the launch
// hides from the agent or replaces, such as a Git worktree that OpenCode
// created in its data folder.
func CheckWorkdirOutsideData(workdir, hostData string, isolated bool, overrideDeny []string) error {
	const moveOut = "start omac in a folder outside it; `git worktree move` takes a Git worktree out"
	hidden := sandboxprofile.ProtectedDataDirs(overrideDeny)
	if isolated {
		hidden = append(hidden, filepath.Join(hostData, "omac"))
	}
	for _, shared := range hidden {
		if atOrBelow(workdir, shared) {
			return fmt.Errorf("cannot start in %s: it lies in %s, where omac keeps the data of every workdir, hidden from the agent; %s", workdir, shared, moveOut)
		}
	}
	if !isolated {
		return nil
	}
	for _, name := range hostAppDataNames() {
		if dir := filepath.Join(hostData, name); atOrBelow(workdir, dir) {
			return fmt.Errorf("cannot start in %s: it lies in the shared data folder %s, which this workdir's own data folder replaces; %s, or choose --data-scope global", workdir, dir, moveOut)
		}
	}
	return nil
}

// grantData grants the workdir data folder dir read-write. The protection of
// <data home>/omac would hide dir too, so the grant lifts it; the data checks
// keep every other grant out of that folder.
func (g *Grants) grantData(dir string) {
	g.DataDir = dir
	g.AllowPaths = append(g.AllowPaths, dir)
	g.ProtectedPaths = slices.DeleteFunc(g.ProtectedPaths, func(p string) bool { return liftedForData(p, dir) })
}

// noteProfile records which paths come from the profile file itself. The final
// grants also hold the workdir, command line flags and omac's own folders.
func (g *Grants) noteProfile(p *sandboxprofile.Profile, file string) {
	g.profilePath = file
	fs := p.Filesystem
	for _, entry := range slices.Concat(fs.Read, fs.Write, fs.Allow, fs.AllowUnixDir, fs.Deny) {
		if path, err := sandboxprofile.ExpandPathAt(g.Workdir, entry); err == nil {
			g.profileEntries = append(g.profileEntries, path)
		}
	}
}

// inProfile returns " in <profile file>" when the profile itself lists path,
// else "".
func (g *Grants) inProfile(path string) string {
	if !rootListed(path, g.profileEntries) {
		return ""
	}
	return " in " + profileName(g.profilePath)
}

// liftedForData reports whether a launch whose workdir data folder is dataDir
// ("" in the global scope) drops the protected path p.
func liftedForData(p, dataDir string) bool {
	return dataDir != "" && rootListed(p, []string{appdata.SharedDir(dataDir)})
}

// validateDataAccess confirms that the final grants, program folders
// included, let the agent write its own data folder, grant nothing inside it
// separately, and reach no other workdir's data and none of the host data
// that folder replaces. It fixes the data folder's spellings for the rules.
// The backends call it right before they turn the grants into rules.
func (g *Grants) validateDataAccess() error {
	own := g.DataDir
	if own == "" {
		return nil
	}
	shared := appdata.SharedDir(own)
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
			return fmt.Errorf("the deny on %s also hides this workdir's data folder %s; narrow the deny%s or choose --data-scope global", p, own, g.inProfile(p))
		}
	}
	for _, grant := range []struct {
		kind  string
		paths []string
	}{{"read", g.ReadPaths}, {"write", g.WritePaths}, {"read-write", g.AllowPaths}} {
		for _, p := range grant.paths {
			if rootListed(p, []string{own}) {
				continue
			}
			if insideFolder(p, own) {
				return fmt.Errorf("the %s grant on %s lies inside this workdir's data folder %s, which the agent can already use in full; remove the grant%s", grant.kind, p, own, g.inProfile(p))
			}
			if atOrBelow(shared, p) || atOrBelow(p, shared) {
				return fmt.Errorf("the %s grant on %s reaches %s, where omac keeps the data of every workdir; narrow the grant%s or choose --data-scope global", grant.kind, p, shared, g.inProfile(p))
			}
			for _, name := range hostAppDataNames() {
				if dir := filepath.Join(host, name); atOrBelow(p, dir) {
					return fmt.Errorf("the %s grant on %s exposes the host's shared %s data, which this workdir's data folder replaces; remove the grant%s or choose --data-scope global", grant.kind, p, dir, g.inProfile(p))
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

// stateHome is the XDG state base inside the workdir data folder dataDir.
func stateHome(dataDir string) string { return filepath.Join(dataDir, "state") }

// validateDataEnv confirms that the program the sandbox starts, after any
// `env NAME=VALUE` prefix, gets the data home and OpenCode database the
// launcher chose. env is the final child environment.
func validateDataEnv(f *sandboxprofile.Flags, env []string) error {
	if f.DataDir == "" {
		return nil
	}
	if f.DataState && lookupEnv(env, "XDG_STATE_HOME") != stateHome(f.DataDir) {
		return errors.New("XDG_STATE_HOME does not reach the agent, which would look for its state in a folder omac blocks; " + unblockVar)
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

	dataHome, err := appdata.HostDataBase(func(name string) string { return lookupEnv(env, name) })
	if err != nil {
		return fmt.Errorf("cannot tell which data folder the agent uses: %w", err)
	}
	if dataHome != f.DataDir && !sameRealPath(dataHome, f.DataDir) {
		return fmt.Errorf("the agent would keep its data in %s, but this launch keeps it in %s; %s", dataHome, f.DataDir, otherDataHomeFix(f.InnerArgv[:end]))
	}
	if f.DataDB == "" {
		return nil
	}

	in := appdata.Input{
		Workdir: f.DataWorkdir, HostData: f.DataDir, DefaultDB: appdata.DefaultDBName,
		Flag: new(config.DataScopeGlobal), OpenCode: true,
	}
	if f.DataIsolated {
		in.HostData, in.Flag, in.CanIsolate = appdata.HostDataOf(f.DataDir), new(config.DataScopeWorkdir), true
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
		return fmt.Errorf("the agent would open the OpenCode database %q (%s), but this launch reads its sessions from %s; %s", src.DBPath, setting, f.DataDB, appdata.OtherDataWays)
	}
	return nil
}

// otherDataHomeFix tells how to undo what gives the agent another data home:
// an assignment in the `env` prefix of the inner command, else a profile that
// keeps XDG_DATA_HOME from it.
func otherDataHomeFix(prefix []string) string {
	for _, name := range []string{"XDG_DATA_HOME", "HOME"} {
		for _, tok := range slices.Backward(prefix) {
			if strings.HasPrefix(tok, name+"=") {
				return fmt.Sprintf("remove %s from inner_cmd or --inner", tok)
			}
		}
	}
	return "XDG_DATA_HOME does not reach the agent; " + unblockVar
}

const unblockVar = "remove the entry that blocks it from environment.deny_vars in your sandbox profile"

// hostDataTools are programs that look for their installations under the data
// home: env names the setting that points one at dir, a folder below the host
// data base, instead.
var hostDataTools = []struct{ env, dir string }{
	{"UV_PYTHON_INSTALL_DIR", "uv/python"},
	{"MISE_DATA_DIR", "mise"},
}

// dataToolEnv keeps the host's hostDataTools installations findable after the
// agent's XDG_DATA_HOME moves. It points a tool at the host folder only when
// the grants already make that folder readable and the user's own
// setting does not reach the child.
func dataToolEnv(g *Grants, allowVars []string, getenv func(string) string) map[string]string {
	env := map[string]string{}
	for _, tool := range hostDataTools {
		if getenv(tool.env) != "" && sandboxprofile.EnvVarMatches(tool.env, allowVars) {
			continue
		}
		dir := filepath.Join(appdata.HostDataOf(g.DataDir), tool.dir)
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			continue
		}
		covers := func(p string) bool { return atOrBelow(dir, p) }
		readable := slices.ContainsFunc(g.ReadPaths, covers) || slices.ContainsFunc(g.AllowPaths, covers)
		if readable && !slices.ContainsFunc(g.ProtectedPaths, covers) {
			env[tool.env] = dir
		}
	}
	return env
}
