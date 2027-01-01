package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/TNG/oh-my-agentic-coder/internal/appdata"
	"github.com/TNG/oh-my-agentic-coder/internal/config"
	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxrun"
	"github.com/TNG/oh-my-agentic-coder/internal/session"
)

const (
	dataScopeUsage = "Where the agent keeps its data below ~/.local/share, such as OpenCode's chats and logins, and OpenCode's prompt history: global (the default, one folder shared by all workdirs) or workdir (a folder of its own per workdir, which starts empty and needs its own OpenCode login). Claude Code, Codex and Copilot keep their chats elsewhere, shared by all workdirs. Overrides data.scope in the user config. "

	launchDataScopeUsage = dataScopeUsage + "workdir needs omac's sandbox."
	serveDataScopeUsage  = dataScopeUsage + "workdir needs omac's sandbox and --for-opencode-desktop, and is not possible with --learn."
)

// dataScopeFlag returns the --data-scope value, nil when fs did not get the
// flag.
func dataScopeFlag(fs *flag.FlagSet, value string) (*string, error) {
	given := false
	fs.Visit(func(f *flag.Flag) { given = given || f.Name == "data-scope" })
	if !given {
		return nil, nil
	}
	if err := config.ValidateDataScope(value); err != nil {
		return nil, err
	}
	return &value, nil
}

// resolveData is replaced in tests.
var resolveData = appdata.Resolve

// prepareData settles plan.Data, the one data source of a launch. Session
// lookup, grants, the sandbox's checks and the exit hint all use it.
func prepareData(plan *sandboxPlan, in appdata.Input) error {
	src, err := resolveData(in)
	if errors.Is(err, appdata.ErrUnknownDefaultDB) {
		return errors.New("inner_cmd or --inner pins an OpenCode pre-release, so omac cannot tell which database it uses. " +
			"Pin a release, for example bunx opencode-ai@latest, or use --data-scope global")
	}
	if err != nil {
		return err
	}
	plan.Data = src
	return nil
}

// checkWorkdirOutsideData makes the sandbox's check of the workdir before any
// session lookup, notice or new data folder.
func checkWorkdirOutsideData(plan sandboxPlan, in appdata.Input) error {
	if !plan.Native {
		return nil
	}
	var overrideDeny []string
	if plan.Policy != nil {
		overrideDeny = plan.Policy.Filesystem.OverrideDeny
	}
	return sandboxrun.CheckWorkdirOutsideData(in.Workdir, in.HostData, plan.Data.Isolated, overrideDeny)
}

// dataInput is what start, continue, resume and both kinds of serve tell
// appdata about a launch. The data folder can be the workdir's own only when
// omac's sandbox runs the agent with file restrictions (isolatable is false
// for classic serve and learn mode).
func dataInput(env *Env, lc config.LauncherConfig, h config.Harness, plan sandboxPlan, inner []string, flag *string, noSandbox, isolatable bool) (appdata.Input, error) {
	base, err := appdata.HostDataBase(os.Getenv)
	if err != nil {
		return appdata.Input{}, err
	}
	in := appdata.Input{
		Workdir:    env.Workdir,
		HostData:   pathutil.Canonical(base),
		Flag:       flag,
		User:       lc.Data.Scope,
		CanIsolate: isolatable && plan.Native && !noSandbox,
		OpenCode:   readsOpenCodeDB(h),
	}
	if in.OpenCode {
		in.DefaultDB = openCodeDefaultDB(inner)
		filtered := plan.Native && !noSandbox
		in.OpenCodeDB = childVar("OPENCODE_DB", h, plan, filtered)
		in.OtherData = sandboxrun.EnvPrefixMaySet(inner, "XDG_DATA_HOME", "HOME", "OPENCODE_DB") ||
			os.Getenv("XDG_DATA_HOME") != "" && childVar("XDG_DATA_HOME", h, plan, filtered) == nil
	}
	return in, nil
}

// readsOpenCodeDB reports whether h keeps its sessions in the OpenCode
// database a launch chooses.
func readsOpenCodeDB(h config.Harness) bool {
	return h.Session != nil && h.Session.ListKind == config.SessionListOpenCodeSQLite
}

// childVar is the value of omac's variable name that reaches the agent, nil
// when none does. filtered reports whether omac's sandbox filters the environment.
func childVar(name string, h config.Harness, plan sandboxPlan, filtered bool) *string {
	value, ok := os.LookupEnv(name)
	if !ok {
		return nil
	}
	if filtered {
		if plan.Policy == nil {
			return nil
		}
		allow := slices.Concat(sandboxprofile.EffectiveAllowVars(plan.Policy.Environment.AllowVars), harnessEnvAllowVars(h, plan))
		if len(sandboxprofile.FilterEnv([]string{name + "=" + value}, allow, plan.Policy.Environment.DenyVars, nil)) == 0 {
			return nil
		}
	}
	return &value
}

// openCodeDefaultDB is the file name OpenCode gives its database when no
// OPENCODE_DB reaches it: opencode.db for release builds. It is "" when inner
// visibly runs another build, such as bunx opencode-ai@0.0.0-dev-202601011200,
// whose channel decides the name.
func openCodeDefaultDB(inner []string) string {
	cmd := openCodeInnerCommand(inner)
	if len(cmd) > 0 && openCodeWrappers[filepath.Base(cmd[0])] {
		for _, arg := range cmd[1:] {
			if m := openCodePackageRe.FindStringSubmatch(arg); m != nil && !openCodeReleaseSpec(m[1]) {
				return ""
			}
		}
	}
	return appdata.DefaultDBName
}

// openCodeReleaseSpec reports whether spec, the part of a package argument
// after the @, selects a release: the dist-tags latest and beta, a version
// without a pre-release part (2.1.4, 2.1.4+build.7) or a range (^2.5, 2.x).
// npm reads any other spec that starts with a letter as a dist-tag; x stands
// for any version.
func openCodeReleaseSpec(spec string) bool {
	switch {
	case spec == "latest" || spec == "beta":
		return true
	case openCodeSpecRe.MatchString(spec):
		version, _, _ := strings.Cut(spec, "+")
		return !strings.Contains(version, "-")
	default:
		first := rune(spec[0])
		return !unicode.IsLetter(first) || first == 'x' || first == 'X'
	}
}

// checkLookupSource refuses to search a database that omac can only guess, or
// one outside the folders this launch already lets the agent use: a file name
// gives the lookup no rights. It also refuses a folder that holds a home
// folder, which the lookup would open in full.
func checkLookupSource(env *Env, plan sandboxPlan, h config.Harness, noSandbox bool) error {
	src := plan.Data
	if src.DBUnknown {
		return errors.New("will not search for sessions, because omac cannot tell which database OpenCode uses: inner_cmd or --inner pins a pre-release whose database OPENCODE_DB does not name, or changes its data with env, or the sandbox profile blocks XDG_DATA_HOME; run omac start and choose the session in OpenCode")
	}
	if src.Isolated || src.DBPath == "" {
		return nil
	}
	if home, err := os.UserHomeDir(); err == nil && pathutil.Under(src.ReaderRoot, home) {
		return fmt.Errorf("will not search %s for sessions: it contains the home folder %s; keep the database named by OPENCODE_DB in a folder of its own", src.ReaderRoot, home)
	}
	for _, name := range h.DataDirs {
		if pathutil.Under(filepath.Join(src.Dir, name), src.DBPath) {
			return nil
		}
	}
	if noSandbox {
		return nil
	}
	if !plan.Native {
		return fmt.Errorf("will not search %s for sessions: omac cannot tell whether your custom launcher lets the agent use it; keep the database in %s", src.DBPath, filepath.Join(src.Dir, "opencode"))
	}
	if plan.Policy != nil {
		if entry := blockingEntry(plan.Policy, env.Workdir, src.DBPath); entry != "" {
			return fmt.Errorf("will not search %s for sessions: %s is blocked in the sandbox; name a copy of the database that no blocked path covers, in a folder of its own that the profile grants", src.DBPath, entry)
		}
		if policyGrantsReadWrite(plan.Policy, env.Workdir, src.DBPath) {
			return nil
		}
	}
	return fmt.Errorf("will not search %s for sessions: the sandbox profile does not let the agent read and write it; grant its folder in the profile's filesystem.allow", src.DBPath)
}

// expandedEntry is the path a profile entry names in workdir, or "".
func expandedEntry(workdir, entry string) string {
	p, err := sandboxprofile.ExpandPathAt(workdir, entry)
	if err != nil {
		return ""
	}
	return p
}

// blockingEntry returns the deny entry of policy or the platform baseline
// that covers path, or "".
func blockingEntry(policy *sandboxprofile.Profile, workdir, path string) string {
	protected := sandboxprofile.EffectiveProtectedPaths(sandboxprofile.PlatformBaseline(), policy.Filesystem.OverrideDeny)
	for _, deny := range append(protected, policy.Filesystem.Deny...) {
		if sandboxprofile.IsBasenameGlob(deny) {
			if matched, _ := filepath.Match(deny, filepath.Base(path)); matched {
				return deny
			}
		} else if pathutil.Under(expandedEntry(workdir, deny), path) {
			return deny
		}
	}
	return ""
}

// policyGrantsReadWrite reports whether policy grants path read-write.
func policyGrantsReadWrite(policy *sandboxprofile.Profile, workdir, path string) bool {
	if policy.Workdir.Access == sandboxprofile.AccessReadWrite && pathutil.Under(workdir, path) {
		return true
	}
	return slices.ContainsFunc(policy.Filesystem.Allow, func(entry string) bool {
		return pathutil.Under(expandedEntry(workdir, entry), path)
	})
}

// olderChats tells a user of a workdir's own data where the other chats are.
const olderChats = "Chats from launches without the workdir data scope are in the shared OpenCode data; add --data-scope global to see them."

// printNewDataNotice tells a user whose OpenCode chats and logins are in the
// shared folder why OpenCode starts without them in this workdir.
func printNewDataNotice(w io.Writer, prefix string, src appdata.Source) {
	if !src.Isolated || src.DBPath == "" {
		return
	}
	if _, err := os.Lstat(src.DBPath); !errors.Is(err, fs.ErrNotExist) {
		return
	}
	if _, err := os.Stat(filepath.Join(appdata.HostDataOf(src.Dir), "opencode", appdata.DefaultDBName)); err != nil {
		return
	}
	fmt.Fprintf(w, "%s: with the workdir data scope, OpenCode keeps its chats and logins separately for each folder, so this one starts empty and you need to log in again. "+
		"Nothing was deleted: add --data-scope global to use your shared chats and logins.\n", prefix)
}

// lookupUnconfined reports whether session lookups read OpenCode's database
// in omac's own process: without a sandbox, and for a custom launcher on a
// host where omac's sandbox, which confines the reader, cannot run.
func lookupUnconfined(plan sandboxPlan, noSandbox bool) bool {
	return noSandbox || !plan.Native && sandboxrun.CheckPlatform() != nil
}

// selectOpenCodeSession picks the OpenCode session continue and resume
// re-enter, among the main sessions of the workdir in dbPath, and hands its
// id to the agent. It reports whether the launch goes on. elsewhere, when
// set, follows every "not found" message.
func selectOpenCodeSession(env *Env, opts *launchOpts, unconfined bool, root, dbPath, elsewhere string) (launch bool, code int) {
	if opts.label != "continue" && opts.label != "resume" || !readsOpenCodeDB(opts.harness) {
		return true, ExitOK
	}
	prefix := "omac " + opts.label
	if dbPath == "" {
		fmt.Fprintf(env.Stderr, "%s: this launch keeps no OpenCode history, because OPENCODE_DB is empty or :memory:\n", prefix)
		return false, ExitConfigInvalid
	}
	if arg := sessionArg(opts.innerArgs); arg != "" {
		fmt.Fprintf(env.Stderr, "%s: %s after -- picks a session too; choose it with omac continue -s <id> instead\n", prefix, arg)
		return false, ExitMisuse
	}
	sessions, err := readOpenCode(context.Background(), unconfined, root, dbPath, env.Workdir)
	if err != nil {
		fmt.Fprintf(env.Stderr, "%s: %v\n", prefix, err)
		return false, ExitIOError
	}
	notFound := func(w io.Writer, format string, args ...any) {
		fmt.Fprintf(w, format+"\n", args...)
		if elsewhere != "" {
			fmt.Fprintln(w, elsewhere)
		}
	}
	var id string
	switch {
	case opts.sessionID != "":
		if !hasSession(sessions, opts.sessionID) {
			notFound(env.Stderr, "%s: %s is not a session of %s in %s", prefix, stripControlChars(opts.sessionID), env.Workdir, dbPath)
			return false, ExitMisuse
		}
		id = opts.sessionID
	case len(sessions) == 0 && opts.label == "resume":
		notFound(env.Stdout, "No resumable sessions for this directory (%s).", env.Workdir)
		return false, ExitOK
	case len(sessions) == 0:
		notFound(env.Stderr, "%s: no session to continue for %s in %s", prefix, env.Workdir, dbPath)
		return false, ExitMisuse
	case opts.label == "continue":
		id = sessions[0].ID
	default:
		idx, ok := pickSession(env, opts.harness.Name, sessions)
		if !ok {
			return false, ExitOK
		}
		id = sessions[idx].ID
	}
	opts.sessionID = id
	opts.innerArgs = buildResumeInnerArgs(opts.harness.Session, id, opts.innerArgs)
	return true, ExitOK
}

// sessionArg returns the first of args that makes OpenCode pick a session,
// or "".
func sessionArg(args []string) string {
	for _, arg := range args {
		name, _, _ := strings.Cut(arg, "=")
		switch name {
		case "-c", "--continue", "-s", "--session":
			return arg
		}
	}
	return ""
}

func hasSession(sessions []session.Session, id string) bool {
	return slices.ContainsFunc(sessions, func(s session.Session) bool { return s.ID == id })
}

// confirmOpenCodeSession re-reads the chosen database right before the
// agent starts, so a session deleted or moved since the selection is not
// resumed.
func confirmOpenCodeSession(unconfined bool, root, dbPath, workdir, id string) error {
	sessions, err := readOpenCode(context.Background(), unconfined, root, dbPath, workdir)
	if err != nil {
		return err
	}
	if !hasSession(sessions, id) {
		return fmt.Errorf("session %s is no longer a session of %s in %s", stripControlChars(id), workdir, dbPath)
	}
	return nil
}

// prepareDataDirs creates the folders an actual launch keeps its data in and
// returns those the launcher grants. omac's sandbox grants a workdir data
// folder itself, after its checks. In the host's data base only the
// harness's own folders are granted, never the base; the default data base
// counts too when the agent may use that instead. Next to a workdir data
// folder, out of the agent's reach, a file names the workdir it belongs to.
func prepareDataDirs(src appdata.Source, h config.Harness, workdir string) ([]string, error) {
	if src.Isolated {
		if err := prepareSandboxDirs([]string{src.Dir}); err != nil {
			return nil, err
		}
		return nil, os.WriteFile(filepath.Join(filepath.Dir(src.Dir), "workdir"), []byte(workdir+"\n"), 0o600)
	}
	bases := []string{src.Dir}
	if src.DBUnknown {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		if base := pathutil.Canonical(filepath.Join(home, ".local", "share")); base != src.Dir {
			bases = append(bases, base)
		}
	}
	var dirs []string
	for _, base := range bases {
		for _, name := range h.DataDirs {
			dirs = append(dirs, filepath.Join(base, name))
		}
	}
	return dirs, prepareSandboxDirs(dirs)
}

// injectDataChecks hands the launch's data source to omac's sandbox, which
// refuses to start the agent when the final grants or environment would give
// it other data. Only a launch that depends on the source is checked: one with
// the workdir's own data, or one that resumes a session omac found there.
// stateInData also moves the agent's XDG state base into the workdir's own
// data folder.
func injectDataChecks(argv []string, workdir string, src appdata.Source, resumes, stateInData bool) []string {
	if !src.Isolated && !resumes {
		return argv
	}
	argv = injectSandboxFlag(argv, "--data-dir", src.Dir)
	argv = injectSandboxFlag(argv, "--data-workdir", workdir)
	if src.Isolated {
		argv = injectSandboxFlag(argv, "--data-isolated", "")
		if stateInData {
			argv = injectSandboxFlag(argv, "--data-state", "")
		}
	}
	if src.DBPath != "" {
		argv = injectSandboxFlag(argv, "--data-db", src.DBPath)
	}
	return argv
}

// hintFlags are the flags of this invocation that chose its data and its
// grants, so the hint leads back to both.
func hintFlags(opts launchOpts) []string {
	var flags []string
	if opts.noSandbox {
		flags = append(flags, "--no-sandbox")
	} else if opts.profile != "" {
		flags = append(flags, "--sandbox", shellQuote(opts.profile))
	}
	flags = append(flags, policyProfileFlag(opts)...)
	if opts.dataScope != nil {
		flags = append(flags, "--data-scope", *opts.dataScope)
	}
	return flags
}

// policyProfileFlag is --profile as this invocation passed it, if it did.
func policyProfileFlag(opts launchOpts) []string {
	if opts.policyProfile == nil {
		return nil
	}
	return []string{"--profile", shellQuote(*opts.policyProfile)}
}

// printOpenCodeHint tells the user how to get back to this launch's session.
// Only a main session of the workdir that this launch resumed or the agent
// reported, and no other, gets `continue -s`; otherwise the hint is resume.
// When the lookup fails, it prints the error, since resume would fail too.
func printOpenCodeHint(env *Env, src appdata.Source, unconfined bool, flags []string, resumed string, reported []string, complete bool) {
	if src.DBPath == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), hintTimeout)
	defer cancel()
	sessions, err := readOpenCode(ctx, unconfined, src.ReaderRoot, src.DBPath, env.Workdir)
	if err != nil {
		fmt.Fprintf(env.Stderr, "\nNo resume hint: %v\n", err)
		return
	}
	if len(sessions) == 0 {
		return
	}
	var id string
	if complete {
		id = launchSession(sessions, append(reported, resumed))
	}
	if id == "" {
		fmt.Fprintf(env.Stderr, "\nTo resume a session of this folder: %s\n", openCodeHint(env.Workdir, flags, ""))
		return
	}
	fmt.Fprintf(env.Stderr, "\nTo resume this session: %s\n", openCodeHint(env.Workdir, flags, id))
}

// launchSession returns the one session among candidates, or "" when none
// or several are.
func launchSession(sessions []session.Session, candidates []string) string {
	var match string
	for _, s := range sessions {
		if !slices.Contains(candidates, s.ID) {
			continue
		}
		if match != "" {
			return ""
		}
		match = s.ID
	}
	return match
}

// openCodeHint is the command that continues session id in workdir, or
// opens the session picker when id is "", with flags repeated.
func openCodeHint(workdir string, flags []string, id string) string {
	hint := "omac --workdir " + shellQuote(workdir)
	if id == "" {
		hint += " resume"
	} else {
		hint += " continue"
	}
	for _, flag := range flags {
		hint += " " + flag
	}
	if id != "" {
		hint += " -s " + shellQuote(id)
	}
	return hint
}
