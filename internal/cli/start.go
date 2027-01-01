package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/approval"
	"github.com/TNG/oh-my-agentic-coder/internal/approver"
	"github.com/TNG/oh-my-agentic-coder/internal/audit"
	"github.com/TNG/oh-my-agentic-coder/internal/config"
	"github.com/TNG/oh-my-agentic-coder/internal/facade"
	"github.com/TNG/oh-my-agentic-coder/internal/keychain"
	"github.com/TNG/oh-my-agentic-coder/internal/registry"
	"github.com/TNG/oh-my-agentic-coder/internal/sandbox"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxrun"
	"github.com/TNG/oh-my-agentic-coder/internal/session"
	"github.com/TNG/oh-my-agentic-coder/internal/skillconfig"
	"github.com/TNG/oh-my-agentic-coder/internal/skillsource"
	"github.com/TNG/oh-my-agentic-coder/internal/skillstate"
	"github.com/TNG/oh-my-agentic-coder/internal/supervisor"
	"github.com/TNG/oh-my-agentic-coder/internal/toolcache"
)

// launchOpts carries everything runLaunch needs: the resolved harness, the
// parsed start-family flags, and the inner args to append to the resolved
// inner command. `omac start`, `omac continue`, and `omac resume` all build
// one of these and call runLaunch, so the launch pipeline has a single
// implementation.
type launchOpts struct {
	// label is the invoking subcommand name ("start", "continue", "resume").
	// runLaunch uses it to prefix diagnostics so a failure surfaced via
	// `omac continue`/`omac resume` is not mislabeled as `omac start:`.
	label   string
	harness config.Harness
	profile string
	// policyProfile is --profile: the grants file of this launch, nil when
	// the invocation did not pass it.
	policyProfile     *string
	innerCmdOverride  string
	noSandbox         bool
	ephemeralCache    bool
	cacheScope        string
	keepRunning       bool
	skipSecretPattern bool
	verbose           bool
	// autoRegisterSkills, when set, silently registers discovered
	// workdir-local skills whose required values resolve without prompting,
	// mirroring `omac serve`'s autoRegister (serve.go). Skills with a
	// required value that cannot resolve are NOT auto-registered — they
	// still surface in the unregistered list so the user is prompted for
	// values. Used by launchers (e.g. the `oco` wrapper) that run `omac
	// start` against a freshly cloned workdir whose workdir-local skills
	// are committed but whose per-workdir registry
	// (.opencode/sidecar.json) is gitignored and therefore empty on every
	// fresh checkout.
	autoRegisterSkills bool
	// skipUnregistered starts the launch without the skills omac cannot
	// vouch for instead of aborting: unregistered skills, and registered
	// ones whose files changed or whose omac.yaml is broken. The spawn gate
	// still decides which changed skill runs (see preflightSkills).
	skipUnregistered bool
	// audit flags (see internal/audit). auditLog overrides the config/default
	// path; noAudit disables; auditStrict makes an unwritable log fatal.
	auditLog    string
	noAudit     bool
	auditStrict bool
	// sessionID, when non-empty, selects a specific session to continue by id
	// (`omac continue -s <id>`). Empty means "most recent" (the default).
	sessionID string
	// dataScope is --data-scope, nil when the invocation did not pass it.
	dataScope *string
	// openPorts are extra loopback ports from --open-port (repeatable),
	// typically a local webServer port for browser tests.
	openPorts []int
	// innerArgs are appended to the resolved inner command (user-supplied
	// trailing `-- args` plus any command-specific flags like --continue).
	innerArgs []string
}

// parseLaunchArgs parses the shared start-family command line: an optional
// leading positional harness token, the start flags, and trailing `-- inner
// args`. cmdName is used in usage/error text (e.g. "start", "continue").
// On success it returns ExitOK; on help, ExitOK with empty opts after printing
// usage; on a parse/usage error it prints to stderr and returns ExitMisuse.
func parseLaunchArgs(cmdName string, args []string, env *Env) (launchOpts, int) {
	fs := flag.NewFlagSet(cmdName, flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	var (
		profile            = fs.String("sandbox", "", "Name of a sandbox profile from the launcher config.")
		policyProfile      = fs.String("profile", "", "Name of the sandbox grants file for this launch: <name>.json in omac's sandbox-profiles folder (default: the one the --sandbox profile names, normally default).")
		innerCmdOverride   = fs.String("inner", "", "Override inner_cmd's executable.")
		noSandbox          = fs.Bool("no-sandbox", false, "Run inner command directly, without a sandbox (debug only).")
		ephemeralCache     = fs.Bool("ephemeral-cache", false, "Use a per-launch cache instead of the persistent cache.")
		cacheScope         = fs.String("cache-scope", "", "Persistent cache scope: global, config, or workdir. Overrides config (default: workdir).")
		keepRunning        = fs.Bool("keep-running", false, "Do not stop sidecars when the inner command exits.")
		skipSecretPattern  = fs.Bool("skip-secret-pattern", false, "Do not enforce a secret's pattern against an env_passthrough-supplied value (escape hatch for an outdated pattern; the raw value is still passed through).")
		verbose            = fs.Bool("verbose", false, "Verbose lifecycle logging.")
		autoRegisterSkills = fs.Bool("auto-register-skills", false, "Silently register discovered workdir-local skills whose required values resolve without prompting, instead of refusing to start. Values only in the agent-writable workdir skill-config.yaml do not count, since nothing approved them. Skills with unresolved required values need `omac register` (non-interactively: --fields-from or OMAC_CONFIG_<NAME>).")
		skipUnregistered   = fs.Bool("skip-unregistered", false, "Start even if skills are unregistered, changed since they were registered, or have a broken omac.yaml. They do not run until registered from a host terminal. The only exception is a changed skill whose files match a version you approved earlier, for example after switching back to an older branch. Skills that do not run are listed at launch with the command that fixes them.")
		auditLog           = fs.String("audit-log", "", "Path to the audit log (default: persistent central location). Overrides config.")
		noAudit            = fs.Bool("no-audit", false, "Disable the security audit trail.")
		auditStrict        = fs.Bool("audit-strict", false, "Fail-closed: abort if the audit log cannot be written.")
		sessionID          = fs.String("session", "", "Continue a specific session by id instead of the most recent one. (shorthand: -s)")
		dataScope          = fs.String("data-scope", "", launchDataScopeUsage)
	)
	var openPorts intMultiFlag
	fs.Var(&openPorts, "open-port", "Allow the sandboxed process to bind and connect on this TCP port (repeatable). Useful for a local app/dev server the agent or its tools talk to — e.g. Playwright/Vite/Next on :3000. On Linux, Landlock cannot limit that to loopback: outbound TCP to any host on the same port is also allowed.")
	// -s is the documented shorthand for --session (opencode mirrors this
	// with `opencode -s <id>`; claude uses --resume, so its shorthand is
	// different, but `omac -s` is harness-agnostic).
	fs.StringVar(sessionID, "s", "", "Shorthand for --session.")
	fs.Usage = func() { writeLaunchUsage(cmdName, fs) }
	// Preserve everything after "--" verbatim as inner args.
	var ourArgs, innerArgs []string
	split := false
	for _, a := range args {
		if !split && a == "--" {
			split = true
			continue
		}
		if split {
			innerArgs = append(innerArgs, a)
		} else {
			ourArgs = append(ourArgs, a)
		}
	}
	// Consume the optional leading positional harness token (e.g.
	// `omac start claude`) before flag parsing. The remainder is parsed as
	// flags (+ any non-flag positionals, which become inner args).
	harness, ourArgs, err := splitHarnessToken(ourArgs)
	if err != nil {
		fmt.Fprintf(env.Stderr, "omac %s: %v\n", cmdName, err)
		return launchOpts{}, ExitMisuse
	}
	if code, ok := parseWithHarnessArgsHint(fs, cmdName, ourArgs, env); !ok {
		return launchOpts{}, code
	}
	if *ephemeralCache && *noSandbox {
		fmt.Fprintf(env.Stderr, "omac %s: --ephemeral-cache cannot be used with --no-sandbox\n", cmdName)
		return launchOpts{}, ExitMisuse
	}
	var policyRef *string
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "profile" {
			policyRef = policyProfile
		}
	})
	if policyRef != nil && *policyRef == "" {
		fmt.Fprintf(env.Stderr, "omac %s: --profile needs a name\n", cmdName)
		return launchOpts{}, ExitMisuse
	}
	if policyRef != nil && *noSandbox {
		fmt.Fprintf(env.Stderr, "omac %s: --profile cannot be used with --no-sandbox\n", cmdName)
		return launchOpts{}, ExitMisuse
	}
	if *cacheScope != "" {
		if _, err := config.ValidateCacheScope(*cacheScope); err != nil {
			fmt.Fprintf(env.Stderr, "omac %s: %v\n", cmdName, err)
			return launchOpts{}, ExitMisuse
		}
	}
	scope, err := dataScopeFlag(fs, *dataScope)
	if err != nil {
		fmt.Fprintf(env.Stderr, "omac %s: %v\n", cmdName, err)
		return launchOpts{}, ExitMisuse
	}
	innerArgs = append(fs.Args(), innerArgs...)
	return launchOpts{
		label:              cmdName,
		harness:            harness,
		profile:            *profile,
		policyProfile:      policyRef,
		innerCmdOverride:   *innerCmdOverride,
		noSandbox:          *noSandbox,
		ephemeralCache:     *ephemeralCache,
		cacheScope:         *cacheScope,
		keepRunning:        *keepRunning,
		skipSecretPattern:  *skipSecretPattern,
		verbose:            *verbose,
		autoRegisterSkills: *autoRegisterSkills,
		skipUnregistered:   *skipUnregistered,
		auditLog:           *auditLog,
		noAudit:            *noAudit,
		auditStrict:        *auditStrict,
		sessionID:          *sessionID,
		dataScope:          scope,
		openPorts:          append([]int(nil), openPorts...),
		innerArgs:          innerArgs,
	}, ExitOK
}

// checkInnerBinary verifies the resolved inner command binary is on $PATH.
// Returns ExitOK when found, ExitPrerequisiteMissing when missing, ExitOK
// when empty (defensive skip). Called by runLaunch and runServe.
//
// Validating the wrong binary is what turns a missing harness into the late,
// mislabeled "No such file or directory" from inside Seatbelt. Three inputs
// can steer the check wrong, and all three are unwrapped here: the resolved
// argv may come from a profile-pinned inner_cmd rather than the harness
// default (Harness.ResolveInnerCmd), and it may be wrapped in an
// `env NAME=VALUE ...` prefix (UnwrapEnv) or carry env flags like `-i`
// (skipped below) — each of which would otherwise make the pre-flight check
// `env` itself and report ExitOK regardless of whether the real harness is
// installed.
func checkInnerBinary(innerCmd []string, prefix string, env *Env) int {
	if len(innerCmd) == 0 || innerCmd[0] == "" {
		return ExitOK
	}
	cmd := sandboxrun.UnwrapEnv(innerCmd)
	for len(cmd) > 0 && strings.HasPrefix(cmd[0], "-") {
		cmd = cmd[1:]
	}
	if len(cmd) == 0 || cmd[0] == "" {
		return ExitOK
	}
	if _, err := exec.LookPath(cmd[0]); err != nil {
		fmt.Fprintf(env.Stderr, "%s: harness binary %q not found on $PATH; install it or pass --inner-cmd <path>\n", prefix, cmd[0])
		return ExitPrerequisiteMissing
	}
	return ExitOK
}

func runStart(args []string, env *Env) int {
	opts, code := parseLaunchArgs("start", args, env)
	if code != ExitOK {
		return code
	}
	if opts.label == "" {
		return ExitOK // --help printed usage
	}
	return runLaunch(env, opts)
}

// runLaunch is the shared start pipeline: load config, reconcile the registry,
// spawn sidecars + facade + control plane, build the sandbox argv, and exec
// the inner command. It is invoked by `start`, `continue`, and `resume`.
func runLaunch(env *Env, opts launchOpts) int {
	harness := opts.harness
	profile := opts.profile
	innerCmdOverride := opts.innerCmdOverride
	noSandbox := opts.noSandbox
	keepRunning := opts.keepRunning
	skipSecretPattern := opts.skipSecretPattern
	verbose := opts.verbose
	autoRegisterSkills := opts.autoRegisterSkills

	// Diagnostics are prefixed with the invoking subcommand so a failure
	// surfaced through `omac continue`/`omac resume` is not mislabeled.
	label := opts.label
	if label == "" {
		label = "start"
	}
	prefix := "omac " + label
	if code := checkLaunchWorkdir(env, prefix); code != ExitOK {
		return code
	}

	// Reject the audit misuse combination up front (before any work).
	if opts.noAudit && opts.auditStrict {
		fmt.Fprintln(env.Stderr, prefix+": --no-audit cannot be combined with --audit-strict")
		return ExitMisuse
	}

	// 1. Load launcher config.
	lc, cfgPath, err := config.LoadLauncher(env.Workdir)
	if err != nil {
		fmt.Fprintln(env.Stderr, prefix+": launcher config:", err)
		return ExitConfigInvalid
	}
	if verbose && cfgPath != "" {
		fmt.Fprintf(env.Stderr, "[verbose] loaded launcher config: %s\n", cfgPath)
	}
	// One resolved sandbox plan for the whole launch: the launcher profile
	// (templated argv) plus, for omac's native backend, its policy profile
	// (grant JSON). Everything downstream reads the plan instead of
	// re-resolving a bare name — see internal/cli/sandboxplan.go.
	plan, planErr := resolveSandboxPlan(lc, profile)
	if planErr == nil && opts.policyProfile != nil {
		plan, planErr = plan.withPolicyRef(*opts.policyProfile)
	}
	if planErr != nil && !noSandbox {
		fmt.Fprintln(env.Stderr, prefix+":", planErr)
		return ExitConfigInvalid
	}
	profName := plan.Name
	prof := plan.Launcher

	// 1a. The launch's one data source, decided before any session lookup.
	inner := harness.ResolveInnerCmd(prof.InnerCmd, innerCmdOverride)
	dataIn, err := dataInput(env, lc, harness, plan, inner, opts.dataScope, noSandbox, true)
	if err == nil {
		err = prepareData(&plan, dataIn)
	}
	if err == nil && !noSandbox {
		err = checkWorkdirOutsideData(plan, dataIn)
	}
	if err != nil {
		fmt.Fprintln(env.Stderr, prefix+": data scope:", err)
		return ExitConfigInvalid
	}
	if plan.Data.Isolated {
		harness = harness.WithOwnState()
	}
	resumesOpenCode := readsOpenCodeDB(harness) && (label == "continue" || label == "resume")
	if resumesOpenCode {
		if err := checkLookupSource(env, plan, harness, noSandbox); err != nil {
			fmt.Fprintln(env.Stderr, prefix+":", err)
			return ExitConfigInvalid
		}
	}
	unconfined := lookupUnconfined(plan, noSandbox)
	var elsewhere string
	if plan.Data.Isolated {
		elsewhere = olderChats
	}
	if launch, code := selectOpenCodeSession(env, &opts, unconfined, plan.Data.ReaderRoot, plan.Data.DBPath, elsewhere); !launch {
		return code
	}
	if launch, code := selectListedSession(env, &opts); !launch {
		return code
	}

	// 1b. Pre-flight: inner harness binary must be on $PATH. Checked on the
	//     resolved argv (profile inner_cmd, else harness default) — the same
	//     argv step 8 hands to the sandbox. An explicit --inner skips: that
	//     points at an exact binary, which is an escape hatch; sandboxrun
	//     warns non-fatally if it cannot resolve it either.
	if innerCmdOverride == "" {
		if code := checkInnerBinary(harness.ResolveInnerCmd(prof.InnerCmd, ""), prefix, env); code != ExitOK {
			return code
		}
	}

	// 1c. Pre-flight: codex on macOS is incompatible with the omac Seatbelt
	//     sandbox — its Rust HTTP client disconnects mid-stream even with
	//     network=open. Fail loud rather than hang. --no-sandbox disables
	//     the entire omac sandbox (fs/network/secret isolation) so it is
	//     not a safe workaround. See issue #48.
	if runtime.GOOS == "darwin" && harness.Name == "codex" && !noSandbox {
		fmt.Fprintf(env.Stderr, "%s: codex is incompatible with the macOS Seatbelt sandbox "+
			"(its HTTP client disconnects mid-stream even with network=open). "+
			"codex on macOS is not supported under the omac sandbox; use a "+
			"different harness (opencode, claude-code, copilot) or run codex "+
			"on Linux (bwrap works). --no-sandbox is not a safe workaround — "+
			"it disables the entire omac sandbox (filesystem, network, secret "+
			"isolation). See issue #48.\n", prefix)
		return ExitConfigInvalid
	}

	// 2. Reconcile registry against on-disk reality.
	//
	// Four kinds of drift are checked, in this order, before we spawn
	// anything. The order matters: pruning deleted skills first
	// shrinks the working set; then we make sure every on-disk skill
	// is registered; then we hash-check each registration; finally we
	// verify required config fields are resolvable. Any class of drift
	// short-circuits the start. --skip-unregistered starts without the
	// unregistered, changed and broken skills instead; a missing value of
	// a skill that will run still aborts.
	//
	// An empty registry is NOT in itself an error: omac still works as
	// a thin sandbox launcher even before any skills are registered.
	//
	// Registrations live in two layers: the workdir registry
	// (.opencode/sidecar.json) and the user-global registry
	// (~/.config/omac/sidecar.json). User-global skills register once,
	// globally; workdir-local skills register per-workdir. We load both
	// and merge them with the workdir layer winning on name collision
	// (same precedence as skillsource).
	workdirReg, err := registry.Load(env.Workdir)
	if err != nil {
		fmt.Fprintln(env.Stderr, prefix+": registry:", err)
		return ExitIOError
	}
	globalReg, err := registry.LoadGlobal()
	if err != nil {
		fmt.Fprintln(env.Stderr, prefix+": global registry:", err)
		return ExitIOError
	}

	if !deregisterVanished(env, prefix, workdirReg, false, harness) ||
		!deregisterVanished(env, prefix, globalReg, true, harness) {
		return ExitIOError
	}

	// Harness scoping: drop registry entries whose skill dir belongs to
	// another harness (e.g. a global skill under ~/.config/opencode/skills
	// while running `omac start claude`). The active harness cannot load
	// them, so omac must not mount or require them. Entries under the active
	// harness's own dir or the shared .agents dir, or under no recognizable
	// skills base, are kept.
	workdirReg = filterRegistryByHarness(workdirReg, env.Workdir, harness)
	globalReg = filterRegistryByHarness(globalReg, env.Workdir, harness)

	// Merge the two layers into the working registry used by the rest
	// of start. Workdir entries win over global entries with the same
	// name.
	reg := mergeRegistries(globalReg, workdirReg)

	// Load the config stores once before auto-registration eligibility and
	// runtime resolution. A broken store is a launch-wide I/O failure, not a
	// per-skill condition that can be deferred to registration guidance.
	workdirCfg, err := skillconfig.Load(env.Workdir)
	if err != nil {
		fmt.Fprintln(env.Stderr, prefix+": skill-config:", err)
		return ExitIOError
	}
	globalCfg, err := skillconfig.LoadGlobal()
	if err != nil {
		fmt.Fprintln(env.Stderr, prefix+": global skill-config:", err)
		return ExitIOError
	}
	// Merge config the same way as the registry: workdir values
	// override global values per (skill, field).
	configStore := skillstate.MergeConfig(globalCfg, workdirCfg)

	// 2a-bis-pre. One-time grandfathering of user-global registered skills
	//         into the host-only approval store. Must run BEFORE auto-register
	//         so agent-authored skills registered in the same session are not
	//         included. Only the global registry is grandfathered: workdir-local
	//         entries are agent-writable and must not be auto-approved.
	if firstApprovalUpgrade() {
		n, merr := grandfatherOnce(grandfatherScope{reg: globalReg})
		if merr != nil {
			fmt.Fprintln(env.Stderr, prefix+": approval store (non-fatal):", merr)
		}
		if n > 0 {
			fmt.Fprintf(env.Stderr, "%s: migrated %d registered skill(s) to the host-only approval store; "+
				"new skills now require `omac register` on the host to spawn\n", prefix, n)
		}
	}

	// 2a-bis. Optional auto-registration of workdir-local skills whose
	//         required values resolve without prompting. Mirrors `omac
	//         serve`'s autoRegister (serve.go): the workdir-local skill
	//         source roots are scanned, and every discovered skill absent
	//         from the registry whose omac.yaml sidecar has all required
	//         values resolved is registered silently. Skills with
	//         unresolved required values are left untouched so the
	//         findUnregisteredSkills gate below still surfaces them and
	//         prompts the user.
	//
	//         This is the path launchers like the `oco` wrapper use to
	//         avoid forcing the user to run `omac register` on every
	//         fresh workdir whose committed skills ship with a
	//         gitignored per-workdir registry (the documented default
	//         for omac's own repo and any repo that ships example
	//         skills).
	if autoRegisterSkills {
		registered, errs, err := startAutoRegisterWorkdirSkills(env, harness, reg, configStore, skipSecretPattern)
		if err != nil {
			fmt.Fprintln(env.Stderr, prefix+": keychain:", err)
			return ExitKeychainError
		}
		for _, r := range registered {
			fmt.Fprintf(env.Stderr, "[ok] auto-registered skill %s (no prompting required)\n", r)
		}
		for _, e := range errs {
			fmt.Fprintln(env.Stderr, prefix+": auto-register:", e)
		}
		if len(registered) > 0 {
			// Reload the workdir registry + re-merge so the gate and
			// the rest of start see the freshly-registered skills.
			workdirReg, err = registry.Load(env.Workdir)
			if err != nil {
				fmt.Fprintln(env.Stderr, prefix+": registry:", err)
				return ExitIOError
			}
			workdirReg = filterRegistryByHarness(workdirReg, env.Workdir, harness)
			reg = mergeRegistries(globalReg, workdirReg)
		}
	}

	// 2b. Refuse if any unregistered skill exists under any of the
	//     skill source roots (workdir-local .agents/skills and
	//     .opencode/skills, plus the user-global layers — see the
	//     skillsource package for the full list).
	//     "Skill" here means a directory with a omac.yaml. The user
	//     must explicitly register each one (so registration prompts,
	//     keychain seeding, etc. don't get silently skipped).
	//     Folders with an omac.yaml but an invalid skill name are not
	//     skills; say so, or the user is left wondering where theirs went.
	//     A scan error is reported by findUnregisteredSkills below.
	if _, skipped, err := skillsource.DiscoverWithSkipped(env.Workdir, harness); err == nil {
		warnSkippedSkillFolders(env.Stderr, prefix, skipped, "")
	}
	unregistered, err := findUnregisteredSkills(env.Workdir, harness, reg)
	if err != nil {
		fmt.Fprintln(env.Stderr, prefix+": scan skills:", err)
		return ExitIOError
	}
	var skippedUnregistered []string
	if len(unregistered) > 0 && opts.skipUnregistered {
		skippedUnregistered = unregistered
		warnSkippedUnregistered(env.Stderr, prefix, unregistered)
	} else if len(unregistered) > 0 {
		fmt.Fprintln(env.Stderr, prefix+": unregistered skills found in this workdir:")
		for _, name := range unregistered {
			fmt.Fprintf(env.Stderr, "  %s — register with: omac register %s\n", name, name)
		}
		fmt.Fprintln(env.Stderr, "\nA skill you no longer want can be deleted with `omac deregister <skill>` (add --global for a user-global skill).")
		fmt.Fprintf(env.Stderr, "To start without them for now, add --skip-unregistered: omac %s --skip-unregistered\n", opts.label)
		return ExitPrerequisiteMissing
	}

	if len(reg.Registered) == 0 {
		fmt.Fprintln(env.Stderr,
			prefix+": no skills registered in this workdir; "+
				"starting sandbox without sidecars (run `omac register` to add some)")
	}

	// Idempotently provision omac's built-in skills for this harness so they
	// are available with no separate setup step. Quiet when already current;
	// never blocks the launch.
	ensureBuiltinSkills(env, harness)

	// Likewise provision the OpenCode bridge plugin that carries the briefing.
	ensureOpenCodePlugin(env, harness)

	// 2c-d / 3. Per-skill validation + secret/config resolution.
	//
	// The rule — which rungs of the precedence ladder satisfy a declared
	// secret or config field, and what counts as unready — lives in
	// internal/skillstate, shared with serve, live reload, doctor and `config
	// show`. It used to be reimplemented on each of those paths and the copies
	// drifted silently (issue #174). start's only job here is presentation:
	// accumulate problems, then render one consolidated refusal.
	//
	// We accumulate rather than returning on the first problem. The user's
	// complaint when this returned early was that fixing skill A revealed
	// skill B revealed skill C, etc. — N invocations to fix N problems.
	resolverOpts := skillstate.Options{
		// Workdir-scoped, with an unscoped fallback inside GetWithFallback, so
		// secrets stored by a serve-aware register (scoped per workdir) and
		// legacy/global ones (unscoped) both resolve. See
		// docs/contributing/serve-spec.md.
		Scope:             keychain.WorkdirID(env.Workdir),
		SkipSecretPattern: skipSecretPattern,
	}
	preflight, err := preflightSkills(resolverOpts, reg, env.Workdir, configStore, opts.skipUnregistered)
	defer preflight.zero()
	if err != nil {
		fmt.Fprintln(env.Stderr, prefix+":", err)
		return ExitIOError
	}
	if len(preflight.problems) > 0 {
		return renderSkillRefusal(env.Stderr, prefix, preflight.problems)
	}

	// 4. Create runtime directory.
	rtDir, err := createRuntimeDir(env.Workdir)
	if err != nil {
		fmt.Fprintln(env.Stderr, prefix+": runtime dir:", err)
		return ExitIOError
	}
	if verbose {
		fmt.Fprintf(env.Stderr, "[verbose] runtime dir: %s\n", rtDir)
	}
	socketPath := filepath.Join(rtDir, "bridge.sock")

	// 4a. Construct the audit trail BEFORE launching the inner command.
	//
	// The log lives at a persistent, central path (audit.DefaultPath) that
	// survives restarts — NOT the per-run rtDir. Under --audit-strict a
	// failure to open/write is fatal: fatalTeardown runs the same cleanup
	// the deferred teardowns do and exits non-zero. We collect the resolved
	// secret VALUES to seed the redactor (belt-and-suspenders; secret names
	// are always logged, values never).
	secretValues := preflight.secretValues()
	// fatalTeardown is assigned its real body once sup/facade/control exist;
	// until then a strict write failure (only possible after those are up)
	// cannot occur, but we default it to a plain exit for safety.
	var fatalTeardown func(error)
	auditCfg, misuse := resolveAuditConfig(lc.Audit, auditFlags{
		logPath: opts.auditLog, disable: opts.noAudit, strict: opts.auditStrict,
	}, audit.ModeStart, env.Version, secretValues, func(err error) {
		if fatalTeardown != nil {
			fatalTeardown(err)
		}
	})
	if misuse != "" {
		fmt.Fprintln(env.Stderr, prefix+": "+misuse)
		return ExitMisuse
	}
	auditor, aerr := newAuditor(env, auditCfg)
	if aerr != nil {
		fmt.Fprintln(env.Stderr, prefix+": audit:", aerr)
		return ExitIOError
	}
	defer auditor.Close()

	// Bun-built harnesses (opencode) extract an embedded runtime into TMPDIR
	// at startup, so the sandbox must grant the directory and the inner
	// command must see it as TMPDIR (set in `extra` below).
	scratch, err := newSessionScratch(noSandbox, plan)
	if err != nil {
		fmt.Fprintln(env.Stderr, prefix+": private temp directory:", err)
		return ExitIOError
	}
	defer scratch.Remove()
	sandboxTmp := scratch.Temp
	if verbose {
		fmt.Fprintf(env.Stderr, "[verbose] sandbox TMPDIR: %s\n", sandboxTmp)
	}
	scope, err := resolveCacheScope(lc.Cache, opts.cacheScope)
	if err != nil {
		fmt.Fprintln(env.Stderr, prefix+": cache:", err)
		return ExitConfigInvalid
	}
	if refusal := refuseCacheRootInsideWritableGrants(env.Stderr, label, plan.Policy, noSandbox, env.Workdir, scratch); refusal != ExitOK {
		return refusal
	}
	cacheScope, err := prepareLaunchCache(noSandbox, opts.ephemeralCache, scope, env.Workdir, cfgPath, sandboxTmp)
	if err != nil {
		if opts.ephemeralCache {
			fmt.Fprintln(env.Stderr, prefix+": cache:", err)
		} else {
			fmt.Fprintln(env.Stderr, prefix+": cache:", err,
				"retry with --ephemeral-cache to bypass persistent cache setup")
		}
		return ExitIOError
	}
	defer cacheScope.Close()
	if verbose && cacheScope != nil {
		fmt.Fprintf(env.Stderr, "[verbose] cache mode=%s path=%s\n", cacheScope.Mode, cacheScope.Dir)
	}

	// 5. Spawn sidecars.
	sup := supervisor.New(lc.Facade.BaseEnvPassthrough, auditor, skillSpawnAuthorizer)
	defer func() {
		if !keepRunning {
			sup.ShutdownAll(5 * time.Second)
		}
	}()

	// 5a. Spawn-approval gate, run by preflightSkills. A sidecar runs
	//     UNSANDBOXED, so only skills whose current on-disk code is
	//     host-approved (see internal/skilltrust) may start — and they run
	//     from the immutable approval snapshot, not the agent-writable
	//     workdir. Unapproved skills are mounted as broken routes with the
	//     remedy, never spawned. Refusals are reported once, grouped by
	//     cause, after the gate has seen every skill (issue #514).
	gate := preflight.gate
	refusedRoutes := gate.refused
	approved := gate.approved
	renderApprovalRefusals(env.Stderr, prefix, gate.problems)
	for _, c := range gate.earlier {
		fmt.Fprintln(env.Stderr, earlierApprovalLine(prefix, c))
	}

	specs := make([]supervisor.SidecarSpec, 0, len(approved))
	approvalSets := make([]*approval.Set, 0, len(approved))
	healthPaths := make([]string, 0, len(approved))
	for _, s := range approved {
		// Load behavioural fields from the snapshot, not from the workdir
		// manifest that was already read into s.Meta. This ensures the
		// executed argv matches the approved content even if the workdir
		// manifest was rewritten post-approval.
		snapM, merr := snapshotMeta(s.Entry.Name, s.AbsDir)
		if merr != nil {
			fmt.Fprintf(env.Stderr, "%s: %v\n", prefix, merr)
			return ExitIOError
		}
		health := config.HealthSpec{}
		if snapM.Sidecar.Health != nil {
			health = *snapM.Sidecar.Health
		}
		approvalSets = append(approvalSets, routeApprovals(snapM))
		healthPaths = append(healthPaths, health.Defaults().Path)
		specs = append(specs, supervisor.SidecarSpec{
			Name:             s.Entry.Name,
			SkillDir:         s.AbsDir,
			Command:          snapM.Sidecar.Command,
			EnvPassthrough:   snapM.Sidecar.EnvPassthrough,
			Secrets:          s.Secrets,
			Config:           s.Config,
			Health:           health.Defaults(),
			LogPath:          filepath.Join(rtDir, "logs", s.Entry.Name+".log"),
			Workdir:          env.Workdir,
			HarnessSkillsDir: harness.WorkdirSkillsDir(),
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	running, err := sup.StartAll(ctx, specs)
	if err != nil {
		fmt.Fprintln(env.Stderr, prefix+":", err)
		return ExitSidecarHealthcheckFail
	}

	// 6. Build facade routes.
	routes := make([]facade.Route, 0, len(running))
	mounts := make([]string, 0, len(running))
	for i, r := range running {
		mount := approved[i].Mount
		routes = append(routes, startRoute(mount, r.Port, r.Name, approved[i].AbsDir, approved[i].Meta, approvalSets[i], healthPaths[i]))
		mounts = append(mounts, mount)
	}
	// Mount unapproved skills as broken routes so a probe gets an
	// actionable 502 instead of a silent 404 (and they never spawn).
	routes = append(routes, refusedRoutes...)

	// 7. Open both listeners (Unix socket + ephemeral 127.0.0.1 TCP) and
	//    mount routes. We always bind both so clients can pick whichever
	//    transport their environment permits — see internal/facade for
	//    the rationale (TCP needs no filesystem grant; sandboxes whose
	//    network rules deny AF_UNIX without a path grant leave only the
	//    `--open-port` transport).
	f := facade.New(
		socketPath,
		"127.0.0.1:0",
		routes,
		lc.Facade.MaxBodyBytes,
		time.Duration(lc.Facade.IdleTimeoutSecs)*time.Second,
		filepath.Join(rtDir, "logs", "facade.log"),
		env.Version,
	)
	f.SetAuditor(auditor)
	approvalScope := projectScope(env.Workdir)
	f.Approver = newSidecarApprover(env.Stderr, prefix, func(string) approver.Scope { return approvalScope })
	// `omac start` has no --learn (serve-only), so the protected set is
	// always the profile's.
	wireFacadeSandbox(f, noSandbox, false, plan, env.Workdir, func(format string, args ...any) {
		fmt.Fprintf(env.Stderr, prefix+": "+format+"\n", args...)
	})
	// Mint and assign the facade token before Start so the TCP auth gate is
	// active from the first accepted connection (no unauthenticated window).
	f.FacadeToken = mintToken()
	if err := f.Start(ctx); err != nil {
		fmt.Fprintln(env.Stderr, prefix+": facade:", err)
		return ExitIOError
	}
	defer f.Close()
	tcpPort := f.TCPPort()
	if verbose {
		fmt.Fprintf(env.Stderr, "[verbose] facade listening on %s and 127.0.0.1:%d (%d route(s))\n",
			socketPath, tcpPort, len(routes))
	}

	// Live-reload control plane: lets `omac register` from an outside
	// terminal mount a new skill onto this running session without a
	// restart (mirrors serve). Non-fatal if it can't bind.
	reloader := newStartReloader(env, f, sup, auditor, ctx, rtDir, socketPath, tcpPort, verbose, skipSecretPattern, gate)
	controlURL, closeControl, controlOK := startControlPlane(reloader)
	defer closeControl()
	if controlOK && verbose {
		fmt.Fprintf(env.Stderr, "[verbose] control plane: %s\n", controlURL)
	}

	// 8. Build sandbox argv and exec.
	//
	// inner is the command for the selected harness (step 1a): an explicit
	// --inner override wins, else the profile's inner_cmd, else the
	// harness's default InnerCmd (config.Harness.ResolveInnerCmd).
	//
	// Inject the sandbox briefing: Claude via its --append-system-prompt flag
	// (SystemContextArgs), OpenCode via OMAC_SANDBOX_BRIEFING set below.
	briefingText, injectBriefing := briefingInjection(noSandbox, inner, harness, lc.Sandbox.Briefing, cacheScope)
	if injectBriefing && harness.SystemContextArgs != nil {
		inner = append(inner, harness.SystemContextArgs(briefingText)...)
	}
	inner = append(inner, opts.innerArgs...)

	// ocPin pins opencode v2's background service; set only for sandboxed v2 launches.
	var ocPin *openCodeServicePin
	var ptyDir *ptySocketDir
	var argv []string
	var watch *protectedWatch
	if noSandbox {
		argv = inner
	} else {
		var code int
		if ptyDir, code = openPTYSocketDir(env.Stderr, prefix, harness, plan); code != ExitOK {
			return code
		}
		defer ptyDir.Close()
		argv, err = sandbox.Expand(prof, sandbox.Inputs{
			Workdir:  env.Workdir,
			Socket:   socketPath,
			TCPPort:  tcpPort,
			Mounts:   mounts,
			InnerCmd: inner,
			TmpDir:   sandboxTmp,
		})
		if err != nil {
			fmt.Fprintln(env.Stderr, prefix+": sandbox argv:", err)
			return ExitConfigInvalid
		}
		argv = injectPrivateTemp(argv, scratch, plan)
		// Whitelist the control-plane port into the sandbox so the inner
		// command (and the omac plugin inside it) can reach
		// OMAC_CONTROL_BASE for live reloads.
		if controlOK {
			if _, port, perr := net.SplitHostPort(controlURL[len("http://"):]); perr == nil {
				argv = injectOpenPort(argv, port)
			}
		}
		// opencode v2's service binds fixed port 49374, which Landlock denies; pin it to a granted port instead.
		var pinErr error
		if plan.Native {
			ocPin, pinErr = pinOpenCodeV2Service(harness, inner, sandboxTmp)
			// The pin holds its port until handOff; free it on every early return.
			defer ocPin.release()
			// The pin redirect matters only when the pin applies, so the denied-var check fires only then.
			if pinErr == nil && ocPin != nil {
				if denyErr := openCodePinDenied(plan); denyErr != nil {
					fmt.Fprintln(env.Stderr, prefix+": opencode v2 service pin:", denyErr)
					return ExitConfigInvalid
				}
			}
		}
		if pinErr != nil {
			// No fallback: without the pin the service would use a port omac has not checked.
			fmt.Fprintln(env.Stderr, prefix+": opencode v2 service pin:", pinErr)
			return ExitSandboxAbnormal
		} else if ocPin != nil {
			argv = ocPin.install(argv, plan)
			if verbose {
				fmt.Fprintf(env.Stderr, "[verbose] opencode v2 service pin: port=%d config=%s state=%s\n",
					ocPin.Port, ocPin.CfgDir, ocPin.StateDir)
			}
		}
		// Create the harness's runtime dirs (plus a redirected config home)
		// before grant resolution existence-filters them.
		if err := prepareSandboxDirs(harness.ResolvedCreateDirs()); err != nil {
			fmt.Fprintln(env.Stderr, prefix+": harness runtime dirs:", err)
			return ExitIOError
		}
		printNewDataNotice(env.Stderr, prefix, plan.Data)
		var dataDirs []string
		if dataDirs, err = prepareDataDirs(plan.Data, harness, env.Workdir); err != nil {
			fmt.Fprintln(env.Stderr, prefix+": data folder:", err)
			return ExitIOError
		}
		argv = injectSandboxDirs(argv, slices.Concat(harness.ResolvedSandboxDirs(), dataDirs))
		if plan.Native {
			// The OpenCode v2 pin gives each launch a state base of its own.
			argv = injectDataChecks(argv, env.Workdir, plan.Data, resumesOpenCode, harness.StateDir != "" && ocPin == nil)
		}
		argv = injectSandboxDenies(argv, harness.SandboxDenyPaths, prof)
		argv = injectUntrustedSkillDenies(argv, env.Stderr, prefix, prof, env.Workdir)
		if cacheScope != nil {
			argv = injectSandboxFlag(argv, "--allow", cacheScope.Dir)
		}
		argv = ptyDir.install(argv, plan, env.Stderr, verbose)
		// Forward the selected harness's auth env vars through the
		// default profile's restrictive allow_vars filter — only for the
		// selected harness.
		argv = forwardHarnessEnv(env, argv, harness, plan)
		// User --open-port grants (e.g. local Playwright webServer). Additive
		// on top of the profile; no-op on non-native backends (with a warning).
		argv = injectUserOpenPorts(env, argv, opts.openPorts, prof)
		// Pass the resolved audit path down to `omac sandbox run` so the
		// network-filter subprocess appends net.decision events to the
		// same persistent log. Inherit the parent's run_id + mode so the
		// subprocess's events correlate with the parent's (same run_id,
		// continuing seq).
		if ap := audit.EffectivePath(auditCfg); ap != "" {
			argv = injectSandboxFlag(argv, "--audit-log", ap)
			argv = injectSandboxFlag(argv, "--audit-run-id", auditor.RunID())
			argv = injectSandboxFlag(argv, "--audit-mode", string(auditCfg.Mode))
		}
		// The launcher child inherits this process's env, where a pin
		// (the opencode v2 service) may redirect XDG_STATE_HOME into the
		// per-launch tmp this launch removes on exit. Pass the host
		// sandbox log path explicitly, so the session log survives. Only
		// omac's native `sandbox run` parses the flag; an external
		// launcher (nono) must not receive it.
		if plan.Native {
			if lp, lerr := sandboxrun.DiagLogPath(); lerr == nil {
				argv = injectSandboxFlag(argv, "--sandbox-log", lp)
			}
		}
		watch, argv, err = startProtectedWatch(env, auditor, protectedChecker(f), plan, argv, env.Workdir, scratch, sandboxrun.WatchTuning{
			FullPassTicks:       lc.Sandbox.MidsessionWatch.FullPassTicks,
			FullPassConcurrency: lc.Sandbox.MidsessionWatch.FullPassConcurrency,
		})
		if err != nil {
			fmt.Fprintf(env.Stderr, "%s: %v\n", prefix, err)
			return ExitConfigInvalid
		}
	}
	if verbose {
		fmt.Fprintf(env.Stderr, "[verbose] sandbox argv: %v\n", argv)
	}

	// Signal handling is owned by sandbox.Exec: it places the inner
	// command in its own process group, hands the terminal foreground to
	// it (so Ctrl-C goes there directly), and forwards SIGINT/SIGTERM/
	// SIGHUP/SIGQUIT delivered to omac itself onto the child's pgid.
	// When the child exits the deferred cleanups below tear down the
	// facade and the supervised sidecars in order.

	// Extra env passed into the sandbox runtime's own process environment.
	// The native runtime is expected to propagate parent env to the inner
	// process (controllable via the profile's `environment.allow_vars`
	// field — if set, OMAC_* must be in it).
	//
	// Both transports are advertised to the sandbox. Clients should
	// prefer OMAC_<SKILL>_BASE (TCP-based by default; TCP works in every
	// sandboxing mode), and fall back to OMAC_<SKILL>_SOCKET_BASE
	// for environments that prefer Unix sockets.
	extra := map[string]string{
		"OMAC_SOCKET":             socketPath,
		"OMAC_HOST":               "127.0.0.1",
		"OMAC_PORT":               fmt.Sprintf("%d", tcpPort),
		"OMAC_BASE":               fmt.Sprintf("http://127.0.0.1:%d/", tcpPort),
		"OMAC_SKILLS":             strings.Join(mounts, ","),
		"OMAC_VERSION":            env.Version,
		"OMAC_HARNESS":            harness.Name,
		"OMAC_HARNESS_SKILLS_DIR": harness.WorkdirSkillsDir(),
		// Point the inner command at the sandbox-granted temp dir.
		// Exporting it as TMPDIR is what makes Bun-built harnesses
		// (opencode) extract their runtime into a writable, allowed
		// location.
		"TMPDIR": sandboxTmp,
	}
	if ocPin != nil {
		// Config home carries the pinned port; state home keeps the sandboxed registration off the host's.
		ocPin.apply(extra)
	}
	if !noSandbox {
		var ocClass openCodeVersionKind
		argv, ocClass, err = injectOpenCodeProjectDiscovery(argv, extra, harness, inner, plan)
		if err != nil {
			fmt.Fprintln(env.Stderr, prefix+": opencode project discovery:", err)
			return ExitConfigInvalid
		}
		warnOpenCodeMajorOnlySpec(env, ocClass)
		warnOpenCodeAgentsAccess(env, argv, plan, ocClass)
	}
	if harness.LaunchEnvFunc != nil {
		for k, v := range harness.LaunchEnvFunc(harness.ConfigHome(), sandboxTmp) {
			extra[k] = v
		}
	}
	ptyDir.apply(extra)
	for _, m := range mounts {
		extra[sandbox.OmacEnvName(m)] = sandbox.OmacTCPEnvValue(m, tcpPort)
		extra[sandbox.OmacSocketEnvName(m)] = sandbox.OmacEnvValue(m, socketPath)
	}
	if cacheScope != nil {
		extra["OMAC_CACHE_DIR"] = cacheScope.Dir
		extra["OMAC_CACHE_MODE"] = string(cacheScope.Mode)
	}
	if controlOK {
		extra["OMAC_CONTROL_BASE"] = controlURL
		extra["OMAC_CONTROL_TOKEN"] = reloader.controlToken
	}
	extra["OMAC_FACADE_TOKEN"] = reloader.facade.FacadeToken
	if injectBriefing {
		// The OpenCode plugin reads this and pushes it into the system prompt;
		// Claude ignores it (it gets the briefing via the flag above).
		extra["OMAC_SANDBOX_BRIEFING"] = briefingText
		// Harnesses without a CLI flag (copilot) deliver the briefing via
		// an env-var + file mechanism (e.g. COPILOT_CUSTOM_INSTRUCTIONS_DIRS).
		if harness.BriefingEnvFunc != nil {
			for k, v := range harness.BriefingEnvFunc(briefingText, sandboxTmp) {
				extra[k] = v
			}
		}
		// Harnesses that load always-on context only from files in the
		// workspace tree (codewhale) get the briefing written into the workdir;
		// omac removes it (and any empty dirs it created) when the run exits.
		if harness.BriefingFileFunc != nil {
			if rel, werr := harness.BriefingFileFunc(briefingText, env.Workdir); werr != nil {
				fmt.Fprintln(env.Stderr, prefix+": briefing file:", werr)
			} else if rel != "" {
				// Keep git from committing the briefing (persists across a
				// SIGKILL); remove the file itself on a clean exit.
				gitExcludeBriefing(env.Workdir, rel)
				defer removeBriefingFile(filepath.Join(env.Workdir, rel))
			}
		}
	}
	if !noSandbox {
		argv = injectHostProtectedPaths(argv, extra, plan)
	}

	// Now that the supervisor, facade, and control plane exist, give the
	// strict-mode fatal handler a real teardown: stop sidecars, close the
	// facade + control plane, remove the session's temp folders, then exit
	// non-zero. os.Exit skips the deferred cleanups, so each one that matters
	// is repeated here. A strict-mode audit write failure mid-run lands here.
	fatalTeardown = func(ferr error) {
		fmt.Fprintln(env.Stderr, prefix+": audit (strict) write failed, aborting:", ferr)
		if !keepRunning {
			sup.ShutdownAll(5 * time.Second)
		}
		_ = f.Close()
		closeControl()
		ptyDir.Close()
		scratch.Remove()
		os.Exit(ExitIOError)
	}

	if resumesOpenCode {
		if err := confirmOpenCodeSession(unconfined, plan.Data.ReaderRoot, plan.Data.DBPath, env.Workdir, opts.sessionID); err != nil {
			fmt.Fprintln(env.Stderr, prefix+":", err)
			return ExitConfigInvalid
		}
	}

	// Hand the pinned port over as late as possible: release omac's hold and
	// re-check it, so only the inner startup is left for another process to
	// take it. The watch below covers that remainder.
	var onReady func(pid int)
	var finishServiceCheck func() (int, error)
	if ocPin != nil {
		if err := ocPin.handOff(); err != nil {
			fmt.Fprintln(env.Stderr, prefix+": opencode v2 service:", err)
			return ExitSandboxAbnormal
		}
		onReady, finishServiceCheck = ocPin.watch(defaultServiceCheck)
	}

	// session.start is emitted just before the inner command launches. In
	// strict mode a failure to write it invokes fatalTeardown above.
	sandboxed := !noSandbox
	sandboxBackend := ""
	if sandboxed {
		sandboxBackend = profName
	}
	auditor.Emit(audit.SessionStart(env.Version, harness.Name, profName, sandboxBackend))
	for _, name := range skippedUnregistered {
		auditor.Emit(audit.RouteStateEvent(name, "", "skipped-unregistered", "started with --skip-unregistered"))
	}
	for _, r := range refusedRoutes {
		auditor.Emit(audit.RouteStateEvent(r.Skill, "", string(r.State), r.Detail))
	}
	for _, c := range gate.earlier {
		auditor.Emit(audit.RouteStateEvent(c.Name, "", "earlier-approval", earlierApprovalDetail))
	}
	auditor.Emit(audit.InnerExec(argv, profName, sandboxed))

	// The post-exit hint needs the id of the session this run created. opencode
	// self-reports it via the control plane (the omac plugin POSTs
	// /__omac__/session). Other harnesses enumerate here — cheap on-disk reads — to
	// tell a fresh session apart from a sibling active in the same workdir (#145).
	var priorSessions map[string]struct{}
	if harness.Session != nil && len(harness.Session.ContinueArgs) > 0 && !readsOpenCodeDB(harness) {
		// Bounded: the snapshot only sharpens the resume hint, so it must never
		// delay the inner launch. `omac start` waits at most hintTimeout for it.
		priorSessions = boundedKnownIDs(func() map[string]struct{} {
			return session.KnownIDs(harness, env.Workdir)
		}, hintTimeout)
	}

	code, err := sandbox.Exec(argv, extra, env.Workdir, onReady)
	auditor.Emit(audit.SessionStop(code))
	if ocPin != nil {
		// Always report a failed save: otherwise the user silently re-picks
		// their model every session with nothing to diagnose.
		if stateErr := ocPin.saveModelState(); stateErr != nil {
			fmt.Fprintf(env.Stderr, "%s: opencode v2 model state not saved: %v\n", prefix, stateErr)
		}
	}
	watch.report(verbose, func(format string, args ...any) {
		fmt.Fprintf(env.Stderr, prefix+": "+format+"\n", args...)
	})
	if finishServiceCheck != nil {
		svcPID, svcErr := finishServiceCheck()
		if svcErr != nil {
			fmt.Fprintln(env.Stderr, prefix+": opencode v2 service:", svcErr)
			return ExitSandboxAbnormal
		}
		if verbose && svcPID > 0 {
			fmt.Fprintf(env.Stderr, "[verbose] opencode v2 service on port %d confirmed (pid %d)\n", ocPin.Port, svcPID)
		}
	}
	if err != nil {
		fmt.Fprintln(env.Stderr, prefix+": exec:", err)
		return ExitSandboxAbnormal
	}
	if !readsOpenCodeDB(harness) {
		printContinueHint(env, harness, policyProfileFlag(opts), opts.sessionID, priorSessions)
	} else if checkLookupSource(env, plan, harness, noSandbox) == nil {
		var resumed string
		if resumesOpenCode {
			resumed = opts.sessionID
		}
		reported, complete := reloader.reportedSessions()
		printOpenCodeHint(env, plan.Data, unconfined, hintFlags(opts), resumed, reported, complete)
	}
	return code
}

func prepareLaunchCache(noSandbox, ephemeral bool, scope config.CacheScope, workdir, cfgPath, sandboxTmp string) (*toolcache.Scope, error) {
	if noSandbox {
		return nil, nil
	}
	if ephemeral {
		return toolcache.PrepareEphemeral(sandboxTmp)
	}
	switch scope {
	case config.CacheScopeWorkdir:
		return toolcache.PreparePersistent(toolcache.DomainWorkdir, workdir)
	case config.CacheScopeConfig:
		if cfgPath != "" {
			return toolcache.PreparePersistent(toolcache.DomainConfig, cfgPath)
		}
		return toolcache.PrepareShared()
	default:
		return toolcache.PrepareShared()
	}
}

// resolveCacheScope merges the config's cache scope with an optional
// --cache-scope flag override (precedence: flag > config > default workdir).
func resolveCacheScope(cfg config.CacheConfig, override string) (config.CacheScope, error) {
	if override != "" {
		return config.ValidateCacheScope(override)
	}
	return cfg.Resolve()
}

// continueHintToken returns the harness token to embed in the post-exit
// `omac continue` hint, or "" when the harness is the default (so the hint
// reads `omac continue` with no token, matching what the user typed).
// For non-default harnesses the first alias is preferred — it is the
// shortest spelling users type (e.g. "claude" over "claude-code").
func continueHintToken(h config.Harness) string {
	if h.Name == config.DefaultHarness().Name {
		return ""
	}
	for _, a := range h.Aliases {
		if a != "" {
			return " " + a
		}
	}
	return " " + h.Name
}

// printContinueHint emits a one-line `omac continue [harness]` hint to stderr
// after the inner command exits, but only when this harness supports
// continuing AND a session for this workdir is resumable. Best-effort: an
// unreadable session store, or a harness with no session strategy yields no
// sessions → no hint (never an error, never blocks). Reuses session.List —
// the same path `omac resume` takes — so the hint only appears when continue
// would actually find a session. OpenCode gets printOpenCodeHint instead.
//
// flags are repeated in the command, so that it resumes with the same grants.
//
// resumedID is the session this run is known to have re-entered (omac continue
// -s / omac resume), or "" for a fresh session. prior is the set of session
// ids that existed before launch (see hintSessionID for how both steer the
// selection).
func printContinueHint(env *Env, harness config.Harness, flags []string, resumedID string, prior map[string]struct{}) {
	if harness.Session == nil || len(harness.Session.ContinueArgs) == 0 {
		return
	}
	tok := strings.Join(append([]string{continueHintToken(harness)}, flags...), " ")
	// When the session that ran is already known (an explicit resume),
	// advertise it directly. No enumeration needed.
	if resumedID != "" {
		fmt.Fprintf(env.Stderr, "\nTo resume this session: omac continue%s -s %s\n",
			tok, stripControlChars(resumedID))
		return
	}
	// session.List may read many JSONL files (claude). Run it with a deadline
	// so the hint never blocks exit by more than hintTimeout; if it doesn't
	// finish in time we simply skip the hint (best-effort, never user-visible
	// delay).
	type result struct {
		sessions []session.Session
		err      error
	}
	ch := make(chan result, 1)
	go func() {
		s, err := session.List(harness, env.Workdir)
		ch <- result{s, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			return
		}
		id, ok := hintSessionID(r.sessions, resumedID, prior)
		if !ok {
			return
		}
		fmt.Fprintf(env.Stderr, "\nTo resume this session: omac continue%s -s %s\n", tok, stripControlChars(id))
	case <-time.After(hintTimeout):
		// Timed out — skip the hint rather than blocking exit.
	}
}

// hintSessionID picks the session id to advertise in the continue hint.
//
// When this run resumed a known session (omac continue -s / omac resume),
// resumedID is advertised verbatim — it is exactly the session that ran.
// Otherwise the run created a fresh session: the most-recent session absent
// from prior (the snapshot of ids taken before launch) is that new session, so
// a sibling session that stayed active in the same workdir is never advertised
// (issue #141). When nothing is new — the snapshot was unavailable, or the
// harness reused an id — it falls back to the most-recent session, preserving
// the previous best-effort behavior.
//
// sessions is newest-first, as session.List guarantees. Returns ok=false only
// when there is nothing resumable. Kept pure so the selection is unit-testable
// without printContinueHint's goroutine and timeout.
func hintSessionID(sessions []session.Session, resumedID string, prior map[string]struct{}) (string, bool) {
	if resumedID != "" {
		return resumedID, true
	}
	for _, s := range sessions {
		if s.ID == "" {
			continue
		}
		if _, seen := prior[s.ID]; !seen {
			return s.ID, true
		}
	}
	if len(sessions) == 0 || sessions[0].ID == "" {
		return "", false
	}
	return sessions[0].ID, true
}

// hintTimeout bounds how long the exit hint will block exit waiting for the
// harness's session list: 2s is plenty on a warm cache and a sane ceiling
// for the pathological slow case.
const hintTimeout = 2 * time.Second

// boundedKnownIDs runs the prior-session enumeration but never waits longer
// than d for it. The snapshot only sharpens the post-exit resume hint (#145),
// so a slow or stuck session store must never stall the inner launch: on
// timeout we return an empty snapshot and carry on (best-effort, matching
// printContinueHint). This is the structural guarantee that `omac start` never
// waits indefinitely on session listing. enumerate is injected so the bound is
// testable without real session I/O.
func boundedKnownIDs(enumerate func() map[string]struct{}, d time.Duration) map[string]struct{} {
	ch := make(chan map[string]struct{}, 1)
	go func() { ch <- enumerate() }()
	select {
	case ids := <-ch:
		return ids
	case <-time.After(d):
		return nil
	}
}

// deregisterVanished removes the registrations in reg that harness can load
// and whose omac.yaml is gone, and reports each one. Reports false after
// printing the error when the registry could not be updated.
func deregisterVanished(env *Env, prefix string, reg *registry.Registry, global bool, harness config.Harness) bool {
	pruned, err := autoDeregisterMissing(env, reg, global, loadableBy(harness))
	if err != nil {
		label := "auto-deregister"
		if global {
			label += " (global)"
		}
		fmt.Fprintln(env.Stderr, prefix+": "+label+":", err)
		return false
	}
	for _, e := range pruned {
		vanished := skillCopyOf(e, skillDirOf(env.Workdir, e), env.Workdir)
		fmt.Fprintf(env.Stderr,
			"[info] %s: %s not found; registration removed. Its stored secrets and settings were kept. If the folder comes back, register it again: %s\n",
			e.Name, vanished.displayMetaPath(), vanished.registerCmd())
	}
	return true
}

// skillDirOf is the absolute folder of e's skill. Workdir-local entries store
// it relative to the workdir, user-global entries as an absolute path.
func skillDirOf(workdir string, e registry.Entry) string {
	if filepath.IsAbs(e.SkillDir) {
		return e.SkillDir
	}
	return filepath.Join(workdir, e.SkillDir)
}

// skillFolderGone reports whether the skill at absDir has been deleted: its
// omac.yaml does not exist. A folder without omac.yaml counts too, because
// nothing is left to repair and register again. err is any other failure of
// the check, such as a folder omac may not read. Such a skill is not gone:
// the skill checks report it.
func skillFolderGone(absDir string) (gone bool, err error) {
	_, err = os.Stat(filepath.Join(absDir, config.MetaFileName))
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	return false, err
}

// everySkill is the prune scope of `omac deregister --prune`.
func everySkill(string) bool { return true }

// loadableBy is the prune scope of a launch: the skill folders harness loads
// skills from. A launch leaves the registrations of other harnesses alone.
func loadableBy(harness config.Harness) func(absDir string) bool {
	return func(absDir string) bool { return skillsource.DirInHarnessScope(absDir, harness) }
}

// autoDeregisterMissing removes the registry entries in scope whose skill
// folder is gone (see skillFolderGone) from the layer reg was loaded from,
// and returns them. Secrets and skill-config entries are deliberately NOT
// touched: an accidental `rm -rf` shouldn't lose values.
//
// reg only tells whether there is anything to do, so a launch with no
// deleted skill takes no lock. The decision itself is made again under the
// registry lock on the reloaded registry: a parallel `omac register` may have
// restored or moved a skill since reg was loaded. reg is updated to the
// registry as saved.
func autoDeregisterMissing(env *Env, reg *registry.Registry, global bool, inScope func(absDir string) bool) ([]registry.Entry, error) {
	if !slices.ContainsFunc(reg.Registered, func(e registry.Entry) bool {
		dir := skillDirOf(env.Workdir, e)
		gone, _ := skillFolderGone(dir)
		return gone && inScope(dir)
	}) {
		return nil, nil
	}
	var removed []registry.Entry
	if err := withRegistryLock(env.Workdir, global, func() error {
		fresh, err := loadRegistry(env.Workdir, global)
		if err != nil {
			return err
		}
		removed, _ = dropVanished(env.Workdir, fresh, inScope)
		reg.Registered = fresh.Registered
		if len(removed) == 0 {
			return nil
		}
		return saveRegistry(env.Workdir, global, fresh)
	}); err != nil {
		return nil, err
	}
	return removed, nil
}

// uncheckedSkill is a registration whose skill folder could not be checked.
type uncheckedSkill struct {
	Entry registry.Entry
	Err   error
}

// dropVanished removes from reg every entry in scope whose skill folder is
// gone. It returns the removed entries, and the entries it kept because their
// folder could not be checked. Callers hold the registry lock.
func dropVanished(workdir string, reg *registry.Registry, inScope func(absDir string) bool) (removed []registry.Entry, unchecked []uncheckedSkill) {
	reg.Registered = slices.DeleteFunc(reg.Registered, func(e registry.Entry) bool {
		dir := skillDirOf(workdir, e)
		if !inScope(dir) {
			return false
		}
		gone, err := skillFolderGone(dir)
		if err != nil {
			unchecked = append(unchecked, uncheckedSkill{Entry: e, Err: err})
		}
		if gone {
			removed = append(removed, e)
		}
		return gone
	})
	return removed, unchecked
}

// mergeRegistries returns a registry whose entries are the union of the
// global and workdir layers, with the workdir entry winning on a name
// collision (matching skillsource's "workdir wins" precedence). Neither
// input is mutated.
func mergeRegistries(global, workdir *registry.Registry) *registry.Registry {
	out := &registry.Registry{Version: registry.SchemaVersion}
	seen := map[string]struct{}{}
	for _, e := range workdir.Registered {
		out.Registered = append(out.Registered, e)
		seen[e.Name] = struct{}{}
	}
	for _, e := range global.Registered {
		if _, dup := seen[e.Name]; dup {
			continue
		}
		out.Registered = append(out.Registered, e)
		seen[e.Name] = struct{}{}
	}
	return out
}

// warnSkippedSkillFolders prints one line per skill folder that discovery
// ignored, so a user whose skill is missing learns what to rename. With a
// non-empty kind ("workdir" or "user-global") only folders of that kind are
// listed. Example:
//
//	omac start: ignoring skill folder "My_Skill": skill names may only contain ...
func warnSkippedSkillFolders(w io.Writer, prefix string, skipped []skillsource.Skipped, kind string) {
	for _, s := range skipped {
		if kind != "" && s.Kind != kind {
			continue
		}
		// The folder name is agent-writable and may carry control bytes.
		fmt.Fprintf(w, "%s: ignoring skill folder %q: %s\n", prefix, stripControlChars(s.Name), s.Reason)
	}
}

// findUnregisteredSkills returns the names of every skill discovered
// across every source omac knows about and that has a omac.yaml but
// is NOT in the registry. Names are sorted for deterministic output.
//
// Sources include the workdir-local roots (<workdir>/.agents/skills
// and <workdir>/.opencode/skills, with .agents winning on collision)
// and every user-global root that exists on disk (XDG-style and
// legacy flat layouts under both `agents/` and `opencode/`). See the
// skillsource package for the full precedence list. Workdir-local
// skills always win over user-global ones with the same name;
// skillsource.Discover handles dedup internally.
// filterRegistryByHarness returns a copy of reg keeping only entries whose
// skill directory is in the active harness's scope. A relative SkillDir (as
// stored for workdir-local skills) is classified by its path segments; an
// absolute one (global skills) likewise. Entries under no recognizable skills
// base are kept (custom locations are not silently dropped).
func filterRegistryByHarness(reg *registry.Registry, workdir string, harness config.Harness) *registry.Registry {
	if reg == nil {
		return reg
	}
	out := &registry.Registry{Version: reg.Version}
	for _, e := range reg.Registered {
		if skillsource.DirInHarnessScope(skillDirOf(workdir, e), harness) {
			out.Registered = append(out.Registered, e)
		}
	}
	return out
}

// skillPreflight is the launch's verdict over the registered skills: the
// spawn gate's outcome and the problems that abort the launch.
type skillPreflight struct {
	// inspected holds every Armed obtained, so zero reaches all secret
	// material; gate.approved holds copies of the approved ones.
	inspected []skillstate.Armed
	gate      spawnGate
	problems  []skillstate.Problem
}

func (p *skillPreflight) zero() {
	for i := range p.inspected {
		p.inspected[i].Zero()
	}
	for i := range p.gate.approved {
		p.gate.approved[i].Zero()
	}
}

// secretValues returns every secret value the preflight resolved, to seed the
// audit redactor.
func (p *skillPreflight) secretValues() []string {
	seen := map[string]bool{}
	var out []string
	for _, set := range [][]skillstate.Armed{p.inspected, p.gate.approved} {
		for _, a := range set {
			for _, sec := range a.Secrets {
				if v := sec.ExposeString(); !seen[v] {
					seen[v] = true
					out = append(out, v)
				}
			}
		}
	}
	return out
}

// preflightSkills inspects every registered skill and runs the spawn gate
// over them.
//
// Without skipUnregistered every skill's values are resolved up front and any
// problem aborts the launch, even for a skill the gate refuses. With it the
// launch goes on without the skills omac cannot vouch for: drift is left to
// the gate, a broken omac.yaml is refused like a gate refusal, and values are
// resolved only for the skills the gate lets through, so a refused skill
// neither aborts the launch nor costs a keychain read.
func preflightSkills(opts skillstate.Options, reg *registry.Registry, workdir string, cfg *skillconfig.Store, skipUnregistered bool) (skillPreflight, error) {
	opts.DeferDriftToGate = skipUnregistered
	resolver := skillstate.New(opts)
	type brokenSkill struct {
		armed   skillstate.Armed
		problem skillstate.Problem
	}
	var pf skillPreflight
	var broken []brokenSkill
	gateable := make([]skillstate.Armed, 0, len(reg.Registered))
	for _, e := range reg.Registered {
		absDir := skillDirOf(workdir, e)
		var a skillstate.Armed
		var probs []skillstate.Problem
		if skipUnregistered {
			a, probs = resolver.Inspect(e, absDir)
		} else {
			a, probs = resolver.Load(e, absDir, cfg)
		}
		pf.inspected = append(pf.inspected, a)

		// Nothing useful can be said about a skill directory that cannot be
		// hashed, so it aborts the launch. With skipUnregistered the gate hashes
		// it again and refuses the skill instead.
		if a.BundleErr != nil && !skipUnregistered {
			return pf, fmt.Errorf("bundle hash: %w", a.BundleErr)
		}
		if p := skillstate.First(probs, skillstate.MetaBroken); p != nil {
			if skipUnregistered {
				broken = append(broken, brokenSkill{a, *p})
			} else {
				pf.problems = append(pf.problems, probs...)
			}
			continue
		}
		pf.problems = append(pf.problems, probs...)
		gateable = append(gateable, a)
	}
	pf.gate = gateApprovedSkills(gateable, workdir)
	for _, b := range broken {
		pf.gate.refuseBrokenMeta(b.armed, b.problem, workdir)
	}
	if skipUnregistered {
		for i := range pf.gate.approved {
			pf.problems = append(pf.problems, resolver.Fill(&pf.gate.approved[i], cfg)...)
		}
	}
	return pf, nil
}

// spawnGate is the outcome of the launch's spawn-approval gate over the
// resolved skills: what may spawn (AbsDir rewritten to the frozen snapshot),
// the broken routes to mount for the rest, their problems for the grouped
// stderr report, and the per-skill refusal text to seed the reloader's
// warned map with.
type spawnGate struct {
	approved []skillstate.Armed
	refused  []facade.Route
	problems []skillstate.Problem
	warned   map[string]string
	// earlier lists the approved skills that run a version approved earlier
	// than the one registered last (see runsEarlierApproval).
	earlier []skillCopy
}

// gateApprovedSkills runs approvedSpawnDir over every resolved skill. It
// never prints: the caller renders problems once, grouped, instead of one
// sentence per skill as it went past.
func gateApprovedSkills(resolved []skillstate.Armed, workdir string) spawnGate {
	g := spawnGate{
		approved: make([]skillstate.Armed, 0, len(resolved)),
		warned:   map[string]string{},
	}
	for _, a := range resolved {
		c := skillCopyOf(a.Entry, a.AbsDir, workdir)
		snap, refusal := approvedSpawnDir(c, a.Bundle)
		if refusal != nil {
			g.refused = append(g.refused, brokenApprovalRoute(a.Mount, a.Entry.Name, a.AbsDir, refusal))
			g.problems = append(g.problems, refusalProblem(a.Entry.Name, refusal))
			g.warned[a.Entry.Name] = refusal.Error()
			continue
		}
		if runsEarlierApproval(c, a.Bundle) {
			g.earlier = append(g.earlier, c)
		}
		a.AbsDir = snap // spawn (and serve SKILL.md) from the frozen snapshot
		g.approved = append(g.approved, a)
	}
	return g
}

// refuseBrokenMeta records a registered skill whose omac.yaml is broken the
// way the gate records a refusal, so --skip-unregistered goes on without it
// instead of aborting the launch. The route detail is the text live reload
// reports for a broken omac.yaml, so its first pass does not repeat it.
func (g *spawnGate) refuseBrokenMeta(a skillstate.Armed, p skillstate.Problem, workdir string) {
	detail := config.MetaFileName + ": " + p.Detail
	g.refused = append(g.refused, facade.Route{
		Mount: a.Mount, Skill: a.Entry.Name, SkillDir: a.AbsDir,
		State: facade.RouteBroken, Detail: detail,
	})
	g.problems = append(g.problems, skillstate.Problem{
		Kind: skillstate.MetaBroken, Skill: a.Entry.Name, Detail: p.Detail,
		Fix: skillCopyOf(a.Entry, a.AbsDir, workdir).registerCmd("--force"),
	})
	g.warned[a.Entry.Name] = detail
}

func findUnregisteredSkills(workdir string, harness config.Harness, reg *registry.Registry) ([]string, error) {
	discovered, err := skillsource.Discover(workdir, harness)
	if err != nil {
		return nil, err
	}
	registered := map[string]struct{}{}
	for _, e := range reg.Registered {
		registered[e.Name] = struct{}{}
	}
	var out []string
	for _, e := range discovered {
		if _, ok := registered[e.Name]; !ok {
			out = append(out, e.Name)
		}
	}
	sort.Strings(out)
	return out, nil
}

// startAutoRegisterWorkdirSkills silently registers every discovered
// workdir-local skill (Kind == "workdir") that is absent from reg AND
// whose omac.yaml sidecar has every required value resolved without
// prompting. Mirrors `omac serve`'s autoRegister (serve.go), but
// scoped to values that are resolved at launch so a skill with a missing
// keychain secret or config value still surfaces through
// findUnregisteredSkills and prompts the user — auto-registration never
// silently skips a registration prompt that would otherwise have asked
// for a value.
//
// Returns the names of skills that were registered (sorted), per-skill
// diagnostics for metadata/registration failures, and a fatal keychain read
// error. Metadata errors remain diagnostic so one malformed skill does not
// hide actionable results for other skills.
func startAutoRegisterWorkdirSkills(env *Env, harness config.Harness, reg *registry.Registry, configStore *skillconfig.Store, skipSecretPattern bool) ([]string, []string, error) {
	discovered, err := skillsource.Discover(env.Workdir, harness)
	if err != nil {
		return nil, []string{fmt.Sprintf("scan skills: %v", err)}, nil
	}
	registered := map[string]struct{}{}
	for _, e := range reg.Registered {
		registered[e.Name] = struct{}{}
	}
	var done []string
	var errs []string
	for _, ent := range discovered {
		if ent.Kind != "workdir" {
			continue // user-global skills are registered once, globally
		}
		if _, ok := registered[ent.Name]; ok {
			continue
		}
		meta, err := config.LoadMeta(filepath.Join(ent.Dir, config.MetaFileName))
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", ent.Name, err))
			continue
		}
		eligible, err := skillEligibleForAutoRegister(env.Workdir, ent.Name, meta, configStore, skipSecretPattern)
		if err != nil {
			return done, errs, err
		}
		if !eligible {
			// A required secret/field is the user's signal to run
			// `omac register` themselves; we don't auto-register so
			// the findUnregisteredSkills gate below still surfaces it.
			continue
		}
		if _, err := startAutoRegisterOne(env.Workdir, harness, ent); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", ent.Name, err))
			continue
		}
		done = append(done, ent.Name)
	}
	sort.Strings(done)
	return done, errs, nil
}

// skillEligibleForAutoRegister reports whether parsed metadata is eligible
// for silent auto-registration: it must have a sidecar block, and every
// declared secret/config field must be satisfiable at start time WITHOUT
// prompting the user.
//
// "Satisfiable without prompting" is by definition whatever runLaunch's
// preflight would accept, so this asks internal/skillstate rather than
// restating the precedence ladder — before #174 it was a sixth hand-rolled
// copy of it, in the same file as the first.
//
// A skill with at least one required-and-unsatisfiable secret/field is
// NOT eligible — the findUnregisteredSkills gate surfaces it so the
// user is prompted for the missing value.
func skillEligibleForAutoRegister(workdir, skillName string, m *config.Meta, configStore *skillconfig.Store, skipSecretPattern bool) (eligible bool, err error) {
	if m.Sidecar == nil {
		return false, nil
	}
	// SkipBundleHash: the skill is by definition not registered yet, so there
	// is no recorded hash for drift to be measured against.
	r := skillstate.New(skillstate.Options{
		Scope:             keychain.WorkdirID(workdir),
		SkipSecretPattern: skipSecretPattern,
		SkipBundleHash:    true,
	})
	armed, problems := r.Resolve(m, registry.Entry{Name: skillName}, "", configStore)
	armed.Zero()

	// A dead keychain is deliberately "not eligible" rather than an error:
	// --auto-register-skills on a headless box has always just declined to
	// auto-register (GetWithFallback reported the missing backend as
	// ErrNotFound), and turning that into a hard ExitKeychainError would break
	// launches that work today. Only an opaque keychain failure — the case that
	// was already fatal here — still propagates.
	if p := skillstate.First(problems, skillstate.KeychainUnavailable); p != nil {
		if !errors.Is(p.Cause, keychain.ErrNotFound) {
			return false, p.Cause
		}
		return false, nil
	}
	for _, p := range problems {
		// An OPTIONAL secret whose exported value fails its pattern must not
		// block registration: eligibility asks whether the skill's REQUIRED
		// values resolve without prompting, and registering anyway lets start's
		// preflight report the malformed value with its --skip-secret-pattern
		// hint — a better outcome than the findUnregisteredSkills gate's
		// "run omac register", which would not fix it either.
		if p.Kind == skillstate.InvalidSecret && !secretRequired(m, p.Field) {
			continue
		}
		return false, nil
	}
	return true, nil
}

// secretRequired reports whether m declares the named secret as required.
// Unknown names are treated as required (fail closed).
func secretRequired(m *config.Meta, name string) bool {
	for _, sp := range m.Sidecar.Secrets {
		if sp.Name == name {
			return sp.IsRequired()
		}
	}
	return true
}

// startAutoRegisterOne writes a registry entry for a discovered
// workdir-local skill without prompting, mirroring serve.go's autoRegister.
func startAutoRegisterOne(workdir string, harness config.Harness, ent skillsource.Entry) (*registry.Entry, error) {
	bundle, err := config.BundleHash(ent.Dir)
	if err != nil {
		return nil, err
	}
	m, err := config.LoadMeta(filepath.Join(ent.Dir, config.MetaFileName))
	if err != nil {
		return nil, err
	}
	declared := make([]string, 0, len(m.Sidecar.Secrets))
	for _, sp := range m.Sidecar.Secrets {
		declared = append(declared, sp.Name)
	}
	var out *registry.Entry
	err = registry.WithLock(workdir, func() error {
		reg, err := registry.Load(workdir)
		if err != nil {
			return err
		}
		stored := ent.Dir
		if rel, rerr := filepath.Rel(workdir, ent.Dir); rerr == nil {
			stored = rel
		}
		// Harness-keyed: a legacy (Harness "") Upsert keys by name only
		// and would clobber another harness's entry of the same name.
		reg.Upsert(registry.Entry{
			Name:                ent.Name,
			Harness:             harness.Name,
			SkillDir:            stored,
			BundleHash:          bundle,
			RegisteredAt:        time.Now().UTC(),
			DeclaredSecretNames: declared,
		})
		if err := registry.Save(workdir, reg); err != nil {
			return err
		}
		e, _ := reg.FindForHarness(ent.Name, harness.Name)
		out = e
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// createRuntimeDir creates a per-session runtime directory with an
// unpredictable name under the user's state dir (never under shared /tmp).
func createRuntimeDir(workdir string) (string, error) {
	_ = workdir // kept for caller context; name is randomised, not derived
	base, err := runtimeDirBase()
	if err != nil {
		return "", err
	}
	return newRuntimeDir(base, "omac-", []string{"logs", "pids"})
}

// startRoute is the route that start mounts for a running skill sidecar on
// port, with the limits from its manifest.
func startRoute(mount string, port int, name, skillDir string, meta *config.Meta, approvals *approval.Set, healthPath string) facade.Route {
	return facade.Route{
		Mount:        mount,
		UpstreamPort: port,
		MaxBodyBytes: routeMaxBodyBytes(meta),
		IdleTimeout:  routeIdleTimeout(meta),
		Skill:        name,
		SkillDir:     skillDir,
		Approvals:    approvals,
		HealthPath:   healthPath,
	}
}
