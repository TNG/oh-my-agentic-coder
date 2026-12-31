// Package cli dispatches the omac command-line interface.
package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/TNG/oh-my-agentic-coder/internal/config"
	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
)

// Exit codes are a stable contract for scripts and CI.
const (
	ExitOK                     = 0
	ExitGeneric                = 1
	ExitMisuse                 = 2
	ExitConfigInvalid          = 3
	ExitPrerequisiteMissing    = 4
	ExitIOError                = 5
	ExitSidecarHealthcheckFail = 6
	ExitSandboxAbnormal        = 7
	ExitKeychainError          = 8
	ExitSecretRefused          = 9
	ExitChecksumMismatch       = 10
)

// errHelpRequested is returned by splitTopLevelFlags when the user asked for
// top-level help. Run prints usage on stdout and exits 0.
var errHelpRequested = fmt.Errorf("help requested")

// Command is a runnable omac subcommand.
type Command struct {
	Name  string
	Short string
	Run   func(args []string, env *Env) int
	// InSession reports whether these arguments are allowed in a sandbox
	// session that hides omac's config folder. Nil denies by default.
	InSession func(args []string) bool
	// Usage prints the command's help text. Run calls it for a leading
	// "help" argument before it refuses anything, so Nil means "help" is an
	// ordinary argument.
	Usage func(env *Env)
}

func (cmd Command) allowedInSession(args []string) bool {
	return cmd.InSession != nil && cmd.InSession(args)
}

// Env captures process-wide state passed to every subcommand.
type Env struct {
	Version string
	Workdir string
	Stdout  *os.File
	Stderr  *os.File
	Stdin   *os.File
}

// Run is the process entry point. It returns the OS exit code.
func Run(args []string, version string) int {
	env := &Env{
		Version: version,
		Stdout:  os.Stdout,
		Stderr:  os.Stderr,
		Stdin:   os.Stdin,
	}
	if len(args) > 0 && args[0] == openCodeReaderArg {
		return runOpenCodeReader(args[1:], env)
	}
	// Resolve workdir. --workdir <dir> may appear anywhere before the
	// subcommand. We parse a small top-level flag set greedily.
	subArgs, wd, err := splitTopLevelFlags(args)
	if err == errHelpRequested {
		printUsage(env.Stdout)
		return ExitOK
	}
	if err != nil {
		fmt.Fprintln(env.Stderr, "omac:", err)
		printUsage(env.Stderr)
		return ExitMisuse
	}
	if wd == "" {
		cwd, err := os.Getwd()
		if err != nil {
			fmt.Fprintln(env.Stderr, "omac: cannot resolve cwd:", err)
			return ExitIOError
		}
		wd = cwd
	}
	abs, err := filepath.Abs(wd)
	if err != nil {
		fmt.Fprintln(env.Stderr, "omac: cannot absolutize workdir:", err)
		return ExitIOError
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = pathutil.OnDiskSpelling(resolved)
	}
	env.Workdir = abs

	if len(subArgs) == 0 {
		printUsage(env.Stderr)
		return ExitMisuse
	}
	name, rest := subArgs[0], subArgs[1:]
	cmd, ok := commands()[name]
	if !ok {
		fmt.Fprintf(env.Stderr, "omac: unknown subcommand %q\n", name)
		printUsage(env.Stderr)
		return ExitMisuse
	}
	if len(rest) > 0 && rest[0] == "help" && cmd.Usage != nil {
		cmd.Usage(env)
		return ExitOK
	}
	if !asksForHelp(rest) {
		if !cmd.allowedInSession(rest) {
			invocation := name
			if name == "sandbox" && len(rest) > 0 {
				invocation += " " + rest[0]
			}
			if refuseHiddenConfig(invocation, env.Stderr) {
				return ExitPrerequisiteMissing
			}
		}
		if code := configPreflight(name, env.Stderr); code != ExitOK {
			return code
		}
	}
	return cmd.Run(rest, env)
}

// checkLaunchWorkdir refuses a launch whose workdir is not an existing
// folder: the launch runs its sandbox there, and Run leaves a workdir it
// cannot resolve unresolved.
func checkLaunchWorkdir(env *Env, prefix string) int {
	info, err := os.Stat(env.Workdir)
	if err == nil && !info.IsDir() {
		err = fmt.Errorf("%s is not a directory", env.Workdir)
	}
	if err != nil {
		fmt.Fprintf(env.Stderr, "%s: workdir: %v\n", prefix, err)
		return ExitIOError
	}
	return ExitOK
}

// splitTopLevelFlags pulls --workdir <dir> (and --workdir=<dir>) out of args
// before the first positional. Returns the remaining args and the workdir (or "").
// An explicit -h/--help returns errHelpRequested so Run can print usage on
// stdout and exit 0 without os.Exit from this helper.
func splitTopLevelFlags(args []string) ([]string, string, error) {
	var (
		out []string
		wd  string
		i   int
	)
	for i < len(args) {
		a := args[i]
		switch {
		case a == "--workdir":
			if i+1 >= len(args) {
				return nil, "", fmt.Errorf("--workdir requires a value")
			}
			wd = args[i+1]
			i += 2
		case len(a) > len("--workdir=") && a[:len("--workdir=")] == "--workdir=":
			wd = a[len("--workdir="):]
			i++
		case a == "--help" || a == "-h":
			return nil, "", errHelpRequested
		default:
			out = append(out, args[i:]...)
			return out, wd, nil
		}
	}
	return out, wd, nil
}

func commands() map[string]Command {
	harnessHint := "Optional [harness]: " + strings.Join(config.HarnessNames(), "|") + "."
	return map[string]Command{
		"register":   {Name: "register", Short: "Register a skill's sidecar in this workdir.", Run: runRegister},
		"deregister": {Name: "deregister", Short: "Deregister a skill's sidecar.", Run: runDeregister},
		"list":       {Name: "list", Short: "List registered skills.", Run: runList},
		"secrets":    {Name: "secrets", Short: "Manage skill secrets in the OS keychain.", Run: runSecrets},
		"config":     {Name: "config", Short: "Show resolved config + secret fingerprints for a skill.", Run: runConfig},
		"provenance": {Name: "provenance", Short: "Show effective allow/deny entries across all subsystems.", Run: runProvenance},
		"start":      {Name: "start", Short: "Start sidecars + facade + sandbox. " + harnessHint, Run: runStart},
		"continue":   {Name: "continue", Short: "Continue the last session for this workdir. " + harnessHint, Run: runContinue},
		"resume":     {Name: "resume", Short: "Pick a recent session for this workdir and launch it. " + harnessHint, Run: runResume},
		"serve":      {Name: "serve", Short: "Long-lived multi-directory server. " + harnessHint, Run: runServe},
		"setup":      {Name: "setup", Short: "Provision omac's built-in skills into installed harnesses' skills dirs.", Run: runSetup},
		"plugin": {
			Name:  "plugin",
			Short: "Install client-side harness bridge plugins (e.g. opencode-desktop).",
			Run:   runPlugin,
			Usage: func(env *Env) { printPluginUsage(env.Stdout) },
		},
		"sandbox": {
			Name:      "sandbox",
			Short:     "Built-in kernel sandbox (run|stage2).",
			Run:       runSandbox,
			InSession: sandboxAllowedInSession,
			Usage:     func(env *Env) { printSandboxUsage(env.Stdout) },
		},
		"doctor":   {Name: "doctor", Short: "Run sanity checks.", Run: runDoctor},
		"diagnose": {Name: "diagnose", Short: "Explain why a run failed: blocked connections + config clashes.", Run: runDiagnose},
		"update":   {Name: "update", Short: "Check GitHub for a newer release and install it.", Run: runUpdate},
		"manifest": {Name: "manifest", Short: "Render the skills manifest from activate-response JSON.", Run: runManifest, InSession: alwaysAllowedInSession},
		"approvals": {
			Name:  "approvals",
			Short: "List and revoke stored sidecar endpoint approvals.",
			Run:   runApprovals,
			Usage: func(env *Env) { printApprovalsUsage(env.Stdout) },
		},
		"cache": {
			Name:  "cache",
			Short: "Manage the tool cache (clear [--all]).",
			Run:   runCache,
			Usage: func(env *Env) { printCacheUsage(env.Stdout) },
		},
		"desktop": {
			Name:  "desktop",
			Short: "Manage omac servers in OpenCode Desktop (cleanup [--dry-run] [--all], remove [dir]).",
			Run:   runDesktop,
			Usage: func(env *Env) { printDesktopUsage(env.Stdout) },
		},
		"version": {Name: "version", Short: "Print version.", Run: runVersion, InSession: alwaysAllowedInSession},
	}
}

func alwaysAllowedInSession(_ []string) bool {
	return true
}

func runVersion(_ []string, env *Env) int {
	fmt.Fprintln(env.Stdout, "omac", env.Version)
	return ExitOK
}

func printUsage(w *os.File) {
	harnessList := strings.Join(config.HarnessNames(), "|")
	defaultName := config.DefaultHarness().Name
	fmt.Fprintf(w, `omac — oh-my-agentic-coder

Usage:
  omac [--workdir <dir>] <subcommand> [flags] [args]

Subcommands:
  register     Register a skill's sidecar in this workdir.
  deregister   Deregister a skill's sidecar.
  list         List registered skills.
  secrets      Manage skill secrets in the OS keychain.
  config       Show resolved config + secret fingerprints for a skill.
  provenance   Show effective allow/deny entries (network, filesystem, env, skills).
  setup        Provision omac's built-in skills into installed harnesses.
  start        Start sidecars + facade + sandbox.       [harness]: %s
  continue     Continue the last session for this workdir.   [harness]: %s
  resume       Pick a recent session for this workdir, launch it. [harness]: %s
  serve        Long-lived multi-directory server.        [harness]: %s
  plugin       Install client-side bridge plugins (e.g. opencode-desktop).
  sandbox      Built-in kernel sandbox: omac sandbox run [flags] -- <cmd>.
  doctor       Run sanity checks (is my setup correct?).
  diagnose     Explain why a run failed: blocked connections + config clashes.
  update       Check GitHub for a newer release and install it.
  manifest     Render the skills manifest from activate-response JSON.
  approvals    List and revoke stored sidecar endpoint approvals (list|revoke <id>).
  cache        Manage the tool cache: omac cache clear [--all].
  desktop      Manage omac servers in OpenCode Desktop: omac desktop cleanup [--dry-run] [--all] | remove [dir].
  version      Print version.

Harness selection (start/serve):
  omac start            # default harness (%s)
  omac start <harness>  # one of: %s

Run 'omac <subcommand> --help' for subcommand-specific flags.
`, harnessList, harnessList, harnessList, harnessList, defaultName, strings.Join(config.HarnessNames(), ", "))
}
