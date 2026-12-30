package sandboxprofile

import (
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/TNG/oh-my-agentic-coder/internal/privatetmp"
)

// Flags captures the `omac sandbox run` command-line overrides. All
// list-valued flags are repeatable and merge additively into the
// loaded profile; --block-net and --workdir-access replace.
type Flags struct {
	ProfileRef    string
	Allow         []string // --allow <path>        read+write dir/file
	Read          []string // --read <path>         read-only
	Write         []string // --write <path>        write-only
	Deny          []string // --deny <path|glob>    mask within granted trees
	DenyLiteral   []string // --deny-literal <path> mask this absolute path, unexpanded
	AllowFile     []string // --allow-file <path>   read+write single file
	AllowUnixDir  []string // --allow-unix-dir <dir> AF_UNIX connect to any socket under dir
	OpenPort      []int    // --open-port <port>
	ListenPort    []int    // --listen-port <port|A-B>
	AllowTCP      []int    // --allow-tcp-connect <port|A-B>
	AllowDomain   []string // --allow-domain <domain>
	DenyDomain    []string // --deny-domain <domain>
	AllowEnv      []string // --allow-env <name>    additive env allow_vars entry
	BlockNet      bool     // --block-net
	Learn         bool     // --learn: unrestricted fs + folder recording
	WorkdirAccess string   // --workdir-access <level>
	AuditLog      string   // --audit-log <path>: append net.decision events here ("" = disabled)
	AuditRunID    string   // --audit-run-id <id>: inherit parent's run_id ("" = mint fresh)
	AuditMode     string   // --audit-mode <start|serve>: inherit parent's mode ("" = start)
	SandboxLog    string   // --sandbox-log <path>: write runtime diagnostics here ("" = resolve from the state dir)
	InnerArgv     []string // everything after --

	// Internal: the parent process passes its scan decision down. Not
	// listed in any usage text.
	DenyScanLimit            int64    // --deny-scan-limit <n>
	DenyScanAcceptIncomplete []string // --deny-scan-accept-incomplete <root>

	// Internal: the parent process hands over the session's own temp and
	// cache directory (see internal/privatetmp). Not listed in any usage
	// text.
	PrivateTmp   string // --private-tmp <dir>
	PrivateCache string // --private-cache <dir>

	// Internal: the data source the launcher chose. sandboxrun refuses a
	// launch whose grants or environment contradict it; the only grant
	// they add is a --data-dir that matches --data-workdir's layout.
	DataDir      string // --data-dir <dir>
	DataDB       string // --data-db <file>
	DataWorkdir  string // --data-workdir <dir>
	DataIsolated bool   // --data-isolated
	DataState    bool   // --data-state
}

// validatePrivateDirFlags rejects a handover that cannot name one pair: the
// cache directory is found through the temp directory's name. It leaves
// both paths cleaned, because what belongs beside the temp directory is
// placed by its parent, and "/t/name/" has itself as parent.
func (f *Flags) validatePrivateDirFlags() error {
	if f.PrivateTmp != "" {
		if !filepath.IsAbs(f.PrivateTmp) {
			return fmt.Errorf("--private-tmp: %q is not an absolute path", f.PrivateTmp)
		}
		f.PrivateTmp = filepath.Clean(f.PrivateTmp)
	}
	if f.PrivateCache == "" {
		return nil
	}
	if !filepath.IsAbs(f.PrivateCache) {
		return fmt.Errorf("--private-cache: %q is not an absolute path", f.PrivateCache)
	}
	f.PrivateCache = filepath.Clean(f.PrivateCache)
	if f.PrivateTmp == "" {
		return fmt.Errorf("--private-cache requires --private-tmp")
	}
	if filepath.Base(f.PrivateCache) != filepath.Base(f.PrivateTmp) {
		return fmt.Errorf("--private-cache: %q and --private-tmp %q must have the same directory name", f.PrivateCache, f.PrivateTmp)
	}
	return nil
}

// ParseFlags parses the argument vector for `omac sandbox run` (the
// portion after the subcommand words). The inner command follows "--".
func ParseFlags(args []string) (*Flags, error) {
	f := &Flags{}
	i := 0
	next := func(flag string) (string, error) {
		if i+1 >= len(args) {
			return "", fmt.Errorf("%s requires a value", flag)
		}
		i++
		return args[i], nil
	}
	nextPort := func(flag string) (int, error) {
		v, err := next(flag)
		if err != nil {
			return 0, err
		}
		port, err := strconv.Atoi(v)
		if err != nil || port < 1 || port > 65535 {
			return 0, fmt.Errorf("%s: invalid port %q", flag, v)
		}
		return port, nil
	}
	for ; i < len(args); i++ {
		a := args[i]
		// Accept --flag=value for every flag.
		var inline string
		hasInline := false
		if idx := strings.Index(a, "="); idx > 0 && strings.HasPrefix(a, "--") {
			inline = a[idx+1:]
			a = a[:idx]
			hasInline = true
		}
		val := func(flag string) (string, error) {
			if hasInline {
				return inline, nil
			}
			return next(flag)
		}
		portVal := func(flag string) (int, error) {
			if hasInline {
				port, err := strconv.Atoi(inline)
				if err != nil || port < 1 || port > 65535 {
					return 0, fmt.Errorf("%s: invalid port %q", flag, inline)
				}
				return port, nil
			}
			return nextPort(flag)
		}
		portVals := func(flag string) ([]int, error) {
			v, err := val(flag)
			if err != nil {
				return nil, err
			}
			ports, err := parsePortEntry(v)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", flag, err)
			}
			// parsePortEntry admits port 0; these two fields keep their minimum of 1.
			for _, port := range ports {
				if port < 1 {
					return nil, fmt.Errorf("%s: invalid port or range %q: port 0 is not allowed", flag, v)
				}
			}
			return ports, nil
		}
		switch a {
		case "--":
			if hasInline {
				return nil, fmt.Errorf("malformed argument %q", args[i])
			}
			f.InnerArgv = args[i+1:]
			if len(f.InnerArgv) == 0 {
				return nil, fmt.Errorf("no command after --")
			}
			if err := f.validatePrivateDirFlags(); err != nil {
				return nil, err
			}
			return f, nil
		case "--profile":
			v, err := val(a)
			if err != nil {
				return nil, err
			}
			f.ProfileRef = v
		case "--allow":
			v, err := val(a)
			if err != nil {
				return nil, err
			}
			f.Allow = append(f.Allow, v)
		case "--read":
			v, err := val(a)
			if err != nil {
				return nil, err
			}
			f.Read = append(f.Read, v)
		case "--write":
			v, err := val(a)
			if err != nil {
				return nil, err
			}
			f.Write = append(f.Write, v)
		case "--deny":
			v, err := val(a)
			if err != nil {
				return nil, err
			}
			f.Deny = append(f.Deny, v)
		case "--deny-literal":
			v, err := val(a)
			if err != nil {
				return nil, err
			}
			f.DenyLiteral = append(f.DenyLiteral, v)
		case "--allow-file":
			v, err := val(a)
			if err != nil {
				return nil, err
			}
			f.AllowFile = append(f.AllowFile, v)
		case "--allow-unix-dir":
			v, err := val(a)
			if err != nil {
				return nil, err
			}
			f.AllowUnixDir = append(f.AllowUnixDir, v)
		case "--open-port":
			p, err := portVal(a)
			if err != nil {
				return nil, err
			}
			f.OpenPort = append(f.OpenPort, p)
		case "--listen-port":
			ports, err := portVals(a)
			if err != nil {
				return nil, err
			}
			f.ListenPort = append(f.ListenPort, ports...)
		case "--allow-tcp-connect":
			ports, err := portVals(a)
			if err != nil {
				return nil, err
			}
			f.AllowTCP = append(f.AllowTCP, ports...)
		case "--allow-domain":
			v, err := val(a)
			if err != nil {
				return nil, err
			}
			f.AllowDomain = append(f.AllowDomain, v)
		case "--deny-domain":
			v, err := val(a)
			if err != nil {
				return nil, err
			}
			f.DenyDomain = append(f.DenyDomain, v)
		case "--allow-env":
			v, err := val(a)
			if err != nil {
				return nil, err
			}
			f.AllowEnv = append(f.AllowEnv, v)
		case "--block-net":
			if hasInline {
				return nil, fmt.Errorf("--block-net takes no value")
			}
			f.BlockNet = true
		case "--learn":
			if hasInline {
				return nil, fmt.Errorf("--learn takes no value")
			}
			f.Learn = true
		case "--audit-log":
			v, err := val(a)
			if err != nil {
				return nil, err
			}
			f.AuditLog = v
		case "--audit-run-id":
			v, err := val(a)
			if err != nil {
				return nil, err
			}
			f.AuditRunID = v
		case "--audit-mode":
			v, err := val(a)
			if err != nil {
				return nil, err
			}
			f.AuditMode = v
		case "--sandbox-log":
			v, err := val(a)
			if err != nil {
				return nil, err
			}
			f.SandboxLog = v
		case "--deny-scan-limit":
			v, err := val(a)
			if err != nil {
				return nil, err
			}
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 1 {
				return nil, fmt.Errorf("%s: invalid limit %q (want a positive number)", a, v)
			}
			f.DenyScanLimit = n
		case "--deny-scan-accept-incomplete":
			v, err := val(a)
			if err != nil {
				return nil, err
			}
			f.DenyScanAcceptIncomplete = append(f.DenyScanAcceptIncomplete, v)
		case "--private-tmp":
			v, err := val(a)
			if err != nil {
				return nil, err
			}
			f.PrivateTmp = v
		case "--private-cache":
			v, err := val(a)
			if err != nil {
				return nil, err
			}
			f.PrivateCache = v
		case "--data-dir":
			v, err := val(a)
			if err != nil {
				return nil, err
			}
			f.DataDir = v
		case "--data-db":
			v, err := val(a)
			if err != nil {
				return nil, err
			}
			f.DataDB = v
		case "--data-workdir":
			v, err := val(a)
			if err != nil {
				return nil, err
			}
			f.DataWorkdir = v
		case "--data-isolated":
			if hasInline {
				return nil, fmt.Errorf("--data-isolated takes no value")
			}
			f.DataIsolated = true
		case "--data-state":
			if hasInline {
				return nil, fmt.Errorf("--data-state takes no value")
			}
			f.DataState = true
		case "--workdir-access":
			v, err := val(a)
			if err != nil {
				return nil, err
			}
			switch v {
			case AccessNone, AccessRead, AccessWrite, AccessReadWrite:
			default:
				return nil, fmt.Errorf("--workdir-access: invalid level %q (want none|read|write|readwrite)", v)
			}
			f.WorkdirAccess = v
		default:
			return nil, fmt.Errorf("unknown flag %q (inner command goes after --)", args[i])
		}
	}
	return nil, fmt.Errorf("missing -- separator and inner command")
}

// Merge applies the flag overrides onto a copy of the profile and
// returns it together with any warnings to print. List-valued flags
// merge additively; --block-net forces network.mode=blocked (warning
// when it overrides other network settings); --workdir-access replaces.
func Merge(p *Profile, f *Flags) (*Profile, []string) {
	out := *p // shallow copy; slices below are re-appended, never mutated in place
	var warnings []string

	private := privatetmp.Dirs{Temp: f.PrivateTmp, Cache: f.PrivateCache}
	out.Filesystem.Allow = appendCopy(p.Filesystem.Allow, slices.Concat(f.Allow, f.AllowFile, private.Paths())...)
	out.Filesystem.Read = appendCopy(p.Filesystem.Read, f.Read...)
	out.Filesystem.Write = appendCopy(p.Filesystem.Write, f.Write...)
	out.Filesystem.AllowUnixDir = appendCopy(p.Filesystem.AllowUnixDir, f.AllowUnixDir...)
	out.Filesystem.Deny = appendCopy(p.Filesystem.Deny, f.Deny...)
	out.Filesystem.DenyLiteral = appendCopy(p.Filesystem.DenyLiteral, f.DenyLiteral...)

	out.Network.OpenPort = appendIntCopy(p.Network.OpenPort, f.OpenPort...)
	out.Network.ListenPort = appendIntCopy(p.Network.ListenPort, f.ListenPort...)
	out.Network.AllowTCPConnect = appendIntCopy(p.Network.AllowTCPConnect, f.AllowTCP...)
	out.Network.AllowDomain = appendCopy(p.Network.AllowDomain, f.AllowDomain...)
	out.Network.DenyDomain = appendCopy(p.Network.DenyDomain, f.DenyDomain...)

	out.Environment.AllowVars = appendCopy(p.Environment.AllowVars, f.AllowEnv...)

	if f.DenyScanLimit > 0 || len(f.DenyScanAcceptIncomplete) > 0 {
		var scan DenyScan
		if p.Filesystem.DenyScan != nil {
			scan = *p.Filesystem.DenyScan
		}
		scan.baseLimit = p.DenyScanBaseLimit()
		if f.DenyScanLimit > 0 {
			limit := f.DenyScanLimit
			scan.MaxEntries = &limit
			scan.Decided = true
		}
		scan.AcceptIncomplete = appendCopy(scan.AcceptIncomplete, f.DenyScanAcceptIncomplete...)
		out.Filesystem.DenyScan = &scan
	}

	if f.WorkdirAccess != "" {
		out.Workdir.Access = f.WorkdirAccess
	}
	if f.BlockNet {
		if out.Network.EffectiveMode() != ModeBlocked &&
			(len(out.Network.AllowDomain) > 0 || len(out.Network.DenyDomain) > 0 || out.PromptConfigured()) {
			warnings = append(warnings,
				"--block-net overrides the profile's network settings; network remains fully blocked")
		}
		out.Network.Mode = ModeBlocked
	}
	return &out, warnings
}

// PromptConfigured reports whether the profile has an (enabled) prompt block.
func (p *Profile) PromptConfigured() bool {
	return p.Network.PromptEnabled()
}

func appendCopy(base []string, extra ...string) []string {
	if len(extra) == 0 {
		return base
	}
	out := make([]string, 0, len(base)+len(extra))
	out = append(out, base...)
	out = append(out, extra...)
	return out
}

func appendIntCopy(base []int, extra ...int) []int {
	if len(extra) == 0 {
		return base
	}
	out := make([]int, 0, len(base)+len(extra))
	out = append(out, base...)
	out = append(out, extra...)
	return out
}
