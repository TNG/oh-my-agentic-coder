package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
)

// LauncherConfig is the oh-my-agentic-coder.yaml file.
//
// Both `yaml:` and `json:` struct tags are kept on every field so the
// type stays compatible if a caller ever needs to dump the config back
// out as JSON (e.g. for diagnostics). YAML is the canonical wire
// format on disk; JSON tags exist for "free" compatibility because
// gopkg.in/yaml.v3 ignores them and encoding/json honors them.
type LauncherConfig struct {
	Sandbox SandboxConfig `yaml:"sandbox" json:"sandbox"`
	Facade  FacadeConfig  `yaml:"facade"  json:"facade"`
	Audit   AuditConfig   `yaml:"audit"   json:"audit"`
	Cache   CacheConfig   `yaml:"cache"   json:"cache"`
}

// CacheScope selects how the persistent tool cache is partitioned.
type CacheScope string

const (
	// CacheScopeGlobal shares one cache across every workdir and config.
	CacheScopeGlobal CacheScope = "global"
	// CacheScopeConfig shares one cache across all workdirs governed by the
	// same launcher config file (falls back to global when none is on disk).
	CacheScopeConfig CacheScope = "config"
	// CacheScopeWorkdir gives each workdir its own isolated cache.
	CacheScopeWorkdir CacheScope = "workdir"
)

// CacheConfig controls the tool cache scope (see internal/toolcache).
//
// Scope defaults to "workdir": each workdir gets its own isolated cache,
// preventing one sandboxed session from poisoning another's cached artifacts.
// Set to "global" or "config" explicitly to share caches across workdirs.
type CacheConfig struct {
	Scope CacheScope `yaml:"scope" json:"scope"`
}

// Resolve returns the effective scope, treating unset as workdir, and errors
// on an unrecognized value.
func (c CacheConfig) Resolve() (CacheScope, error) {
	if c.Scope == "" {
		return CacheScopeWorkdir, nil
	}
	return ValidateCacheScope(string(c.Scope))
}

// ValidateCacheScope normalizes and validates a scope string (from config or
// the --cache-scope flag).
func ValidateCacheScope(s string) (CacheScope, error) {
	switch CacheScope(s) {
	case CacheScopeGlobal, CacheScopeConfig, CacheScopeWorkdir:
		return CacheScope(s), nil
	default:
		return "", fmt.Errorf("invalid cache scope %q (want global, config, or workdir)", s)
	}
}

// AuditConfig controls the security audit trail (see internal/audit).
//
// Enabled defaults to true. Because Go's zero value for a bool is false,
// the field is a *bool so "unset in YAML" (nil) can be distinguished from
// an explicit `enabled: false`; mergeDefaults fills nil with true.
type AuditConfig struct {
	Enabled *bool  `yaml:"enabled" json:"enabled"`
	Path    string `yaml:"path"    json:"path"`   // "" => audit.DefaultPath()
	Syslog  bool   `yaml:"syslog"  json:"syslog"` // mirror to system log (Unix)
	Strict  bool   `yaml:"strict"  json:"strict"` // fail-closed on write failure
}

// AuditEnabled reports whether auditing is on, treating unset as true.
func (a AuditConfig) AuditEnabled() bool { return a.Enabled == nil || *a.Enabled }

// SandboxConfig declares named sandbox profiles.
type SandboxConfig struct {
	DefaultProfile string                    `yaml:"default_profile" json:"default_profile"`
	Profiles       map[string]SandboxProfile `yaml:"profiles"        json:"profiles"`

	// Briefing optionally overrides the embedded sandbox briefing text.
	// Empty/unset uses the compiled-in default (sandboxbrief.Default);
	// resolution happens at launch, not here.
	Briefing string `yaml:"briefing"        json:"briefing"`

	// MidsessionWatch tunes the parent's periodic re-scan for protected
	// files created after launch (see sandboxrun.WatchNewProtected).
	// Security-sensitive like the rest of Sandbox: only the user-global
	// config may set it (stripSecurityFields drops it from workdir
	// configs), because weaker values widen the window in which a
	// mid-session secret file goes unnoticed.
	MidsessionWatch MidsessionWatchConfig `yaml:"midsession_watch" json:"midsession_watch"`

	// MicroVM configures the experimental microvm runtime. Global-only
	// like the rest of Sandbox: the image is what runs the agent.
	MicroVM MicroVMConfig `yaml:"microvm" json:"microvm"`
}

// MicroVMConfig configures the microvm runtime. Zero fields take the
// defaults; the OMAC_MICROVM_* environment variables override them.
type MicroVMConfig struct {
	// Image is the folder holding the guest bundle (default
	// ~/.local/share/omac/microvm). A leading ~/ is the home folder.
	Image     string `yaml:"image"      json:"image"`
	CPUs      int    `yaml:"cpus"       json:"cpus"`
	MemoryMiB int    `yaml:"memory_mib" json:"memory_mib"`
	// Vfkit is the vfkit program (default: vfkit from PATH).
	Vfkit string `yaml:"vfkit" json:"vfkit"`
	// CacheDiskGiB is the size of a new cache disk (default 64); the disk
	// is sparse and only uses what the guest writes.
	CacheDiskGiB int `yaml:"cache_disk_gib" json:"cache_disk_gib"`
	// CacheConflict says what a session does when another one holds its
	// cache disk: "error" (default) or "temporary" (a fresh disk that is
	// deleted afterwards).
	CacheConflict string `yaml:"cache_conflict" json:"cache_conflict"`
}

// Values of MicroVMConfig.CacheConflict.
const (
	CacheConflictError     = "error"
	CacheConflictTemporary = "temporary"
)

// MinMicroVMMemoryMiB is the least memory the guest boots and runs a
// harness with.
const MinMicroVMMemoryMiB = 1024

func (m MicroVMConfig) validate() error {
	if m.CPUs < 0 {
		return fmt.Errorf("sandbox.microvm.cpus must be >= 0 (0 = default), got %d", m.CPUs)
	}
	if m.MemoryMiB != 0 && m.MemoryMiB < MinMicroVMMemoryMiB {
		return fmt.Errorf("sandbox.microvm.memory_mib must be at least %d (or 0 for the default), got %d", MinMicroVMMemoryMiB, m.MemoryMiB)
	}
	if m.CacheDiskGiB < 0 || (m.CacheDiskGiB > 0 && m.CacheDiskGiB < 4) {
		return fmt.Errorf("sandbox.microvm.cache_disk_gib must be at least 4 (or 0 for the default), got %d", m.CacheDiskGiB)
	}
	switch m.CacheConflict {
	case "", CacheConflictError, CacheConflictTemporary:
	default:
		return fmt.Errorf("sandbox.microvm.cache_conflict must be %q or %q, got %q", CacheConflictError, CacheConflictTemporary, m.CacheConflict)
	}
	if m.Image != "" && !isHomeOrAbsolute(m.Image) {
		return fmt.Errorf("sandbox.microvm.image must be an absolute path or start with ~/, got %q", m.Image)
	}
	// A bare name such as "vfkit" is looked up on PATH.
	if strings.Contains(m.Vfkit, "/") && !isHomeOrAbsolute(m.Vfkit) {
		return fmt.Errorf("sandbox.microvm.vfkit must be a program name, an absolute path or start with ~/, got %q", m.Vfkit)
	}
	return nil
}

func isHomeOrAbsolute(path string) bool {
	return filepath.IsAbs(path) || strings.HasPrefix(path, "~/")
}

// MidsessionWatchConfig tunes the mid-session protected-file watch.
// Zero fields are the defaults: no optional full pass and unthrottled
// full-pass concurrency. Keep the semantics in sync with
// sandboxrun.WatchTuning (config cannot import sandboxrun).
type MidsessionWatchConfig struct {
	// FullPassTicks enables an optional full uncached re-scan every Nth
	// tick, as a backstop for filesystems whose directory timestamps are
	// coarser than the watch's re-check window (see
	// sandboxrun.denyScanCache). Unset and 0 both leave it off, which is
	// the default: the per-directory re-check catches the same-tick case
	// on local filesystems without a periodic CPU burst. N runs it every
	// Nth tick, trading detection latency (worst case N × tick interval)
	// for that extra coverage.
	FullPassTicks int `yaml:"full_pass_ticks" json:"full_pass_ticks"`
	// FullPassConcurrency is how many folders the optional full re-scan
	// reads in parallel. Unset runs it at the walk's normal concurrency
	// (a short full-core burst); set a lower value to flatten that burst
	// at the cost of a proportionally longer scan. It has no effect while
	// full_pass_ticks is 0.
	FullPassConcurrency int `yaml:"full_pass_concurrency" json:"full_pass_concurrency"`
}

// SandboxProfile describes how to launch the sandbox for a given runtime.
type SandboxProfile struct {
	// Command is a templated argv. Supported placeholders:
	//   {{socket}}, {{socket_dir}}, {{inner_cmd}}, {{inner_args}},
	//   {{skills_csv}}, {{per_skill_env_flags}}, {{workdir}}
	// Tokens that expand to multiple argv entries (inner_args,
	// per_skill_env_flags) must stand alone in their slot.
	Command  []string `yaml:"command"   json:"command"`
	InnerCmd []string `yaml:"inner_cmd" json:"inner_cmd"`
}

// PolicyRef reports the sandbox-*policy* reference this launcher profile's
// argv template hands to `omac sandbox run --profile` — the second,
// unrelated "sandbox profile" namespace (a grant JSON in
// sandboxprofile.ProfileDir), keyed differently from the launcher
// profile names in SandboxConfig.Profiles. The default launcher profile
// is named "builtin" and its policy ref is "default"; the two must never
// be interchanged.
//
// Recognized run forms:
//   - "--profile", "default"   (separate args)
//   - "--profile=default"      (inline)
//   - omitted --profile        (resolves to "default")
//
// native is false for launchers whose policy omac cannot see: external
// launchers (nono), the no-sandbox debug shell, and any non-`sandbox run`
// subcommand. Only `{{self}} sandbox run` templates are inspectable.
func (p SandboxProfile) PolicyRef() (ref string, native bool) {
	c := p.Command
	if len(c) < 3 || c[0] != "{{self}}" || c[1] != "sandbox" || c[2] != "run" {
		return "", false
	}
	// Find "--profile" (separate or inline) before "--".
	for i := 3; i < len(c); i++ {
		arg := c[i]
		if arg == "--" {
			break
		}
		if arg == "--profile" && i+1 < len(c) {
			return c[i+1], true
		}
		if strings.HasPrefix(arg, "--profile=") {
			return strings.TrimPrefix(arg, "--profile="), true
		}
	}
	// Omitted --profile resolves to "default".
	return "default", true
}

// FacadeConfig tunes the reverse proxy.
type FacadeConfig struct {
	IdleTimeoutSecs    int      `yaml:"idle_timeout_secs"    json:"idle_timeout_secs"`
	MaxBodyBytes       int64    `yaml:"max_body_bytes"       json:"max_body_bytes"`
	BaseEnvPassthrough []string `yaml:"base_env_passthrough" json:"base_env_passthrough"`
}

// DefaultLauncherConfig returns a config that ships as the compiled-in default.
//
// The sandboxed profiles (nono, nono-netprofile) deliberately ship with an
// EMPTY inner_cmd: the inner command is supplied by the selected harness (the
// positional `omac start <harness>` token; default opencode) via
// Harness.ResolveInnerCmd. This is what lets `omac start claude` actually run
// Claude Code without editing config. A user who pins a profile's inner_cmd in
// their own oh-my-agentic-coder.yaml still wins (that explicit value takes
// precedence over the harness default — see ResolveInnerCmd). The
// no-sandbox-debug profile keeps its explicit `bash` because it is a debug
// shell, not an agent harness.
func DefaultLauncherConfig() LauncherConfig {
	return defaultLauncherConfigFor(DefaultHarness())
}

// defaultLauncherConfigFor builds the default launcher config. The harness
// argument is currently only used to keep the signature future-proof and to
// let tests assert harness-independence; the sandboxed profiles intentionally
// leave inner_cmd empty so the harness fills it at launch. The sandbox
// *command* templates are harness-independent (they only reference
// {{inner_cmd}} / {{inner_args}} placeholders).
func defaultLauncherConfigFor(h Harness) LauncherConfig {
	_ = h // inner_cmd is supplied by the harness at resolve time, not baked here
	return LauncherConfig{
		Sandbox: SandboxConfig{
			DefaultProfile: "builtin",
			MidsessionWatch: MidsessionWatchConfig{
				FullPassTicks:       0, // off; per-directory re-check is the default
				FullPassConcurrency: 0, // 0 = unthrottled (walk's normal concurrency)
			},
			Profiles: map[string]SandboxProfile{
				// builtin re-execs the running omac binary as
				// `omac sandbox run` — the native replacement for nono
				// (Seatbelt on macOS, bubblewrap+Landlock on Linux).
				// Flag semantics intentionally mirror the nono profile
				// below so the two stay drop-in interchangeable:
				//
				//   --allow-file <socket>   AF_UNIX bridge socket (the
				//                           generated Seatbelt profile
				//                           allows connect explicitly,
				//                           so unlike nono this works
				//                           on macOS even under the
				//                           network deny)
				//   --read <socket-dir>     path-component lookup
				//   {{tmpdir_flags}}        rw on the TMPDIR temp dir
				//   --open-port <tcp-port>  loopback facade transport
				//
				// The sandbox profile itself (fs grants, listen_port,
				// allow_tcp_connect, network prompt) is resolved by
				// `omac sandbox run --profile default`: user override at
				// default.json in sandboxprofile.ProfileDir, else compiled-in
				// defaults. The compiled-in default profile is NOT a
				// byte-for-byte equivalent of nono's external
				// tng-sandbox.json: it intentionally does NOT broad-grant
				// the host cache roots (~/.cache, ~/Library/Caches) or
				// the whole tool homes (~/go, ~/.cargo, ~/.rustup). Only
				// the toolchain bin leaves (~/.cargo/bin, ~/.rustup,
				// ~/go/bin, ~/.nvm, ~/.bun/bin) are read-only; the
				// selected tool-cache scope leaf under omac's cache
				// root (~/.cache/omac/<sha256(scope)>, or
				// $XDG_CACHE_HOME/omac/… when the variable is set) is
				// granted rw at launch
				// via --allow (see internal/toolcache and
				// internal/cli/start.go's prepareLaunchCache). Default
				// scope is "workdir" so each project has its own cache.
				"builtin": {
					Command: []string{
						"{{self}}", "sandbox", "run",
						"--profile", "default",
						"--allow-file", "{{socket}}",
						"--read", "{{socket_dir}}",
						"{{tmpdir_flags}}",
						"--open-port", "{{tcp_port}}",
						"--",
						"{{inner_cmd}}", "{{inner_args}}",
					},
					// Empty: filled by the selected harness at launch.
					InnerCmd: nil,
				},
				// microvm runs the harness in a Linux microVM instead of
				// under Seatbelt (macOS only, experimental). Same command
				// shape as builtin, so every flag the launcher adds for
				// omac's own sandbox applies to it as well.
				"microvm": {
					Command: []string{
						"{{self}}", "sandbox", "run",
						"--runtime", "microvm",
						"--profile", "default",
						"--allow-file", "{{socket}}",
						"--read", "{{socket_dir}}",
						"{{tmpdir_flags}}",
						"--open-port", "{{tcp_port}}",
						"--",
						"{{inner_cmd}}", "{{inner_args}}",
					},
					InnerCmd: nil,
				},
				// Retained for transition: select with
				// `omac start --sandbox-profile nono` or via config.
				"nono": {
					// Reference invocation for nono (https://nono.sh).
					//
					// Transport: omac binds the facade on BOTH a Unix
					// socket and a 127.0.0.1 TCP port. We tell nono to:
					//
					//   - --allow-file <socket>      grant open(2) on the
					//                                Unix socket inode
					//                                (Linux: this is enough;
					//                                macOS: necessary but
					//                                not sufficient under
					//                                proxy mode).
					//
					//   - --read <socket-dir>        path-component lookup
					//                                during connect(2).
					//
					//   - --open-port <tcp-port>     allow bidirectional
					//                                127.0.0.1:<port> from
					//                                inside the sandbox.
					//                                THIS is the transport
					//                                that works on macOS
					//                                under proxy mode (auto-
					//                                activated by any nono
					//                                profile with
					//                                custom_credentials,
					//                                network_profile,
					//                                --allow-domain,
					//                                --credential, or
					//                                --upstream-proxy).
					//                                Per the nono
					//                                "Networking" docs,
					//                                --open-port emits a
					//                                Seatbelt allow rule
					//                                that takes precedence
					//                                over the proxy-mode
					//                                `(deny network*)`.
					//
					// Inside the sandbox the agent reads OMAC_<SKILL>_BASE
					// (a TCP URL) by default, falling back to
					// OMAC_<SKILL>_SOCKET_BASE for the http+unix:// form.
					//
					// Env-var injection: nono no longer accepts a literal
					// `--env KEY=VAL` flag. Instead sandbox.Exec sets
					// OMAC_* in nono's own process environment, and nono
					// propagates the parent env to the inner process by
					// default. If you author a custom nono profile with
					// environment.allow_vars set, add `OMAC_*` to the
					// list.
					//
					// IMPORTANT: this profile does NOT use --block-net.
					// On macOS that installs `(deny network*)` plus a
					// `--open-port` allowance — but the interaction with
					// --network-profile and Seatbelt rule ordering is
					// untested for our use case. Use --network-profile
					// instead (see nono-netprofile below).
					//
					//   - --read <tmpdir> --write <tmpdir>
					//                                grant the inner command
					//                                read+write on a host temp
					//                                dir that omac also exports
					//                                as TMPDIR. Bun-built
					//                                harnesses (opencode)
					//                                extract their embedded
					//                                runtime into TMPDIR at
					//                                startup; without a
					//                                writable, sandbox-granted
					//                                temp dir that extraction
					//                                fails and the agent never
					//                                starts.
					Command: []string{
						"nono", "run",
						"--allow-cwd",
						"--profile", "tng-sandbox",
						"--allow-file", "{{socket}}",
						"--read", "{{socket_dir}}",
						"{{tmpdir_flags}}",
						"--open-port", "{{tcp_port}}",
						"--",
						"{{inner_cmd}}", "{{inner_args}}",
					},
					// Empty: filled by the selected harness at launch.
					InnerCmd: nil,
				},
				// Same as above but adds --network-profile opencode so
				// outbound HTTP goes through nono's credential-injection
				// proxy. --open-port keeps the facade reachable; per the
				// nono docs it works alongside domain filtering.
				"nono-netprofile": {
					Command: []string{
						"nono", "run",
						"--allow-cwd",
						"--profile", "tng-sandbox",
						"--network-profile", "opencode",
						"--allow-file", "{{socket}}",
						"--read", "{{socket_dir}}",
						// See the nono profile above: grant RW on the
						// host temp dir exported as TMPDIR so Bun-built
						// harnesses can extract their runtime.
						"{{tmpdir_flags}}",
						"--open-port", "{{tcp_port}}",
						"--",
						"{{inner_cmd}}", "{{inner_args}}",
					},
					// Empty: filled by the selected harness at launch.
					InnerCmd: nil,
				},
				"no-sandbox-debug": {
					Command:  []string{"{{inner_cmd}}", "{{inner_args}}"},
					InnerCmd: []string{"bash"},
				},
			},
		},
		Facade: FacadeConfig{
			IdleTimeoutSecs:    300,
			MaxBodyBytes:       10 * 1024 * 1024,
			BaseEnvPassthrough: []string{"PATH", "HOME", "USER", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR"},
		},
		Audit: AuditConfig{
			Enabled: boolPtr(true),
			Path:    "", // audit.DefaultPath() (persistent central location)
			Syslog:  false,
			Strict:  false,
		},
		Cache: CacheConfig{Scope: CacheScopeWorkdir},
	}
}

func boolPtr(b bool) *bool { return &b }

// GlobalFileName is the launcher config file inside omac's config directory.
const GlobalFileName = "config.yaml"

// LoadLauncher loads the launcher config for workdir.
//
// It reads both the workdir-local config (<workdir>/.opencode/oh-my-agentic-coder.yaml)
// and the user-global config (config.yaml in pathutil.ConfigDir) when both exist.
// Security-sensitive fields (sandbox profiles/selection, audit settings,
// facade env passthrough) come exclusively from the global config or
// compiled-in defaults — the workdir file may only contribute operational
// settings (facade timeouts/body limit, cache scope).
//
// The returned path is the workdir file when it exists (its operational
// settings are applied), the global file when only that exists, or ""
// when neither exists (compiled-in defaults are used).
func LoadLauncher(workdir string) (LauncherConfig, string, error) {
	workdirFile := filepath.Join(workdir, ".opencode", "oh-my-agentic-coder.yaml")
	var globalFile string
	dir, err := pathutil.ConfigDir()
	var relErr *pathutil.RelativeXDGPathError
	if errors.As(err, &relErr) {
		return LauncherConfig{}, "", err
	}
	if err == nil {
		globalFile = filepath.Join(dir, GlobalFileName)
	}

	// Load the global config (trusted source for security fields).
	global, globalPath, err := loadLauncherFile(globalFile)
	if err != nil {
		return LauncherConfig{}, "", err
	}

	// Load the workdir config (untrusted; only operational fields apply).
	local, localPath, err := loadLauncherFile(workdirFile)
	if err != nil {
		return LauncherConfig{}, "", err
	}

	switch {
	case localPath != "" && globalPath != "":
		// Both exist: apply global security fields, then layer local
		// operational-only fields on top.
		merged := mergeDefaults(global)
		merged.Facade.IdleTimeoutSecs = pickInt(local.Facade.IdleTimeoutSecs, merged.Facade.IdleTimeoutSecs)
		merged.Facade.MaxBodyBytes = pickInt64(local.Facade.MaxBodyBytes, merged.Facade.MaxBodyBytes)
		merged.Cache = local.Cache
		if _, err := merged.Cache.Resolve(); err != nil {
			return LauncherConfig{}, "", fmt.Errorf("parse %s: %w", localPath, err)
		}
		if err := merged.Sandbox.MidsessionWatch.validate(); err != nil {
			return LauncherConfig{}, "", fmt.Errorf("parse %s: %w", globalPath, err)
		}
		if err := merged.Sandbox.MicroVM.validate(); err != nil {
			return LauncherConfig{}, "", fmt.Errorf("parse %s: %w", globalPath, err)
		}
		return merged, localPath, nil
	case localPath != "":
		// Workdir file only: strip all security-sensitive fields; fill
		// them from compiled-in defaults.
		lc := stripSecurityFields(local)
		lc = mergeDefaults(lc)
		if _, err := lc.Cache.Resolve(); err != nil {
			return LauncherConfig{}, "", fmt.Errorf("parse %s: %w", localPath, err)
		}
		return lc, localPath, nil
	case globalPath != "":
		lc := mergeDefaults(global)
		if _, err := lc.Cache.Resolve(); err != nil {
			return LauncherConfig{}, "", fmt.Errorf("parse %s: %w", globalPath, err)
		}
		if err := lc.Sandbox.MidsessionWatch.validate(); err != nil {
			return LauncherConfig{}, "", fmt.Errorf("parse %s: %w", globalPath, err)
		}
		if err := lc.Sandbox.MicroVM.validate(); err != nil {
			return LauncherConfig{}, "", fmt.Errorf("parse %s: %w", globalPath, err)
		}
		return lc, globalPath, nil
	default:
		return DefaultLauncherConfig(), "", nil
	}
}

// loadLauncherFile reads and unmarshals one launcher config file.
// Returns an empty config and "" path when the file does not exist.
func loadLauncherFile(path string) (LauncherConfig, string, error) {
	if path == "" {
		return LauncherConfig{}, "", nil
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return LauncherConfig{}, "", nil
	}
	if err != nil {
		return LauncherConfig{}, "", fmt.Errorf("read %s: %w", path, err)
	}
	var lc LauncherConfig
	if err := yaml.Unmarshal(raw, &lc); err != nil {
		return LauncherConfig{}, "", fmt.Errorf("parse %s: %w", path, err)
	}
	return lc, path, nil
}

// stripSecurityFields zeroes all fields a workdir config must not control:
// sandbox profiles/selection/briefing, audit settings, and facade env
// passthrough. Only operational settings survive (facade timeouts, cache).
func stripSecurityFields(lc LauncherConfig) LauncherConfig {
	lc.Sandbox = SandboxConfig{}
	lc.Audit = AuditConfig{}
	lc.Facade.BaseEnvPassthrough = nil
	return lc
}

// pickInt returns override when non-zero, else fallback.
func pickInt(override, fallback int) int {
	if override != 0 {
		return override
	}
	return fallback
}

// validate rejects negative watch tuning: zero for full_pass_ticks
// disables the optional full re-scan; a negative value is meaningless
// and would be clamped to zero in the watch anyway, so reject it at load
// instead of silently changing the user's intent.
func (m MidsessionWatchConfig) validate() error {
	if m.FullPassTicks < 0 {
		return fmt.Errorf("sandbox.midsession_watch.full_pass_ticks must be >= 0 (0 = disabled), got %d", m.FullPassTicks)
	}
	if m.FullPassConcurrency < 0 {
		return fmt.Errorf("sandbox.midsession_watch.full_pass_concurrency must be >= 0 (0 = default), got %d", m.FullPassConcurrency)
	}
	return nil
}

// pickInt64 returns override when non-zero, else fallback.
func pickInt64(override, fallback int64) int64 {
	if override != 0 {
		return override
	}
	return fallback
}

func mergeDefaults(lc LauncherConfig) LauncherConfig {
	def := DefaultLauncherConfig()
	if lc.Sandbox.DefaultProfile == "" {
		lc.Sandbox.DefaultProfile = def.Sandbox.DefaultProfile
	}
	// FullPassTicks and FullPassConcurrency are zero when unset, which is
	// their default: no full pass, unthrottled if one is requested.
	// Merge built-in profiles into the map so a config declaring custom
	// profiles cannot erase the compiled-in ones (e.g. "builtin").
	if lc.Sandbox.Profiles == nil {
		lc.Sandbox.Profiles = def.Sandbox.Profiles
	} else {
		for name, prof := range def.Sandbox.Profiles {
			if _, exists := lc.Sandbox.Profiles[name]; !exists {
				lc.Sandbox.Profiles[name] = prof
			}
		}
	}
	if lc.Facade.IdleTimeoutSecs == 0 {
		lc.Facade.IdleTimeoutSecs = def.Facade.IdleTimeoutSecs
	}
	if lc.Facade.MaxBodyBytes == 0 {
		lc.Facade.MaxBodyBytes = def.Facade.MaxBodyBytes
	}
	if lc.Facade.BaseEnvPassthrough == nil {
		lc.Facade.BaseEnvPassthrough = def.Facade.BaseEnvPassthrough
	}
	// Audit defaults on when the block is unset. An explicit
	// `enabled: false` is preserved (that's why Enabled is a *bool).
	if lc.Audit.Enabled == nil {
		lc.Audit.Enabled = def.Audit.Enabled
	}
	return lc
}
