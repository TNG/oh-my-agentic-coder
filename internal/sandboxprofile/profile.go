// Package sandboxprofile defines the configuration format for omac's
// built-in sandbox (the nono replacement) and the logic that turns a
// profile file plus CLI flag overrides into a fully resolved grant set.
//
// The JSON shape intentionally mirrors the subset of nono's profile
// schema that omac exercises (see openspec/changes/native-sandbox):
//
//	{
//	  "meta": { "name": "tng-sandbox" },
//	  "workdir": { "access": "readwrite" },
//	  "filesystem": { "allow": [...], "read": [...], "write": [...],
//	                  "deny": [...], "override_deny": [...] },
//	 "network": { "mode": "filtered", "allow_domain": [...],
//	               "deny_domain": [...], "listen_port": [...],
//	               "allow_tcp_connect": [...], "open_port": [...],
//	               "network_prompt": { "enabled": true,
//	                                   "prompt_timeout_secs": 60,
//	                                   "on_unavailable": "deny" },
//	               "enforcement": "kernel",
//	               "upstream_proxy": "http://proxy:8080",
//	               "no_proxy": ["internal.corp"] },
//	  "environment": { "allow_vars": [...] }
//	}
//
// Unknown fields are rejected so typos fail loudly instead of silently
// weakening the sandbox.
package sandboxprofile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
)

// Workdir access levels.
const (
	AccessNone      = "none"
	AccessRead      = "read"
	AccessWrite     = "write"
	AccessReadWrite = "readwrite"
)

// Network modes.
const (
	ModeFiltered = "filtered"
	ModeBlocked  = "blocked"
	ModeOpen     = "open"
)

// Network enforcement levels.
const (
	EnforceKernel  = "kernel"
	EnforceEnvOnly = "env-only"
)

// OnUnavailable prompt fallbacks.
const (
	OnUnavailableDeny  = "deny"
	OnUnavailableAllow = "allow"
)

// DefaultPromptTimeoutSecs matches nono's DEFAULT_PROMPT_TIMEOUT.
const DefaultPromptTimeoutSecs = 60

// Profile is the parsed, validated sandbox configuration.
type Profile struct {
	Meta        Meta        `json:"meta,omitempty"`
	Workdir     Workdir     `json:"workdir,omitempty"`
	Filesystem  Filesystem  `json:"filesystem,omitempty"`
	Network     Network     `json:"network,omitempty"`
	Environment Environment `json:"environment,omitempty"`
	// Denial configures the text shown to an agent that touches a
	// protected path. When nil, compiled-in defaults are used.
	Denial *Denial `json:"denial,omitempty"`
}

// Meta carries informational fields only.
type Meta struct {
	Name string `json:"name,omitempty"`
}

// Workdir controls the implicit grant on the invocation directory.
type Workdir struct {
	// Access is one of none|read|write|readwrite. Empty means none.
	Access string `json:"access,omitempty"`
}

// DefaultDenyScanMaxEntries is the per-root entry limit of the .env scan
// when the profile sets none.
const DefaultDenyScanMaxEntries int64 = 1_000_000

// DenyScan configures the .env scan. The two json:"-" fields carry the
// decision the parent process made, passed in through internal flags.
type DenyScan struct {
	MaxEntries       *int64   `json:"max_entries,omitempty"`
	SkipDirNames     []string `json:"skip_dir_names,omitempty"`
	AcceptIncomplete []string `json:"-"`
	Decided          bool     `json:"-"`

	baseLimit int64
}

// DenyScanLimit is the entry limit per scan root: the --deny-scan-limit
// override if one was merged, else the profile value, else the default.
func (p *Profile) DenyScanLimit() int64 {
	if d := p.Filesystem.DenyScan; d != nil && d.MaxEntries != nil {
		return *d.MaxEntries
	}
	return DefaultDenyScanMaxEntries
}

// DenyScanBaseLimit is the profile's limit ignoring any --deny-scan-limit override.
func (p *Profile) DenyScanBaseLimit() int64 {
	if d := p.Filesystem.DenyScan; d != nil && d.baseLimit > 0 {
		return d.baseLimit
	}
	return p.DenyScanLimit()
}

func (p *Profile) DenyScanSkipDirNames() []string {
	if d := p.Filesystem.DenyScan; d != nil {
		return d.SkipDirNames
	}
	return nil
}

func (p *Profile) DenyScanAcceptIncomplete() []string {
	if d := p.Filesystem.DenyScan; d != nil {
		return d.AcceptIncomplete
	}
	return nil
}

// DenyScanDecided reports whether the parent process already made the scan
// decision, so the scan must not ask again.
func (p *Profile) DenyScanDecided() bool {
	d := p.Filesystem.DenyScan
	return d != nil && d.Decided
}

// Filesystem lists path grants. Entries may be directories or files and
// support ~ and $VAR expansion (see Expand).
type Filesystem struct {
	Allow []string `json:"allow,omitempty"` // read+write
	Read  []string `json:"read,omitempty"`  // read-only
	Write []string `json:"write,omitempty"` // write-only
	// AllowUnixDir grants AF_UNIX connect to every socket under the given
	// directory (a subpath rule) plus read+write access to it, for tools
	// that mint sockets with dynamic names at runtime (e.g. Claude Code's
	// Agent View under /tmp/cc-daemon-<uid>). Unlike allow/read/write it is
	// not existence-filtered: the daemon may create the dir after launch.
	AllowUnixDir []string `json:"allow_unix_dir,omitempty"`
	// Deny carves holes out of the granted trees: matching paths are
	// masked (denied read+write) even when an allow/read/write grant
	// would otherwise expose them. Two entry forms are supported:
	//   - a path (contains a separator, ~ or $VAR), e.g. "~/.env" or
	//     "./config/prod.env": expanded and denied at that exact path;
	//   - a bare basename glob (no separator), e.g. ".env" or "*.key":
	//     denied wherever that filename appears inside a granted tree,
	//     the current working directory included.
	Deny []string `json:"deny,omitempty"`
	// DenyScan tunes the scan that finds .env files to mask.
	DenyScan *DenyScan `json:"deny_scan,omitempty"`
	// DenyLiteral holds absolute paths denied exactly as written: no ~ or
	// $VAR expansion and no glob matching. omac fills it from the
	// --deny-literal flag for paths it found on disk, whose names may
	// contain "$" or "[" (e.g. a folder named "foo$HOME"). Not settable
	// from a profile file.
	DenyLiteral []string `json:"-"`
	// OverrideDeny removes entries from the built-in protected-path
	// deny set (Baseline.ProtectedPaths). It does not grant access by
	// itself; a matching allow/read/write grant is still required.
	OverrideDeny []string `json:"override_deny,omitempty"`
	// RegistryConfig opts a package-manager ecosystem into a scrubbed
	// projection of its user config file. The host file stays protected
	// and unreadable; omac derives a copy holding only the registry
	// mappings (no credentials), grants read access to that copy alone,
	// and points the tool at it through its native config env var.
	//
	// This exists because a scope→registry mapping is load-bearing
	// *configuration* that happens to live in the same file as a
	// credential. Without it, a scoped package resolves against the
	// public registry and 404s (see #150, #241). Values:
	//   - "npm": derive from ~/.npmrc, inject NPM_CONFIG_USERCONFIG.
	//
	// Unset means the historical behavior: the file stays fully masked.
	// The blunt alternative — override_deny on ~/.npmrc — grants the
	// whole file including any auth token; this does not.
	RegistryConfig []string `json:"registry_config,omitempty"`
}

// Network configures isolation, filtering and port openings.
type Network struct {
	// Mode is filtered (default), blocked, or open.
	Mode string `json:"mode,omitempty"`
	// AllowDomain / DenyDomain accept exact hostnames or "*.suffix"
	// wildcards (match the suffix itself and any subdomain).
	AllowDomain []string `json:"allow_domain,omitempty"`
	DenyDomain  []string `json:"deny_domain,omitempty"`
	// ListenPort: TCP ports the child may bind/listen on; entries are
	// ints, numeric strings, or "A-B" range strings.
	ListenPort ListenPortList `json:"listen_port,omitempty"`
	// AllowTCPConnect: direct outbound TCP to ANY host on these ports
	// (kernel cannot constrain the destination host). E.g. 22 for SSH.
	// Entries are ints, numeric strings, or "A-B" range strings.
	AllowTCPConnect AllowTCPConnectList `json:"allow_tcp_connect,omitempty"`
	// TunnelPorts: ports, besides 80 and 443 and the allow_tcp_connect
	// ports, that tunnels through omac's proxy (HTTP CONNECT) may reach,
	// under the proxy's host rules. E.g. 8443 for a private registry.
	// Entries are ints, numeric strings, or "A-B" range strings.
	TunnelPorts TunnelPortList `json:"tunnel_ports,omitempty"`
	// OpenPort: localhost TCP, both connect and bind (bridge port).
	OpenPort []int `json:"open_port,omitempty"`
	// NetworkPrompt configures the interactive allow/deny dialog.
	NetworkPrompt *NetworkPrompt `json:"network_prompt,omitempty"`
	// Enforcement is kernel (default) or env-only (Linux escape hatch
	// for kernels without Landlock ABI >= 4; advisory only).
	Enforcement string `json:"enforcement,omitempty"`
	// UpstreamProxy is an optional http:// or https:// URL pointing to a
	// proxy that all outbound traffic must be routed through.  When set,
	// the sandbox must enforce that every outbound connection goes through
	// this proxy.
	UpstreamProxy string `json:"upstream_proxy,omitempty"`
	// NoProxy is a list of hosts or domains that must bypass the upstream
	// proxy and be dialed directly (e.g. "example.com" also matches
	// "api.example.com"). The matching rules are described on
	// netproxy's hostMatchesNoProxy. Empty entries are rejected.
	NoProxy []string `json:"no_proxy,omitempty"`
	// ProxyInjection opts proxy-unaware toolchains into the omac proxy by
	// injecting their native proxy configuration at launch. Most tools
	// (curl, git, pip, npm, go) already honor HTTP(S)_PROXY and need no
	// entry here; this list is for the families that ignore it. Values:
	//   - "jvm":  Gradle/Maven/sbt/Kotlin/java ignore HTTP(S)_PROXY, so
	//             omac sets a controlled JAVA_TOOL_OPTIONS pointing every
	//             JVM at the proxy (token included).
	//   - "node": Node's built-in fetch/http (undici) ignores HTTP(S)_PROXY
	//             unless opted in, so omac sets NODE_USE_ENV_PROXY=1 (the
	//             package managers already work via the injected proxy env).
	ProxyInjection []string `json:"proxy_injection,omitempty"`
}

// proxy_injection family identifiers.
const (
	ProxyInjectJVM  = "jvm"
	ProxyInjectNode = "node"
)

// ProxyInjectionTools lists the accepted proxy_injection family
// identifiers. It is the single source of truth for validation; the
// sandboxrun injector registry must supply one entry per family here.
func ProxyInjectionTools() []string {
	return []string{ProxyInjectJVM, ProxyInjectNode}
}

// registry_config ecosystem identifiers.
const (
	RegistryConfigNPM = "npm"
)

// RegistryConfigTools lists the accepted filesystem.registry_config
// ecosystem identifiers. Single source of truth for validation; the
// registryconf projector registry must supply one entry per name here.
func RegistryConfigTools() []string {
	return []string{RegistryConfigNPM}
}

// NetworkPrompt mirrors nono's network_prompt block.
type NetworkPrompt struct {
	// Enabled defaults to true when the network_prompt object is
	// present (nono semantics), hence the pointer.
	Enabled *bool `json:"enabled,omitempty"`
	// PromptTimeoutSecs defaults to 60.
	PromptTimeoutSecs int `json:"prompt_timeout_secs,omitempty"`
	// OnUnavailable is deny (default) or allow.
	OnUnavailable string `json:"on_unavailable,omitempty"`
}

// Denial holds the configurable text shown to an agent that touches a
// protected path. All fields are optional; empty fields fall back to
// the compiled-in defaults (sandboxdeny.Default). This is the single
// knob for tuning the denial wording without editing code.
type Denial struct {
	// MarkerFile is written into the sandbox over a protected file
	// (Linux bwrap fast path). The first line is a machine-parseable
	// sentinel.
	MarkerFile string `json:"marker_file,omitempty"`
	// MarkerDirName is the placeholder filename placed inside a
	// protected directory masked with a tmpfs. Default: ".omac-denied".
	MarkerDirName string `json:"marker_dir_name,omitempty"`
	// FacadeNote is the "note" field in the JSON body returned by the
	// facade GET /sandbox/denied endpoint.
	FacadeNote string `json:"facade_note,omitempty"`
}

// PromptEnabled reports whether the interactive prompt is on.
func (n *Network) PromptEnabled() bool {
	if n.NetworkPrompt == nil {
		return false
	}
	if n.NetworkPrompt.Enabled == nil {
		return true // present-but-unset means enabled, like nono
	}
	return *n.NetworkPrompt.Enabled
}

// PromptTimeoutSecs returns the configured or default prompt timeout.
func (n *Network) PromptTimeoutSecs() int {
	if n.NetworkPrompt == nil || n.NetworkPrompt.PromptTimeoutSecs <= 0 {
		return DefaultPromptTimeoutSecs
	}
	return n.NetworkPrompt.PromptTimeoutSecs
}

// OnUnavailable returns the configured or default fallback policy.
func (n *Network) OnUnavailable() string {
	if n.NetworkPrompt == nil || n.NetworkPrompt.OnUnavailable == "" {
		return OnUnavailableDeny
	}
	return n.NetworkPrompt.OnUnavailable
}

// EffectiveMode returns the network mode with the default applied.
func (n *Network) EffectiveMode() string {
	if n.Mode == "" {
		return ModeFiltered
	}
	return n.Mode
}

// EffectiveEnforcement returns the enforcement level with the default applied.
func (n *Network) EffectiveEnforcement() string {
	if n.Enforcement == "" {
		return EnforceKernel
	}
	return n.Enforcement
}

// Environment configures env-var filtering for the child.
type Environment struct {
	// AllowVars lists env-var patterns to pass through. Each entry is
	// either an exact name ("HOME") or a trailing-* prefix ("OMAC_*",
	// matched from the key start — "FOO_OMAC_*" does not match). Only a
	// trailing "*" is special; a bare "*" allows everything. An entry
	// without a trailing "*" is an exact match, so a typo like "OMAC"
	// (no "*") matches only the literal "OMAC", not "OMAC_BASE".
	// Empty/absent means every variable passes (minus the always-on
	// danger blocklist, which wins over any allow entry).
	AllowVars []string `json:"allow_vars,omitempty"`

	// DenyVars lists env-var patterns to drop, using the same exact/
	// trailing-* matching as AllowVars. It is applied LAST — after the
	// allowlist and after omac's injected overlay — so it wins over
	// allow_vars, over "*", and over injected vars (a profile can drop
	// e.g. the injected HTTP_PROXY or a tool-cache path). Denying a base
	// operational var (see BaseAllowVars) is permitted but flagged by the
	// launch path and `omac doctor`, since it is rarely intended.
	DenyVars []string `json:"deny_vars,omitempty"`
}

// Parse decodes and validates a profile, rejecting unknown fields.
func Parse(data []byte) (*Profile, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var p Profile
	if err := dec.Decode(&p); err != nil {
		// Strict decoding is what makes a typo fail loudly instead of
		// silently weakening the sandbox, but it also means an OLDER omac
		// rejects a profile that a newer one has added a field to. That is
		// easy to hit with a shared or checked-in profile, so the unknown-field
		// case says which direction to look rather than just naming the field.
		if strings.Contains(err.Error(), "unknown field") {
			return nil, fmt.Errorf("parse sandbox profile: %w "+
				"(if this profile was written for a newer omac, upgrade omac; otherwise remove the field)", err)
		}
		return nil, fmt.Errorf("parse sandbox profile: %w", err)
	}
	// A second JSON value in the stream is a malformed profile.
	if dec.More() {
		return nil, fmt.Errorf("parse sandbox profile: trailing data after JSON object")
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// Validate checks enum fields and port ranges.
func (p *Profile) Validate() error {
	switch p.Workdir.Access {
	case "", AccessNone, AccessRead, AccessWrite, AccessReadWrite:
	default:
		return fmt.Errorf("sandbox profile: invalid workdir.access %q (want none|read|write|readwrite)", p.Workdir.Access)
	}
	switch p.Network.Mode {
	case "", ModeFiltered, ModeBlocked, ModeOpen:
	default:
		return fmt.Errorf("sandbox profile: invalid network.mode %q (want filtered|blocked|open)", p.Network.Mode)
	}
	switch p.Network.Enforcement {
	case "", EnforceKernel, EnforceEnvOnly:
	default:
		return fmt.Errorf("sandbox profile: invalid network.enforcement %q (want kernel|env-only)", p.Network.Enforcement)
	}
	if np := p.Network.NetworkPrompt; np != nil {
		switch np.OnUnavailable {
		case "", OnUnavailableDeny, OnUnavailableAllow:
		default:
			return fmt.Errorf("sandbox profile: invalid network.network_prompt.on_unavailable %q (want deny|allow)", np.OnUnavailable)
		}
		if np.PromptTimeoutSecs < 0 {
			return fmt.Errorf("sandbox profile: network.network_prompt.prompt_timeout_secs must be >= 0")
		}
	}
	if p.Network.UpstreamProxy != "" {
		u, err := url.Parse(p.Network.UpstreamProxy)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("sandbox profile: invalid network.upstream_proxy %q (want http:// or https:// URL with host)", p.Network.UpstreamProxy)
		}
	}
	for _, entry := range p.Network.NoProxy {
		if strings.TrimSpace(entry) == "" {
			return fmt.Errorf("sandbox profile: network.no_proxy contains an empty entry")
		}
	}
	for _, tool := range p.Network.ProxyInjection {
		if !slices.Contains(ProxyInjectionTools(), tool) {
			return fmt.Errorf("sandbox profile: invalid network.proxy_injection %q (want one of %s)", tool, strings.Join(ProxyInjectionTools(), ", "))
		}
	}
	for _, eco := range p.Filesystem.RegistryConfig {
		if !slices.Contains(RegistryConfigTools(), eco) {
			return fmt.Errorf("sandbox profile: invalid filesystem.registry_config %q (want one of %s)", eco, strings.Join(RegistryConfigTools(), ", "))
		}
	}
	for _, group := range []struct {
		name  string
		flag  string
		ports []int
		// open_port alone accepts the 0 sentinel.
		allowZero bool
		// capTotal applies to the range-accepting fields only: open_port
		// is a plain integer list whose behavior must stay unchanged.
		capTotal bool
	}{
		{name: "listen_port", flag: "--listen-port", ports: p.Network.ListenPort, capTotal: true},
		{name: "allow_tcp_connect", flag: "--allow-tcp-connect", ports: p.Network.AllowTCPConnect, capTotal: true},
		{name: "tunnel_ports", ports: p.Network.TunnelPorts, capTotal: true},
		{name: "open_port", ports: p.Network.OpenPort, allowZero: true},
	} {
		for _, port := range group.ports {
			if group.allowZero && port == 0 {
				continue
			}
			if port < 1 || port > 65535 {
				return fmt.Errorf("sandbox profile: network.%s contains invalid port %d", group.name, port)
			}
		}
		if group.capTotal && len(group.ports) > maxExpandedPorts {
			return fmt.Errorf("sandbox profile: network.%s has %d ports (profile entries plus %s flags), above the %d-port limit", group.name, len(group.ports), group.flag, maxExpandedPorts)
		}
	}
	for _, v := range p.Environment.AllowVars {
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("sandbox profile: environment.allow_vars contains an empty entry")
		}
	}
	for _, v := range p.Environment.DenyVars {
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("sandbox profile: environment.deny_vars contains an empty entry")
		}
	}
	for _, d := range p.Filesystem.Deny {
		if strings.TrimSpace(d) == "" {
			return fmt.Errorf("sandbox profile: filesystem.deny contains an empty entry")
		}
		// A deny entry that combines a path separator with a glob
		// metacharacter is neither a bare basename glob nor a plain
		// explicit path: the path-form branch expands it literally, so
		// the intended files stay unmasked. Reject it so the
		// misconfiguration surfaces instead of silently protecting nothing.
		if strings.ContainsRune(d, '/') && strings.ContainsAny(d, "*?[") {
			return fmt.Errorf("sandbox profile: filesystem.deny %q mixes a path separator with glob metacharacters; use a bare basename glob or an explicit path", d)
		}
		// A basename-glob entry must be a valid pattern so a typo like
		// "[" fails loudly here rather than silently denying nothing.
		if IsBasenameGlob(d) {
			if _, err := filepath.Match(d, "probe"); err != nil {
				return fmt.Errorf("sandbox profile: filesystem.deny %q is not a valid glob: %w", d, err)
			}
		}
	}
	if d := p.Filesystem.DenyScan; d != nil {
		if d.MaxEntries != nil && *d.MaxEntries <= 0 {
			return fmt.Errorf("sandbox profile: filesystem.deny_scan.max_entries is %d, but it must be a positive number such as 2000000. Remove the field to use the default of 1,000,000", *d.MaxEntries)
		}
		for i, name := range d.SkipDirNames {
			if name == "" {
				return fmt.Errorf("sandbox profile: filesystem.deny_scan.skip_dir_names[%d] is empty. Remove it or enter a folder name such as \"build-gradle\"", i)
			}
			if strings.Contains(name, "/") {
				return fmt.Errorf("sandbox profile: filesystem.deny_scan.skip_dir_names[%d] is %q, but each entry must be a single folder name without \"/\", such as \"build-gradle\". omac skips that name at any depth", i, name)
			}
		}
	}
	for _, d := range p.Filesystem.DenyLiteral {
		if !filepath.IsAbs(d) {
			return fmt.Errorf("sandbox: --deny-literal %q is not an absolute path", d)
		}
	}
	if d := p.Denial; d != nil && d.MarkerDirName != "" {
		if strings.ContainsAny(d.MarkerDirName, `/\`) || d.MarkerDirName == ".." || d.MarkerDirName == "." {
			return fmt.Errorf("sandbox profile: denial.marker_dir_name %q must be a single path component", d.MarkerDirName)
		}
	}
	for _, entry := range p.Filesystem.Allow {
		exp, err := ExpandPath(entry)
		if err != nil {
			continue
		}
		if exp == "/" {
			return fmt.Errorf("sandbox profile: filesystem.allow contains %q: blanket root grant is not permitted", entry)
		}
	}
	return nil
}

// IsBasenameGlob reports whether a filesystem.deny entry is a bare
// filename pattern (matched in any granted directory) rather than an
// explicit path. Entries with a path separator, or a leading ~ or $
// (which expand to a path), are treated as explicit paths.
func IsBasenameGlob(entry string) bool {
	if strings.ContainsRune(entry, '/') {
		return false
	}
	if strings.HasPrefix(entry, "~") || strings.HasPrefix(entry, "$") {
		return false
	}
	return true
}
