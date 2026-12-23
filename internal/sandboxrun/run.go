package sandboxrun

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/TNG/oh-my-agentic-coder/internal/audit"
	"github.com/TNG/oh-my-agentic-coder/internal/config"
	"github.com/TNG/oh-my-agentic-coder/internal/intent"
	"github.com/TNG/oh-my-agentic-coder/internal/netprompt"
	"github.com/TNG/oh-my-agentic-coder/internal/netprompt/hostmap"
	"github.com/TNG/oh-my-agentic-coder/internal/netprompt/origin"
	"github.com/TNG/oh-my-agentic-coder/internal/netproxy"
	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
	"github.com/TNG/oh-my-agentic-coder/internal/sandbox"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxdeny"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
	"github.com/TNG/oh-my-agentic-coder/internal/toolcache"
)

// Options bundles the inputs for Run.
type Options struct {
	Flags   *sandboxprofile.Flags
	Workdir string
	Stderr  io.Writer
	Stdin   *os.File
}

var (
	newScanAsk = func(opts Options, stderr io.Writer, profilePath string) ScanAsk {
		stdin := opts.Stdin
		if stdin == nil {
			stdin = os.Stdin
		}
		return TerminalScanAsk(stdin, stderr, profilePath)
	}
	runChild = execSandboxChild
)

// warnEmptyAllowVars warns when the merged profile carries no env
// allowlist. An empty allow_vars is a misconfiguration rather than an
// inherit-all request: EffectiveAllowVars resolves it to the operational
// defaults, so ambient secrets and provider-auth vars are stripped and a
// harness launched this way cannot authenticate.
//
// allowVars must be the profile list AFTER flag merge. `omac start` and
// `omac serve` warn in their own layer and seed the defaults via
// --allow-env, which lands here as a non-empty list — so a seeded launch
// stays quiet and does not warn twice. What this covers is a direct
// `omac sandbox run` against an empty profile, whose fail-closed behavior
// otherwise has no warning surface at all. Sitting at the enforcement
// point also covers profiles the launcher layer cannot inspect (its
// warnings are gated on the `{{self}} sandbox run` command shape).
func warnEmptyAllowVars(stderr io.Writer, allowVars []string) {
	if len(allowVars) > 0 {
		return
	}
	fmt.Fprintln(stderr, "omac sandbox: warning: empty environment.allow_vars — forwarding only the")
	fmt.Fprintln(stderr, "  operational defaults (HOME, PATH, TERM, locale, …). Every other ambient var,")
	fmt.Fprintln(stderr, "  including provider tokens, is stripped: a harness started this way will not")
	fmt.Fprintln(stderr, "  authenticate. Custom profiles are not updated by omac upgrades; refresh this")
	fmt.Fprintln(stderr, "  profile from its installer or original source. If you maintain it manually, add")
	fmt.Fprintln(stderr, "  what it needs to allow_vars or pass --allow-env <name>.")
	fmt.Fprintln(stderr, `  allow_vars: ["*"] is not recommended because it inherits every non-blocklisted var.`)
}

// Run is the `omac sandbox run` supervisor: resolve profile + flags,
// start the filtering proxy, launch the sandboxed child, forward
// signals, propagate the exit code, tear everything down. Returns the
// process exit code.
func Run(opts Options) int {
	stderr := opts.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	// Fatal/pre-launch problems go to stderr (the TUI hasn't started
	// yet). Runtime diagnostics — proxy decisions, prompt notices —
	// fire while the inner TUI owns the terminal, so they go through
	// the diag sink (a log file when stderr is a terminal).
	diag := newDiagSinkWithLog(stderr, opts.Flags.SandboxLog)
	defer diag.Close()

	fail := func(format string, args ...any) int {
		fmt.Fprintf(stderr, "omac sandbox: "+format+"\n", args...)
		return 1
	}

	removePrivateTemp, err := ensurePrivateTemp(runtime.GOOS, opts.Flags)
	if err != nil {
		return fail("private temp directory: %v", err)
	}
	defer removePrivateTemp()
	if err := checkPrivateDirs(opts.Flags); err != nil {
		return fail("%v", err)
	}

	// WithScaffold: this is the launch path — the child the default
	// launcher template invokes — so first run creates the user's editable
	// default.json in sandboxprofile.ProfileDir. Every inspection
	// caller (doctor, diagnose, provenance, facade wiring) resolves
	// read-only instead.
	profile, profilePath, err := sandboxprofile.Resolve(opts.Flags.ProfileRef, sandboxprofile.WithScaffold())
	if err != nil {
		return fail("%v", err)
	}
	merged, warnings := sandboxprofile.Merge(profile, opts.Flags)
	for _, w := range warnings {
		fmt.Fprintf(stderr, "omac sandbox: warning: %s\n", w)
	}
	if err := merged.Validate(); err != nil {
		return fail("%v", err)
	}
	warnEmptyAllowVars(stderr, merged.Environment.AllowVars)

	var scan *ProtectedScan
	if !merged.DenyScanDecided() {
		scan, err = ScanProtected(merged, opts.Workdir, profilePath, newScanAsk(opts, stderr, profilePath))
		if err != nil {
			return fail("%v", err)
		}
		merged, _ = sandboxprofile.Merge(merged, &sandboxprofile.Flags{
			DenyScanLimit:            scan.Limit,
			DenyScanAcceptIncomplete: scan.Accepted,
		})
	}

	grants, err := ResolveGrantsWithScreen(merged, opts.Workdir, diag.Writer(), diag.ScreenWriter())
	if err != nil {
		var scanErr *IncompleteScanError
		if errors.As(err, &scanErr) {
			scanErr.ProfilePath = profilePath
		}
		return fail("%v", err)
	}
	if err := grants.Validate(); err != nil {
		return fail("%v", err)
	}
	dataDir, err := dataGrant(opts.Flags, opts.Workdir, merged.Filesystem.OverrideDeny, os.Getenv)
	if err != nil {
		return fail("%v", err)
	}
	if dataDir != "" {
		grants.grantData(dataDir)
		grants.noteProfile(profile, profilePath)
	}
	den := resolvedDenial(merged.Denial)
	grants.DenialText = den.MarkerFile
	grants.DenialDirName = den.MarkerDirName

	// Intent lookup: the agent declares intents via POST $OMAC_BASE/
	// /sandbox/intent (the facade, in the parent process). The popup
	// and learn-mode review look them up over HTTP — the facade owns
	// the registry, not this process.
	intentBase := os.Getenv("OMAC_BASE")
	logf := diag.Logf
	if intentBase == "" {
		logf("omac sandbox: OMAC_BASE unset — intent lookup disabled, popups will show (not declared)")
	}

	cacheEnv, err := injectedToolCacheEnv(grants, os.Getenv)
	if err != nil {
		return fail("%v", err)
	}
	maps.Copy(cacheEnv, toolBinPathEnv(cacheEnv, os.Getenv))
	removeMktempShim, err := openPrivateTemp(runtime.GOOS, opts.Flags, grants, cacheEnv, os.Getenv)
	if err != nil {
		return fail("%v", err)
	}
	defer removeMktempShim()
	allowVars := sandboxprofile.EffectiveAllowVars(merged.Environment.AllowVars)
	maps.Copy(cacheEnv, zshTmpPrefixEnv(runtime.GOOS, grants, allowVars, injectedFirst(cacheEnv, os.Getenv)))
	if grants.DataDir != "" {
		cacheEnv["XDG_DATA_HOME"] = grants.DataDir
		if opts.Flags.DataState {
			cacheEnv["XDG_STATE_HOME"] = stateHome(grants.DataDir)
		}
		maps.Copy(cacheEnv, dataToolEnv(grants, allowVars, os.Getenv))
	}

	// Learn mode: lift filesystem restrictions (network/env filtering
	// stay active) and record the folders the session touches. The
	// recorder's exclusion sets are built from the *restricted* grants
	// so already-granted folders are never offered.
	var recorder *learnRecorder
	if opts.Flags.Learn {
		fmt.Fprintln(stderr, "omac sandbox: LEARN MODE — filesystem access is unrestricted this session; folders used will be offered for the profile at exit")
		recorder = newLearnRecorder(grants, intentBase)
		grants = grants.withUnrestrictedFilesystem()
	}
	// A granted Unix socket can still be closed by protection. On macOS
	// Seatbelt denies every protected path; on Linux the bwrap mask
	// covers one only when a bind covers it. Both platforms announce
	// what closes — the remedies are in the warning, not here.
	builtInProtected := sandboxprofile.EffectiveProtectedPaths(sandboxprofile.PlatformBaseline(), nil)
	if runtime.GOOS == "darwin" {
		warnSocketsClosedByProtection(stderr, grants, builtInProtected)
	} else {
		warnSocketsClosedByBwrapProtection(stderr, grants, builtInProtected)
	}

	injected := maps.Clone(cacheEnv)
	// Only this launcher sets the marker; other backends must guard config-reading commands themselves.
	injected[pathutil.HiddenConfigDirsEnv] = pathutil.HiddenConfigDirsValue(grants.ProtectedPaths)

	// Audit sink for network decisions. This subprocess is separate from
	// the parent omac, so it opens its own append-only handle to the same
	// persistent audit file (append-safe across processes). Non-strict
	// here: a net-decision audit write failure must never kill the sandbox
	// (strict is enforced by the parent's pre-launch probe). Disabled when
	// no --audit-log path was passed down.
	netAuditor := audit.Nop()
	if opts.Flags.AuditLog != "" {
		mode := audit.ModeStart
		if opts.Flags.AuditMode == string(audit.ModeServe) {
			mode = audit.ModeServe
		}
		if a, aerr := audit.New(audit.Config{
			Enabled: true, Path: opts.Flags.AuditLog, Mode: mode, Strict: false,
			RunID: opts.Flags.AuditRunID,
		}); aerr != nil {
			fmt.Fprintf(stderr, "omac sandbox: warning: audit log unavailable (%v)\n", aerr)
		} else {
			netAuditor = a
			defer netAuditor.Close()
		}
	}

	// proxy_injection only has an effect in filtered mode: it points a
	// toolchain at the omac proxy, and no proxy exists under open/blocked.
	// Say so rather than ignoring the setting silently.
	if grants.NetworkMode != sandboxprofile.ModeFiltered && len(merged.Network.ProxyInjection) > 0 {
		fmt.Fprintf(stderr, "omac sandbox: WARNING: network.proxy_injection (%s) is ignored under network.mode %q — "+
			"it only applies to \"filtered\", where the omac proxy exists.\n",
			strings.Join(merged.Network.ProxyInjection, ", "), grants.NetworkMode)
	}

	var proxy *netproxy.Server
	if grants.NetworkMode == sandboxprofile.ModeFiltered {
		if grants.Enforcement == sandboxprofile.EnforceEnvOnly {
			fmt.Fprintln(stderr, "omac sandbox: WARNING: network.enforcement is \"env-only\" — "+
				"filtering relies on HTTP(S)_PROXY env vars only; TCP, UDP and other protocols are unrestricted. "+
				"No kernel network guarantee is in effect.")
		}
		proxy, err = buildProxy(merged, profilePath, diag.Writer(), logf, netAuditor, intentBase, harnessName(opts.Flags.InnerArgv))
		if err != nil {
			return fail("%v", err)
		}
		defer proxy.Close()
		grants.ProxyPort = proxy.Port()
		for k, v := range proxy.EnvVars() {
			injected[k] = v
		}
		if families := merged.Network.ProxyInjection; len(families) > 0 {
			env, oerr := ProxyInjectionEnv(families, proxy.ProxyURL())
			if oerr != nil {
				return fail("%v", oerr)
			}
			for k, v := range env {
				injected[k] = v
			}
			routed := families
			if slices.Contains(families, sandboxprofile.ProxyInjectNode) {
				// Node versions outside the supported release lines silently
				// ignore NODE_USE_ENV_PROXY, so the var is injected (harmless
				// no-op) but we must not claim node is routed — its built-in
				// fetch/http would still bypass the proxy and fail before the
				// filter/prompt.
				if supported, detail := detectNodeProxySupport(); !supported {
					fmt.Fprintf(stderr, "omac sandbox: WARNING: proxy_injection: NODE_USE_ENV_PROXY needs Node 22.21.0+ on the 22.x line, or 24.5.0+ on current and later lines (%s); "+
						"Node's built-in fetch/http will bypass the omac proxy under a filtered network. "+
						"The probe reads the host PATH — the runtime inside the sandbox may differ.\n", detail)
					routed = slices.DeleteFunc(slices.Clone(families), func(f string) bool {
						return f == sandboxprofile.ProxyInjectNode
					})
				}
			}
			if len(routed) > 0 {
				fmt.Fprintf(stderr, "omac sandbox: proxy_injection: %s routed through the omac proxy\n", strings.Join(routed, ", "))
			}
		}
	}

	// registry_config: derive credential-free package-manager configs and
	// grant read access to the copies. Must run before BuildChildArgv, which
	// freezes grants into backend rules, and the projection dir must outlive
	// the child (bwrap binds it at launch), so cleanup is deferred.
	registryCleanup, err := setupRegistryConfig(merged, grants, injected, stderr)
	if err != nil {
		return fail("%v", err)
	}
	defer registryCleanup()

	for _, w := range createMissingProtectedDirs(grants, sandboxprofile.PlatformBaseline().CreatedToHide) {
		fmt.Fprintf(stderr, "omac sandbox: warning: %s\n", w)
	}

	// Denial markers must outlive argv construction: bwrap reads the
	// bind sources at launch, so cleanup is deferred until after the
	// child exits (below), not when BuildChildArgv returns.
	markerCleanup, err := grants.prepareMarkers()
	if err != nil {
		return fail("prepare denial markers: %v", err)
	}
	defer markerCleanup()

	if warn := unresolvedInnerCommandWarning(opts.Flags.InnerArgv); warn != "" {
		fmt.Fprintln(stderr, warn)
	}
	if warn := protectedInnerBinaryWarning(opts.Flags.InnerArgv, grants.ProtectedPaths); warn != "" {
		fmt.Fprintln(stderr, warn)
	}

	childArgv, err := BuildChildArgv(grants, opts.Flags.InnerArgv)
	if err != nil {
		return fail("%v", err)
	}

	// Last line before the inner process owns the terminal: tell the
	// user where runtime diagnostics will land.
	diag.AnnouncePath()

	env, err := filterServeAuthEnv(os.Environ(), merged.Environment, injected, opts.Flags.ProfileRef)
	if err != nil {
		// Same prefix as the matching `omac serve` startup check. That check
		// exits with the CLI's config-invalid code, but this returns 1 like
		// every other supervisor failure (an invalid profile included): omac
		// serve passes this code on as the server's own exit code, so a
		// distinct value here could not be told apart from the server's.
		fmt.Fprintln(stderr, "omac serve:", err)
		return 1
	}
	if err := validateDataEnv(opts.Flags, env); err != nil {
		return fail("%v", err)
	}
	var onReady func(int)
	if recorder != nil {
		onReady = recorder.Start
	}
	code, err := runChild(childArgv, env, grants.Workdir, onReady)
	if err != nil {
		return fail("%v", err)
	}
	if scan != nil {
		for _, note := range scan.SessionEndNotes() {
			fmt.Fprintln(stderr, note)
		}
	}

	if recorder != nil {
		candidates := recorder.Stop()
		if oerr := OfferLearnedFolders(profilePath, candidates, os.Stdin, stderr, intentBase); oerr != nil {
			fmt.Fprintf(stderr, "omac sandbox: %v\n", oerr)
		}
	}
	return code
}

// injectedToolCacheEnv recreates the cache redirects for a sandbox re-exec
// only after the outer launcher-provided cache directory is an exact writable
// grant. This prevents inherited tool-specific cache paths from bypassing the
// profile's environment allowlist.
func injectedToolCacheEnv(grants *Grants, getenv func(string) string) (map[string]string, error) {
	dir := getenv("OMAC_CACHE_DIR")
	if dir == "" {
		return map[string]string{}, nil
	}

	var mode toolcache.Mode
	switch getenv("OMAC_CACHE_MODE") {
	case string(toolcache.ModePersistent):
		mode = toolcache.ModePersistent
	case string(toolcache.ModeEphemeral):
		mode = toolcache.ModeEphemeral
	default:
		return nil, fmt.Errorf("invalid OMAC_CACHE_MODE %q", getenv("OMAC_CACHE_MODE"))
	}

	cacheDir, err := canonicalCachePath(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve OMAC_CACHE_DIR: %w", err)
	}
	info, err := os.Stat(cacheDir)
	if err != nil {
		return nil, fmt.Errorf("stat OMAC_CACHE_DIR: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("OMAC_CACHE_DIR %q is not a directory", dir)
	}
	for _, allowed := range grants.AllowPaths {
		allowedDir, err := canonicalCachePath(allowed)
		if err != nil {
			return nil, fmt.Errorf("resolve writable grant %q: %w", allowed, err)
		}
		if cacheDir == allowedDir {
			return toolcache.Environment(cacheDir, mode), nil
		}
	}
	return nil, fmt.Errorf("OMAC_CACHE_DIR %q does not match an exact writable grant", dir)
}

// toolBinPathEnv appends UV_TOOL_BIN_DIR to the child's PATH, so a command
// installed with `uv tool install ruff` can be run as plain `ruff`. uv's own
// fix (`uv tool update-shell`) edits shell rc files the sandbox denies.
//
// The directory is appended, not prepended: it lives in the agent-writable
// cache, which later sessions reuse, so a file placed there must never
// shadow a host command such as `git`. Without a cache (no OMAC_CACHE_DIR,
// e.g. --no-sandbox) cacheEnv is empty and PATH is left alone; the same
// holds when PATH is unset or already contains the directory.
//
// Example: PATH=/usr/bin:/bin becomes /usr/bin:/bin:<cache>/uv/bin.
func toolBinPathEnv(cacheEnv map[string]string, getenv func(string) string) map[string]string {
	bin := cacheEnv["UV_TOOL_BIN_DIR"]
	if bin == "" {
		return nil
	}
	path := getenv("PATH")
	// An unset PATH makes shells fall back to their built-in default;
	// setting PATH to the cache dir alone would replace that default.
	if path == "" || slices.Contains(filepath.SplitList(path), bin) {
		return nil
	}
	return map[string]string{"PATH": path + string(filepath.ListSeparator) + bin}
}

// zshTmpPrefixEnv moves zsh's heredoc and here-string temp files from
// its default /tmp/zsh into TMPDIR. The macOS baseline denies writes to
// /tmp, so every heredoc would fail; on Linux /tmp is a private, writable
// tmpfs and zsh's default works. A TMPPREFIX that the allowlist passes
// through and that already points into a writable grant is kept.
func zshTmpPrefixEnv(goos string, grants *Grants, allowVars []string, getenv func(string) string) map[string]string {
	tmpDir := getenv("TMPDIR")
	if goos != "darwin" || tmpDir == "" {
		return nil
	}
	if own := getenv("TMPPREFIX"); own != "" && sandboxprofile.EnvVarMatches("TMPPREFIX", allowVars) {
		for _, allowed := range grants.AllowPaths {
			if rel, err := filepath.Rel(allowed, own); err == nil && rel != ".." && !strings.HasPrefix(rel, "../") {
				return nil
			}
		}
	}
	return map[string]string{"TMPPREFIX": filepath.Join(tmpDir, "zsh")}
}

// canonicalCachePath compares cleaned absolute paths and resolves symlinks for
// existing entries, matching the paths that the platform backends enforce.
func canonicalCachePath(path string) (string, error) {
	abs, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return "", err
	}
	if _, err := os.Lstat(abs); err == nil {
		return filepath.EvalSymlinks(abs)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return abs, nil
}

// harnessName resolves the canonical harness identity from the sandboxed
// command's binary (e.g. ["claude"] -> "claude-code"), so harness-specific
// behaviour such as the egress host map keys on one source of truth — the
// config registry — rather than the raw binary basename (which diverges from
// the canonical name, e.g. "claude" vs "claude-code"). Returns "" when the
// command is empty or names no known harness.
func harnessName(innerArgv []string) string {
	if len(innerArgv) == 0 {
		return ""
	}
	base := filepath.Base(innerArgv[0])
	base = strings.ToLower(strings.TrimSuffix(base, filepath.Ext(base)))
	if h, ok := config.LookupHarness(base); ok {
		return h.Name
	}
	return ""
}

// buildProxy assembles page policy, prompter, filter and server. The
// page policy (learned website decisions) lives next to the profile:
// <profile>.pages.json (e.g. default.pages.json).
func buildProxy(p *sandboxprofile.Profile, profilePath string, stderr io.Writer, logf func(string, ...any), auditor audit.Auditor, intentBase, harness string) (*netproxy.Server, error) {
	var learned netproxy.DecisionStore
	pagesPath := sandboxprofile.PagesPath(profilePath)
	lp, lerr := netprompt.LoadLearnedPolicy(pagesPath)
	if lerr != nil {
		fmt.Fprintf(stderr, "omac sandbox: warning: %v (starting with empty page policy)\n", lerr)
		lp, _ = netprompt.LoadLearnedPolicy("")
	}
	learned = lp

	session := netproxy.NewSessionStore()

	var prompter netproxy.Prompter
	onUnavailableAllow := p.Network.OnUnavailable() == sandboxprofile.OnUnavailableAllow
	if p.Network.PromptEnabled() {
		np, available := netprompt.NewPrompter(p.Network.PromptTimeoutSecs(), logf, func(host string) (string, bool) {
			return intent.LookupOverHTTP(intentBase, host)
		}, func(host string) {
			intent.MarkExplainMoreOverHTTP(intentBase, host)
		}, hostmap.For(harness), origin.NewResolver())
		if available {
			prompter = np
		} else {
			fmt.Fprintf(stderr, "omac sandbox: notice: no dialog backend available; network prompt falls back to on_unavailable=%s\n",
				p.Network.OnUnavailable())
		}
	}

	filter := netproxy.NewFilter(netproxy.FilterConfig{
		AllowDomains:       p.Network.AllowDomain,
		DenyDomains:        p.Network.DenyDomain,
		PromptEnabled:      p.Network.PromptEnabled(),
		OnUnavailableAllow: onUnavailableAllow,
		Prompter:           prompter,
		Learned:            learned,
		Session:            session,
		Logf:               logf,
		Auditor:            auditor,
		ResolveOnCheckHost: true,
	})
	srv, err := netproxy.NewServer(filter, resolveUpstreamProxy(p, stderr, logf), logf)
	if err != nil {
		return nil, err
	}
	if err := srv.Start(); err != nil {
		return nil, err
	}
	return srv, nil
}

// redactProxyURL strips userinfo from a proxy URL string before logging.
// On parse failure it returns only the scheme+host portion, or the original
// string if no scheme is present (no credentials can survive that path).
func redactProxyURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.User = nil
	return u.String()
}

// resolveUpstreamProxy resolves the upstream proxy URL and NO_PROXY list
// from the profile first, then the host environment, and returns the
// appropriate Dialer. If no upstream proxy is configured, it returns a
// direct dialer. An invalid proxy URL is a soft warning: log and fall
// back to direct dialing (the proxy URL may be wrong but the sandbox
// should still start; per-request upstream errors are deferred to 502s).
//
// Resolution order for the proxy URL:
//   - profile network.upstream_proxy
//   - env HTTPS_PROXY / https_proxy
//   - env HTTP_PROXY  / http_proxy
//
// Resolution order for NO_PROXY:
//   - profile network.no_proxy (if non-empty)
//   - env NO_PROXY / no_proxy (comma-separated, trimmed)
//
// Entries that can never match (e.g. "10.0.0.0/8") are dropped with a
// warning instead of failing startup.
//
// Only proxyURL.Host is logged — never the userinfo (credentials).
func resolveUpstreamProxy(p *sandboxprofile.Profile, stderr io.Writer, logf func(string, ...any)) netproxy.Dialer {
	proxyStr := p.Network.UpstreamProxy
	if proxyStr == "" {
		proxyStr = os.Getenv("HTTPS_PROXY")
	}
	if proxyStr == "" {
		proxyStr = os.Getenv("https_proxy")
	}
	if proxyStr == "" {
		proxyStr = os.Getenv("HTTP_PROXY")
	}
	if proxyStr == "" {
		proxyStr = os.Getenv("http_proxy")
	}

	if proxyStr == "" {
		return netproxy.NewDirectDialer()
	}

	// Scheme-less URLs like "proxy.corp:8080" parse with Scheme="proxy.corp"
	// and Host="" (or fail outright for IP:port like "127.0.0.1:8080") —
	// silently kills all egress. Match stdlib's http.ProxyFromEnvironment:
	// prepend http:// only when the value has no scheme.
	parsedStr := proxyStr
	if !strings.Contains(proxyStr, "://") {
		parsedStr = "http://" + proxyStr
	}
	proxyURL, err := url.Parse(parsedStr)
	if err != nil || proxyURL.Host == "" || (proxyURL.Scheme != "http" && proxyURL.Scheme != "https") {
		fmt.Fprintf(stderr, "omac sandbox: warning: invalid upstream proxy %s (want http:// or https://) — falling back to direct dialing\n", redactProxyURL(parsedStr))
		return netproxy.NewDirectDialer()
	}

	var noProxy []string
	noProxySource := "network.no_proxy"
	if len(p.Network.NoProxy) > 0 {
		noProxy = p.Network.NoProxy
	} else {
		noProxySource = "the NO_PROXY environment variable"
		noProxyStr := os.Getenv("NO_PROXY")
		if noProxyStr == "" {
			noProxySource = "the no_proxy environment variable"
			noProxyStr = os.Getenv("no_proxy")
		}
		if noProxyStr != "" {
			noProxy = strings.Split(noProxyStr, ",")
			for i, s := range noProxy {
				noProxy[i] = strings.TrimSpace(s)
			}
		}
	}
	noProxy = dropUnsupportedNoProxy(noProxy, noProxySource, stderr)

	logf("omac sandbox: using upstream proxy %s", proxyURL.Host)

	return netproxy.NewUpstreamProxyDialer(proxyURL, noProxy, logf)
}

// dropUnsupportedNoProxy returns entries without those that can never
// match a host (see netproxy.NoProxyEntryIgnoreReason), printing one
// warning per dropped entry. These entries come from the user's shell or
// grants file and are common in company networks (e.g. "10.0.0.0/8"), so
// they must not block startup, but silently ignoring them would leave the
// user guessing why those hosts still go through the upstream proxy.
func dropUnsupportedNoProxy(entries []string, source string, stderr io.Writer) []string {
	var kept []string
	for _, e := range entries {
		if reason := netproxy.NoProxyEntryIgnoreReason(e); reason != "" {
			fmt.Fprintf(stderr, "omac sandbox: warning: ignoring %q in %s: %s. Hosts it was meant for still go through the upstream proxy.\n", strings.TrimSpace(e), source, reason)
			continue
		}
		kept = append(kept, e)
	}
	return kept
}

// resolvedDenial merges a profile's Denial override with the compiled-in
// default and returns the resolved text (marker file + dir-notice name).
// Empty override fields inherit the default.
func resolvedDenial(d *sandboxprofile.Denial) sandboxdeny.Text {
	if d == nil {
		return sandboxdeny.Default()
	}
	return sandboxdeny.Resolve(sandboxdeny.Text{
		MarkerFile:    d.MarkerFile,
		MarkerDirName: d.MarkerDirName,
		FacadeNote:    d.FacadeNote,
	})
}

// execSandboxChild runs the backend's child argv. A child that leaves the
// terminal session (bwrap --new-session) needs omac to relay window
// resizes to it; see sandbox.ExecDetachedSession.
func execSandboxChild(argv, env []string, workdir string, onReady func(int)) (int, error) {
	if childLeavesSession {
		return sandbox.ExecDetachedSession(argv, env, workdir, onReady)
	}
	return sandbox.ExecWithEnv(argv, env, workdir, onReady)
}
