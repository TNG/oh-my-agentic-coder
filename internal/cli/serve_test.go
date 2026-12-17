package cli

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/audit"
	"github.com/TNG/oh-my-agentic-coder/internal/config"
	"github.com/TNG/oh-my-agentic-coder/internal/facade"
	"github.com/TNG/oh-my-agentic-coder/internal/registry"
	"github.com/TNG/oh-my-agentic-coder/internal/sandbox"
	"github.com/TNG/oh-my-agentic-coder/internal/skilltrust"
	"github.com/TNG/oh-my-agentic-coder/internal/supervisor"
	"github.com/TNG/oh-my-agentic-coder/internal/toolcache"
)

// stageSkillWithSecret writes a workdir-local skill whose omac.yaml
// declares a required secret, so serve-mode activation classifies it as
// pending-credentials (no sidecar spawned, no network needed).
func stageSkillWithSecret(t *testing.T, workdir, name string) {
	t.Helper()
	skillDir := filepath.Join(workdir, ".opencode", "skills", name)
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		t.Fatalf("mkdir skill: %v", err)
	}
	meta := "name: " + name + "\n" +
		"sidecar:\n" +
		"  command: [\"true\"]\n" +
		"  secrets:\n" +
		"    - name: API_TOKEN\n" +
		"      required: true\n"
	if err := os.WriteFile(filepath.Join(skillDir, "omac.yaml"), []byte(meta), 0o644); err != nil {
		t.Fatalf("write omac.yaml: %v", err)
	}
	// Record a host approval so the spawn-approval gate lets activation reach
	// its pending-credentials/route logic (these tests exercise the activation
	// engine, not the gate; the caller has already isolated HOME/XDG).
	hash, err := config.BundleHash(skillDir)
	if err != nil {
		t.Fatalf("bundle hash: %v", err)
	}
	if err := skilltrust.Approve(name, hash, skillDir); err != nil {
		t.Fatalf("approve: %v", err)
	}
}

// newServeServerForTest builds a serveServer with a real facade bound to a
// (possibly skipped) TCP port, plus empty state maps. It does not start the
// inner command or control HTTP server — tests drive the engine directly.
func newServeServerForTest(t *testing.T) *serveServer {
	t.Helper()
	isolateHome(t)
	rt := t.TempDir()
	f := facade.New("", "127.0.0.1:0", nil, 1<<20, 0, "", "test")
	// Start may fail if loopback listen is forbidden; tolerate by leaving
	// tcpPort 0 — the activation engine doesn't require a live listener
	// for pending-credentials skills.
	_ = f.Start(t.Context())
	t.Cleanup(func() { f.Close() })

	return &serveServer{
		env:          makeEnv(t.TempDir()),
		harness:      config.DefaultHarness(),
		facade:       f,
		sup:          nil, // not used for pending-credentials path
		ctx:          t.Context(),
		rtDir:        rt,
		socketPath:   filepath.Join(rt, "bridge.sock"),
		tcpPort:      f.TCPPort(),
		controlToken: "test-control-token",
		dirs:         map[string]*dirState{},
		byToken:      map[string]*dirState{},
		global:       map[string]*skillRoute{},
	}
}

// addServeTestToken adds the test control token to a request.
func addServeTestToken(req *http.Request) {
	req.Header.Set("X-Omac-Control-Token", "test-control-token")
}

func TestActivatePendingCredentials(t *testing.T) {
	s := newServeServerForTest(t)
	wd := t.TempDir()
	stageSkillWithSecret(t, wd, "slack")

	manifest, err := s.activate(wd)
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	if manifest["state"] != "active_partial" {
		t.Errorf("state = %v, want active_partial", manifest["state"])
	}
	token, _ := manifest["dir_token"].(string)
	if len(token) != 32 { // 16 random bytes hex-encoded
		t.Errorf("dir_token = %q (len %d), want 32 hex chars", token, len(token))
	}
	skills := manifest["skills"].([]map[string]any)
	if len(skills) != 1 {
		t.Fatalf("skills count = %d, want 1", len(skills))
	}
	sk := skills[0]
	if sk["state"] != string(facade.RoutePendingCredentials) {
		t.Errorf("skill state = %v, want pending-credentials", sk["state"])
	}
	if sk["scope"] != "workdir" {
		t.Errorf("scope = %v, want workdir", sk["scope"])
	}
	missing, _ := sk["missing"].([]string)
	if len(missing) != 1 || missing[0] != "API_TOKEN" {
		t.Errorf("missing = %v, want [API_TOKEN]", missing)
	}

	// The facade has a stub route under the dir token.
	if !s.facade.HasRoute(token, "slack") {
		t.Error("expected facade stub route under dir token")
	}
}

func TestActivateIdempotent(t *testing.T) {
	s := newServeServerForTest(t)
	wd := t.TempDir()
	stageSkillWithSecret(t, wd, "slack")

	m1, err := s.activate(wd)
	if err != nil {
		t.Fatalf("activate 1: %v", err)
	}
	token, _ := m1["dir_token"].(string)
	if token == "" {
		t.Fatal("first activation returned no dir_token")
	}
	m2, err := s.activate(wd)
	if err != nil {
		t.Fatalf("activate 2: %v", err)
	}
	// dir_token must not appear in the second response; the token is issued
	// exactly once so a caller who knows only the directory path cannot
	// retrieve the namespace key of an already-active session.
	if _, present := m2["dir_token"]; present {
		t.Errorf("re-activate returned dir_token %q: token must be issued only on first activation", m2["dir_token"])
	}
	// The token is stable on the server side.
	s.mu.RLock()
	stored := s.dirs[wd].Token
	s.mu.RUnlock()
	if stored != token {
		t.Errorf("stored token %q != first-activation token %q", stored, token)
	}
	if len(s.dirs) != 1 {
		t.Errorf("dirs count = %d, want 1", len(s.dirs))
	}
}

func TestActivateUnknownDir(t *testing.T) {
	s := newServeServerForTest(t)
	if _, err := s.activate(filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Fatal("expected error activating a non-existent dir")
	}
}

func TestDeactivateRemovesRoutesAndToken(t *testing.T) {
	s := newServeServerForTest(t)
	wd := t.TempDir()
	stageSkillWithSecret(t, wd, "slack")

	m, err := s.activate(wd)
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	token := m["dir_token"].(string)
	if !s.facade.HasRoute(token, "slack") {
		t.Fatal("route should exist after activate")
	}

	s.deactivate(wd)
	if s.facade.HasRoute(token, "slack") {
		t.Error("route should be gone after deactivate")
	}
	if _, ok := s.dirs[wd]; ok {
		t.Error("dir should be removed after deactivate")
	}
	if _, ok := s.byToken[token]; ok {
		t.Error("token should be removed after deactivate")
	}
}

func TestRootsPolicy(t *testing.T) {
	s := newServeServerForTest(t)
	rootA := t.TempDir()
	rootB := t.TempDir()
	s.roots = []string{rootA, rootB}

	// A subdirectory of an allowed root is allowed.
	sub := filepath.Join(rootA, "project1")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if !s.dirAllowed(sub) {
		t.Error("subdir of root A should be allowed")
	}
	// The root itself is allowed.
	if !s.dirAllowed(rootB) {
		t.Error("root B itself should be allowed")
	}
	// A directory outside every root is rejected.
	outside := t.TempDir()
	if s.dirAllowed(outside) {
		t.Error("dir outside all roots should be rejected")
	}
	// A sibling that shares a path prefix string but not a real ancestor
	// must NOT be allowed (guard against naive HasPrefix).
	sneaky := rootA + "-evil"
	if err := os.MkdirAll(sneaky, 0o755); err != nil {
		t.Fatal(err)
	}
	if s.dirAllowed(sneaky) {
		t.Errorf("%q must not be considered under %q", sneaky, rootA)
	}

	// Activation of an outside dir is refused end-to-end.
	stageSkillWithSecret(t, outside, "slack")
	if _, err := s.activate(outside); err == nil {
		t.Error("activate outside root should fail")
	}
	// Activation inside a root succeeds.
	stageSkillWithSecret(t, sub, "slack")
	if _, err := s.activate(sub); err != nil {
		t.Errorf("activate inside root should succeed: %v", err)
	}
}

func TestInjectServerPortGrant(t *testing.T) {
	oc, _ := config.LookupHarness("opencode")
	cc, _ := config.LookupHarness("claude-code")

	// A server harness gets its port opened (bind + loopback connect),
	// spliced before `--`.
	in := []string{"omac", "sandbox", "run", "--profile", "tng-default", "--open-port", "5000", "--", "opencode", "serve"}
	got := injectServerPortGrant(in, oc, []string{"opencode", "serve"})
	want := []string{"omac", "sandbox", "run", "--profile", "tng-default", "--open-port", "5000", "--open-port", "4096", "--", "opencode", "serve"}
	if !equalStrings(got, want) {
		t.Errorf("opencode: got %v, want %v", got, want)
	}

	// A user-supplied --port moves the server, so that is the port granted.
	gotOverride := injectServerPortGrant(in, oc, []string{"opencode", "serve", "--port", "4095"})
	if !contains(strings.Join(gotOverride, " "), "--open-port 4095") {
		t.Errorf("--port override not granted: %v", gotOverride)
	}
	if contains(strings.Join(gotOverride, " "), "--open-port 4096") {
		t.Errorf("harness default granted despite --port override: %v", gotOverride)
	}

	// A harness with no server mode is a no-op (nothing to allowlist).
	in2 := []string{"ext-sandbox", "run", "--", "claude"}
	if got2 := injectServerPortGrant(in2, cc, []string{"claude"}); !equalStrings(got2, in2) {
		t.Errorf("claude-code should be a no-op: got %v, want %v", got2, in2)
	}
}

// TestSandboxServeArgvOpensServerPort exercises the serve argv assembly
// end-to-end (the pipeline runServe actually calls), not just the
// injectServerPortGrant helper in isolation. It guards against the #115 bind
// grant and the #313 loopback-connect grant being dropped from the pipeline
// during a refactor.
func TestSandboxServeArgvOpensServerPort(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	oc, _ := config.LookupHarness("opencode")
	prof := config.SandboxProfile{
		Command:  []string{"omac", "sandbox", "run", "--", "{{inner_cmd}}", "{{inner_args}}"},
		InnerCmd: []string{"opencode"},
	}
	in := sandbox.Inputs{Workdir: "/w", InnerCmd: []string{"opencode", "serve"}}

	argv, err := sandboxServeArgv(prof, in, "51234", oc)
	if err != nil {
		t.Fatalf("sandboxServeArgv: %v", err)
	}
	joined := strings.Join(argv, " ")

	// The opencode server binds 4096 and its plugins dial it back over
	// loopback; the pipeline must open that port for both.
	if !contains(joined, "--open-port 4096") {
		t.Errorf("serve argv missing --open-port 4096: %s", joined)
	}
	// The control-plane port is opened for connect too.
	if !contains(joined, "--open-port 51234") {
		t.Errorf("serve argv missing --open-port 51234: %s", joined)
	}
	// Grants splice before the `--` separator, not after it.
	if lp, sep := strings.Index(joined, "--open-port"), strings.Index(joined, " -- "); lp < 0 || sep < 0 || lp > sep {
		t.Errorf("--open-port must appear before `--`: %s", joined)
	}

	// A user-supplied `omac serve -- --port 4095` must move the grant with
	// the server, otherwise omac guards a port nothing listens on.
	override := sandbox.Inputs{Workdir: "/w", InnerCmd: []string{"opencode", "serve", "--port", "4095"}}
	oargv, err := sandboxServeArgv(prof, override, "", oc)
	if err != nil {
		t.Fatalf("sandboxServeArgv (port override): %v", err)
	}
	oj := strings.Join(oargv, " ")
	if !contains(oj, "--open-port 4095") {
		t.Errorf("serve argv missing --open-port 4095 for `--port 4095`: %s", oj)
	}
	if contains(oj, "--open-port 4096") {
		t.Errorf("serve argv still grants the default 4096 despite `--port 4095`: %s", oj)
	}

	// Empty control port skips only the control-plane grant; the harness
	// server port grant still applies.
	noCP, err := sandboxServeArgv(prof, in, "", oc)
	if err != nil {
		t.Fatalf("sandboxServeArgv (no control port): %v", err)
	}
	nj := strings.Join(noCP, " ")
	if contains(nj, "--open-port 51234") {
		t.Errorf("empty control port should add no control-plane --open-port: %s", nj)
	}
	if !contains(nj, "--open-port 4096") {
		t.Errorf("server port grant must still apply without a control port: %s", nj)
	}
}

func TestPrepareAndGrantOpenCodeRuntimeDirs(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", "")
	oc, _ := config.LookupHarness("opencode")
	prof := config.SandboxProfile{
		Command:  []string{"omac", "sandbox", "run", "--", "{{inner_cmd}}", "{{inner_args}}"},
		InnerCmd: []string{"opencode"},
	}
	in := sandbox.Inputs{Workdir: t.TempDir(), InnerCmd: []string{"opencode", "serve"}}

	if err := prepareSandboxDirs(oc.SandboxCreateDirs); err != nil {
		t.Fatalf("prepareSandboxDirs: %v", err)
	}
	argv, err := sandboxServeArgv(prof, in, "", oc)
	if err != nil {
		t.Fatalf("sandboxServeArgv: %v", err)
	}
	info, err := os.Stat(filepath.Join(home, ".local", "share", "opentui"))
	if err != nil {
		t.Fatalf("opentui runtime dir was not created before sandbox launch: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o700 {
		t.Errorf("opentui runtime dir mode = %o; want 700", got)
	}
	if !contains(strings.Join(argv, " "), "--allow ~/.local/share/opentui") {
		t.Fatalf("serve argv missing opentui read/write grant: %v", argv)
	}
}

func TestPrepareAndGrantOpenCodeRuntimeDirsUsesXDGDataHome(t *testing.T) {
	xdgDataHome := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_DATA_HOME", xdgDataHome)
	oc, _ := config.LookupHarness("opencode")
	prof := config.SandboxProfile{
		Command:  []string{"omac", "sandbox", "run", "--", "{{inner_cmd}}", "{{inner_args}}"},
		InnerCmd: []string{"opencode"},
	}
	in := sandbox.Inputs{Workdir: t.TempDir(), InnerCmd: []string{"opencode", "serve"}}

	if err := prepareSandboxDirs(oc.SandboxCreateDirs); err != nil {
		t.Fatalf("prepareSandboxDirs: %v", err)
	}
	argv, err := sandboxServeArgv(prof, in, "", oc)
	if err != nil {
		t.Fatalf("sandboxServeArgv: %v", err)
	}
	want := filepath.Join(xdgDataHome, "opentui")
	if info, err := os.Stat(want); err != nil || !info.IsDir() {
		t.Fatalf("XDG opentui runtime dir was not created: info=%v err=%v", info, err)
	}
	if !contains(strings.Join(argv, " "), "--allow "+want) {
		t.Fatalf("serve argv missing XDG opentui read/write grant: %v", argv)
	}
}

func TestPrepareSandboxDirsRejectsFileTarget(t *testing.T) {
	target := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(target, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}

	err := prepareSandboxDirs([]string{target})
	if err == nil || !strings.Contains(err.Error(), "create "+target) {
		t.Fatalf("prepareSandboxDirs error = %v; want create error", err)
	}
}

// returns is a password argument for serverExposureWarning that answers v
// without probing OpenCode.
func returns(v serverPassword) func() serverPassword { return func() serverPassword { return v } }

func TestServerExposureWarning(t *testing.T) {
	oc, _ := config.LookupHarness("opencode")
	cc, _ := config.LookupHarness("claude-code")

	// OpenCode 2.x + auth env UNSET -> hint naming the port, where the
	// random password appears, and how to keep a stable one.
	unset := func(string) string { return "" }
	inner := []string{"opencode", "serve"}
	w := serverExposureWarning(oc, inner, unset, "set OMAC_SERVE_PASSWORD", returns(serverPasswordRandom))
	for _, want := range []string{"127.0.0.1:4096", "random password", `"server password …"`, "set OMAC_SERVE_PASSWORD"} {
		if !strings.Contains(w, want) {
			t.Errorf("hint %q does not contain %q", w, want)
		}
	}

	// OpenCode 1.x starts without a password ("server is unsecured"), so the
	// hint must warn that the port is open instead of promising a password.
	const v1Want = "omac serve: opencode server on 127.0.0.1:4096 has no password, so any local process can use it; " +
		"to require a password, set OMAC_SERVE_PASSWORD."
	if w1 := serverExposureWarning(oc, inner, unset, "set OMAC_SERVE_PASSWORD", returns(serverPasswordNone)); w1 != v1Want {
		t.Errorf("OpenCode 1.x hint = %q\nwant %q", w1, v1Want)
	}

	// A version omac could not detect -> say so and name both cases.
	const unknownWant = "omac serve: omac could not detect which OpenCode runs on 127.0.0.1:4096. OpenCode 2.x protects it " +
		"with a random password, but 1.x has no password, so any local process can use it; to require a password, set OMAC_SERVE_PASSWORD."
	if wu := serverExposureWarning(oc, inner, unset, "set OMAC_SERVE_PASSWORD", returns(serverPasswordUnknown)); wu != unknownWant {
		t.Errorf("unknown-version hint = %q\nwant %q", wu, unknownWant)
	}

	// The warning names the port actually bound, not the harness default.
	ow := serverExposureWarning(oc, []string{"opencode", "serve", "--port", "4095"}, unset, "set OMAC_SERVE_PASSWORD", returns(serverPasswordNone))
	if !strings.Contains(ow, "4095") || strings.Contains(ow, "4096") {
		t.Errorf("expected warning naming :4095 for `--port 4095`, got %q", ow)
	}

	// Auth env SET -> no warning (the exposed port is protected).
	set := func(k string) string {
		if k == "OPENCODE_SERVER_PASSWORD" {
			return "secret"
		}
		return ""
	}
	for _, pw := range []serverPassword{serverPasswordUnknown, serverPasswordNone, serverPasswordRandom} {
		if w := serverExposureWarning(oc, inner, set, "set OMAC_SERVE_PASSWORD", returns(pw)); w != "" {
			t.Errorf("auth set should suppress the warning (password=%d), got %q", pw, w)
		}
	}

	// No hint -> no version probe: password runs `opencode --version`.
	probe := func() serverPassword {
		t.Error("password called although no hint is printed")
		return serverPasswordUnknown
	}
	if w := serverExposureWarning(oc, inner, set, "set OMAC_SERVE_PASSWORD", probe); w != "" {
		t.Errorf("auth set should suppress the warning, got %q", w)
	}
	serverExposureWarning(cc, []string{"claude"}, unset, "set OMAC_SERVE_PASSWORD", probe)

	// Harness with no server mode -> nothing to warn about.
	if w := serverExposureWarning(cc, []string{"claude"}, unset, "set OMAC_SERVE_PASSWORD", returns(serverPasswordNone)); w != "" {
		t.Errorf("non-server harness should not warn, got %q", w)
	}
}

// Only OpenCode 2.x generates a server password and 1.x has none; for any
// other class omac cannot tell.
func TestOpenCodeServerPassword(t *testing.T) {
	for class, want := range map[openCodeVersionKind]serverPassword{
		openCodeOther:       serverPasswordUnknown,
		openCodeUndecidable: serverPasswordUnknown,
		openCodeV1:          serverPasswordNone,
		openCodeV20x:        serverPasswordRandom,
		openCodeV21Plus:     serverPasswordRandom,
		openCodeV2MajorOnly: serverPasswordRandom,
	} {
		if got := openCodeServerPassword(class); got != want {
			t.Errorf("openCodeServerPassword(%d) = %d, want %d", class, got, want)
		}
	}
}

// runServe picks the hint through servePassword. Wrapper specs pin
// the version, so these cases need no opencode binary on the machine.
func TestServePasswordPicksHint(t *testing.T) {
	oc, _ := config.LookupHarness("opencode")
	unset := func(string) string { return "" }
	for _, tc := range []struct {
		name  string
		known openCodeVersionKind
		inner []string
		want  string
	}{
		{"1.x wrapper", openCodeOther, []string{"npx", "opencode-ai@1", "serve"}, "has no password"},
		{"2.x wrapper", openCodeOther, []string{"npx", "opencode-ai@2.3.2", "serve"}, "random password"},
		{"unpinned wrapper", openCodeOther, []string{"npx", "opencode-ai", "serve"}, "could not detect"},
		{"unknown command", openCodeOther, []string{"my-wrapper.sh", "serve"}, "could not detect"},
		{"class from discovery wins", openCodeV21Plus, []string{"npx", "opencode-ai@1", "serve"}, "random password"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := serverExposureWarning(oc, tc.inner, unset, "set OMAC_SERVE_PASSWORD", servePassword(tc.known, tc.inner))
			if !strings.Contains(w, tc.want) {
				t.Errorf("hint = %q, want it to contain %q", w, tc.want)
			}
		})
	}
}

func TestInjectOpenPort(t *testing.T) {
	// With a `--` separator, the flag goes right before it.
	in := []string{"ext-sandbox", "run", "--open-port", "5000", "--", "opencode", "serve"}
	got := injectOpenPort(in, "6000")
	want := []string{"ext-sandbox", "run", "--open-port", "5000", "--open-port", "6000", "--", "opencode", "serve"}
	if !equalStrings(got, want) {
		t.Errorf("with --: got %v, want %v", got, want)
	}

	// Without a `--`, it goes right after argv[0].
	in2 := []string{"ext-sandbox", "run", "--allow-cwd"}
	got2 := injectOpenPort(in2, "6000")
	want2 := []string{"ext-sandbox", "--open-port", "6000", "run", "--allow-cwd"}
	if !equalStrings(got2, want2) {
		t.Errorf("without --: got %v, want %v", got2, want2)
	}

	// Empty argv is a no-op.
	if got3 := injectOpenPort(nil, "6000"); len(got3) != 0 {
		t.Errorf("empty argv: got %v, want []", got3)
	}
}

func TestInjectSandboxEnvAllow(t *testing.T) {
	isolateHome(t)
	lc := config.DefaultLauncherConfig()
	profiles := lc.Sandbox.Profiles
	planFor := func(t *testing.T, name string) sandboxPlan {
		t.Helper()
		plan, err := resolveSandboxPlan(lc, name)
		if err != nil {
			t.Fatalf("resolveSandboxPlan(%q): %v", name, err)
		}
		return plan
	}
	expand := func(t *testing.T, prof config.SandboxProfile) []string {
		t.Helper()
		argv, err := sandbox.Expand(prof, sandbox.Inputs{
			Workdir:  "/w",
			Socket:   "/w/bridge.sock",
			TCPPort:  6000,
			InnerCmd: []string{"claude"},
			TmpDir:   "/w/tmp",
		})
		if err != nil {
			t.Fatalf("Expand: %v", err)
		}
		return argv
	}

	// Native backend: use the real Expand output (argv[0] is os.Executable(),
	// an absolute path — NOT the literal "omac"), so the detector cannot rely
	// on argv[0] matching a hand-rolled name.
	builtinProf := profiles["builtin"]
	builtinPlan := planFor(t, "builtin")
	builtin := expand(t, builtinProf)
	got := injectSandboxEnvAllow(builtin, []string{"ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL"}, builtinPlan)
	joined := strings.Join(got, " ")
	if !strings.Contains(joined, "--allow-env ANTHROPIC_API_KEY") ||
		!strings.Contains(joined, "--allow-env ANTHROPIC_BASE_URL") {
		t.Errorf("native backend must gain --allow-env flags: %v", got)
	}

	// Empty names is a no-op; empty entries are skipped.
	if g := injectSandboxEnvAllow(builtin, nil, builtinPlan); !equalStrings(g, builtin) {
		t.Errorf("nil names should be a no-op: %v", g)
	}
	if g := injectSandboxEnvAllow(builtin, []string{""}, builtinPlan); !equalStrings(g, builtin) {
		t.Errorf("empty entry should be skipped: %v", g)
	}

	// Non-native backend (here: a custom external launcher) does not
	// understand --allow-env: the argv must be left untouched (env
	// filtering is the launcher's own concern).
	customProf := config.SandboxProfile{
		Command: []string{"ext-sandbox", "run", "--allow-file", "{{socket}}", "--", "{{inner_cmd}}", "{{inner_args}}"},
	}
	customPlan := sandboxPlan{Name: "custom", Launcher: customProf}
	custom := expand(t, customProf)
	if g := injectSandboxEnvAllow(custom, []string{"ANTHROPIC_API_KEY"}, customPlan); !equalStrings(g, custom) {
		t.Errorf("opaque launchers' argv must be untouched: %v", g)
	}

	// Regression (issue #111 review): an opaque launcher whose inner command
	// itself contains "sandbox" "run" tokens must NOT be misclassified as the
	// native backend. Detection anchors on the profile template, not on a
	// bare token scan of the expanded argv.
	customArgv, err := sandbox.Expand(customProf, sandbox.Inputs{
		Workdir:  "/w",
		Socket:   "/w/bridge.sock",
		TCPPort:  6000,
		InnerCmd: []string{"sandbox", "run", "--weird"},
		TmpDir:   "/w/tmp",
	})
	if err != nil {
		t.Fatalf("Expand opaque-inner: %v", err)
	}
	if g := injectSandboxEnvAllow(customArgv, []string{"ANTHROPIC_API_KEY"}, customPlan); !equalStrings(g, customArgv) {
		t.Errorf("opaque argv with inner sandbox/run tokens must be untouched: %v", g)
	}
}

func TestInjectUserOpenPorts(t *testing.T) {
	profiles := config.DefaultLauncherConfig().Sandbox.Profiles
	builtinProf := profiles["builtin"]
	argv, err := sandbox.Expand(builtinProf, sandbox.Inputs{
		Workdir:  "/w",
		Socket:   "/w/bridge.sock",
		TCPPort:  6000,
		InnerCmd: []string{"claude"},
		TmpDir:   "/w/tmp",
	})
	if err != nil {
		t.Fatalf("Expand: %v", err)
	}

	got := injectUserOpenPorts(nil, argv, []int{3000, 4173}, builtinProf)
	joined := strings.Join(got, " ")
	if !strings.Contains(joined, "--open-port 3000") || !strings.Contains(joined, "--open-port 4173") {
		t.Errorf("missing open-port flags: %s", joined)
	}

	if g := injectUserOpenPorts(nil, argv, nil, builtinProf); !equalStrings(g, argv) {
		t.Errorf("empty inject should be no-op: %v", g)
	}

	opaqueProf := config.SandboxProfile{
		Command: []string{"ext-sandbox", "run", "--allow-file", "{{socket}}", "--", "{{inner_cmd}}", "{{inner_args}}"},
	}
	opaque, err := sandbox.Expand(opaqueProf, sandbox.Inputs{
		Workdir:  "/w",
		Socket:   "/w/bridge.sock",
		TCPPort:  6000,
		InnerCmd: []string{"claude"},
		TmpDir:   "/w/tmp",
	})
	if err != nil {
		t.Fatalf("Expand opaque: %v", err)
	}
	env2, _, errBuf2, drain2 := newPipeEnv(t, "")
	if g := injectUserOpenPorts(env2, opaque, []int{3000}, opaqueProf); !equalStrings(g, opaque) {
		t.Errorf("opaque argv must be untouched: %v", g)
	}
	drain2()
	if !strings.Contains(errBuf2.String(), "ignoring") {
		t.Errorf("expected non-native warning, got %q", errBuf2.String())
	}
}

func TestIntMultiFlag(t *testing.T) {
	var m intMultiFlag
	if err := m.Set("3000"); err != nil {
		t.Fatal(err)
	}
	if err := m.Set("0"); err == nil {
		t.Error("port 0 should be rejected")
	}
	if err := m.Set("abc"); err == nil {
		t.Error("non-integer should be rejected")
	}
	if len(m) != 1 || m[0] != 3000 {
		t.Errorf("got %v", m)
	}
}

// TestForwardHarnessEnvEmptyProfileForwardsOperationalMinimum: with an
// empty-allow_vars profile, omac fails closed — it seeds ONLY the operational
// minimum (so HOME/PATH keep the harness runnable), does NOT auto-forward the
// harness's provider-auth vars, strips everything else, and warns.
func TestForwardHarnessEnvEmptyProfileForwardsOperationalMinimum(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	stageProfile(t, home, `{"meta": {"name": "default"}}`)

	old := emptyAllowVarsWarnDelay
	emptyAllowVarsWarnDelay = 0
	defer func() { emptyAllowVarsWarnDelay = old }()

	env, _, errBuf, drain := newPipeEnv(t, "")
	plan := nativePlanForTest(t)
	harness := config.Harness{Name: "test", SandboxEnvAllow: []string{"ANTHROPIC_API_KEY"}}
	argv := []string{"/usr/bin/omac", "sandbox", "run", "--profile", "default", "--", "x"}

	got := forwardHarnessEnv(env, argv, harness, plan)
	drain()

	joined := strings.Join(got, " ")
	// Operational minimum is forwarded so the harness runs.
	for _, want := range []string{"--allow-env HOME", "--allow-env PATH"} {
		if !strings.Contains(joined, want) {
			t.Errorf("empty profile should forward %q; got %v", want, got)
		}
	}
	// Provider-auth vars are NOT auto-forwarded on an empty profile.
	if strings.Contains(joined, "ANTHROPIC_API_KEY") {
		t.Errorf("empty profile must not auto-forward provider-auth vars; got %v", got)
	}
	warning := errBuf.String()
	for _, want := range []string{
		"allow_vars",
		plan.PolicyPath,
		"not updated by omac upgrades",
		"installer or original source",
		`["*"] is not recommended`,
	} {
		if !strings.Contains(warning, want) {
			t.Errorf("empty-allow-vars warning missing %q; got:\n%s", want, warning)
		}
	}
}

// TestForwardHarnessEnvNonEmptyProfileInjects: a profile with an explicit
// allowlist still gets the harness auth vars injected as --allow-env.
func TestForwardHarnessEnvNonEmptyProfileInjects(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	stageProfile(t, home, `{"meta": {"name": "default"}, "environment": {"allow_vars": ["HOME"]}}`)

	env, _, errBuf, drain := newPipeEnv(t, "")
	plan := nativePlanForTest(t)
	harness := config.Harness{Name: "test", SandboxEnvAllow: []string{"ANTHROPIC_API_KEY"}}
	argv := []string{"/usr/bin/omac", "sandbox", "run", "--profile", "default", "--", "x"}

	got := forwardHarnessEnv(env, argv, harness, plan)
	drain()

	if !strings.Contains(strings.Join(got, " "), "--allow-env ANTHROPIC_API_KEY") {
		t.Errorf("non-empty profile: expected --allow-env injection; got %v", got)
	}
	if strings.Contains(errBuf.String(), "allow_vars") {
		t.Errorf("non-empty profile must not warn; got:\n%s", errBuf.String())
	}
}

func TestForwardHarnessEnvForwardsHomeEnv(t *testing.T) {
	for _, h := range config.AllHarnesses() {
		if h.HomeEnv == "" {
			continue
		}
		t.Run(h.Name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			stageProfile(t, home, `{"meta": {"name": "default"}, "environment": {"allow_vars": ["HOME"]}}`)

			env, _, _, drain := newPipeEnv(t, "")
			argv := []string{"/usr/bin/omac", "sandbox", "run", "--profile", "default", "--", "x"}
			got := forwardHarnessEnv(env, argv, h, nativePlanForTest(t))
			drain()

			want := "--allow-env " + h.HomeEnv
			if !strings.Contains(strings.Join(got, " "), want) {
				t.Errorf("expected %q; got %v", want, got)
			}
		})
	}
}

func TestForwardHarnessEnvEmptyProfileStillForwardsHomeEnv(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	stageProfile(t, home, `{"meta": {"name": "default"}}`)

	old := emptyAllowVarsWarnDelay
	emptyAllowVarsWarnDelay = 0
	defer func() { emptyAllowVarsWarnDelay = old }()

	env, _, _, drain := newPipeEnv(t, "")
	h, ok := config.LookupHarness("claude-code")
	if !ok {
		t.Fatal("claude-code harness not registered")
	}
	argv := []string{"/usr/bin/omac", "sandbox", "run", "--profile", "default", "--", "x"}
	got := forwardHarnessEnv(env, argv, h, nativePlanForTest(t))
	drain()

	joined := strings.Join(got, " ")
	if !strings.Contains(joined, "--allow-env CLAUDE_CONFIG_DIR") {
		t.Errorf("empty profile should still forward CLAUDE_CONFIG_DIR; got %v", got)
	}
	// The fail-closed guarantee still holds: no provider auth.
	if strings.Contains(joined, "ANTHROPIC_API_KEY") {
		t.Errorf("empty profile must not auto-forward provider-auth vars; got %v", got)
	}
}

func TestForwardHarnessEnvNoHomeEnvAddsNothing(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	stageProfile(t, home, `{"meta": {"name": "default"}, "environment": {"allow_vars": ["HOME"]}}`)

	env, _, _, drain := newPipeEnv(t, "")
	harness := config.Harness{Name: "test", SandboxEnvAllow: []string{"ANTHROPIC_API_KEY"}}
	argv := []string{"/usr/bin/omac", "sandbox", "run", "--profile", "default", "--", "x"}
	got := forwardHarnessEnv(env, argv, harness, nativePlanForTest(t))
	drain()

	for i, a := range got {
		if a == "--allow-env" && (i+1 >= len(got) || got[i+1] == "") {
			t.Errorf("dangling --allow-env with no value: %v", got)
		}
	}
}

// nativePlanForTest resolves the launch plan for a minimal native launcher
// profile, so a test's staged policy file (stageProfile) is what the plan's
// policy-derived behaviour is read from.
func nativePlanForTest(t *testing.T) sandboxPlan {
	t.Helper()
	lc := config.LauncherConfig{Sandbox: config.SandboxConfig{
		DefaultProfile: "builtin",
		Profiles: map[string]config.SandboxProfile{"builtin": {
			Command: []string{"{{self}}", "sandbox", "run", "--profile", "default", "--", "x"},
		}},
	}}
	plan, err := resolveSandboxPlan(lc, "")
	if err != nil {
		t.Fatalf("resolveSandboxPlan: %v", err)
	}
	return plan
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestReloadGlobalsEmptyIsNoop(t *testing.T) {
	s := newServeServerForTest(t)
	// No global skills registered (isolated HOME/XDG), so reloadGlobals
	// just tears down nothing and re-activates nothing.
	if err := s.reloadGlobals(); err != nil {
		t.Fatalf("reloadGlobals: %v", err)
	}
	if len(s.global) != 0 {
		t.Errorf("global count = %d, want 0", len(s.global))
	}
}

func TestReloadGlobalEndpointExists(t *testing.T) {
	s := newServeServerForTest(t)
	mux := s.controlMux()
	req := httptest.NewRequest("POST", "/__omac__/reload-global", nil)
	addServeTestToken(req)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	// With no global skills it should still succeed (200) and return a list.
	if rec.Code != 200 {
		t.Fatalf("reload-global status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "skills") {
		t.Errorf("reload-global body missing skills: %s", rec.Body.String())
	}
}

func TestDirsEndpointDoesNotLeakTokens(t *testing.T) {
	s := newServeServerForTest(t)
	wdA := t.TempDir()
	wdB := t.TempDir()
	stageSkillWithSecret(t, wdA, "slack")
	stageSkillWithSecret(t, wdB, "slack")
	if _, err := s.activate(wdA); err != nil {
		t.Fatalf("activate A: %v", err)
	}
	if _, err := s.activate(wdB); err != nil {
		t.Fatalf("activate B: %v", err)
	}

	req := httptest.NewRequest("GET", "/__omac__/dirs", nil)
	rec := httptest.NewRecorder()
	s.controlMux().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("dirs status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "dir_token") {
		t.Errorf("/__omac__/dirs leaked dir_token: %s", rec.Body.String())
	}
}

func TestRootsEmptyAllowsAny(t *testing.T) {
	s := newServeServerForTest(t)
	// No roots configured -> any directory allowed.
	if !s.dirAllowed(t.TempDir()) {
		t.Error("empty roots should allow any directory")
	}
}

func TestBaseEnvStaticVars(t *testing.T) {
	s := newServeServerForTest(t)
	s.controlBase = "http://127.0.0.1:9999"
	s.cacheEnv = map[string]string{
		"XDG_CACHE_HOME":   "/cache/xdg",
		"GOCACHE":          "/cache/go-build",
		"GOMODCACHE":       "/cache/go-mod",
		"NPM_CONFIG_CACHE": "/cache/npm",
		"PIP_CACHE_DIR":    "/cache/pip",
		"CARGO_HOME":       "/cache/cargo",
		"OMAC_CACHE_DIR":   "/cache",
		"OMAC_CACHE_MODE":  "persistent",
	}
	env := s.baseEnv()
	for _, k := range []string{"OMAC_SOCKET", "OMAC_HOST", "OMAC_PORT", "OMAC_BASE", "OMAC_VERSION", "OMAC_CONTROL_BASE", "OMAC_SKILLS"} {
		if _, ok := env[k]; !ok {
			t.Errorf("baseEnv missing %s", k)
		}
	}
	if env["OMAC_CONTROL_BASE"] != "http://127.0.0.1:9999" {
		t.Errorf("OMAC_CONTROL_BASE = %q", env["OMAC_CONTROL_BASE"])
	}
	// With no global skills, OMAC_SKILLS is empty.
	if env["OMAC_SKILLS"] != "" {
		t.Errorf("OMAC_SKILLS = %q, want empty", env["OMAC_SKILLS"])
	}
	for k, want := range s.cacheEnv {
		if got := env[k]; got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
}

func TestPrepareServeCache(t *testing.T) {
	isolateHome(t)
	launchWorkdir := t.TempDir()
	explicitWorkdir := t.TempDir()
	sandboxTmp := t.TempDir()
	canonicalLaunch, err := filepath.EvalSymlinks(launchWorkdir)
	if err != nil {
		t.Fatalf("canonical launch workdir: %v", err)
	}
	canonicalExplicit, err := filepath.EvalSymlinks(explicitWorkdir)
	if err != nil {
		t.Fatalf("canonical explicit workdir: %v", err)
	}
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("cache:\n  scope: config\n"), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
	canonicalCfg, err := filepath.EvalSymlinks(cfgPath)
	if err != nil {
		t.Fatalf("canonical cfg: %v", err)
	}

	for _, c := range []struct {
		name                          string
		noSandbox, noInner, ephemeral bool
		scope                         config.CacheScope
		explicitWorkdir               string
		cfgPath                       string
		wantNil                       bool
		wantDomain                    toolcache.Domain
		wantMode                      toolcache.Mode
		wantPath                      string
		wantCanonical                 string
	}{
		{name: "no inner skips cache", noInner: true, wantNil: true},
		{name: "no sandbox skips cache", noSandbox: true, wantNil: true},
		{name: "global scope shares one cache", scope: config.CacheScopeGlobal, wantDomain: toolcache.DomainShared, wantMode: toolcache.ModePersistent},
		{name: "config scope keys on config path", scope: config.CacheScopeConfig, cfgPath: cfgPath, wantDomain: toolcache.DomainConfig, wantMode: toolcache.ModePersistent, wantCanonical: canonicalCfg},
		{name: "config scope without file falls back to shared", scope: config.CacheScopeConfig, wantDomain: toolcache.DomainShared, wantMode: toolcache.ModePersistent},
		{name: "workdir scope, single workdir", scope: config.CacheScopeWorkdir, explicitWorkdir: explicitWorkdir, wantDomain: toolcache.DomainWorkdir, wantMode: toolcache.ModePersistent, wantCanonical: canonicalExplicit},
		{name: "workdir scope, multi-dir serve cache", scope: config.CacheScopeWorkdir, wantDomain: toolcache.DomainServe, wantMode: toolcache.ModePersistent, wantCanonical: canonicalLaunch},
		{name: "ephemeral cache", ephemeral: true, explicitWorkdir: explicitWorkdir, wantMode: toolcache.ModeEphemeral, wantPath: filepath.Join(sandboxTmp, "cache")},
	} {
		t.Run(c.name, func(t *testing.T) {
			scope, err := prepareServeCache(c.noSandbox, c.noInner, c.ephemeral, c.scope, c.explicitWorkdir, launchWorkdir, c.cfgPath, sandboxTmp)
			if err != nil {
				t.Fatalf("prepareServeCache: %v", err)
			}
			if c.wantNil {
				if scope != nil {
					t.Errorf("scope = %#v, want nil", scope)
				}
				return
			}
			if scope == nil {
				t.Fatal("scope = nil")
			}
			t.Cleanup(func() {
				if err := scope.Close(); err != nil {
					t.Errorf("close scope: %v", err)
				}
			})
			if scope.Domain != c.wantDomain {
				t.Errorf("domain = %q, want %q", scope.Domain, c.wantDomain)
			}
			if scope.Mode != c.wantMode {
				t.Errorf("mode = %q, want %q", scope.Mode, c.wantMode)
			}
			if scope.Dir != c.wantPath && c.wantMode == toolcache.ModeEphemeral {
				t.Errorf("dir = %q, want %q", scope.Dir, c.wantPath)
			}
			if scope.CanonicalPath != c.wantCanonical {
				t.Errorf("canonical path = %q, want %q", scope.CanonicalPath, c.wantCanonical)
			}
		})
	}
}

func TestRunServeRejectsEphemeralCacheWithoutSandbox(t *testing.T) {
	stderr, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe stderr: %v", err)
	}
	t.Cleanup(func() { stderr.Close() })
	env := devnullEnv(t)
	env.Workdir = t.TempDir()
	env.Stderr = writer
	if code := runServe([]string{"--ephemeral-cache", "--no-sandbox"}, env); code != ExitMisuse {
		t.Errorf("exit = %d, want ExitMisuse (%d)", code, ExitMisuse)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close stderr writer: %v", err)
	}
	output, err := io.ReadAll(stderr)
	if err != nil {
		t.Fatalf("read stderr: %v", err)
	}
	if !strings.Contains(string(output), "--ephemeral-cache cannot be used with --no-sandbox") {
		t.Errorf("stderr = %q, want invalid combination error", output)
	}
}

func TestRunServeInnerFlagsNeedDashDash(t *testing.T) {
	t.Run("dash-dash form forwards harness flags", func(t *testing.T) {
		opts, ok := parseServeArgs([]string{"opencode", "--verbose", "--", "--port", "4096", "--print-logs"}, devnullEnv(t))
		if !ok {
			t.Fatal("parseServeArgs() returned false")
		}
		if !opts.verbose {
			t.Error("verbose = false, want true")
		}
		if opts.harness.Name != "opencode" {
			t.Errorf("harness = %q, want opencode", opts.harness.Name)
		}
		want := []string{"--port", "4096", "--print-logs"}
		if !reflect.DeepEqual(opts.innerArgs, want) {
			t.Errorf("innerArgs = %v, want %v", opts.innerArgs, want)
		}
	})

	t.Run("mixed form fails and points at dash-dash", func(t *testing.T) {
		stderr, writer, err := os.Pipe()
		if err != nil {
			t.Fatalf("pipe stderr: %v", err)
		}
		t.Cleanup(func() { stderr.Close() })
		env := devnullEnv(t)
		env.Workdir = t.TempDir()
		env.Stderr = writer
		if code := runServe([]string{"opencode", "--verbose", "run", "--model", "x"}, env); code != ExitMisuse {
			t.Errorf("exit = %d, want ExitMisuse (%d)", code, ExitMisuse)
		}
		if err := writer.Close(); err != nil {
			t.Fatalf("close stderr writer: %v", err)
		}
		output, err := io.ReadAll(stderr)
		if err != nil {
			t.Fatalf("read stderr: %v", err)
		}
		if !strings.Contains(string(output), "pass harness flags after --") {
			t.Errorf("stderr = %q, want inner-args -- hint", output)
		}
		got := string(output)
		errAt := strings.Index(got, "flag provided but not defined")
		hintAt := strings.Index(got, "pass harness flags after --")
		usageAt := strings.Index(got, "Usage:")
		if errAt < 0 || hintAt < 0 || usageAt < 0 || !(errAt < hintAt && hintAt < usageAt) {
			t.Errorf("want error, then -- hint, then Usage; got %q", got)
		}
		if !strings.Contains(got, "Args after -- go to the harness") {
			t.Errorf("stderr = %q, want Usage to explain --", got)
		}
	})
}

func TestRunServeRetainsCacheLockAndAllowsOnlyScope(t *testing.T) {
	isolateHome(t)
	shortTmp, err := os.MkdirTemp("/tmp", "omac-serve-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(shortTmp) })
	t.Setenv("TMPDIR", shortTmp)
	// Runtime dir now lives under XDG_RUNTIME_DIR (not TMPDIR). Use a short
	// path so the bridge socket stays under the 108-char Unix socket limit.
	t.Setenv("XDG_RUNTIME_DIR", shortTmp)
	// The cache root must sit outside TMPDIR too — the baseline grants the
	// sandbox $TMPDIR, which this test has just repointed at shortTmp.
	outsideBaselineCacheHome(t)

	workdir := t.TempDir()
	argsPath := filepath.Join(t.TempDir(), "args")
	envPath := filepath.Join(t.TempDir(), "env")
	readyPath := filepath.Join(t.TempDir(), "ready")
	releasePath := filepath.Join(t.TempDir(), "release")
	t.Setenv("OMAC_SERVE_TEST_ARGS", argsPath)
	t.Setenv("OMAC_SERVE_TEST_ENV", envPath)
	t.Setenv("OMAC_SERVE_TEST_READY", readyPath)
	t.Setenv("OMAC_SERVE_TEST_RELEASE", releasePath)

	capturePath := filepath.Join(t.TempDir(), "capture")
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > \"$OMAC_SERVE_TEST_ARGS\"\n" +
		"env > \"$OMAC_SERVE_TEST_ENV\"\n" +
		": > \"$OMAC_SERVE_TEST_READY\"\n" +
		"while [ ! -f \"$OMAC_SERVE_TEST_RELEASE\" ]; do sleep 0.01; done\n"
	if err := os.WriteFile(capturePath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	// Sandbox profiles are trusted only from the global config; write there.
	globalHome, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(globalHome, ".config", "omac", "config.yaml")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	configText := fmt.Sprintf("sandbox:\n  default_profile: capture\n  profiles:\n    capture:\n      command: [%q, %q, %q, %q]\n", capturePath, "--", "{{inner_cmd}}", "{{inner_args}}")
	if err := os.WriteFile(configPath, []byte(configText), 0o600); err != nil {
		t.Fatal(err)
	}

	env, stderr := launchTestEnv(t, workdir)
	done := make(chan int, 1)
	go func() {
		done <- runServe([]string{"claude", "--sandbox", "capture", "--inner", "/bin/true"}, env)
	}()
	t.Cleanup(func() {
		if _, err := os.Stat(releasePath); os.IsNotExist(err) {
			_ = os.WriteFile(releasePath, nil, 0o600)
		}
	})

	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(readyPath); err == nil {
			break
		}
		select {
		case code := <-done:
			t.Fatalf("runServe exited early with %d:\n%s", code, stderr())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for capture process:\n%s", stderr())
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Default scope is now workdir; with no explicit --workdir flag in a
	// multi-dir serve context, prepareServeCache falls back to DomainServe
	// keyed on the launch workdir.
	scope, err := toolcache.DescribePersistent(toolcache.DomainServe, workdir)
	if err != nil {
		t.Fatalf("describe serve cache: %v", err)
	}
	args, err := os.ReadFile(argsPath)
	if err != nil {
		t.Fatalf("read captured args: %v", err)
	}
	capturedArgs := strings.Fields(string(args))
	var cacheAllows []string
	scopeAllows := 0
	for i, arg := range capturedArgs {
		if arg == "--allow" && i+1 < len(capturedArgs) {
			allowed := capturedArgs[i+1]
			cacheAllows = append(cacheAllows, allowed)
			if allowed == scope.Dir {
				scopeAllows++
			}
		}
	}
	if scopeAllows != 1 {
		t.Errorf("cache scope %q appears in --allow %d times, want 1: %v", scope.Dir, scopeAllows, cacheAllows)
	}
	for _, allowed := range cacheAllows {
		if allowed == filepath.Dir(scope.Dir) {
			t.Errorf("sandbox grants broad cache root %q: %v", allowed, cacheAllows)
		}
	}

	envData, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatalf("read captured environment: %v", err)
	}
	for _, key := range []string{"OMAC_CACHE_DIR", "OMAC_CACHE_MODE"} {
		want := toolcache.Environment(scope.Dir, toolcache.ModePersistent)[key]
		if got := parseEnvironment(string(envData))[key]; got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}

	active, err := toolcache.ClearAll()
	if err != nil {
		t.Fatalf("clear active cache: %v", err)
	}
	if len(active) != 1 || active[0].Path != scope.Dir || active[0].Status != toolcache.ClearActive {
		t.Errorf("active clear results = %#v, want active %q", active, scope.Dir)
	}

	if err := os.WriteFile(releasePath, nil, 0o600); err != nil {
		t.Fatalf("release capture process: %v", err)
	}
	select {
	case code := <-done:
		if code != ExitOK {
			t.Errorf("runServe exit = %d, want ExitOK\nstderr:\n%s", code, stderr())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for runServe to exit:\n%s", stderr())
	}

	inactive, err := toolcache.ClearAll()
	if err != nil {
		t.Fatalf("clear inactive cache: %v", err)
	}
	if len(inactive) != 1 || inactive[0].Path != scope.Dir || inactive[0].Status != toolcache.ClearRemoved {
		t.Errorf("inactive clear results = %#v, want removed %q", inactive, scope.Dir)
	}
}

func TestServeRefusesWithoutTerminal(t *testing.T) {
	isolateHome(t)
	// A short runtime dir keeps the facade socket under the Unix socket path limit.
	shortTmp, err := os.MkdirTemp("/tmp", "omac-serve-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(shortTmp) })
	t.Setenv("TMPDIR", shortTmp)
	t.Setenv("XDG_RUNTIME_DIR", shortTmp)
	// The cache root must clear the cache-root gate so the launch reaches
	// the .env scan this test is about; see outsideBaselineCacheHome.
	outsideBaselineCacheHome(t)

	workdir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for i := range 150 {
		if err := os.WriteFile(filepath.Join(workdir, fmt.Sprintf("f%03d", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	// override_deny inside the workdir keeps the macOS name rule from
	// covering it, so the limit refuses on every platform.
	stageProfile(t, home, fmt.Sprintf(`{"workdir": {"access": "readwrite"}, "filesystem": {"deny_scan": {"max_entries": 100}, "override_deny": [%q]}}`,
		filepath.Join(workdir, ".env")))
	configPath := filepath.Join(home, ".config", "omac", "config.yaml")
	configText := "sandbox:\n  default_profile: builtin\n  profiles:\n    builtin:\n      command: [\"{{self}}\", sandbox, run, --profile, default, --, \"{{inner_cmd}}\", \"{{inner_args}}\"]\n"
	if err := os.WriteFile(configPath, []byte(configText), 0o600); err != nil {
		t.Fatal(err)
	}

	env, stderr := launchTestEnv(t, workdir)
	stdin, stdinWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stdin.Close(); stdinWrite.Close() })
	env.Stdin = stdin

	code := runServe([]string{"claude", "--inner", "/bin/true"}, env)
	out := stderr()
	if code != ExitConfigInvalid {
		t.Errorf("exit = %d, want ExitConfigInvalid (%d)\nstderr:\n%s", code, ExitConfigInvalid, out)
	}
	if !strings.Contains(out, "omac serve: the .env scan of "+workdir) || !strings.Contains(out, "no terminal") {
		t.Errorf("stderr = %q, want the no-terminal refusal", out)
	}
}

func TestTwoDirsDistinctTokensAndRoutes(t *testing.T) {
	s := newServeServerForTest(t)
	wdA := t.TempDir()
	wdB := t.TempDir()
	stageSkillWithSecret(t, wdA, "slack")
	stageSkillWithSecret(t, wdB, "slack")

	mA, err := s.activate(wdA)
	if err != nil {
		t.Fatalf("activate A: %v", err)
	}
	mB, err := s.activate(wdB)
	if err != nil {
		t.Fatalf("activate B: %v", err)
	}
	tokA := mA["dir_token"].(string)
	tokB := mB["dir_token"].(string)
	if tokA == tokB {
		t.Fatal("two dirs got the same token")
	}
	// Each dir's same-named skill is a distinct namespaced route.
	if !s.facade.HasRoute(tokA, "slack") || !s.facade.HasRoute(tokB, "slack") {
		t.Error("expected distinct namespaced routes for both dirs")
	}
	// A's token cannot reach B and vice versa is enforced by the token
	// being unguessable + the route key including the namespace; here we
	// just assert the routes are keyed separately.
	if tokA == "" || tokB == "" {
		t.Error("tokens must be non-empty")
	}
}

func TestRediscoverPicksUpNewSkill(t *testing.T) {
	s := newServeServerForTest(t)
	wd := t.TempDir()
	stageSkillWithSecret(t, wd, "slack")

	m1, err := s.activate(wd)
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	if len(m1["skills"].([]map[string]any)) != 1 {
		t.Fatalf("want 1 skill initially, got %d", len(m1["skills"].([]map[string]any)))
	}

	// Install a second skill AFTER the dir is already active.
	stageSkillWithSecret(t, wd, "email")

	// A repeat activate must re-discover and surface the new skill — no
	// manual reload.
	m2, err := s.activate(wd)
	if err != nil {
		t.Fatalf("re-activate: %v", err)
	}
	skills := m2["skills"].([]map[string]any)
	if len(skills) != 2 {
		t.Fatalf("want 2 skills after rediscover, got %d", len(skills))
	}
	names := map[string]bool{}
	for _, sk := range skills {
		names[sk["name"].(string)] = true
	}
	if !names["slack"] || !names["email"] {
		t.Errorf("expected both slack and email, got %v", names)
	}
	// Token is not re-issued on rediscover; it was already given on first activation.
	if _, present := m2["dir_token"]; present {
		t.Errorf("re-activate returned dir_token again: token must only be issued once")
	}
	// The stored token is stable (not rotated) across rediscover.
	s.mu.RLock()
	stored := s.dirs[wd].Token
	s.mu.RUnlock()
	if m1["dir_token"].(string) != stored {
		t.Errorf("first-activation token %q no longer matches stored token %q", m1["dir_token"], stored)
	}
}

func TestCheckGlobalDriftRefusesUnregistered(t *testing.T) {
	s := newServeServerForTest(t)
	// Stage a global skill on disk but never register it.
	stageUserGlobalSkill(t, "weather")

	code := s.checkGlobalDrift()
	if code == ExitOK {
		t.Fatal("expected serve to refuse on an unregistered global skill")
	}
	if code != ExitPrerequisiteMissing {
		t.Errorf("exit code = %d, want ExitPrerequisiteMissing (%d)", code, ExitPrerequisiteMissing)
	}
}

func TestCheckGlobalDriftDeregistersVanishedSkill(t *testing.T) {
	s := newServeServerForTest(t)
	env, stderr := launchTestEnv(t, t.TempDir())
	s.env = env
	dir := stageUserGlobalSkill(t, "gone")
	reg := &registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "gone", Harness: "opencode", SkillDir: dir, BundleHash: bundleHashOf(t, dir)},
	}}
	if err := registry.SaveGlobal(reg); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}

	if code := s.checkGlobalDrift(); code != ExitOK {
		t.Fatalf("exit = %d, want ExitOK\n%s", code, stderr())
	}
	assertContains(t, stderr(),
		"gone: "+filepath.Join(dir, "omac.yaml")+" not found; registration removed",
		"If the folder comes back, register it again: omac register gone --harness opencode --global")
	after, err := registry.LoadGlobal()
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := after.Find("gone"); e != nil {
		t.Errorf("registration survived: %+v", e)
	}
}

// serve removes only the registrations its harness can load: when it runs for
// Claude Code, a deleted Claude Code skill goes and a deleted OpenCode skill
// in the same registry stays registered.
func TestCheckGlobalDriftKeepsVanishedSkillOfOtherHarness(t *testing.T) {
	s := newServeServerForTest(t)
	claude, ok := config.LookupHarness("claude-code")
	if !ok {
		t.Fatal("no claude-code harness")
	}
	s.harness = claude
	env, stderr := launchTestEnv(t, t.TempDir())
	s.env = env
	dir := stageUserGlobalSkill(t, "gone")
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	mine := filepath.Join(claude.GlobalSkillsDir(), "mine")
	if err := registry.SaveGlobal(&registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "gone", Harness: "opencode", SkillDir: dir},
		{Name: "mine", Harness: "claude-code", SkillDir: mine},
	}}); err != nil {
		t.Fatal(err)
	}

	if code := s.checkGlobalDrift(); code != ExitOK {
		t.Fatalf("exit = %d, want ExitOK\n%s", code, stderr())
	}
	assertContains(t, stderr(), "mine: "+filepath.Join(mine, "omac.yaml")+" not found; registration removed")
	if n := strings.Count(stderr(), "registration removed"); n != 1 {
		t.Errorf("%d registrations reported as removed, want only the Claude Code one:\n%s", n, stderr())
	}
	after, err := registry.LoadGlobal()
	if err != nil {
		t.Fatal(err)
	}
	if len(after.Registered) != 1 || after.Registered[0].Name != "gone" {
		t.Errorf("global registry after a Claude Code serve = %+v, want only the OpenCode entry kept", after.Registered)
	}
}

func TestCheckGlobalDriftNamesBrokenMetaCauseAndFolder(t *testing.T) {
	s := newServeServerForTest(t)
	env, stderr := launchTestEnv(t, t.TempDir())
	s.env = env
	dir := stageUserGlobalSkill(t, "broken")
	if err := registry.SaveGlobal(&registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "broken", Harness: "opencode", SkillDir: dir, BundleHash: bundleHashOf(t, dir)},
	}}); err != nil {
		t.Fatal(err)
	}

	if code := s.checkGlobalDrift(); code == ExitOK {
		t.Fatal("serve started with a broken omac.yaml")
	}
	assertContains(t, stderr(),
		"omac.yaml broken (fix the file, then re-register):",
		"broken — omac.yaml no longer has a sidecar block (in "+dir+")")
}

// A global skill omac cannot check (here a file where its folder should be)
// is refused as broken, naming its folder once, and --skip-unregistered
// starts without it.
func TestCheckGlobalDriftSkipsSkillThatCannotBeChecked(t *testing.T) {
	s := newServeServerForTest(t)
	env, stderr := launchTestEnv(t, t.TempDir())
	s.env = env
	dir := stageUserGlobalSkill(t, "file")
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := registry.SaveGlobal(&registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "file", Harness: "opencode", SkillDir: dir, BundleHash: "sha256:x"},
	}}); err != nil {
		t.Fatal(err)
	}

	if code := s.checkGlobalDrift(); code == ExitOK {
		t.Fatalf("serve started with a skill it cannot check\n%s", stderr())
	}
	assertContains(t, stderr(), "omac.yaml broken (fix the file, then re-register):")
	if n := strings.Count(stderr(), dir); n != 1 {
		t.Errorf("folder printed %d times, want 1:\n%s", n, stderr())
	}

	s.skipUnregistered = true
	if code := s.checkGlobalDrift(); code != ExitOK {
		t.Fatalf("with --skip-unregistered: exit = %d, want ExitOK\n%s", code, stderr())
	}
}

// serve refuses to start when the files of a registered user-global skill
// changed since it was registered, and --skip-unregistered starts without it.
func TestCheckGlobalDriftRefusesDriftedGlobal(t *testing.T) {
	s := newServeServerForTest(t)
	env, stderr := launchTestEnv(t, t.TempDir())
	s.env = env
	dir := stageUserGlobalSkill(t, "changed")
	writeSidecarManifest(t, dir, "changed")
	if err := registry.SaveGlobal(&registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "changed", Harness: "opencode", SkillDir: dir, BundleHash: "sha256:stale"},
	}}); err != nil {
		t.Fatal(err)
	}

	if code := s.checkGlobalDrift(); code != ExitConfigInvalid {
		t.Fatalf("exit = %d, want ExitConfigInvalid\n%s", code, stderr())
	}
	assertContains(t, stderr(),
		"files changed since register",
		"changed — re-register: omac register changed --harness opencode --global --force")

	s.skipUnregistered = true
	if code := s.checkGlobalDrift(); code != ExitOK {
		t.Fatalf("with --skip-unregistered: exit = %d, want ExitOK\n%s", code, stderr())
	}
}

// With one skill name registered for two harnesses, `omac register <name>
// --force` is refused as ambiguous. The command serve prints for the broken
// copy selects that copy, so it works once the file is fixed.
func TestCheckGlobalDriftRegisterHintSelectsTheBrokenCopy(t *testing.T) {
	s := newServeServerForTest(t)
	wd := t.TempDir()
	env, stderr := launchTestEnv(t, wd)
	s.env = env
	broken := stageUserGlobalSkill(t, "dup")
	claude, ok := config.LookupHarness("claude-code")
	if !ok {
		t.Fatal("no claude-code harness")
	}
	live := filepath.Join(claude.GlobalSkillsDir(), "dup")
	if err := os.MkdirAll(live, 0o755); err != nil {
		t.Fatal(err)
	}
	writeSidecarManifest(t, live, "dup")
	if err := registry.SaveGlobal(&registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "dup", Harness: "claude-code", SkillDir: live, BundleHash: bundleHashOf(t, live)},
		{Name: "dup", Harness: "opencode", SkillDir: broken, BundleHash: bundleHashOf(t, broken)},
	}}); err != nil {
		t.Fatal(err)
	}

	if code := s.checkGlobalDrift(); code == ExitOK {
		t.Fatal("serve started with a broken omac.yaml")
	}
	_, hint, found := strings.Cut(stderr(), "re-register: omac register ")
	if !found {
		t.Fatalf("serve printed no register command:\n%s", stderr())
	}
	hint, _, _ = strings.Cut(hint, "\n")
	if hint != "dup --harness opencode --global --force" {
		t.Errorf("hint = omac register %s, want omac register dup --harness opencode --global --force", hint)
	}

	writeSidecarManifest(t, broken, "dup")
	registerEnv, read := captureEnv(t, wd)
	if code := runRegister(append(strings.Fields(hint), "--no-secrets", "--no-fields"), registerEnv); code != ExitOK {
		out, errOut := read()
		t.Fatalf("omac register %s: exit = %d\n%s%s", hint, code, out, errOut)
	}
	if code := s.checkGlobalDrift(); code != ExitOK {
		t.Errorf("after the printed command: exit = %d, want ExitOK\n%s", code, stderr())
	}
}

// A user-global skill deleted while serve runs is deregistered by the next
// reload of the global skills, as at startup, and its route goes away.
func TestReloadGlobalsDeregistersVanishedSkill(t *testing.T) {
	s := newServeServerForTest(t)
	env, stderr := launchTestEnv(t, t.TempDir())
	s.env = env
	dir := stageUserGlobalSkill(t, "gone")
	if err := registry.SaveGlobal(&registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "gone", Harness: "opencode", SkillDir: dir, BundleHash: bundleHashOf(t, dir)},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := s.reloadGlobals(); err != nil {
		t.Fatalf("reloadGlobals: %v", err)
	}
	if _, mounted := s.global["gone"]; !mounted {
		t.Fatal("the skill has no route while its folder exists")
	}

	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := s.reloadGlobals(); err != nil {
		t.Fatalf("reloadGlobals after the folder was deleted: %v", err)
	}
	if sr, mounted := s.global["gone"]; mounted {
		t.Errorf("the deleted skill still has a route: state=%s detail=%q", sr.State, sr.Detail)
	}
	after, err := registry.LoadGlobal()
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := after.Find("gone"); e != nil {
		t.Errorf("registration survived the reload: %+v", e)
	}
	assertContains(t, stderr(), "gone: "+filepath.Join(dir, "omac.yaml")+" not found; registration removed")
}

// The route of a skill whose omac.yaml cannot be used tells the agent the
// cause and the folder, so it can pass both on to the user.
func TestBringUpBrokenManifestRouteNamesCauseAndFolder(t *testing.T) {
	s := newServeServerForTest(t)
	dir := stageUserGlobalSkill(t, "broken")
	if err := registry.SaveGlobal(&registry.Registry{Version: registry.SchemaVersion, Registered: []registry.Entry{
		{Name: "broken", Harness: "opencode", SkillDir: dir, BundleHash: bundleHashOf(t, dir)},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := s.reloadGlobals(); err != nil {
		t.Fatalf("reloadGlobals: %v", err)
	}
	sr, mounted := s.global["broken"]
	if !mounted {
		t.Fatal("the broken skill has no route")
	}
	if want := "omac.yaml no longer has a sidecar block (in " + dir + ")"; sr.Detail != want {
		t.Errorf("route detail = %q, want %q", sr.Detail, want)
	}
}

func TestCheckGlobalDriftCleanWhenNoGlobals(t *testing.T) {
	s := newServeServerForTest(t)
	// Isolated HOME/XDG => no global skills at all.
	if code := s.checkGlobalDrift(); code != ExitOK {
		t.Errorf("expected ExitOK with no global skills, got %d", code)
	}
}

// stageSkillWithPassthroughSecret writes a skill whose required secret is
// declared in BOTH secrets: and env_passthrough: — the shape internal/config's
// SidecarMeta docs bless as "the fallback for environments where the keychain
// is unavailable (sandboxed CI runners, headless servers)", and which
// supervisor.buildEnv honours at spawn time.
func stageSkillWithPassthroughSecret(t *testing.T, workdir, name string) {
	t.Helper()
	skillDir := filepath.Join(workdir, ".opencode", "skills", name)
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		t.Fatalf("mkdir skill: %v", err)
	}
	// `true` exits immediately, so the health probe fails fast and the route
	// ends up broken-on-spawn. That is fine and is the point: this test asserts
	// resolution got PAST the credential gate, not that a sidecar came up. The
	// tiny timeouts keep that failure at ~100ms rather than the 5s default.
	meta := "name: " + name + "\n" +
		"sidecar:\n" +
		"  command: [\"true\"]\n" +
		"  env_passthrough:\n" +
		"    - API_TOKEN\n" +
		"  secrets:\n" +
		"    - name: API_TOKEN\n" +
		"      required: true\n" +
		"  health:\n" +
		"    path: /status\n" +
		"    initial_delay_ms: 10\n" +
		"    timeout_ms: 100\n" +
		"    interval_ms: 10\n"
	if err := os.WriteFile(filepath.Join(skillDir, "omac.yaml"), []byte(meta), 0o644); err != nil {
		t.Fatalf("write omac.yaml: %v", err)
	}
	hash, err := config.BundleHash(skillDir)
	if err != nil {
		t.Fatalf("bundle hash: %v", err)
	}
	if err := skilltrust.Approve(name, hash, skillDir); err != nil {
		t.Fatalf("approve: %v", err)
	}
}

// TestActivateEnvPassthroughSecretIsNotPending is issue #174's Failure 2:
// serve's own copy of the resolution rule never consulted env_passthrough, so
// on a headless runner a skill whose required secret came from the shell was
// reported pending-credentials with a "missing credentials" hint — even though
// the supervisor would have injected the value and the sidecar would have
// started fine. `omac start` honoured the fallback; serve did not.
func TestActivateEnvPassthroughSecretIsNotPending(t *testing.T) {
	s := newServeServerForTest(t)
	// Resolution now SUCCEEDS, so bringUp reaches the spawn path — which the
	// default test server leaves nil because it only ever exercised
	// pending-credentials skills.
	s.sup = supervisor.New(nil, audit.Nop(), skillSpawnAuthorizer)
	t.Cleanup(func() { s.sup.ShutdownAll(time.Second) })
	wd := t.TempDir()
	stageSkillWithPassthroughSecret(t, wd, "slack")
	t.Setenv("API_TOKEN", "shell-supplied")

	manifest, err := s.activate(wd)
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	skills := manifest["skills"].([]map[string]any)
	if len(skills) != 1 {
		t.Fatalf("skills count = %d, want 1", len(skills))
	}
	sk := skills[0]
	if sk["state"] == string(facade.RoutePendingCredentials) {
		t.Errorf("state = pending-credentials, but the secret is supplied via env_passthrough: %v", sk)
	}
	if missing, _ := sk["missing"].([]string); len(missing) != 0 {
		t.Errorf("missing = %v, want none — the sidecar receives API_TOKEN from the host env", missing)
	}
}

// TestActivateEmptyPassthroughSecretIsStillPending is the other side of the
// fallback: env_passthrough forwards a variable even when it is empty, and an
// empty token is no token, so this must NOT be treated as satisfied.
func TestActivateEmptyPassthroughSecretIsStillPending(t *testing.T) {
	s := newServeServerForTest(t)
	wd := t.TempDir()
	stageSkillWithPassthroughSecret(t, wd, "slack")
	t.Setenv("API_TOKEN", "")

	manifest, err := s.activate(wd)
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	sk := manifest["skills"].([]map[string]any)[0]
	if sk["state"] != string(facade.RoutePendingCredentials) {
		t.Errorf("state = %v, want pending-credentials for an empty exported value", sk["state"])
	}
}

// The opencode harness's sandbox argv denies the host OpenCode service's
// service.json files (#347) in both launch pipelines' shared helpers, keeps
// the dir grants that contain them, and adds nothing for other harnesses or
// for a non-native backend that does not understand --deny.
func TestSandboxServeArgvDeniesOpenCodeServiceFiles(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, v := range []string{"XDG_CONFIG_HOME", "OPENCODE_CONFIG_DIR", "XDG_STATE_HOME", "XDG_DATA_HOME"} {
		t.Setenv(v, "")
	}
	native := config.SandboxProfile{
		Command:  []string{"{{self}}", "sandbox", "run", "--profile", "default", "--", "{{inner_cmd}}", "{{inner_args}}"},
		InnerCmd: []string{"opencode"},
	}
	in := sandbox.Inputs{Workdir: "/w", InnerCmd: []string{"opencode", "serve"}}
	oc, _ := config.LookupHarness("opencode")

	argv, err := sandboxServeArgv(native, in, "", oc)
	if err != nil {
		t.Fatalf("sandboxServeArgv: %v", err)
	}
	joined := strings.Join(argv, " ")
	for _, want := range []string{
		"--deny ~/.config/opencode/service.json",
		"--deny ~/.local/state/opencode/service.json",
		"--allow ~/.config/opencode",
		"--allow ~/.local/state/opencode",
	} {
		if !contains(joined, want) {
			t.Errorf("opencode serve argv missing %q: %s", want, joined)
		}
	}
	if d, sep := strings.LastIndex(joined, "--deny"), strings.Index(joined, " -- "); d < 0 || sep < 0 || d > sep {
		t.Errorf("--deny must appear before `--`: %s", joined)
	}
	if n := strings.Count(joined, "--deny "); n != 2 {
		t.Errorf("opencode serve argv has %d --deny flags, want 2: %s", n, joined)
	}

	cc, _ := config.LookupHarness("claude-code")
	ccArgv, err := sandboxServeArgv(native, sandbox.Inputs{Workdir: "/w", InnerCmd: []string{"claude"}}, "", cc)
	if err != nil {
		t.Fatalf("sandboxServeArgv (claude-code): %v", err)
	}
	if j := strings.Join(ccArgv, " "); contains(j, "--deny") {
		t.Errorf("claude-code argv must carry no harness deny: %s", j)
	}

	opaque := config.SandboxProfile{Command: []string{"ext-sandbox", "run", "--", "{{inner_cmd}}", "{{inner_args}}"}, InnerCmd: []string{"opencode"}}
	opaqueArgv, err := sandboxServeArgv(opaque, in, "", oc)
	if err != nil {
		t.Fatalf("sandboxServeArgv (opaque): %v", err)
	}
	if j := strings.Join(opaqueArgv, " "); contains(j, "--deny") {
		t.Errorf("non-native backend must not receive --deny: %s", j)
	}
}

func TestInjectSandboxDenies(t *testing.T) {
	native := config.SandboxProfile{Command: []string{"{{self}}", "sandbox", "run", "--"}}
	in := []string{"omac", "sandbox", "run", "--", "opencode"}
	got := injectSandboxDenies(in, []string{"/a/service.json", "", "/b/service.json"}, native)
	want := []string{"omac", "sandbox", "run", "--deny", "/a/service.json", "--deny", "/b/service.json", "--", "opencode"}
	if !equalStrings(got, want) {
		t.Errorf("injectSandboxDenies = %v, want %v", got, want)
	}
	if got := injectSandboxDenies(in, nil, native); !equalStrings(got, in) {
		t.Errorf("no deny paths must be a no-op: %v", got)
	}
}

// The OpenCode plugin reports each session to POST /__omac__/session in
// both modes; serve must accept it (behind the control token) instead of
// answering 404.
func TestServeAcceptsSessionReport(t *testing.T) {
	s := newServeServerForTest(t)
	mux := s.controlMux()
	for _, withToken := range []bool{true, false} {
		req := httptest.NewRequest("POST", "/__omac__/session", strings.NewReader(`{"session":"ses_1"}`))
		if withToken {
			addServeTestToken(req)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		want := http.StatusOK
		if !withToken {
			want = http.StatusUnauthorized
		}
		if rec.Code != want {
			t.Errorf("token=%v: status = %d, want %d (body=%s)", withToken, rec.Code, want, rec.Body.String())
		}
	}
}

func postDeactivate(t *testing.T, s *serveServer, dir string) {
	t.Helper()
	req := httptest.NewRequest("POST", "/__omac__/deactivate", strings.NewReader(`{"dir":`+strconv.Quote(dir)+`}`))
	addServeTestToken(req)
	rec := httptest.NewRecorder()
	s.controlMux().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("deactivate status = %d (body=%s)", rec.Code, rec.Body.String())
	}
}

// A --for-opencode-desktop serve keeps its folder when the plugin asks to
// deactivate it (the folder's last session was deleted); other serves still
// tear the folder down.
func TestServeDeactivateKeepsPinnedDir(t *testing.T) {
	for _, pinned := range []bool{true, false} {
		s := newServeServerForTest(t)
		wd, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		stageSkillWithSecret(t, wd, "slack")
		if pinned {
			s.pinnedDir = wd
		}
		if _, err := s.activate(wd); err != nil {
			t.Fatal(err)
		}
		postDeactivate(t, s, wd)
		s.mu.RLock()
		_, active := s.dirs[wd]
		s.mu.RUnlock()
		if active != pinned {
			t.Errorf("pinned=%v: dir still active = %v", pinned, active)
		}
	}
}

// A --for-opencode-desktop serve activates only its folder: not another
// folder and not a subfolder, whose skills the launch check did not see.
func TestServePinnedDirRefusesOtherFolders(t *testing.T) {
	s := newServeServerForTest(t)
	wd, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(wd, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	s.pinnedDir = wd
	for _, dir := range []string{sub, t.TempDir()} {
		if _, err := s.activate(dir); err == nil {
			t.Errorf("activated %s in a serve pinned to %s", dir, wd)
		}
	}
	if _, err := s.activate(wd); err != nil {
		t.Errorf("pinned folder: %v", err)
	}
}

// omac serve pre-activates the --workdir / --for-opencode-desktop folder;
// the one-time dir_token must still go to the first client (the OpenCode
// plugin), which needs it for the folder's skill variables.
func TestPreactivationLeavesDirTokenForFirstClient(t *testing.T) {
	s := newServeServerForTest(t)
	wd := t.TempDir()
	stageSkillWithSecret(t, wd, "slack")
	if _, err := s.activateDir(wd); err != nil {
		t.Fatal(err)
	}
	first, err := s.activate(wd)
	if err != nil {
		t.Fatal(err)
	}
	if tok, _ := first["dir_token"].(string); tok == "" {
		t.Fatalf("first client got no dir_token after pre-activation: %v", first)
	}
	if again, _ := s.activate(wd); again["dir_token"] != nil {
		t.Error("dir_token handed out twice")
	}
}

// TestServeBrokenRouteNamesTheRegisteredCopy: serve's spawn gate hands
// the agent the same copy-selecting command the launch report prints.
func TestServeBrokenRouteNamesTheRegisteredCopy(t *testing.T) {
	s := newServeServerForTest(t)
	wd := t.TempDir()
	stageRefusedSkill(t, wd, "foo", filepath.Join(".opencode", "skills", "foo"))
	manifest, err := s.activate(wd)
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	if got := fmt.Sprint(manifest); !strings.Contains(got, "`omac register foo --harness opencode`") {
		t.Errorf("manifest lacks the harness-aware command:\n%s", got)
	}
}
