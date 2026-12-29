package sandboxprofile

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
)

func TestParseFlagsAllowUnixDir(t *testing.T) {
	for _, argv := range [][]string{
		{"--allow-unix-dir", "/tmp/cc-daemon-502", "--", "true"},
		{"--allow-unix-dir=/tmp/cc-daemon-502", "--", "true"},
	} {
		f, err := ParseFlags(argv)
		if err != nil {
			t.Fatalf("ParseFlags(%v): %v", argv, err)
		}
		if len(f.AllowUnixDir) != 1 || f.AllowUnixDir[0] != "/tmp/cc-daemon-502" {
			t.Fatalf("AllowUnixDir not parsed from %v: %v", argv, f.AllowUnixDir)
		}
		p, _ := Merge(&Profile{}, f)
		found := false
		for _, d := range p.Filesystem.AllowUnixDir {
			if d == "/tmp/cc-daemon-502" {
				found = true
			}
		}
		if !found {
			t.Errorf("Merge dropped AllowUnixDir: %v", p.Filesystem.AllowUnixDir)
		}
	}
}

func TestParseValidProfile(t *testing.T) {
	data := []byte(`{
	  "meta": {"name": "tng-sandbox"},
	  "workdir": {"access": "readwrite"},
	  "filesystem": {
	    "allow": [".", "~/.cache"],
	    "read": ["~/.gitconfig"],
	    "override_deny": ["~/.git-credentials"]
	  },
	  "network": {
	    "listen_port": [4097],
	    "allow_tcp_connect": [22],
	    "network_prompt": {"enabled": true, "prompt_timeout_secs": 60, "on_unavailable": "deny"}
	  }
	}`)
	p, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if p.Workdir.Access != AccessReadWrite {
		t.Errorf("workdir.access = %q", p.Workdir.Access)
	}
	if !p.Network.PromptEnabled() {
		t.Error("prompt should be enabled")
	}
	if p.Network.PromptTimeoutSecs() != 60 {
		t.Errorf("timeout = %d", p.Network.PromptTimeoutSecs())
	}
	if p.Network.OnUnavailable() != OnUnavailableDeny {
		t.Errorf("on_unavailable = %q", p.Network.OnUnavailable())
	}
	if p.Network.EffectiveMode() != ModeFiltered {
		t.Errorf("mode = %q", p.Network.EffectiveMode())
	}
	if got := p.Filesystem.OverrideDeny; len(got) != 1 || got[0] != "~/.git-credentials" {
		t.Errorf("override_deny = %v", got)
	}
}

func TestParseRejectsUnknownFields(t *testing.T) {
	cases := []string{
		`{"security": {"groups": []}}`,
		`{"filesystem": {"allow_file": []}}`,
		`{"network": {"credentials": ["tng_skills"]}}`,
		`{"network": {"network_prompt": {"learned_policy_path": "/x"}}}`,
	}
	for _, c := range cases {
		if _, err := Parse([]byte(c)); err == nil {
			t.Errorf("Parse(%s) should fail on unknown field", c)
		}
	}
}

func TestParseValidationErrors(t *testing.T) {
	cases := []string{
		`{"workdir": {"access": "rw"}}`,
		`{"network": {"mode": "openish"}}`,
		`{"network": {"enforcement": "none"}}`,
		`{"network": {"listen_port": [70000]}}`,
		`{"network": {"network_prompt": {"on_unavailable": "ask"}}}`,
		`{"environment": {"allow_vars": [" "]}}`,
		`{"environment": {"deny_vars": [" "]}}`,          // empty deny_vars entry
		`{"filesystem": {"deny": [" "]}}`,                // empty deny entry
		`{"filesystem": {"deny": ["[a-"]}}`,              // malformed basename glob
		`{"network": {"proxy_injection": ["python"]}}`,   // unsupported tool
		`{"filesystem": {"registry_config": ["pypi"]}}`,  // unsupported ecosystem
		`{"filesystem": {"registry_config": ["npmrc"]}}`, // near-miss name
	}
	for _, c := range cases {
		if _, err := Parse([]byte(c)); err == nil {
			t.Errorf("Parse(%s) should fail validation", c)
		}
	}
}

func TestParseExpandsPortRanges(t *testing.T) {
	p, err := Parse([]byte(`{"network": {
	  "listen_port": [4097, "8000-8100"],
	  "allow_tcp_connect": ["22", "8000-8100"]
	}}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got := len(p.Network.ListenPort); got != 102 {
		t.Errorf("listen_port has %d ports, want 102", got)
	}
	if got := len(p.Network.AllowTCPConnect); got != 102 {
		t.Errorf("allow_tcp_connect has %d ports, want 102", got)
	}
}

func TestParsePortFieldTotalAtCapIsAccepted(t *testing.T) {
	p, err := Parse([]byte(`{"network": {"allow_tcp_connect": ["1-500", "501-1000"]}}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got := len(p.Network.AllowTCPConnect); got != maxExpandedPorts {
		t.Errorf("allow_tcp_connect has %d ports, want %d", got, maxExpandedPorts)
	}
}

func TestParsePortFieldNull(t *testing.T) {
	p, err := Parse([]byte(`{"network": {"listen_port": null}}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if p.Network.ListenPort == nil {
		t.Error("listen_port null decoded to nil, want an empty non-nil PortList")
	}
	if len(p.Network.ListenPort) != 0 {
		t.Errorf("listen_port = %v, want empty", p.Network.ListenPort)
	}
}

func TestParsePortRangeValidationErrors(t *testing.T) {
	intsAboveCap := make([]string, 0, maxExpandedPorts+1)
	for port := 1; port <= maxExpandedPorts+1; port++ {
		intsAboveCap = append(intsAboveCap, strconv.Itoa(port))
	}
	tests := []struct {
		name   string
		config string
		want   []string
	}{
		{
			name:   "range including zero",
			config: `{"network": {"listen_port": ["0-100"]}}`,
			want:   []string{"network.listen_port", "invalid port 0"},
		},
		{
			name:   "entries summing above the cap",
			config: `{"network": {"listen_port": ["1-600", "601-1200"]}}`,
			want:   []string{"network.listen_port", `"601-1200"`, "1000-port limit"},
		},
		{
			name:   "allow_tcp_connect entries summing above the cap",
			config: `{"network": {"allow_tcp_connect": ["1-600", "601-1200"]}}`,
			want:   []string{"network.allow_tcp_connect", `"601-1200"`, "1000-port limit"},
		},
		{
			name:   "single port above the field maximum",
			config: `{"network": {"allow_tcp_connect": [70000]}}`,
			want:   []string{"network.allow_tcp_connect", "invalid port 70000"},
		},
		{
			name:   "plain integers above the cap",
			config: `{"network": {"listen_port": [` + strings.Join(intsAboveCap, ",") + `]}}`,
			want:   []string{"network.listen_port", "1001", "would exceed the 1000-port limit"},
		},
		{
			name:   "single range above the cap names the entry",
			config: `{"network": {"listen_port": ["1-1001"]}}`,
			want:   []string{"network.listen_port", `"1-1001"`, "expands to 1001 ports", "1000-port limit"},
		},
		{
			name:   "open_port rejects a range",
			config: `{"network": {"open_port": ["3000-3100"]}}`,
			want:   []string{"open_port"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.config))
			if err == nil {
				t.Fatalf("Parse(%s): want error", tt.config)
			}
			for _, want := range tt.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not name %q", err, want)
				}
			}
		})
	}
}

// A decode failure inside a PortList must name the field it came from,
// matching the field path Go's decoder reports for plain fields.
func TestParsePortErrorsNameTheField(t *testing.T) {
	for _, tc := range []struct {
		config string
		field  string
	}{
		{`{"network": {"listen_port": ["abc"]}}`, "network.listen_port"},
		{`{"network": {"allow_tcp_connect": ["abc"]}}`, "network.allow_tcp_connect"},
	} {
		_, err := Parse([]byte(tc.config))
		if err == nil {
			t.Fatalf("Parse(%s): want error", tc.config)
		}
		if !strings.Contains(err.Error(), tc.field) {
			t.Errorf("error %q does not name %q", err, tc.field)
		}
		if got := strings.Count(err.Error(), "sandbox profile:"); got != 1 {
			t.Errorf("error %q carries %d %q prefixes, want the loader's single one", err, got, "sandbox profile:")
		}
	}
}

func TestProxyInjection(t *testing.T) {
	p, err := Parse([]byte(`{"network": {"proxy_injection": ["jvm", "node"]}}`))
	if err != nil {
		t.Fatalf("valid proxy_injection rejected: %v", err)
	}
	want := []string{ProxyInjectJVM, ProxyInjectNode}
	if !slices.Equal(p.Network.ProxyInjection, want) {
		t.Errorf("proxy_injection = %v, want %v", p.Network.ProxyInjection, want)
	}
}

func TestRegistryConfig(t *testing.T) {
	p, err := Parse([]byte(`{"filesystem": {"registry_config": ["npm"]}}`))
	if err != nil {
		t.Fatalf("valid registry_config rejected: %v", err)
	}
	if want := []string{RegistryConfigNPM}; !slices.Equal(p.Filesystem.RegistryConfig, want) {
		t.Errorf("registry_config = %v, want %v", p.Filesystem.RegistryConfig, want)
	}
	// Unset is the historical behavior and must stay the zero value, so
	// nothing is projected unless the profile opts in.
	bare, err := Parse([]byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(bare.Filesystem.RegistryConfig) != 0 {
		t.Errorf("registry_config defaulted to %v, want empty", bare.Filesystem.RegistryConfig)
	}
}

func TestParseDenyVars(t *testing.T) {
	p, err := Parse([]byte(`{"environment": {"allow_vars": ["SKAINET_TOKEN"], "deny_vars": ["XDG_*", "HTTP_PROXY"]}}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(p.Environment.DenyVars) != 2 || p.Environment.DenyVars[0] != "XDG_*" || p.Environment.DenyVars[1] != "HTTP_PROXY" {
		t.Errorf("deny_vars = %v, want [XDG_* HTTP_PROXY]", p.Environment.DenyVars)
	}
	if len(p.Environment.AllowVars) != 1 || p.Environment.AllowVars[0] != "SKAINET_TOKEN" {
		t.Errorf("allow_vars = %v, want [SKAINET_TOKEN]", p.Environment.AllowVars)
	}
}

func TestParseDeny(t *testing.T) {
	p, err := Parse([]byte(`{"filesystem": {"deny": [".env", "*.key", "~/.aws", "./config/prod.env"]}}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	want := []string{".env", "*.key", "~/.aws", "./config/prod.env"}
	if len(p.Filesystem.Deny) != len(want) {
		t.Fatalf("deny = %v, want %v", p.Filesystem.Deny, want)
	}
	for i, w := range want {
		if p.Filesystem.Deny[i] != w {
			t.Errorf("deny[%d] = %q, want %q", i, p.Filesystem.Deny[i], w)
		}
	}
}

func TestIsBasenameGlob(t *testing.T) {
	glob := []string{".env", "*.key", "secret", "prod*.env"}
	pathy := []string{"~/.env", "$HOME/.env", "/etc/passwd", "./x", "a/b", "config/prod.env"}
	for _, g := range glob {
		if !IsBasenameGlob(g) {
			t.Errorf("%q should be a basename glob", g)
		}
	}
	for _, p := range pathy {
		if IsBasenameGlob(p) {
			t.Errorf("%q should be treated as a path", p)
		}
	}
}

func TestPromptDefaultsWhenObjectPresent(t *testing.T) {
	p, err := Parse([]byte(`{"network": {"network_prompt": {}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !p.Network.PromptEnabled() {
		t.Error("prompt object present means enabled")
	}
	if p.Network.PromptTimeoutSecs() != DefaultPromptTimeoutSecs {
		t.Errorf("timeout = %d", p.Network.PromptTimeoutSecs())
	}
	p2, err := Parse([]byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if p2.Network.PromptEnabled() {
		t.Error("absent prompt object means disabled")
	}
}

func TestExpandPath(t *testing.T) {
	home, _ := os.UserHomeDir()
	got, err := ExpandPath("~/.gitconfig")
	if err != nil {
		t.Fatal(err)
	}
	if got != filepath.Join(home, ".gitconfig") {
		t.Errorf("got %q", got)
	}
	t.Setenv("OMAC_TEST_DIR", "/tmp/omac-test")
	got, err = ExpandPath("$OMAC_TEST_DIR/sub")
	if err != nil {
		t.Fatal(err)
	}
	if got != "/tmp/omac-test/sub" {
		t.Errorf("got %q", got)
	}
	if _, err := ExpandPath(""); err == nil {
		t.Error("empty path should fail")
	}
}

func TestExpandExistingSkipsMissing(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "nope")
	var buf strings.Builder
	out, err := ExpandExisting("", []string{dir, missing}, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0] != dir {
		t.Errorf("out = %v", out)
	}
	if !strings.Contains(buf.String(), "skipping nonexistent path") {
		t.Errorf("notice missing: %q", buf.String())
	}
}

func TestResolveFirstStartScaffoldsDefault(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	p, path, err := Resolve("", WithScaffold())
	if err != nil {
		t.Fatal(err)
	}
	wantPath := filepath.Join(home, ".config", "omac", "sandbox-profiles", "default.json")
	if path != wantPath {
		t.Errorf("path = %q, want %q", path, wantPath)
	}
	// File must now exist, pretty-printed, and parse back to the same settings.
	raw, err := os.ReadFile(wantPath)
	if err != nil {
		t.Fatalf("default.json not scaffolded: %v", err)
	}
	if !strings.Contains(string(raw), "\n  ") || !strings.HasSuffix(string(raw), "\n") {
		t.Error("scaffolded default.json is not pretty-printed")
	}
	if p.Workdir.Access != AccessReadWrite {
		t.Errorf("default workdir.access = %q", p.Workdir.Access)
	}
	if len(p.Network.ListenPort) != 1 || p.Network.ListenPort[0] != 4097 {
		t.Errorf("default listen_port = %v", p.Network.ListenPort)
	}
	if len(p.Network.AllowTCPConnect) != 1 || p.Network.AllowTCPConnect[0] != 22 {
		t.Errorf("default allow_tcp_connect = %v", p.Network.AllowTCPConnect)
	}
	if !p.Network.PromptEnabled() {
		t.Error("default prompt should be enabled")
	}
}

func TestDefaultProfileGrantsSharedAgentsSkillsRead(t *testing.T) {
	// The shared neutral skills base ("agents") is in scope for every
	// harness, so its user-global roots must be readable inside the
	// sandbox. Per-harness global skills dirs are granted RW via
	// Harness.SandboxDirs; only the shared base needs an explicit read
	// grant in the default profile.
	p := DefaultProfile()
	want := []string{"~/.config/agents/skills", "~/.agents/skills"}
	for _, w := range want {
		found := false
		for _, r := range p.Filesystem.Read {
			if r == w {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("DefaultProfile.Filesystem.Read missing %q (got %v)", w, p.Filesystem.Read)
		}
	}
}

func TestDefaultProfileGrantsPnpmHomeRead(t *testing.T) {
	p := DefaultProfile()
	for _, dir := range []string{"~/.local/share/pnpm", "~/Library/pnpm"} {
		if !containsPath(p.Filesystem.Read, dir) {
			t.Errorf("DefaultProfile.Filesystem.Read missing %q: %v", dir, p.Filesystem.Read)
		}
		for _, paths := range [][]string{p.Filesystem.Allow, p.Filesystem.Write} {
			if containsPath(paths, dir) {
				t.Errorf("DefaultProfile grants %q allow/write: %v", dir, paths)
			}
		}
	}
}

func TestDefaultProfileIsolatesToolCaches(t *testing.T) {
	p := DefaultProfile()

	for _, dir := range []string{"~/.cache", "~/Library/Caches"} {
		for _, paths := range [][]string{p.Filesystem.Allow, p.Filesystem.Read, p.Filesystem.Write} {
			if containsPath(paths, dir) {
				t.Errorf("DefaultProfile grants %q: %v", dir, paths)
			}
		}
	}
	for _, dir := range []string{"~/go", "~/.cargo", "~/.rustup", "~/.local/share/uv", "~/.local/share/uv/python"} {
		for _, paths := range [][]string{p.Filesystem.Allow, p.Filesystem.Write} {
			if containsPath(paths, dir) {
				t.Errorf("DefaultProfile grants write access to %q: %v", dir, paths)
			}
		}
	}
	// ~/.local/share/uv as a whole stays unreadable: uv can keep index
	// credentials there (`uv auth login`). Only its python subfolder is read.
	for _, dir := range []string{"~/go", "~/.cargo", "~/.local/share/uv"} {
		if containsPath(p.Filesystem.Read, dir) {
			t.Errorf("DefaultProfile grants read access to %q: %v", dir, p.Filesystem.Read)
		}
	}
	for _, dir := range []string{"~/.nvm", "~/.bun/bin", "~/.cargo/bin", "~/.rustup", "~/go/bin", "~/.local/share/uv/python"} {
		if !containsPath(p.Filesystem.Read, dir) {
			t.Errorf("DefaultProfile.Filesystem.Read missing %q: %v", dir, p.Filesystem.Read)
		}
	}
}

func TestResolveExistingDefaultWins(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".config", "omac", "sandbox-profiles")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "default.json"),
		[]byte(`{"workdir": {"access": "read"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	p, _, err := Resolve("default")
	if err != nil {
		t.Fatal(err)
	}
	if p.Workdir.Access != AccessRead {
		t.Errorf("edited file should win, got access %q", p.Workdir.Access)
	}
	if len(p.Network.ListenPort) != 0 {
		t.Error("compiled-in defaults must not be merged into the user file")
	}
}

func TestResolveExplicitPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	// Place the profile inside the trusted directory so an explicit path
	// reference is accepted.
	profileDir, err := ProfileDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(profileDir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(profileDir, "custom.json")
	if err := os.WriteFile(path, []byte(`{"meta": {"name": "custom"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	p, gotPath, err := Resolve(path)
	if err != nil {
		t.Fatal(err)
	}
	if p.Meta.Name != "custom" {
		t.Errorf("name = %q", p.Meta.Name)
	}
	if gotPath != path {
		t.Errorf("returned path = %q", gotPath)
	}

	// A path outside the trusted directory must be refused.
	outside := filepath.Join(t.TempDir(), "evil.json")
	if err := os.WriteFile(outside, []byte(`{"meta": {"name": "evil"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Resolve(outside); err == nil {
		t.Errorf("Resolve(%q) accepted a path outside the trusted profile directory", outside)
	}
}

func TestResolveUnknownProfileNamesExpectedPath(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	_, _, err := Resolve("nosuch")
	if err == nil {
		t.Fatal("expected error (only default is auto-created)")
	}
	if !strings.Contains(err.Error(), "sandbox-profiles/nosuch.json") {
		t.Errorf("error should name the expected path: %v", err)
	}
}

// TestResolveIsReadOnlyByDefault verifies that Resolve without
// WithScaffold loads existing/explicit-path profiles exactly like the
// scaffolding variant but never writes default.json when "default" is
// missing — inspection callers (doctor, diagnose, provenance, facade
// wiring) must not mutate the user's filesystem as a side effect of
// reading (#173).
func TestResolveIsReadOnlyByDefault(t *testing.T) {
	t.Run("missing named profile errors", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		_, _, err := Resolve("nosuch")
		if err == nil {
			t.Fatal("expected error for missing named profile")
		}
		if !strings.Contains(err.Error(), "sandbox-profiles/nosuch.json") {
			t.Errorf("error should name expected path: %v", err)
		}
	})

	t.Run("existing profile loads", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		dir := filepath.Join(home, ".config", "omac", "sandbox-profiles")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "custom.json"),
			[]byte(`{"meta": {"name": "custom"}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		p, path, err := Resolve("custom")
		if err != nil {
			t.Fatal(err)
		}
		if p.Meta.Name != "custom" {
			t.Errorf("name = %q", p.Meta.Name)
		}
		wantPath := filepath.Join(dir, "custom.json")
		if path != wantPath {
			t.Errorf("path = %q, want %q", path, wantPath)
		}
	})

	t.Run("missing default returns DefaultProfile without scaffolding", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		p, path, err := Resolve("default")
		if err != nil {
			t.Fatal(err)
		}
		if p.Workdir.Access != AccessReadWrite {
			t.Errorf("default workdir.access = %q", p.Workdir.Access)
		}
		if path != "" {
			t.Errorf("path should be empty for scaffolded default, got %q", path)
		}
		// No file must have been created.
		defaultPath := filepath.Join(home, ".config", "omac", "sandbox-profiles", "default.json")
		if _, err := os.Stat(defaultPath); !os.IsNotExist(err) {
			t.Errorf("Resolve scaffolded default.json (err=%v); must not mutate filesystem", err)
		}
	})

	t.Run("explicit path loads", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		profileDir, err := ProfileDir()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(profileDir, 0o755); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(profileDir, "explicit.json")
		if err := os.WriteFile(path, []byte(`{"meta": {"name": "x"}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		p, gotPath, err := Resolve(path)
		if err != nil {
			t.Fatal(err)
		}
		if p.Meta.Name != "x" {
			t.Errorf("name = %q", p.Meta.Name)
		}
		if gotPath != path {
			t.Errorf("returned path = %q", gotPath)
		}
	})

	t.Run("empty ref resolves default without scaffolding", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		p, _, err := Resolve("")
		if err != nil {
			t.Fatal(err)
		}
		if p.Workdir.Access != AccessReadWrite {
			t.Errorf("default workdir.access = %q", p.Workdir.Access)
		}
		defaultPath := filepath.Join(home, ".config", "omac", "sandbox-profiles", "default.json")
		if _, err := os.Stat(defaultPath); !os.IsNotExist(err) {
			t.Errorf("Resolve(\"\") scaffolded default.json; must not mutate filesystem")
		}
	})
}

// An empty profile path (Resolve fell back to the compiled-in defaults,
// consulting no file) has no sibling pages file. Returning the relative
// ".pages.json" would make callers read — or write — a stray file in the
// current working directory.
func TestPagesPathEmptyProfilePath(t *testing.T) {
	if got := PagesPath(""); got != "" {
		t.Errorf("PagesPath(\"\") = %q, want empty", got)
	}
}

func TestPagesPath(t *testing.T) {
	if got := PagesPath("/x/sandbox-profiles/default.json"); got != "/x/sandbox-profiles/default.pages.json" {
		t.Errorf("PagesPath = %q", got)
	}
}

func TestParseFlagsLauncherStyle(t *testing.T) {
	f, err := ParseFlags([]string{
		"--profile", "tng-sandbox",
		"--allow-file", "/tmp/x/bridge.sock",
		"--read", "/tmp/x",
		"--read", "/tmp/t", "--write", "/tmp/t",
		"--open-port", "49152",
		"--", "opencode", "--port", "4097",
	})
	if err != nil {
		t.Fatal(err)
	}
	if f.ProfileRef != "tng-sandbox" {
		t.Errorf("profile = %q", f.ProfileRef)
	}
	if len(f.AllowFile) != 1 || f.AllowFile[0] != "/tmp/x/bridge.sock" {
		t.Errorf("allow-file = %v", f.AllowFile)
	}
	if len(f.Read) != 2 || len(f.Write) != 1 {
		t.Errorf("read=%v write=%v", f.Read, f.Write)
	}
	if len(f.OpenPort) != 1 || f.OpenPort[0] != 49152 {
		t.Errorf("open-port = %v", f.OpenPort)
	}
	if len(f.InnerArgv) != 3 || f.InnerArgv[0] != "opencode" {
		t.Errorf("inner = %v", f.InnerArgv)
	}
}

// The data check values are parsed for sandboxrun to compare against, and
// Merge must not turn any of them into a grant.
func TestParseFlagsDataCheckValues(t *testing.T) {
	f, err := ParseFlags([]string{
		"--data-dir", "/h/omac/workdirs/x/data",
		"--data-db=/h/omac/workdirs/x/data/opencode/opencode.db",
		"--data-workdir", "/projects/a",
		"--data-isolated",
		"--", "opencode",
	})
	if err != nil {
		t.Fatal(err)
	}
	if f.DataDir != "/h/omac/workdirs/x/data" || f.DataDB != "/h/omac/workdirs/x/data/opencode/opencode.db" ||
		f.DataWorkdir != "/projects/a" || !f.DataIsolated {
		t.Fatalf("data check values not parsed: %+v", f)
	}
	merged, _ := Merge(&Profile{}, f)
	fs := merged.Filesystem
	if len(fs.Allow)+len(fs.Read)+len(fs.Write)+len(fs.AllowUnixDir) != 0 {
		t.Errorf("Merge turned data check values into grants: %+v", fs)
	}
	if _, err := ParseFlags([]string{"--data-isolated=yes", "--", "x"}); err == nil {
		t.Error("--data-isolated accepted a value")
	}
}

func TestParseFlagsErrors(t *testing.T) {
	cases := [][]string{
		{"--open-port", "0", "--", "x"},
		{"--open-port", "abc", "--", "x"},
		{"--workdir-access", "rw", "--", "x"},
		{"--unknown", "--", "x"},
		{"--read", "/x"},       // no -- separator
		{"--read", "/x", "--"}, // no command after --
		{"--read"},             // missing value
	}
	for _, c := range cases {
		if _, err := ParseFlags(c); err == nil {
			t.Errorf("ParseFlags(%v) should fail", c)
		}
	}
}

func TestParseFlagsInlineValues(t *testing.T) {
	f, err := ParseFlags([]string{"--profile=p", "--open-port=8080", "--", "true"})
	if err != nil {
		t.Fatal(err)
	}
	if f.ProfileRef != "p" || len(f.OpenPort) != 1 || f.OpenPort[0] != 8080 {
		t.Errorf("inline parse failed: %+v", f)
	}
}

func TestParseFlagsListenPortRange(t *testing.T) {
	for _, argv := range [][]string{
		{"--listen-port", "8000-8100", "--", "true"},
		{"--listen-port=8000-8100", "--", "true"},
	} {
		f, err := ParseFlags(argv)
		if err != nil {
			t.Fatalf("ParseFlags(%v): %v", argv, err)
		}
		if len(f.ListenPort) != 101 {
			t.Fatalf("listen-port from %v expanded to %d ports, want 101", argv, len(f.ListenPort))
		}
		if f.ListenPort[0] != 8000 || f.ListenPort[100] != 8100 {
			t.Errorf("listen-port from %v is %d..%d, want 8000..8100",
				argv, f.ListenPort[0], f.ListenPort[100])
		}
	}
}

func TestParseFlagsAllowTCPConnectRange(t *testing.T) {
	f, err := ParseFlags([]string{
		"--allow-tcp-connect", "22",
		"--allow-tcp-connect", "8000-8100",
		"--", "true",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.AllowTCP) != 102 {
		t.Fatalf("allow-tcp-connect expanded to %d ports, want 102", len(f.AllowTCP))
	}
	if f.AllowTCP[0] != 22 || f.AllowTCP[101] != 8100 {
		t.Errorf("allow-tcp-connect is %d..%d, want 22..8100", f.AllowTCP[0], f.AllowTCP[101])
	}
}

// Repeating a range flag keeps every port from every occurrence.
func TestParseFlagsRepeatedRangeAddsAllPorts(t *testing.T) {
	f, err := ParseFlags([]string{"--listen-port", "1-2", "--listen-port", "5-6", "--", "true"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []int{1, 2, 5, 6}; !slices.Equal(f.ListenPort, want) {
		t.Errorf("listen-port = %v, want %v", f.ListenPort, want)
	}
}

// A single port stays one entry, and --open-port keeps taking single ports only.
func TestParseFlagsSinglePortEntries(t *testing.T) {
	f, err := ParseFlags([]string{"--listen-port", "8000", "--", "true"})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.ListenPort) != 1 || f.ListenPort[0] != 8000 {
		t.Errorf("listen-port = %v, want [8000]", f.ListenPort)
	}
	if _, err := ParseFlags([]string{"--open-port", "8000-8100", "--", "true"}); err == nil {
		t.Error("--open-port must reject a range")
	}
}

func TestParseFlagsPortEntryErrors(t *testing.T) {
	tests := []struct {
		name string
		argv []string
		want []string
	}{
		{
			name: "reversed range",
			argv: []string{"--listen-port", "8100-8000", "--", "true"},
			want: []string{"--listen-port", "8100-8000"},
		},
		{
			name: "range above the expansion cap",
			argv: []string{"--listen-port", "1-65535", "--", "true"},
			want: []string{"--listen-port", "1-65535", "1000"},
		},
		{
			name: "range endpoint above the field maximum",
			argv: []string{"--allow-tcp-connect", "8000-70000", "--", "true"},
			want: []string{"--allow-tcp-connect", "8000-70000", "65535"},
		},
		{
			name: "zero port",
			argv: []string{"--listen-port", "0", "--", "true"},
			want: []string{"--listen-port", `"0"`, "port 0"},
		},
		{
			name: "range starting at zero",
			argv: []string{"--allow-tcp-connect", "0-100", "--", "true"},
			want: []string{"--allow-tcp-connect", `"0-100"`, "port 0"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseFlags(tt.argv)
			if err == nil {
				t.Fatalf("ParseFlags(%v): want error", tt.argv)
			}
			for _, want := range tt.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not name %q", err, want)
				}
			}
		})
	}
}

func TestParseAndMergeAllowEnvFlag(t *testing.T) {
	f, err := ParseFlags([]string{"--allow-env", "ANTHROPIC_API_KEY", "--allow-env=OPENAI_API_KEY", "--", "true"})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.AllowEnv) != 2 || f.AllowEnv[0] != "ANTHROPIC_API_KEY" || f.AllowEnv[1] != "OPENAI_API_KEY" {
		t.Fatalf("allow-env flags = %v", f.AllowEnv)
	}
	p := &Profile{Environment: Environment{AllowVars: []string{"HOME", "PATH"}}}
	merged, _ := Merge(p, f)
	if len(merged.Environment.AllowVars) != 4 {
		t.Errorf("merged allow_vars = %v, want 4 (profile + 2 flags)", merged.Environment.AllowVars)
	}
	// Merge must not mutate the input profile's slice.
	if len(p.Environment.AllowVars) != 2 {
		t.Errorf("Merge mutated input allow_vars: %v", p.Environment.AllowVars)
	}
	// The merged allowlist must actually admit the forwarded var.
	if !envVarAllowed("ANTHROPIC_API_KEY", merged.Environment.AllowVars) {
		t.Error("merged allow_vars should admit ANTHROPIC_API_KEY")
	}
}

func TestParseAndMergeDenyFlag(t *testing.T) {
	f, err := ParseFlags([]string{"--deny", ".env", "--deny=*.key", "--", "true"})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Deny) != 2 || f.Deny[0] != ".env" || f.Deny[1] != "*.key" {
		t.Fatalf("deny flags = %v", f.Deny)
	}
	p := &Profile{Filesystem: Filesystem{Deny: []string{"~/.aws"}}}
	merged, _ := Merge(p, f)
	if len(merged.Filesystem.Deny) != 3 {
		t.Errorf("merged deny = %v, want 3 (profile + 2 flags)", merged.Filesystem.Deny)
	}
	if len(p.Filesystem.Deny) != 1 {
		t.Error("Merge mutated base profile deny")
	}
}

// --deny-literal keeps paths as written: "$" and "[" are part of the name,
// and the result passes validation that rejects "[" in a --deny path.
func TestParseAndMergeDenyLiteralFlag(t *testing.T) {
	f, err := ParseFlags([]string{"--deny-literal", "/w/foo${UNSET}", "--deny-literal=/w/foo[1]", "--", "true"})
	if err != nil {
		t.Fatal(err)
	}
	merged, _ := Merge(&Profile{}, f)
	if got := merged.Filesystem.DenyLiteral; len(got) != 2 || got[0] != "/w/foo${UNSET}" || got[1] != "/w/foo[1]" {
		t.Fatalf("merged deny literal = %v", got)
	}
	if err := merged.Validate(); err != nil {
		t.Errorf("validate: %v", err)
	}
	merged.Filesystem.DenyLiteral = []string{"relative/foo"}
	if err := merged.Validate(); err == nil {
		t.Error("a relative --deny-literal path must be rejected")
	}
}

func TestMergeAdditive(t *testing.T) {
	p := &Profile{
		Filesystem: Filesystem{Read: []string{"~/.gitconfig"}},
		Network:    Network{OpenPort: []int{1000}, AllowDomain: []string{"github.com"}},
		Workdir:    Workdir{Access: AccessRead},
	}
	f := &Flags{
		Read:          []string{"/tmp/x"},
		AllowFile:     []string{"/tmp/x/s.sock"},
		OpenPort:      []int{49152},
		AllowDomain:   []string{"npmjs.org"},
		WorkdirAccess: AccessReadWrite,
	}
	merged, warnings := Merge(p, f)
	if len(warnings) != 0 {
		t.Errorf("warnings = %v", warnings)
	}
	if len(merged.Filesystem.Read) != 2 {
		t.Errorf("read = %v", merged.Filesystem.Read)
	}
	if len(merged.Filesystem.Allow) != 1 {
		t.Errorf("allow = %v (allow-file should merge into allow)", merged.Filesystem.Allow)
	}
	if len(merged.Network.OpenPort) != 2 {
		t.Errorf("open_port = %v", merged.Network.OpenPort)
	}
	if len(merged.Network.AllowDomain) != 2 {
		t.Errorf("allow_domain = %v", merged.Network.AllowDomain)
	}
	if merged.Workdir.Access != AccessReadWrite {
		t.Errorf("workdir = %q", merged.Workdir.Access)
	}
	// base profile untouched
	if len(p.Filesystem.Read) != 1 || p.Workdir.Access != AccessRead {
		t.Error("Merge mutated the base profile")
	}
}

// Merge itself does not enforce the port cap: run.go validates the merged
// profile before launch, and Validate rejects an over-cap merged list.
func TestMergePortRangesOverCapRejectedByValidate(t *testing.T) {
	base := make([]int, 0, maxExpandedPorts)
	for port := 1; port <= maxExpandedPorts; port++ {
		base = append(base, port)
	}
	f, err := ParseFlags([]string{"--listen-port", "2000-2100", "--", "true"})
	if err != nil {
		t.Fatal(err)
	}
	merged, _ := Merge(&Profile{Network: Network{ListenPort: base}}, f)
	if got := len(merged.Network.ListenPort); got != maxExpandedPorts+101 {
		t.Fatalf("merged listen_port has %d ports, want %d", got, maxExpandedPorts+101)
	}
	err = merged.Validate()
	if err == nil {
		t.Fatal("merged profile above the port cap passed Validate")
	}
	for _, want := range []string{"network.listen_port", "has 1101 ports", "(profile entries plus --listen-port flags)", "1000-port limit"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %q", err, want)
		}
	}
}

func TestMergeBlockNetOverrides(t *testing.T) {
	p := &Profile{
		Network: Network{
			AllowDomain:   []string{"github.com"},
			NetworkPrompt: &NetworkPrompt{},
		},
	}
	merged, warnings := Merge(p, &Flags{BlockNet: true})
	if merged.Network.EffectiveMode() != ModeBlocked {
		t.Errorf("mode = %q", merged.Network.EffectiveMode())
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "--block-net overrides") {
		t.Errorf("warnings = %v", warnings)
	}
}

func TestValidateOpenPortZeroSentinel(t *testing.T) {
	p := &Profile{Network: Network{OpenPort: []int{0, 4097}}}
	if err := p.Validate(); err != nil {
		t.Errorf("open_port 0 sentinel rejected: %v", err)
	}
	// The sentinel is open_port-only; 0 stays invalid for the others.
	if err := (&Profile{Network: Network{ListenPort: []int{0}}}).Validate(); err == nil {
		t.Error("listen_port 0 must be rejected")
	}
	if err := (&Profile{Network: Network{AllowTCPConnect: []int{0}}}).Validate(); err == nil {
		t.Error("allow_tcp_connect 0 must be rejected")
	}
	// Out-of-range ports are still rejected for open_port.
	if err := (&Profile{Network: Network{OpenPort: []int{70000}}}).Validate(); err == nil {
		t.Error("open_port 70000 must be rejected")
	}
}

func TestValidateOpenPortAboveRangeCapIsAccepted(t *testing.T) {
	ports := make([]int, 0, maxExpandedPorts+1)
	for port := 1; port <= maxExpandedPorts+1; port++ {
		ports = append(ports, port)
	}
	// open_port is a plain integer list, not a range-expanded field, so the
	// 1000-port cap does not apply and its behavior stays as before.
	if err := (&Profile{Network: Network{OpenPort: ports}}).Validate(); err != nil {
		t.Errorf("open_port with %d ports rejected: %v", len(ports), err)
	}
}

func TestEffectiveProtectedPaths(t *testing.T) {
	t.Setenv("HOME", "/home/u")
	b := Baseline{ProtectedPaths: []string{"~/.git-credentials", "~/.netrc", "~/.ssh"}}
	got := EffectiveProtectedPaths(b, []string{"~/.git-credentials"})
	if len(got) != 2 {
		t.Fatalf("got %v", got)
	}
	for _, p := range got {
		if strings.Contains(p, ".git-credentials") {
			t.Errorf("override_deny hole not punched: %v", got)
		}
		if !strings.HasPrefix(p, "/home/u/") {
			t.Errorf("protected path not expanded: %q", p)
		}
	}
}

func TestFilterEnv(t *testing.T) {
	environ := []string{
		"HOME=/home/u",
		"PATH=/usr/bin",
		"OMAC_BASE=http://127.0.0.1:1/x",
		"AWS_SECRET_ACCESS_KEY=oops",
		"DYLD_INSERT_LIBRARIES=/evil.dylib",
		"NODE_OPTIONS=--require evil",
		"OP_SESSION_team=tok",
		"HTTP_PROXY=http://old:1",
	}
	injected := map[string]string{"HTTP_PROXY": "http://omac:tok@127.0.0.1:9"}

	// With allowlist.
	got := FilterEnv(environ, []string{"HOME", "PATH", "OMAC_*"}, nil, injected)
	want := map[string]string{
		"HOME":       "/home/u",
		"PATH":       "/usr/bin",
		"OMAC_BASE":  "http://127.0.0.1:1/x",
		"HTTP_PROXY": "http://omac:tok@127.0.0.1:9",
	}
	gotMap := envMap(got)
	if len(gotMap) != len(want) {
		t.Errorf("got %v want %v", gotMap, want)
	}
	for k, v := range want {
		if gotMap[k] != v {
			t.Errorf("%s = %q want %q", k, gotMap[k], v)
		}
	}

	// Without allowlist: everything but the blocklist passes.
	got = FilterEnv(environ, nil, nil, nil)
	gotMap = envMap(got)
	if _, ok := gotMap["AWS_SECRET_ACCESS_KEY"]; !ok {
		t.Error("no allowlist: AWS var should pass")
	}
	for _, k := range []string{"DYLD_INSERT_LIBRARIES", "NODE_OPTIONS", "OP_SESSION_team"} {
		if _, ok := gotMap[k]; ok {
			t.Errorf("blocklisted %s leaked", k)
		}
	}

	// Blocklist beats allowlist.
	got = FilterEnv(environ, []string{"NODE_OPTIONS"}, nil, nil)
	if len(got) != 0 {
		t.Errorf("blocklist must beat allowlist: %v", got)
	}

	// Inverse of the no-allowlist case: with the default allowlist an
	// ambient secret that is neither injected nor listed must be stripped
	// (issue #102 — ambient env leak). HOME/PATH still pass.
	got = FilterEnv(environ, DefaultAllowVars(), nil, nil)
	gotMap = envMap(got)
	if _, ok := gotMap["AWS_SECRET_ACCESS_KEY"]; ok {
		t.Error("default allowlist: ambient secret AWS_SECRET_ACCESS_KEY must be stripped")
	}
	for _, k := range []string{"HOME", "PATH", "OMAC_BASE"} {
		if _, ok := gotMap[k]; !ok {
			t.Errorf("default allowlist: operational var %s should pass", k)
		}
	}
}

// TestDefaultProfileEnvAllowlist asserts the compiled-in (and therefore
// scaffolded) default profile ships an explicit env allowlist, so the
// sandbox does not inherit arbitrary ambient variables (issue #102).
func TestDefaultProfileEnvAllowlist(t *testing.T) {
	p := DefaultProfile()
	if len(p.Environment.AllowVars) == 0 {
		t.Fatal("DefaultProfile must ship a non-empty environment.allow_vars")
	}
	want := map[string]bool{"OMAC_*": false, "HOME": false, "PATH": false}
	for _, v := range p.Environment.AllowVars {
		if _, ok := want[v]; ok {
			want[v] = true
		}
	}
	for k, seen := range want {
		if !seen {
			t.Errorf("default allowlist missing %q", k)
		}
	}
	// A known ambient secret must NOT be allowed by the default list.
	if envVarAllowed("AWS_SECRET_ACCESS_KEY", p.Environment.AllowVars) {
		t.Error("default allowlist must not permit AWS_SECRET_ACCESS_KEY")
	}
}

// TestFilterEnvMergedLaunchEnv exercises the full launch-time composition:
// the default allowlist, PLUS a harness's SandboxEnvAllow (merged in at
// launch via --allow-env), PLUS the injected HTTP(S)_PROXY/OMAC_* overlay.
// It asserts the exact resulting child env — operational + auth vars pass,
// the injected overlay wins over an inherited value, and an ambient secret
// not on either list is stripped (issue #111 review: no default-CI coverage
// of the merged env, only the e2e build tag).
func TestFilterEnvMergedLaunchEnv(t *testing.T) {
	environ := []string{
		"HOME=/home/u",
		"PATH=/usr/bin",
		"USER=alice",
		"TZ=Europe/Berlin",
		"OMAC_BASE=http://127.0.0.1:1/x",
		"ANTHROPIC_API_KEY=sk-secret", // harness auth var (merged allow)
		"AWS_SECRET_ACCESS_KEY=oops",  // ambient secret, on neither list
		"HTTP_PROXY=http://stale:1",   // overridden by the injected overlay
	}
	// DefaultAllowVars() + the selected harness's auth names, mirroring the
	// launch-time --allow-env merge.
	allow := append(DefaultAllowVars(), "ANTHROPIC_API_KEY")
	injected := map[string]string{
		"HTTP_PROXY": "http://omac:tok@127.0.0.1:9",
		"OMAC_GATE":  "1",
	}

	got := envMap(FilterEnv(environ, allow, nil, injected))
	want := map[string]string{
		"HOME":              "/home/u",
		"PATH":              "/usr/bin",
		"USER":              "alice",
		"TZ":                "Europe/Berlin",
		"OMAC_BASE":         "http://127.0.0.1:1/x",
		"ANTHROPIC_API_KEY": "sk-secret",
		"HTTP_PROXY":        "http://omac:tok@127.0.0.1:9", // injected wins
		"OMAC_GATE":         "1",
	}
	if len(got) != len(want) {
		t.Fatalf("merged env has %d entries, want %d:\n got  %v\n want %v", len(got), len(want), got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if _, leaked := got["AWS_SECRET_ACCESS_KEY"]; leaked {
		t.Error("ambient secret AWS_SECRET_ACCESS_KEY must be stripped")
	}
}

// TestDefaultAllowVarsGoldenList pins the exact membership of
// DefaultAllowVars so future drift (an accidental add or removal) is caught
// by the test suite rather than silently changing the sandbox's operational
// minimum (issue #111 review).
func TestDefaultAllowVarsGoldenList(t *testing.T) {
	want := []string{
		"OMAC_*",
		"HOME",
		"PATH",
		"PWD",
		"TMPDIR",
		"LANG",
		"LC_*",
		"TERM",
		"COLORTERM",
		"SHELL",
		"USER",
		"LOGNAME",
		"TZ",
		"EDITOR",
		"VISUAL",
		"XDG_CONFIG_HOME",
		"XDG_DATA_HOME",
		"XDG_STATE_HOME",
		"NPM_CONFIG_PREFIX",
		"DISPLAY",
	}
	got := DefaultAllowVars()
	if len(got) != len(want) {
		t.Fatalf("DefaultAllowVars() has %d entries, want %d:\n got  %v\n want %v", len(got), len(want), got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("DefaultAllowVars()[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestBaseAllowVarsGoldenList(t *testing.T) {
	want := []string{
		"OMAC_*",
		"HOME",
		"PATH",
		"PWD",
		"TMPDIR",
		"LANG",
		"LC_*",
		"TERM",
		"COLORTERM",
	}
	got := BaseAllowVars()
	if len(got) != len(want) {
		t.Fatalf("BaseAllowVars() has %d entries, want %d:\n got  %v\n want %v", len(got), len(want), got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("BaseAllowVars()[%d] = %q, want %q", i, got[i], want[i])
		}
	}
	// DefaultAllowVars must lead with the full base (the scaffolded
	// default.json is base + convenience, in that order).
	def := DefaultAllowVars()
	for i, v := range want {
		if def[i] != v {
			t.Errorf("DefaultAllowVars()[%d] = %q, want base var %q", i, def[i], v)
		}
	}
}

func TestEffectiveAllowVars(t *testing.T) {
	// Empty fails closed to the operational minimum — NOT inherit-all
	// (issue #102/#111). It must equal DefaultAllowVars.
	got0 := EffectiveAllowVars(nil)
	def := DefaultAllowVars()
	if len(got0) != len(def) {
		t.Fatalf("EffectiveAllowVars(nil) = %v, want DefaultAllowVars %v", got0, def)
	}
	for i := range def {
		if got0[i] != def[i] {
			t.Errorf("EffectiveAllowVars(nil)[%d] = %q, want %q", i, got0[i], def[i])
		}
	}
	// A "*" wildcard is the only inherit-all opt-in; returned unchanged.
	if got := EffectiveAllowVars([]string{"*"}); len(got) != 1 || got[0] != "*" {
		t.Errorf("EffectiveAllowVars([*]) = %v, want [*]", got)
	}
	// "*" wins even alongside other entries (still inherit-all).
	if got := EffectiveAllowVars([]string{"FOO", "*"}); len(got) != 2 {
		t.Errorf("EffectiveAllowVars([FOO,*]) = %v, want the list unchanged", got)
	}
	// A restrictive list (the tng-default.json / #139 case) gets the FULL
	// DefaultAllowVars merged in — base AND convenience — defaults first.
	got := EffectiveAllowVars([]string{"SKAINET_TOKEN", "TERM"})
	set := map[string]bool{}
	for _, v := range got {
		set[v] = true
	}
	for _, v := range DefaultAllowVars() {
		if !set[v] {
			t.Errorf("EffectiveAllowVars omitted default var %q: %v", v, got)
		}
	}
	if !set["SKAINET_TOKEN"] {
		t.Errorf("EffectiveAllowVars dropped the profile's own var: %v", got)
	}
	// TERM appears once (dedup) and defaults lead.
	term := 0
	for _, v := range got {
		if v == "TERM" {
			term++
		}
	}
	if term != 1 {
		t.Errorf("EffectiveAllowVars duplicated TERM (%d times): %v", term, got)
	}
	for i := range def {
		if got[i] != def[i] {
			t.Errorf("EffectiveAllowVars[%d] = %q, want default var %q (defaults must lead)", i, got[i], def[i])
		}
	}
	// The input slice is not mutated.
	in := []string{"FOO"}
	_ = EffectiveAllowVars(in)
	if len(in) != 1 || in[0] != "FOO" {
		t.Errorf("EffectiveAllowVars mutated its input: %v", in)
	}
}

func TestFilterEnvDenyVars(t *testing.T) {
	environ := []string{
		"HOME=/home/u",
		"EDITOR=vim",
		"XDG_CONFIG_HOME=/home/u/.config",
		"AWS_SECRET_ACCESS_KEY=oops",
		"HTTP_PROXY=http://stale:1",
	}
	injected := map[string]string{
		"HTTP_PROXY": "http://omac:tok@127.0.0.1:9",
		"OMAC_BASE":  "http://127.0.0.1:1/x",
	}

	// deny beats the allowlist: EDITOR/XDG_CONFIG_HOME are granted (via "*")
	// but denied, so they are stripped.
	got := envMap(FilterEnv(environ, []string{"*"}, []string{"EDITOR", "XDG_*"}, injected))
	if _, ok := got["EDITOR"]; ok {
		t.Error("deny_vars must strip EDITOR even under a '*' allowlist")
	}
	if _, ok := got["XDG_CONFIG_HOME"]; ok {
		t.Error("deny_vars prefix XDG_* must strip XDG_CONFIG_HOME")
	}
	if got["HOME"] != "/home/u" {
		t.Error("HOME should survive: not denied")
	}

	// deny beats the injected overlay: a profile can drop an injected var.
	got = envMap(FilterEnv(environ, []string{"HOME"}, []string{"HTTP_PROXY", "OMAC_*"}, injected))
	if _, ok := got["HTTP_PROXY"]; ok {
		t.Error("deny_vars must strip the injected HTTP_PROXY (deny is applied last)")
	}
	if _, ok := got["OMAC_BASE"]; ok {
		t.Error("deny_vars prefix OMAC_* must strip the injected OMAC_BASE")
	}

	// nil deny_vars is a no-op (equivalent to the pre-deny behaviour).
	got = envMap(FilterEnv(environ, []string{"HOME", "EDITOR"}, nil, nil))
	if got["EDITOR"] != "vim" {
		t.Error("nil deny_vars must not strip anything")
	}
}

func TestEnvDeniedReportsProfileMatchForHiddenConfigMarker(t *testing.T) {
	if !EnvDenied(pathutil.HiddenConfigDirsEnv, []string{"OMAC_*"}) {
		t.Error("EnvDenied must report the profile's OMAC_* match for the hidden-config marker")
	}
}

func TestFilterEnvRetainsHiddenConfigMarker(t *testing.T) {
	injected := map[string]string{
		pathutil.HiddenConfigDirsEnv: "/home/u/.config/omac",
		"OMAC_BASE":                  "http://127.0.0.1:1/x",
	}
	got := envMap(FilterEnv(nil, []string{"HOME"}, []string{"OMAC_*"}, injected))
	if got[pathutil.HiddenConfigDirsEnv] != "/home/u/.config/omac" {
		t.Errorf("hidden config marker = %q, want /home/u/.config/omac", got[pathutil.HiddenConfigDirsEnv])
	}
	if _, ok := got["OMAC_BASE"]; ok {
		t.Error("deny_vars must still strip the injected OMAC_BASE")
	}
}

func TestDeniedBaseVars(t *testing.T) {
	if got := DeniedBaseVars(nil); got != nil {
		t.Errorf("DeniedBaseVars(nil) = %v, want nil", got)
	}
	// Exact base var.
	if got := DeniedBaseVars([]string{"TERM"}); len(got) != 1 || got[0] != "TERM" {
		t.Errorf("DeniedBaseVars([TERM]) = %v, want [TERM]", got)
	}
	// A convenience var is not a base var — not flagged.
	if got := DeniedBaseVars([]string{"EDITOR"}); len(got) != 0 {
		t.Errorf("DeniedBaseVars([EDITOR]) = %v, want none (EDITOR is convenience)", got)
	}
	// A prefix deny that overlaps a base prefix entry (LC_*) is flagged.
	if got := DeniedBaseVars([]string{"LC_ALL"}); len(got) != 1 || got[0] != "LC_*" {
		t.Errorf("DeniedBaseVars([LC_ALL]) = %v, want [LC_*]", got)
	}
	// A bare "*" deny shadows every base var.
	if got := deniedBaseVars("linux", []string{"*"}); len(got) != len(BaseAllowVars()) {
		t.Errorf("deniedBaseVars(linux, [*]) flagged %d base vars, want %d", len(got), len(BaseAllowVars()))
	}
}

func TestDeniedBaseVarsReportsTempSuffix(t *testing.T) {
	const suffix = "DIRHELPER_USER_DIR_SUFFIX"
	for _, deny := range [][]string{{suffix}, {"DIRHELPER_*"}, {"*"}} {
		if got := deniedBaseVars("darwin", deny); !slices.Contains(got, suffix) {
			t.Errorf("deniedBaseVars(darwin, %v) = %v, want it to name %s", deny, got, suffix)
		}
	}
	if got := deniedBaseVars("darwin", []string{"FOO"}); len(got) != 0 {
		t.Errorf("deniedBaseVars(darwin, [FOO]) = %v, want none", got)
	}
	if got := deniedBaseVars("linux", []string{"DIRHELPER_*"}); len(got) != 0 {
		t.Errorf("deniedBaseVars(linux, [DIRHELPER_*]) = %v, want none: omac sets the variable on macOS only", got)
	}
}

func TestDangerousEnvBlocklist(t *testing.T) {
	exact, prefixes := DangerousEnvBlocklist()
	if len(exact) == 0 {
		t.Fatal("exact blocklist is empty")
	}
	if len(prefixes) == 0 {
		t.Fatal("prefix blocklist is empty")
	}
	// Spot-check known entries.
	found := false
	for _, e := range exact {
		if e == "BASH_ENV" {
			found = true
		}
	}
	if !found {
		t.Error("BASH_ENV not in exact blocklist")
	}
	found = false
	for _, p := range prefixes {
		if p == "LD_" {
			found = true
		}
	}
	if !found {
		t.Error("LD_ not in prefix blocklist")
	}
	// Must be sorted for stable display.
	if !sort.StringsAreSorted(exact) {
		t.Error("exact blocklist not sorted")
	}
	if !sort.StringsAreSorted(prefixes) {
		t.Error("prefix blocklist not sorted")
	}
}

func TestUpstreamProxyValidation(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  bool
	}{
		{"empty", "", true},
		{"http", "http://proxy:8080", true},
		{"https_accepted", "https://proxy:8080", true},
		{"http_no_host", "http://", false},
		{"invalid_scheme", "ftp://proxy:8080", false},
		{"malformed", "///not-a-url", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			network := fmt.Sprintf(`{"network": {"upstream_proxy": %q}}`, tc.input)
			_, err := Parse([]byte(network))
			if tc.want && err != nil {
				t.Fatalf("Parse(%s) unexpectedly failed: %v", network, err)
			}
			if !tc.want && err == nil {
				t.Errorf("Parse(%s) should have failed validation", network)
			}
		})
	}
}

func TestNoProxyValidation(t *testing.T) {
	// Non-empty entries accepted, including ones that can never match
	// ("10.0.0.0/8", ".", a port, "<local>"): those must not block
	// startup; the sandbox drops them with a warning at launch.
	p, err := Parse([]byte(`{"network": {"no_proxy": ["example.com", "10.0.0.0/8", ".local", ".", "example.com:8443", "<local>"]}}`))
	if err != nil {
		t.Fatalf("Parse valid no_proxy should succeed: %v", err)
	}
	if len(p.Network.NoProxy) != 6 {
		t.Errorf("NoProxy = %v, want 6 entries", p.Network.NoProxy)
	}
	// Empty entry rejected.
	if _, err := Parse([]byte(`{"network": {"no_proxy": ["example.com", ""]}}`)); err == nil {
		t.Error("Parse empty no_proxy entry should fail")
	}
	// Whitespace-only entry rejected.
	if _, err := Parse([]byte(`{"network": {"no_proxy": ["example.com", "   "]}}`)); err == nil {
		t.Error("Parse whitespace-only no_proxy entry should fail")
	}
	// Empty array accepted.
	p, err = Parse([]byte(`{"network": {"no_proxy": []}}`))
	if err != nil {
		t.Fatalf("Parse empty no_proxy array should succeed: %v", err)
	}
	if len(p.Network.NoProxy) != 0 {
		t.Errorf("NoProxy = %v, want []", p.Network.NoProxy)
	}
}

func TestUpstreamProxyAndNoProxyCombined(t *testing.T) {
	p, err := Parse([]byte(`{
		"network": {
			"upstream_proxy": "http://proxy:8080",
			"no_proxy": ["internal.corp", "10.0.0.0/8"]
		}
	}`))
	if err != nil {
		t.Fatalf("Parse combined valid should succeed: %v", err)
	}
	if p.Network.UpstreamProxy != "http://proxy:8080" {
		t.Errorf("UpstreamProxy = %q", p.Network.UpstreamProxy)
	}
	if len(p.Network.NoProxy) != 2 {
		t.Errorf("NoProxy = %v, want 2 entries", p.Network.NoProxy)
	}
}

func TestTypoFieldRejected(t *testing.T) {
	// DisallowUnknownFields rejects misspelled field names.
	cases := []string{
		`{"network": {"upstream_prox": "http://x"}}`,
		`{"network": {"no_proxyy": ["x"]}}`,
	}
	for _, c := range cases {
		if _, err := Parse([]byte(c)); err == nil {
			t.Errorf("Parse(%s) should fail on unknown field", c)
		}
	}
}

func envMap(env []string) map[string]string {
	m := map[string]string{}
	for _, kv := range env {
		if i := strings.IndexByte(kv, '='); i > 0 {
			m[kv[:i]] = kv[i+1:]
		}
	}
	return m
}

func containsPath(paths []string, want string) bool {
	for _, path := range paths {
		if path == want {
			return true
		}
	}
	return false
}

// TestUnknownFieldErrorHintsAtVersionSkew covers the review finding that a
// profile written for a newer omac is rejected by an older binary with a bare
// "unknown field", giving no clue which direction to look. Strictness is kept
// (a typo must not silently weaken the sandbox); only the message improves.
func TestUnknownFieldErrorHintsAtVersionSkew(t *testing.T) {
	_, err := Parse([]byte(`{"filesystem": {"some_future_field": ["x"]}}`))
	if err == nil {
		t.Fatal("unknown field must still be rejected")
	}
	if !strings.Contains(err.Error(), "some_future_field") {
		t.Errorf("error no longer names the field: %v", err)
	}
	if !strings.Contains(err.Error(), "newer omac") {
		t.Errorf("error gives no version-skew hint: %v", err)
	}
	// A malformed profile that is not an unknown-field problem keeps the
	// plain message.
	_, err = Parse([]byte(`{"workdir": {"access": 5}}`))
	if err == nil {
		t.Fatal("type error must still be rejected")
	}
	if strings.Contains(err.Error(), "newer omac") {
		t.Errorf("version hint leaked onto an unrelated parse error: %v", err)
	}
}

func TestDenyScanProfileField(t *testing.T) {
	p, err := Parse([]byte(`{"filesystem":{"deny_scan":{"max_entries":3000000,"skip_dir_names":["build-gradle"]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := p.DenyScanLimit(); got != 3000000 {
		t.Errorf("DenyScanLimit() = %d, want 3000000", got)
	}
	if got := p.DenyScanSkipDirNames(); !slices.Equal(got, []string{"build-gradle"}) {
		t.Errorf("DenyScanSkipDirNames() = %v", got)
	}
	bare, err := Parse([]byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := bare.DenyScanLimit(); got != DefaultDenyScanMaxEntries {
		t.Errorf("default DenyScanLimit() = %d, want %d", got, DefaultDenyScanMaxEntries)
	}
}

func TestDenyScanValidation(t *testing.T) {
	for name, c := range map[string]struct{ json, want string }{
		"zero": {
			`{"max_entries":0}`,
			`filesystem.deny_scan.max_entries is 0, but it must be a positive number such as 2000000`,
		},
		"negative": {
			`{"max_entries":-5}`,
			`filesystem.deny_scan.max_entries is -5, but it must be a positive number`,
		},
		"slash": {
			`{"skip_dir_names":["build-gradle","app/build-gradle"]}`,
			`filesystem.deny_scan.skip_dir_names[1] is "app/build-gradle", but each entry must be a single folder name without "/"`,
		},
		"empty": {
			`{"skip_dir_names":[""]}`,
			`filesystem.deny_scan.skip_dir_names[0] is empty`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(`{"filesystem":{"deny_scan":` + c.json + `}}`))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want substring %q", err, c.want)
			}
		})
	}
}

func TestDenyScanFlagsMerge(t *testing.T) {
	f, err := ParseFlags([]string{"--deny-scan-limit", "2000000", "--deny-scan-accept-incomplete", "/a", "--", "x"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := Parse([]byte(`{"filesystem":{"deny_scan":{"max_entries":1500000}}}`))
	if err != nil {
		t.Fatal(err)
	}
	merged, _ := Merge(p, f)
	if got := merged.DenyScanLimit(); got != 2000000 {
		t.Errorf("DenyScanLimit() = %d, want 2000000", got)
	}
	if got := merged.DenyScanBaseLimit(); got != 1500000 {
		t.Errorf("DenyScanBaseLimit() = %d, want 1500000", got)
	}
	if !merged.DenyScanDecided() {
		t.Error("DenyScanDecided() = false, want true")
	}
	if got := merged.DenyScanAcceptIncomplete(); !slices.Equal(got, []string{"/a"}) {
		t.Errorf("DenyScanAcceptIncomplete() = %v", got)
	}
	if p.DenyScanLimit() != 1500000 || p.DenyScanDecided() {
		t.Error("Merge mutated the input profile")
	}

	noBlock, _ := Merge(&Profile{}, f)
	if got := noBlock.DenyScanBaseLimit(); got != DefaultDenyScanMaxEntries {
		t.Errorf("base limit without profile block = %d, want default", got)
	}
	if got := noBlock.DenyScanLimit(); got != 2000000 {
		t.Errorf("limit without profile block = %d, want 2000000", got)
	}

	if _, err := ParseFlags([]string{"--deny-scan-limit", "0", "--", "x"}); err == nil {
		t.Error("--deny-scan-limit 0 should be a parse error")
	}
}
