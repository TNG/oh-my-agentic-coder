package cli

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/appdata"
	"github.com/TNG/oh-my-agentic-coder/internal/config"
	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

// realSandboxEnv makes this test binary run `sandbox run` for real instead
// of recording its arguments, so the internal launch checks decide.
const realSandboxEnv = "OMAC_TEST_REAL_SANDBOX"

// dataFixture is a native OpenCode launch in workdir. The workdir's own
// database dbA and the host's shared database dbB both hold a main session
// ses_a of workdir, titled A and B. Every resolution after the first returns
// the shared database, so a launch that decides twice shows B somewhere. An
// opencode on PATH leaves hostOpenCode behind when anything runs it. The
// agent writes its arguments to marker.
type dataFixture struct {
	home, workdir, hostData, dirA, dbA, dbB string
	a, b                                    *sql.DB
	captured, agent, marker, hostOpenCode   string
	resolutions                             int
}

// newDataFixture is the home of a user who chose the workdir data scope.
func newDataFixture(t *testing.T) *dataFixture {
	return newDataFixtureIn(t, "omac-cli-data-")
}

func newDataFixtureIn(t *testing.T, pattern string) *dataFixture {
	t.Helper()
	t.Setenv("XDG_RUNTIME_DIR", shortTmpDir(t))
	isolateLaunchHome(t)
	t.Setenv("XDG_DATA_HOME", "")
	unsetEnv(t, "OPENCODE_DB")
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	f := &dataFixture{home: home, workdir: physicalPath(t, mkdirTempIn(t, "/tmp", pattern))}
	f.hostData = pathutil.Canonical(filepath.Join(home, ".local", "share"))
	f.dirA = appdata.WorkdirDataDir(f.hostData, f.workdir)
	f.dbA = filepath.Join(f.dirA, "opencode", "opencode.db")
	f.dbB = filepath.Join(f.hostData, "opencode", "opencode.db")
	f.a, f.b = openCodeTestDB(t, f.dbA), openCodeTestDB(t, f.dbB)
	f.addSession(t, f.a, "ses_a", "", "A", 100)
	f.addSession(t, f.b, "ses_a", "", "B", 200)

	stageProfile(t, home, f.profile(""))
	stageBuiltinLauncher(t, home)
	f.setUserScope(t, "workdir")
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	f.captured = t.TempDir()
	t.Setenv("OMAC_TEST_ARGS", filepath.Join(f.captured, "args"))
	t.Setenv("OMAC_TEST_ENV", filepath.Join(f.captured, "env"))
	f.marker = filepath.Join(f.workdir, "agent-started")
	f.agent = filepath.Join(f.workdir, "agent")
	if err := os.WriteFile(f.agent, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > "+shellQuote(f.marker)+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	f.hostOpenCode = filepath.Join(f.captured, "host-opencode-ran")
	if err := os.WriteFile(filepath.Join(bin, "opencode"), []byte("#!/bin/sh\ntouch "+shellQuote(f.hostOpenCode)+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	resolve := resolveData
	resolveData = func(in appdata.Input) (appdata.Source, error) {
		f.resolutions++
		if f.resolutions > 1 {
			return appdata.Source{Dir: f.hostData, DBPath: f.dbB, ReaderRoot: filepath.Dir(f.dbB)}, nil
		}
		return resolve(in)
	}
	t.Cleanup(func() { resolveData = resolve })
	return f
}

// isolateLaunchHome is isolateHome with a home that no grant reaches. The
// sandbox refuses a workdir-scope launch whose grants reach the data of every
// workdir, so on macOS the home lies in the package directory, away from the
// temp tree that holds the session's own granted folders.
func isolateLaunchHome(t *testing.T) {
	t.Helper()
	isolateHome(t)
	if runtime.GOOS != "darwin" {
		return
	}
	dir, err := os.MkdirTemp(".", ".launch-home-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	abs, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	home := physicalPath(t, abs)
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
}

// profile is the default sandbox profile, optionally denying one path.
func (f *dataFixture) profile(deny string) string {
	filesystem := ""
	if deny != "" {
		filesystem = `, "filesystem": {"deny": ["` + deny + `"]}`
	}
	return `{"workdir": {"access": "readwrite"}, "environment": {"allow_vars": ["OMAC_*"]}` + filesystem + `}`
}

func (f *dataFixture) addSession(t *testing.T, db *sql.DB, id, parent, title string, updated int64) {
	t.Helper()
	var parentID any
	if parent != "" {
		parentID = parent
	}
	if _, err := db.Exec(`INSERT INTO session_v2 (id, project_id, parent_id, slug, directory, title, version, time_created, time_updated)
		VALUES (?, 'p', ?, 's', ?, ?, 'v', 0, ?)`, id, parentID, f.workdir, title, updated); err != nil {
		t.Fatal(err)
	}
}

// setUserScope sets data.scope in the user config from now on; "" removes it.
func (f *dataFixture) setUserScope(t *testing.T, scope string) {
	t.Helper()
	path := filepath.Join(f.home, ".config", "omac", "config.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text, _, _ := strings.Cut(string(data), "data:\n")
	if scope != "" {
		text += "data:\n  scope: " + scope + "\n"
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// setInnerCmd sets inner_cmd in the user config, a YAML list without brackets.
func (f *dataFixture) setInnerCmd(t *testing.T, inner string) {
	t.Helper()
	path := filepath.Join(f.home, ".config", "omac", "config.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(data), "command:", "inner_cmd: ["+inner+"]\n      command:", 1)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func withoutUserScope(t *testing.T, f *dataFixture) { f.setUserScope(t, "") }

// launch runs `omac <args>` in workdir. When the session picker asks, it
// calls onPrompt and answers with choice. It returns the exit code, what
// the terminal showed and what omac reported on stderr.
func (f *dataFixture) launch(t *testing.T, choice string, onPrompt func(), args ...string) (code int, screen, stderr string) {
	t.Helper()
	master, slave := openTestPTY(t)
	errFile, err := os.CreateTemp(t.TempDir(), "stderr-*")
	if err != nil {
		t.Fatal(err)
	}
	defer errFile.Close()
	var (
		mu       sync.Mutex
		shown    bytes.Buffer
		prompted = make(chan struct{})
		once     sync.Once
		drained  = make(chan struct{})
	)
	go func() {
		defer close(drained)
		buf := make([]byte, 4096)
		for {
			n, err := master.Read(buf)
			mu.Lock()
			shown.Write(buf[:n])
			asked := strings.Contains(shown.String(), "Select a session")
			ended := strings.Contains(shown.String(), endOfScreen)
			mu.Unlock()
			if asked {
				once.Do(func() { close(prompted) })
			}
			if ended || err != nil {
				return
			}
		}
	}()
	env := &Env{Version: "test", Workdir: f.workdir, Stdin: slave, Stdout: slave, Stderr: errFile}
	done := make(chan int, 1)
	go func() { done <- commands()[args[0]].Run(args[1:], env) }()
	timeout := time.After(time.Minute)
	select {
	case <-prompted:
		if onPrompt != nil {
			onPrompt()
		}
		if _, err := master.Write([]byte(choice + "\n")); err != nil {
			t.Fatal(err)
		}
		select {
		case code = <-done:
		case <-timeout:
			t.Fatal("launch did not finish")
		}
	case code = <-done:
	case <-timeout:
		t.Fatal("launch did not finish")
	}
	// On macOS closing the terminal drops what the reader has not taken
	// yet, so the reader first reads up to a mark written after omac's output.
	if _, err := slave.WriteString(endOfScreen); err != nil {
		t.Fatal(err)
	}
	select {
	case <-drained:
	case <-timeout:
		t.Fatal("terminal output did not end")
	}
	slave.Close()
	printed, err := os.ReadFile(errFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	screen, _, _ = strings.Cut(shown.String(), endOfScreen)
	return code, screen, string(printed)
}

const endOfScreen = "[end of the test terminal]"

var ansiEscape = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func pickedTitle(screen, n string) string {
	for _, line := range strings.Split(ansiEscape.ReplaceAllString(screen, ""), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 2 && fields[0] == n && strings.HasPrefix(fields[len(fields)-2], "ses_") {
			return fields[len(fields)-1]
		}
	}
	return ""
}

func (f *dataFixture) capturedArgs(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.captured, "args"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

// capturedFlag is the value of the launcher flag name before `--`.
func (f *dataFixture) capturedFlag(t *testing.T, name string) string {
	t.Helper()
	args := f.capturedArgs(t)
	for i, arg := range args {
		if arg == "--" {
			break
		}
		if arg == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func (f *dataFixture) capturedInnerArgs(t *testing.T) []string {
	t.Helper()
	args := f.capturedArgs(t)
	for i, arg := range args {
		if arg == "--" && i+1 < len(args) && args[i+1] == f.agent {
			return args[i+2:]
		}
	}
	t.Fatal("agent not launched:", args)
	return nil
}

func (f *dataFixture) launched(t *testing.T) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join(f.captured, "args"))
	return err == nil
}

func unsetEnv(t *testing.T, name string) {
	t.Helper()
	t.Setenv(name, "")
	if err := os.Unsetenv(name); err != nil {
		t.Fatal(err)
	}
}

func TestLaunchDataOnce(t *testing.T) {
	f := newDataFixture(t)
	dbA := f.dbA
	code, screen, stderr := f.launch(t, "1", func() { f.setUserScope(t, "global") }, "resume", "--inner", f.agent)
	if code != ExitOK {
		t.Fatalf("resume = %d\n%s\n%s", code, screen, stderr)
	}
	resolutions, selectedTitle, openedDB := f.resolutions, pickedTitle(screen, "1"), f.capturedFlag(t, "--data-db")
	if resolutions != 1 || selectedTitle != "A" || openedDB != dbA {
		t.Fatal(resolutions, selectedTitle, openedDB)
	}
}

func TestResumeDataHandoff(t *testing.T) {
	t.Run("user default changes during selection", func(t *testing.T) {
		f := newDataFixture(t)
		code, screen, stderr := f.launch(t, "1", func() { f.setUserScope(t, "global") }, "resume", "--inner", f.agent)
		if code != ExitOK {
			t.Fatalf("resume = %d\n%s\n%s", code, screen, stderr)
		}
		innerArgs := f.capturedInnerArgs(t)
		if !slices.Equal(innerArgs, []string{"--session", "ses_a"}) {
			t.Fatal(innerArgs)
		}
		checks := map[string]string{"--data-dir": f.dirA, "--data-workdir": f.workdir, "--data-db": f.dbA}
		for name, want := range checks {
			if got := f.capturedFlag(t, name); got != want {
				t.Errorf("%s = %q, want %q", name, got, want)
			}
		}
		if !slices.Contains(f.capturedArgs(t), "--data-isolated") {
			t.Error("--data-isolated missing:", f.capturedArgs(t))
		}
	})

	for _, tc := range []struct {
		name    string
		deny    bool
		refusal string // empty: the agent starts
	}{
		{name: "unchanged policy starts the agent"},
		{name: "policy tightened during selection", deny: true, refusal: "also hides this workdir's data folder"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDataFixture(t)
			t.Setenv(realSandboxEnv, "1")
			onPrompt := func() {
				if tc.deny {
					stageProfile(t, f.home, f.profile(f.dirA))
				}
			}
			var code int
			var screen, stderr string
			sandbox := sandboxStderr(t, func() { code, screen, stderr = f.launch(t, "1", onPrompt, "resume", "--inner", f.agent) })
			f.wantStart(t, tc.refusal, code, screen, stderr, sandbox)
		})
	}
}

// TestChosenDatabaseFilteredOut: a global launch picks a session in the
// database OPENCODE_DB names. When the profile stops passing OPENCODE_DB
// before the start, the agent would open the default database instead, so
// the sandbox refuses to start it.
func TestChosenDatabaseFilteredOut(t *testing.T) {
	for _, tc := range []struct {
		name    string
		drop    bool
		refusal string // empty: the agent starts
	}{
		{name: "OPENCODE_DB still passed"},
		{name: "OPENCODE_DB dropped during selection", drop: true, refusal: "opencode/opencode.db\" (OPENCODE_DB unset), but this launch reads its sessions from"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDataFixture(t)
			t.Setenv(realSandboxEnv, "1")
			review := filepath.Join(f.hostData, "opencode", "review.db")
			f.addSession(t, openCodeTestDB(t, review), "ses_r", "", "R", 100)
			withOpenCodeDB("review.db")(t, f)
			onPrompt := func() {
				if tc.drop {
					stageProfile(t, f.home, f.profile(""))
				}
			}
			var code int
			var screen, stderr string
			sandbox := sandboxStderr(t, func() {
				code, screen, stderr = f.launch(t, "1", onPrompt, "resume", "--data-scope", "global", "--inner", f.agent)
			})
			if pickedTitle(screen, "1") != "R" {
				t.Fatalf("picked %q, want R from %s\n%s", pickedTitle(screen, "1"), review, screen)
			}
			f.wantStart(t, tc.refusal, code, screen, stderr, sandbox)
		})
	}
}

// sandboxStderr runs launch and returns what omac's sandbox, a child that
// writes to this process's stderr, printed meanwhile.
func sandboxStderr(t *testing.T, launch func()) string {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "sandbox-stderr")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	saved := os.Stderr
	os.Stderr = file
	defer func() { os.Stderr = saved }()
	launch()
	printed, err := os.ReadFile(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(printed)
}

// wantStart checks that the agent started when refusal is empty, and
// otherwise that omac's sandbox refused it for that reason.
func (f *dataFixture) wantStart(t *testing.T, refusal string, code int, screen, stderr, sandbox string) {
	t.Helper()
	_, err := os.Stat(f.marker)
	if started := err == nil; started != (refusal == "") || (code == ExitOK) != (refusal == "") {
		t.Fatalf("agent started = %v, exit %d; want started %v\n%s\n%s\n%s", started, code, refusal == "", screen, stderr, sandbox)
	}
	if !strings.Contains(sandbox, refusal) {
		t.Fatalf("sandbox did not refuse for %q:\n%s", refusal, sandbox)
	}
}

// TestContinueExistingOnly: continue and resume start the agent only with a
// main session of the workdir that the launch's own database still holds
// right before the start.
func TestContinueExistingOnly(t *testing.T) {
	const refused = -1
	for _, tc := range []struct {
		name     string
		setup    func(t *testing.T, f *dataFixture)
		args     []string
		choice   string
		onPrompt func(t *testing.T, f *dataFixture)
		code     int // refused: any code but ExitOK
		session  string
		message  string
		// olderChats is whether the output names the way to the chats in
		// the host's data.
		olderChats bool
	}{
		{name: "continue picks the newest main session", args: []string{"continue"}, session: "ses_new",
			setup: func(t *testing.T, f *dataFixture) {
				f.addSession(t, f.a, "ses_new", "", "new", 300)
				f.addSession(t, f.a, "ses_child", "ses_new", "child", 900)
			}},
		{name: "continue -s an existing session", args: []string{"continue", "-s", "ses_a"}, session: "ses_a"},
		{name: "missing id", args: []string{"continue", "-s", "ses_missing"}, code: refused, message: "ses_missing", olderChats: true},
		{name: "missing id in the host's data", args: []string{"continue", "--data-scope", "global", "-s", "ses_missing"}, code: refused, message: "ses_missing"},
		{name: "id only in the host's database", args: []string{"continue", "-s", "ses_b"}, code: refused, message: "ses_b", olderChats: true,
			setup: func(t *testing.T, f *dataFixture) { f.addSession(t, f.b, "ses_b", "", "B", 300) }},
		{name: "id of another folder", args: []string{"continue", "-s", "ses_f"}, code: refused, message: "ses_f", olderChats: true,
			setup: func(t *testing.T, f *dataFixture) {
				execSQL(t, f.a, `INSERT INTO session_v2 (id, project_id, parent_id, slug, directory, title, version, time_created, time_updated)
					VALUES ('ses_f', 'p', NULL, 's', '/elsewhere', 'F', 'v', 0, 999)`)
			}},
		{name: "child id", args: []string{"continue", "-s", "ses_child"}, code: refused, message: "ses_child", olderChats: true,
			setup: func(t *testing.T, f *dataFixture) { f.addSession(t, f.a, "ses_child", "ses_a", "child", 300) }},
		{name: "session deleted after the selection", args: []string{"resume"}, choice: "1", code: refused, message: "no longer",
			onPrompt: func(t *testing.T, f *dataFixture) { execSQL(t, f.a, "DELETE FROM session_v2 WHERE id = 'ses_a'") }},
		{name: "newer session after the selection", args: []string{"resume"}, choice: "1", session: "ses_a",
			onPrompt: func(t *testing.T, f *dataFixture) { f.addSession(t, f.a, "ses_newer", "", "newer", 999) }},
		{name: "cancelled picker", args: []string{"resume"}, choice: "", code: ExitOK},
		{name: "empty list", args: []string{"resume"}, code: ExitOK, message: "No resumable sessions", olderChats: true,
			setup: func(t *testing.T, f *dataFixture) { execSQL(t, f.a, "DELETE FROM session_v2") }},
		{name: "empty list in the host's data", args: []string{"resume", "--data-scope", "global"}, code: ExitOK, message: "No resumable sessions",
			setup: func(t *testing.T, f *dataFixture) { execSQL(t, f.b, "DELETE FROM session_v2") }},
		{name: "nothing to continue", args: []string{"continue"}, code: refused, message: "no session to continue", olderChats: true,
			setup: func(t *testing.T, f *dataFixture) { execSQL(t, f.a, "DELETE FROM session_v2") }},
		{name: "session chosen after --", args: []string{"continue", "--", "--session", "ses_a"}, code: ExitMisuse, message: "--session"},
		{name: "continue flag after --", args: []string{"resume", "--", "-c"}, code: ExitMisuse, message: "-c"},
		{name: "continue without a history", args: []string{"continue", "--data-scope", "global"}, code: refused, message: "no OpenCode history",
			setup: withOpenCodeDB("")},
		{name: "resume without a history", args: []string{"resume", "--data-scope", "global"}, code: refused, message: "no OpenCode history",
			setup: withOpenCodeDB(":memory:")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDataFixture(t)
			if tc.setup != nil {
				tc.setup(t, f)
			}
			var onPrompt func()
			if tc.onPrompt != nil {
				onPrompt = func() { tc.onPrompt(t, f) }
			}
			args := slices.Clone(tc.args)
			passThrough := slices.Index(args, "--")
			if passThrough < 0 {
				passThrough = len(args)
			}
			args = slices.Insert(args, passThrough, "--inner", f.agent)
			code, screen, stderr := f.launch(t, tc.choice, onPrompt, args...)
			if tc.code == refused && code == ExitOK || tc.code != refused && code != tc.code {
				t.Fatalf("exit %d, want %d\n%s\n%s", code, tc.code, screen, stderr)
			}
			if !strings.Contains(screen+stderr, tc.message) {
				t.Errorf("output does not mention %q:\n%s\n%s", tc.message, screen, stderr)
			}
			if strings.Contains(screen+stderr, "--data-scope global to see them") != tc.olderChats {
				t.Errorf("way to the older chats shown = %v, want %v:\n%s\n%s", !tc.olderChats, tc.olderChats, screen, stderr)
			}
			if _, err := os.Stat(f.hostOpenCode); err == nil {
				t.Error("the lookup ran the host's opencode")
			}
			if tc.session == "" {
				if f.launched(t) {
					t.Fatal("agent launched:", f.capturedArgs(t))
				}
				return
			}
			if got := f.capturedInnerArgs(t); !slices.Equal(got, []string{"--session", tc.session}) {
				t.Fatalf("agent args = %v, want --session %s", got, tc.session)
			}
		})
	}
}

// withOpenCodeDB lets value through the sandbox profile as OPENCODE_DB.
func withOpenCodeDB(value string) func(t *testing.T, f *dataFixture) {
	return func(t *testing.T, f *dataFixture) {
		t.Setenv("OPENCODE_DB", value)
		stageProfile(t, f.home, `{"workdir": {"access": "readwrite"}, "environment": {"allow_vars": ["OMAC_*", "OPENCODE_DB"]}}`)
	}
}

// TestOpenCodeHintRoundTrip: the exit hint names a session only when the
// launch's database confirms exactly one this launch resumed or the agent
// reported, and both forms of the hint bring a user in another folder back
// to the same data.
func TestOpenCodeHintRoundTrip(t *testing.T) {
	f := newDataFixture(t)
	f.addSession(t, f.a, "ses_child", "ses_a", "child", 900)
	f.addSession(t, f.a, "ses_new", "", "new", 300)
	f.addSession(t, f.a, "ses_other", "", "other", 200)
	f.addSession(t, f.b, "ses_b", "", "B", 300)
	srcA := appdata.Source{Dir: f.dirA, DBPath: f.dbA, ReaderRoot: f.dirA, Isolated: true}
	continueA := "To resume this session: " + openCodeHint(f.workdir, nil, "ses_a")
	resumeA := "To resume a session of this folder: " + openCodeHint(f.workdir, nil, "")

	fifoDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(fifoDir, "opencode"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(fifoDir, "opencode", "opencode.db"), 0o600); err != nil {
		t.Fatal(err)
	}
	unreadable := appdata.Source{Dir: fifoDir, DBPath: filepath.Join(fifoDir, "opencode", "opencode.db"), ReaderRoot: fifoDir, Isolated: true}
	lockedDir := t.TempDir()
	locked := appdata.Source{Dir: lockedDir, DBPath: lockedOpenCodeDB(t, lockedDir), ReaderRoot: lockedDir, Isolated: true}

	for _, tc := range []struct {
		name, resumed string
		reported      []string
		incomplete    bool
		flags         []string
		src           *appdata.Source
		want          string
		lookupErr     string
	}{
		{name: "resumed session and a subagent's report", resumed: "ses_a", reported: []string{"ses_child"}, want: continueA},
		{name: "reported new session", reported: []string{"ses_new"}, want: "To resume this session: " + openCodeHint(f.workdir, nil, "ses_new")},
		{name: "no report names no newest session", want: resumeA},
		{name: "two main sessions reported", reported: []string{"ses_new", "ses_other"}, want: resumeA},
		{name: "resumed and a new main session", resumed: "ses_a", reported: []string{"ses_new"}, want: resumeA},
		{name: "report from another database", reported: []string{"ses_b"}, want: resumeA},
		{name: "too many reports", reported: []string{"ses_new"}, incomplete: true, want: resumeA},
		{name: "lookup fails", resumed: "ses_a", src: &unreadable, lookupErr: "not a regular file"},
		{name: "database locked by another process", resumed: "ses_a", src: &locked, lookupErr: "database is locked"},
		{name: "flags of the invocation", resumed: "ses_a", flags: []string{"--sandbox", "'my box'", "--data-scope", "workdir"},
			want: "To resume this session: omac --workdir " + shellQuote(f.workdir) + " continue --sandbox 'my box' --data-scope workdir -s 'ses_a'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := srcA
			if tc.src != nil {
				src = *tc.src
			}
			env, stderr := launchTestEnv(t, f.workdir)
			start := time.Now()
			printOpenCodeHint(env, src, false, tc.flags, tc.resumed, tc.reported, !tc.incomplete)
			got := strings.TrimSpace(stderr())
			if tc.lookupErr != "" {
				if !strings.HasPrefix(got, "No resume hint: OpenCode session lookup: ") || !strings.Contains(got, tc.lookupErr) || strings.Contains(got, "To resume") {
					t.Fatalf("output = %q, want the lookup error naming %q and no hint", got, tc.lookupErr)
				}
			} else if got != tc.want {
				t.Fatalf("hint = %q\nwant   %q", got, tc.want)
			}
			if elapsed := time.Since(start); elapsed > hintTimeout+time.Second {
				t.Fatalf("hint took %v, longer than its timeout %v", elapsed, hintTimeout)
			}
		})
	}

	b := t.TempDir()
	hintOf := func(t *testing.T, args ...string) string {
		t.Helper()
		f.resolutions = 0
		os.Remove(filepath.Join(f.captured, "args"))
		code, screen, stderr := f.launch(t, "", nil, append(args, "--inner", f.agent)...)
		if code != ExitOK {
			t.Fatalf("%v = %d\n%s\n%s", args, code, screen, stderr)
		}
		_, hint, _ := strings.Cut(stderr, "\nTo resume ")
		return "To resume " + strings.TrimSpace(hint)
	}

	t.Run("continue hint from another folder", func(t *testing.T) {
		hint := hintOf(t, "continue", "-s", "ses_a")
		if hint != continueA {
			t.Fatalf("hint = %q, want %q", hint, continueA)
		}
		f.resolutions = 0
		os.Remove(filepath.Join(f.captured, "args"))
		if code, out := runOmacFrom(t, b, append(hintArgs(t, hint), "--inner", f.agent)...); code != ExitOK {
			t.Fatalf("%s = %d\n%s", hint, code, out)
		}
		if got := f.capturedInnerArgs(t); !slices.Equal(got, []string{"--session", "ses_a"}) || f.capturedFlag(t, "--data-db") != f.dbA {
			t.Fatal(got, f.capturedFlag(t, "--data-db"))
		}
	})

	t.Run("scope only when passed", func(t *testing.T) {
		if hint := hintOf(t, "continue", "--data-scope", "workdir", "-s", "ses_a"); !strings.Contains(hint, " continue --data-scope workdir -s ") {
			t.Fatalf("hint = %q, want the scope this invocation passed", hint)
		}
	})

	t.Run("no-sandbox hint from another folder", func(t *testing.T) {
		f.setUserScope(t, "")
		t.Cleanup(func() { f.setUserScope(t, "workdir") })
		hint := hintOf(t, "continue", "--no-sandbox", "-s", "ses_b")
		if want := "To resume this session: " + openCodeHint(f.workdir, []string{"--no-sandbox"}, "ses_b"); hint != want {
			t.Fatalf("hint = %q, want %q", hint, want)
		}
		f.resolutions = 0
		os.Remove(f.marker)
		if code, out := runOmacFrom(t, b, append(hintArgs(t, hint), "--inner", f.agent)...); code != ExitOK {
			t.Fatalf("%s = %d\n%s", hint, code, out)
		}
		if got := f.agentArgs(t); !slices.Equal(got, []string{"--session", "ses_b"}) {
			t.Fatalf("agent args = %v, want --session ses_b from the host's data", got)
		}
	})

	t.Run("start -s names no session it did not resume", func(t *testing.T) {
		if hint := hintOf(t, "start", "-s", "ses_a"); hint != resumeA {
			t.Fatalf("hint = %q, want %q", hint, resumeA)
		}
	})

	t.Run("resume hint from another folder", func(t *testing.T) {
		f.resolutions = 0
		os.Remove(filepath.Join(f.captured, "args"))
		code, out := runOmacFrom(t, b, hintArgs(t, resumeA)...)
		if code != ExitOK || !strings.Contains(out, "ses_a") || !strings.Contains(out, "ses_new") || strings.Contains(out, "ses_b") || f.launched(t) {
			t.Fatalf("%s = %d\n%s", resumeA, code, out)
		}
	})

	t.Run("hint keeps the agent's exit code", func(t *testing.T) {
		t.Setenv(realSandboxEnv, "1")
		failing := filepath.Join(f.workdir, "failing-agent")
		if err := os.WriteFile(failing, []byte("#!/bin/sh\nexit 3\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		f.resolutions = 0
		code, screen, stderr := f.launch(t, "", nil, "start", "--inner", failing)
		if code != 3 || !strings.Contains(stderr, resumeA) {
			t.Fatalf("exit %d, want 3 with %q\n%s\n%s", code, resumeA, screen, stderr)
		}
	})
}

func (f *dataFixture) agentArgs(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(f.marker)
	if err != nil {
		t.Fatal("agent did not run:", err)
	}
	return strings.Fields(string(data))
}

func TestHintFlags(t *testing.T) {
	for _, tc := range []struct {
		opts launchOpts
		want []string
	}{
		{launchOpts{}, nil},
		{launchOpts{noSandbox: true, profile: "box"}, []string{"--no-sandbox"}},
		{launchOpts{profile: "my box"}, []string{"--sandbox", "'my box'"}},
		{launchOpts{policyProfile: new("strict")}, []string{"--profile", "'strict'"}},
		{launchOpts{profile: "box", dataScope: new("global")}, []string{"--sandbox", "'box'", "--data-scope", "global"}},
	} {
		if got := hintFlags(tc.opts); !slices.Equal(got, tc.want) {
			t.Errorf("hintFlags(%+v) = %q, want %q", tc.opts, got, tc.want)
		}
	}
}

// A hint for a workdir whose name a shell would split or expand still leads
// back to that workdir's data.
func TestOpenCodeHintUnusualWorkdir(t *testing.T) {
	f := newDataFixtureIn(t, "omac data $HOME ?#%'-")
	code, screen, stderr := f.launch(t, "", nil, "continue", "-s", "ses_a", "--inner", f.agent)
	if code != ExitOK {
		t.Fatalf("continue = %d\n%s\n%s", code, screen, stderr)
	}
	_, hint, _ := strings.Cut(stderr, "\nTo resume ")
	hint = "To resume " + strings.TrimSpace(hint)
	f.resolutions = 0
	os.Remove(filepath.Join(f.captured, "args"))
	if code, out := runOmacFrom(t, t.TempDir(), append(hintArgs(t, hint), "--inner", f.agent)...); code != ExitOK {
		t.Fatalf("%s = %d\n%s", hint, code, out)
	}
	if got := f.capturedFlag(t, "--data-workdir"); got != f.workdir || f.capturedFlag(t, "--data-db") != f.dbA {
		t.Fatalf("hint %q led to workdir %q and database %q, want %q and %q", hint, got, f.capturedFlag(t, "--data-db"), f.workdir, f.dbA)
	}
}

// hintArgs returns the arguments a shell passes to omac for a printed hint.
func hintArgs(t *testing.T, hint string) []string {
	t.Helper()
	_, args, ok := strings.Cut(hint, ": omac ")
	if !ok {
		t.Fatalf("not a hint: %q", hint)
	}
	out, err := exec.Command("/bin/sh", "-c", `printf '%s\0' `+args).Output()
	if err != nil {
		t.Fatalf("a shell cannot read the hint %q: %v", hint, err)
	}
	return strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
}

func TestOpenCodeDefaultDB(t *testing.T) {
	for _, tc := range []struct {
		inner []string
		want  string
	}{
		{[]string{"opencode"}, "opencode.db"},
		{[]string{"/usr/local/bin/opencode", "serve"}, "opencode.db"},
		{[]string{"bunx", "opencode-ai@latest"}, "opencode.db"},
		{[]string{"bunx", "opencode-ai@beta"}, "opencode.db"},
		{[]string{"npx", "-y", "opencode-ai@2.5.1"}, "opencode.db"},
		{[]string{"env", "A=1", "bunx", "@opencode/cli@v2"}, "opencode.db"},
		{[]string{"bunx", "opencode-ai@^2.5"}, "opencode.db"},
		{[]string{"bunx", "opencode-ai@~2.5"}, "opencode.db"},
		{[]string{"bunx", "opencode-ai@2.x"}, "opencode.db"},
		{[]string{"bunx", "opencode-ai@2.1.4+build.7"}, "opencode.db"},
		{[]string{"bunx", "opencode-ai@2.1.4+build-7"}, "opencode.db"},
		{[]string{"npx", "--package=opencode-ai@>=2.5", "opencode"}, "opencode.db"},
		{[]string{"bunx", "opencode-ai@0.0.0-dev-202601011200"}, ""},
		{[]string{"bunx", "opencode-ai@2.1.0-rc.1"}, ""},
		{[]string{"bunx", "opencode-ai@2.1-rc"}, ""},
		{[]string{"pnpm", "dlx", "opencode@dev"}, ""},
		{[]string{"bunx", "@opencode/cli@next"}, ""},
	} {
		if got := openCodeDefaultDB(tc.inner); got != tc.want {
			t.Errorf("openCodeDefaultDB(%v) = %q, want %q", tc.inner, got, tc.want)
		}
	}
}

func TestChildOpenCodeDB(t *testing.T) {
	oc, _ := config.LookupHarness("opencode")
	policy := func(allow, deny []string) sandboxPlan {
		return sandboxPlan{Native: true, Policy: &sandboxprofile.Profile{Environment: sandboxprofile.Environment{AllowVars: allow, DenyVars: deny}}}
	}
	t.Setenv("OPENCODE_DB", "review.db")
	for _, tc := range []struct {
		name     string
		plan     sandboxPlan
		filtered bool
		want     *string
	}{
		{"without the sandbox", sandboxPlan{}, false, new("review.db")},
		{"allowed", policy([]string{"OPENCODE_DB"}, nil), true, new("review.db")},
		{"not allowed", policy([]string{"OMAC_*"}, nil), true, nil},
		{"denied", policy([]string{"*"}, []string{"OPENCODE_*"}), true, nil},
		{"policy not loaded", sandboxPlan{Native: true}, true, nil},
	} {
		got := childVar("OPENCODE_DB", oc, tc.plan, tc.filtered)
		if (got == nil) != (tc.want == nil) || got != nil && *got != *tc.want {
			t.Errorf("%s: childVar = %v, want %v", tc.name, got, tc.want)
		}
	}
	unsetEnv(t, "OPENCODE_DB")
	if got := childVar("OPENCODE_DB", oc, sandboxPlan{}, false); got != nil {
		t.Errorf("unset OPENCODE_DB reaches the agent as %q", *got)
	}
	t.Setenv("OPENCODE_DB", "")
	if got := childVar("OPENCODE_DB", oc, sandboxPlan{}, false); got == nil || *got != "" {
		t.Errorf("empty OPENCODE_DB = %v, want the empty value", got)
	}
}

// TestOpenCodeLookupWithoutSandbox: continue --no-sandbox and its exit hint
// read the sessions on a host where omac's sandbox cannot start, while a
// sandboxed launch there gets the error.
func TestOpenCodeLookupWithoutSandbox(t *testing.T) {
	root := t.TempDir()
	dbPath := filepath.Join(root, "opencode", "opencode.db")
	openCodeTestDB(t, dbPath, "ses_own").Close()
	t.Setenv("PATH", t.TempDir())
	t.Setenv("HOME", "")
	oc, _ := config.LookupHarness("opencode")

	for _, noSandbox := range []bool{true, false} {
		env, stderr := launchTestEnv(t, readerWorkdir)
		opts := launchOpts{label: "continue", harness: oc, noSandbox: noSandbox}
		launch, code := selectOpenCodeSession(env, &opts, lookupUnconfined(sandboxPlan{Native: true}, noSandbox), root, dbPath, "")
		switch {
		case noSandbox && (!launch || opts.sessionID != "ses_own" || !slices.Equal(opts.innerArgs, []string{"--session", "ses_own"})):
			t.Errorf("continue --no-sandbox = %v, %d, session %q, args %q\n%s", launch, code, opts.sessionID, opts.innerArgs, stderr())
		case !noSandbox && (launch || code != ExitIOError || !strings.Contains(stderr(), "OpenCode session lookup")):
			t.Errorf("sandboxed continue without a sandbox backend = %v, %d\n%s", launch, code, stderr())
		}
	}

	env, stderr := launchTestEnv(t, readerWorkdir)
	printOpenCodeHint(env, appdata.Source{DBPath: dbPath, ReaderRoot: root}, true, []string{"--no-sandbox"}, "ses_own", nil, true)
	if want := "To resume this session: " + openCodeHint(readerWorkdir, []string{"--no-sandbox"}, "ses_own"); strings.TrimSpace(stderr()) != want {
		t.Errorf("hint = %q, want %q", stderr(), want)
	}

	t.Run("a lookup that waits is abandoned", func(t *testing.T) {
		lockedRoot := t.TempDir()
		lockedDB := lockedOpenCodeDB(t, lockedRoot)
		limit := openCodeReaderTimeout
		openCodeReaderTimeout = 100 * time.Millisecond
		t.Cleanup(func() { openCodeReaderTimeout = limit })
		if _, err := readOpenCode(t.Context(), true, lockedRoot, lockedDB, readerWorkdir); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("lookup in a locked database = %v, want the time limit", err)
		}
	})

	fifoRoot := t.TempDir()
	fifo := filepath.Join(fifoRoot, "opencode", "opencode.db")
	if err := os.Mkdir(filepath.Dir(fifo), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	env, stderr = launchTestEnv(t, readerWorkdir)
	printOpenCodeHint(env, appdata.Source{DBPath: fifo, ReaderRoot: fifoRoot}, true, []string{"--no-sandbox"}, "ses_own", nil, true)
	if got := strings.TrimSpace(stderr()); !strings.HasPrefix(got, "No resume hint: OpenCode session lookup: ") || !strings.Contains(got, "not a regular file") {
		t.Errorf("output for an unreadable database = %q, want the lookup error and no hint", got)
	}
}

// TestCheckLookupSource: a session lookup in the host's data opens only a
// database the agent may already use, never a folder holding a home folder.
func TestCheckLookupSource(t *testing.T) {
	home := physicalPath(t, t.TempDir())
	t.Setenv("HOME", home)
	oc, _ := config.LookupHarness("opencode")
	base := filepath.Join(home, ".local", "share")
	custom := filepath.Join(physicalPath(t, t.TempDir()), "dbs", "review.db")
	inHome := filepath.Join(home, "dbs", "review.db")
	inDataHomeOmac := filepath.Join(base, "omac", "dbs", "review.db")
	global := func(db string) appdata.Source {
		return appdata.Source{Dir: base, DBPath: db, ReaderRoot: filepath.Dir(db)}
	}
	native := func(filesystem sandboxprofile.Filesystem) sandboxPlan {
		return sandboxPlan{Native: true, Policy: &sandboxprofile.Profile{Filesystem: filesystem}}
	}
	for _, tc := range []struct {
		name      string
		src       appdata.Source
		plan      sandboxPlan
		noSandbox bool
		refused   string
	}{
		{name: "the harness's own data folder", src: global(filepath.Join(base, "opencode", "opencode.db")), plan: native(sandboxprofile.Filesystem{})},
		{name: "workdir data folder", src: appdata.Source{Dir: base + "/omac/x", DBPath: base + "/omac/x/opencode/opencode.db", ReaderRoot: base + "/omac/x", Isolated: true}},
		{name: "granted by the profile", src: global(custom), plan: native(sandboxprofile.Filesystem{Allow: []string{filepath.Dir(custom)}})},
		{name: "without the sandbox", src: global(custom), noSandbox: true},
		{name: "not granted", src: global(custom), plan: native(sandboxprofile.Filesystem{}), refused: "does not let the agent"},
		{name: "granted but denied", src: global(custom), plan: native(sandboxprofile.Filesystem{Allow: []string{filepath.Dir(custom)}, Deny: []string{custom}}), refused: custom + " is blocked in the sandbox"},
		{name: "granted but the home folder is denied", src: global(inHome), plan: native(sandboxprofile.Filesystem{Allow: []string{filepath.Dir(inHome)}, Deny: []string{"~"}}), refused: "~ is blocked in the sandbox"},
		{name: "granted but its name is denied", src: global(custom), plan: native(sandboxprofile.Filesystem{Allow: []string{filepath.Dir(custom)}, Deny: []string{"*.db"}}), refused: "*.db is blocked in the sandbox"},
		{name: "granted but protected by the baseline", src: global(inDataHomeOmac), plan: native(sandboxprofile.Filesystem{Allow: []string{base}}), refused: "omac is blocked in the sandbox"},
		{name: "external launcher", src: global(custom), plan: sandboxPlan{}, refused: "custom launcher"},
		{name: "database in the home folder", src: global(filepath.Join(home, "review.db")), noSandbox: true, refused: "home folder"},
		{name: "database above the home folder", src: global(filepath.Join(filepath.Dir(home), "review.db")), noSandbox: true, refused: "home folder"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.plan.Data = tc.src
			err := checkLookupSource(&Env{Workdir: t.TempDir()}, tc.plan, oc, tc.noSandbox)
			if tc.refused == "" && err != nil || tc.refused != "" && (err == nil || !strings.Contains(err.Error(), tc.refused)) {
				t.Fatalf("checkLookupSource = %v, want refusal %q", err, tc.refused)
			}
		})
	}
}

func TestPrepareDataDirs(t *testing.T) {
	oc, _ := config.LookupHarness("opencode")
	base := t.TempDir()
	grants, err := prepareDataDirs(appdata.Source{Dir: base}, oc, "/projects/a")
	if err != nil || !slices.Equal(grants, []string{filepath.Join(base, "opencode"), filepath.Join(base, "opentui")}) {
		t.Fatalf("global grants = %v, %v", grants, err)
	}
	own := appdata.WorkdirDataDir(base, "/projects/a")
	grants, err = prepareDataDirs(appdata.Source{Dir: own, Isolated: true}, oc, "/projects/a")
	if err != nil || grants != nil {
		t.Fatalf("workdir grants = %v, %v; want none from the launcher", grants, err)
	}
	if named, err := os.ReadFile(filepath.Join(filepath.Dir(own), "workdir")); err != nil || string(named) != "/projects/a\n" {
		t.Errorf("file naming the workdir = %q, %v", named, err)
	}
	for _, dir := range []string{filepath.Join(base, "opencode"), filepath.Join(base, "opentui"), own, filepath.Join(base, "omac")} {
		if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
			t.Errorf("%s not created private: %v %v", dir, info, err)
		}
	}
}

func TestDataScopeFlag(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want *string
		ok   bool
	}{
		{nil, nil, true},
		{[]string{"--data-scope", "global"}, new("global"), true},
		{[]string{"--data-scope=workdir"}, new("workdir"), true},
		{[]string{"--data-scope", "shared"}, nil, false},
		{[]string{"--data-scope="}, nil, false},
	} {
		opts, code := parseLaunchArgs("start", tc.args, devnullEnv(t))
		if (code == ExitOK) != tc.ok || tc.ok && !reflect.DeepEqual(opts.dataScope, tc.want) {
			t.Errorf("start %v: code %d, scope %v", tc.args, code, opts.dataScope)
		}
		parsed, ok := parseServeArgs(tc.args, devnullEnv(t))
		if ok != tc.ok || tc.ok && !reflect.DeepEqual(parsed.dataScope, tc.want) {
			t.Errorf("serve %v: ok %v, scope %v", tc.args, ok, parsed.dataScope)
		}
	}
	if _, ok := parseServeArgs([]string{"--no-inner", "--data-scope", "global"}, devnullEnv(t)); ok {
		t.Error("serve accepted --data-scope with --no-inner")
	}
}

// TestDataScopeRefusals: a launch that cannot keep the data it was asked to
// keep stops before any session lookup and before any data folder exists.
func TestDataScopeRefusals(t *testing.T) {
	pinDevBuild := func(t *testing.T, f *dataFixture) { f.setInnerCmd(t, "bunx, opencode-ai@0.0.0-dev-202601011200") }
	const noDataFolder = "cannot give the agent a data folder of its own; "
	for _, tc := range []struct {
		name    string
		setup   func(t *testing.T, f *dataFixture)
		args    []string
		message string
		absent  string
	}{
		{name: "explicit workdir without omac's sandbox", args: []string{"continue", "--no-sandbox", "--data-scope", "workdir"}, message: noDataFolder},
		{name: "explicit workdir for classic serve", args: []string{"serve", "opencode", "--data-scope", "workdir"}, message: noDataFolder},
		{name: "user's workdir in desktop learn mode", args: []string{"serve", "opencode", "--for-opencode-desktop", "--learn"}, message: noDataFolder},
		{name: "user's workdir without omac's sandbox", args: []string{"resume", "--no-sandbox"}, message: noDataFolder},
		{name: "other agent's resume refused before its list", args: []string{"resume", "claude", "--no-sandbox"}, message: noDataFolder},
		{name: "OpenCode build of an unknown channel", args: []string{"start"}, message: "Pin a release, for example", setup: pinDevBuild},
		{name: "unknown channel behind another refusal", args: []string{"start", "--no-sandbox"}, message: noDataFolder, absent: "Pin a release", setup: pinDevBuild},
		{name: "other database in the workdir scope", args: []string{"continue"}, message: "XDG_DATA_HOME",
			setup: withOpenCodeDB("review.db")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDataFixture(t)
			if err := os.RemoveAll(f.dirA); err != nil {
				t.Fatal(err)
			}
			if tc.setup != nil {
				tc.setup(t, f)
			}
			code, screen, stderr := f.launch(t, "1", nil, tc.args...)
			if code != ExitConfigInvalid || !strings.Contains(stderr, tc.message) || strings.Contains(screen, "Select a session") || f.launched(t) {
				t.Fatalf("exit %d, want %d naming %q before any lookup\n%s\n%s", code, ExitConfigInvalid, tc.message, screen, stderr)
			}
			if tc.absent != "" && strings.Contains(stderr, tc.absent) {
				t.Errorf("refusal mentions %q:\n%s", tc.absent, stderr)
			}
			if _, err := os.Stat(f.dirA); !os.IsNotExist(err) {
				t.Errorf("refused launch left the data folder %s: %v", f.dirA, err)
			}
		})
	}
}

// A lookup that starts no agent creates no data folder.
func TestDataFolderOnlyForALaunch(t *testing.T) {
	f := newDataFixture(t)
	if err := os.RemoveAll(f.dirA); err != nil {
		t.Fatal(err)
	}
	if code, screen, stderr := f.launch(t, "", nil, "resume", "--inner", f.agent); code != ExitOK || !strings.Contains(screen, "No resumable sessions") {
		t.Fatalf("resume = %d\n%s\n%s", code, screen, stderr)
	}
	if _, err := os.Stat(f.dirA); !os.IsNotExist(err) {
		t.Fatalf("resume without a session created %s: %v", f.dirA, err)
	}
	f.resolutions = 0
	if code, screen, stderr := f.launch(t, "", nil, "start", "--inner", f.agent); code != ExitOK || !f.launched(t) {
		t.Fatalf("start = %d\n%s\n%s", code, screen, stderr)
	}
	if info, err := os.Stat(f.dirA); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("start did not create its data folder private: %v %v", info, err)
	}
}

func isDataCheck(option string) bool { return strings.HasPrefix(option, "--data-") }

// TestSharedDataStartsUnchecked: with shared data, omac starts an agent whose
// data it cannot name, and only refuses to search that data for sessions.
func TestSharedDataStartsUnchecked(t *testing.T) {
	dataHome := physicalPath(t, t.TempDir())
	for _, tc := range []struct {
		name, inner       string
		dataHome, profile string
		known             bool
	}{
		{name: "release", inner: "opencode", known: true},
		{name: "unrelated variable", inner: "env, FOO=1, opencode", known: true},
		{name: "pinned pre-release", inner: "bunx, opencode-ai@dev"},
		{name: "other data home", inner: "env, XDG_DATA_HOME=/elsewhere, opencode"},
		{name: "other home", inner: "env, HOME=/elsewhere, opencode"},
		{name: "other database", inner: "env, OPENCODE_DB=/elsewhere/review.db, opencode"},
		{name: "data home blocked by the profile", inner: "opencode", dataHome: dataHome, profile: `{"environment": {"deny_vars": ["XDG_DATA_HOME"]}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDataFixture(t)
			f.setUserScope(t, "")
			f.setInnerCmd(t, tc.inner)
			t.Setenv("XDG_DATA_HOME", tc.dataHome)
			if tc.profile != "" {
				stageProfile(t, f.home, tc.profile)
			}
			bunx := filepath.Join(filepath.SplitList(os.Getenv("PATH"))[0], "bunx")
			if err := os.WriteFile(bunx, []byte("#!/bin/sh\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			for _, command := range [][]string{{"start"}, {"serve", "opencode", "--for-opencode-desktop"}} {
				f.resolutions = 0
				code, out := runOmacFrom(t, f.workdir, command...)
				if code != ExitOK || strings.Contains(out, "To resume ") != (tc.known && command[0] == "start") {
					t.Fatalf("omac %v = %d, want a start and a resume hint only for a known database\n%s", command, code, out)
				}
				args := f.capturedArgs(t)
				if shared := filepath.Join(f.hostData, "opencode"); !slices.Contains(args, shared) {
					t.Errorf("omac %v did not grant %s: %q", command, shared, args)
				}
				if slices.ContainsFunc(args[:slices.Index(args, "--")], isDataCheck) {
					t.Errorf("omac %v had the sandbox check data the launch does not depend on: %q", command, args)
				}
			}
			f.resolutions = 0
			code, out := runOmacFrom(t, f.workdir, "continue", "-s", "ses_a")
			if tc.known {
				if code != ExitOK || !slices.ContainsFunc(f.capturedArgs(t), isDataCheck) {
					t.Fatalf("continue = %d, want a start with checked data\n%s", code, out)
				}
			} else if code != ExitConfigInvalid || !strings.Contains(out, "cannot tell which database") {
				t.Fatalf("continue = %d, want a refusal to guess the database\n%s", code, out)
			}
		})
	}
}

// TestDesktopAndStartShareDataInput: the desktop service and a terminal
// launch in the same folder tell appdata the same, so they find the same
// OpenCode chats.
func TestDesktopAndStartShareDataInput(t *testing.T) {
	workdirData := func(f *dataFixture) []string {
		return []string{"--data-dir", f.dirA, "--data-workdir", f.workdir, "--data-db", f.dbA, "--data-isolated"}
	}
	sharedData := func(f *dataFixture) []string {
		return []string{"--allow", filepath.Join(f.hostData, "opencode"), "--allow", filepath.Join(f.hostData, "opentui")}
	}
	for _, tc := range []struct {
		name        string
		setup       func(t *testing.T, f *dataFixture)
		flags       []string
		desktopOnly bool
		check       func(in appdata.Input) bool
		// handed are the arguments that give omac's sandbox the data.
		handed func(f *dataFixture) []string
	}{
		{name: "default", setup: withoutUserScope, check: func(in appdata.Input) bool { return in.CanIsolate && in.User == nil && in.Flag == nil }, handed: sharedData},
		{name: "user's workdir scope", check: func(in appdata.Input) bool { return in.CanIsolate && in.OpenCodeDB == nil }, handed: workdirData},
		{name: "global", flags: []string{"--data-scope", "global"}, check: func(in appdata.Input) bool { return in.Flag != nil && *in.Flag == "global" }, handed: sharedData},
		{name: "desktop learn mode", setup: withoutUserScope, flags: []string{"--learn"}, desktopOnly: true, check: func(in appdata.Input) bool { return !in.CanIsolate }, handed: sharedData},
		{name: "global with a chosen database", setup: withOpenCodeDB("review.db"), flags: []string{"--data-scope", "global"},
			check: func(in appdata.Input) bool {
				return in.Flag != nil && *in.Flag == "global" && in.OpenCodeDB != nil && *in.OpenCodeDB == "review.db"
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDataFixture(t)
			if tc.setup != nil {
				tc.setup(t, f)
			}
			var inputs []appdata.Input
			resolveData = func(in appdata.Input) (appdata.Source, error) {
				inputs = append(inputs, in)
				return appdata.Resolve(in)
			}
			commands := [][]string{{"serve", "opencode", "--for-opencode-desktop"}}
			if !tc.desktopOnly {
				commands = append(commands, []string{"start"})
			}
			for _, command := range commands {
				args := slices.Concat(command, tc.flags, []string{"--inner", "/bin/true"})
				if code, out := runOmacFrom(t, f.workdir, args...); code != ExitOK {
					t.Fatalf("omac %v = %d\n%s", args, code, out)
				}
				if tc.handed == nil {
					continue
				}
				captured := f.capturedArgs(t)
				options := captured[:slices.Index(captured, "--")]
				for want := range slices.Chunk(tc.handed(f), 2) {
					if !strings.Contains("\n"+strings.Join(options, "\n")+"\n", "\n"+strings.Join(want, "\n")+"\n") {
						t.Errorf("omac %v did not pass %q to the sandbox: %q", args, want, options)
					}
				}
				if slices.ContainsFunc(options, isDataCheck) != slices.ContainsFunc(tc.handed(f), isDataCheck) {
					t.Errorf("omac %v passed the wrong data checks: %q", args, options)
				}
			}
			if len(inputs) != len(commands) || !reflect.DeepEqual(inputs[0], inputs[len(inputs)-1]) || !tc.check(inputs[0]) {
				t.Fatalf("start and desktop disagree or miss the setting:\n%+v", inputs)
			}
		})
	}
}

// TestOpenCodeStatePerWorkdir: OpenCode keeps its prompt history in its state
// folder, so a launch with the workdir's own data hides the shared one.
func TestOpenCodeStatePerWorkdir(t *testing.T) {
	const allow, deny = "--allow\n~/.local/state/opencode\n", "--deny\n~/.local/state/opencode\n"
	for _, command := range [][]string{{"start"}, {"serve", "opencode", "--for-opencode-desktop"}} {
		for _, scope := range []string{"workdir", "global"} {
			t.Run(command[0]+"/"+scope, func(t *testing.T) {
				f := newDataFixture(t)
				want, reject := deny, allow
				if scope == "global" {
					want, reject = allow, deny
				}
				args := slices.Concat(command, []string{"--data-scope", scope, "--inner", "/bin/true"})
				if code, out := runOmacFrom(t, f.workdir, args...); code != ExitOK {
					t.Fatalf("omac %v = %d\n%s", args, code, out)
				}
				captured := f.capturedArgs(t)
				if passed := strings.Join(captured, "\n") + "\n"; !strings.Contains(passed, want) || strings.Contains(passed, reject) {
					t.Errorf("want %q and not %q in the sandbox arguments:\n%s", want, reject, passed)
				}
				if slices.Contains(captured, "--data-state") != (scope == "workdir") {
					t.Errorf("--data-state passed wrongly: %q", captured)
				}
			})
		}
	}
}

// TestDatabaseOutsideTheGrants: a launch never opens a database that the
// sandbox profile does not let the agent use.
func TestDatabaseOutsideTheGrants(t *testing.T) {
	f := newDataFixture(t)
	db := filepath.Join(physicalPath(t, t.TempDir()), "review.db")
	f.addSession(t, openCodeTestDB(t, db), "ses_r", "", "R", 100)
	withOpenCodeDB(db)(t, f)

	code, screen, stderr := f.launch(t, "1", nil, "continue", "--data-scope", "global", "--inner", f.agent)
	if code != ExitConfigInvalid || !strings.Contains(stderr, "does not let the agent") || f.launched(t) {
		t.Fatalf("continue = %d, want a refusal before the agent starts\n%s\n%s", code, screen, stderr)
	}
	f.resolutions = 0
	code, screen, stderr = f.launch(t, "", nil, "start", "--data-scope", "global", "--inner", f.agent)
	if code != ExitOK || !f.launched(t) || strings.Contains(stderr, "To resume") || strings.Contains(stderr, "No resume hint") {
		t.Fatalf("start = %d, want a launch that looks up no session\n%s\n%s", code, screen, stderr)
	}
}

// TestReportedSessionReachesTheHint: a plain start names the session that
// OpenCode's plugin reported.
func TestReportedSessionReachesTheHint(t *testing.T) {
	f := newDataFixture(t)
	t.Setenv("OMAC_TEST_REPORT_SESSION", "ses_a")
	code, screen, stderr := f.launch(t, "", nil, "start", "--inner", f.agent)
	if want := "To resume this session: " + openCodeHint(f.workdir, nil, "ses_a"); code != ExitOK || !strings.Contains(stderr, want) {
		t.Fatalf("start = %d, want %q\n%s\n%s", code, want, screen, stderr)
	}
}

// TestNewDataNotice: a launch that starts OpenCode without the user's earlier
// chats says so until the workdir has a database of its own.
func TestNewDataNotice(t *testing.T) {
	const notice = "Nothing was deleted: add --data-scope global"
	for _, command := range [][]string{{"start"}, {"serve", "opencode", "--for-opencode-desktop"}} {
		for _, tc := range []struct {
			name  string
			setup func(f *dataFixture) error
			flags []string
			want  int
		}{
			{name: "only shared chats", setup: func(f *dataFixture) error { return os.RemoveAll(f.dirA) }, want: 1},
			{name: "own chats"},
			{name: "no shared chats", setup: func(f *dataFixture) error { return errors.Join(os.RemoveAll(f.dirA), os.Remove(f.dbB)) }},
			{name: "global scope", setup: func(f *dataFixture) error { return os.RemoveAll(f.dirA) }, flags: []string{"--data-scope", "global"}},
		} {
			t.Run(command[0]+"/"+tc.name, func(t *testing.T) {
				f := newDataFixture(t)
				if tc.setup != nil {
					if err := tc.setup(f); err != nil {
						t.Fatal(err)
					}
				}
				args := slices.Concat(command, tc.flags, []string{"--inner", "/bin/true"})
				code, out := runOmacFrom(t, f.workdir, args...)
				if code != ExitOK || strings.Count(out, notice) != tc.want {
					t.Fatalf("omac %v = %d, want the notice %d times\n%s", args, code, tc.want, out)
				}
			})
		}
	}
}

// TestWorkdirInsideDataRefusedFirst: the refusal comes before the notice about
// new data, whose advice does not help there, and leaves no data folder.
func TestWorkdirInsideDataRefusedFirst(t *testing.T) {
	for _, command := range [][]string{{"start"}, {"serve", "opencode", "--for-opencode-desktop"}} {
		f := newDataFixture(t)
		workdir := filepath.Join(f.dirA, "opencode", "worktree", "f")
		if err := os.MkdirAll(workdir, 0o700); err != nil {
			t.Fatal(err)
		}
		code, out := runOmacFrom(t, workdir, append(command, "--inner", "/bin/true")...)
		if code != ExitConfigInvalid || !strings.Contains(out, "cannot start in "+workdir) || strings.Contains(out, "Nothing was deleted") {
			t.Errorf("omac %v = %d, want only the refusal\n%s", command, code, out)
		}
		if _, err := os.Stat(appdata.WorkdirDataDir(f.hostData, workdir)); !os.IsNotExist(err) {
			t.Errorf("omac %v left a data folder: %v", command, err)
		}
	}
}

// TestCustomLauncherWithoutSandboxBackend: a custom launcher's continue works
// on a host where omac's own sandbox cannot run.
func TestCustomLauncherWithoutSandboxBackend(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("only Linux needs a separately installed sandbox program")
	}
	f := newDataFixture(t)
	launcher := filepath.Join(f.captured, "mybox")
	if err := os.WriteFile(launcher, []byte("#!/bin/sh\nwhile [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	config := "sandbox:\n  default_profile: mybox\n  profiles:\n    mybox:\n      command: [" + launcher + ", \"--\", \"{{inner_cmd}}\", \"{{inner_args}}\"]\n"
	if err := os.WriteFile(filepath.Join(f.home, ".config", "omac", "config.yaml"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	env, err := exec.LookPath("env")
	if err != nil {
		t.Fatal(err)
	}
	withoutBwrap := t.TempDir()
	if err := os.Symlink(env, filepath.Join(withoutBwrap, "env")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", withoutBwrap)
	code, screen, stderr := f.launch(t, "", nil, "continue", "--inner", f.agent)
	if code != ExitOK || !strings.Contains(stderr, "To resume this session: ") {
		t.Fatalf("continue = %d\n%s\n%s", code, screen, stderr)
	}
	if got := f.agentArgs(t); !slices.Equal(got, []string{"--session", "ses_a"}) {
		t.Fatalf("agent args = %v", got)
	}
}

// TestWorkdirLetterCase: on macOS, where volumes ignore letter case, every
// spelling of a workdir leads to the same data.
func TestWorkdirLetterCase(t *testing.T) {
	isolateHome(t)
	stored := filepath.Join(physicalPath(t, t.TempDir()), "Proj")
	if err := os.Mkdir(stored, 0o755); err != nil {
		t.Fatal(err)
	}
	typed := filepath.Join(filepath.Dir(stored), "proj")
	if _, err := os.Stat(typed); err != nil || runtime.GOOS != "darwin" {
		t.Skip("needs macOS on a volume that ignores letter case")
	}
	var got string
	resolve := resolveData
	t.Cleanup(func() { resolveData = resolve })
	resolveData = func(in appdata.Input) (appdata.Source, error) {
		got = in.Workdir
		return appdata.Source{}, errors.New("stop here")
	}
	for _, args := range [][]string{
		{"continue", "opencode"},
		{"serve", "opencode", "--for-opencode-desktop", "--workdir", "."},
		{"serve", "opencode", "--for-opencode-desktop", "--workdir", typed},
	} {
		got = ""
		_, out := runOmacFrom(t, typed, args...)
		if got != stored {
			t.Errorf("omac %v chose data for workdir %q, want the spelling on disk %q\n%s", args, got, stored, out)
		}
	}
}
