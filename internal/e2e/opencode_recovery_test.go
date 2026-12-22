//go:build e2e && linux

package e2e

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/TNG/oh-my-agentic-coder/internal/appdata"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

// recoveryVersions are the OpenCode releases whose startup recovery takes
// over tasks it finds unfinished in its database.
var recoveryVersions = []string{"2.4.5", "2.5.1"}

const recoveryWait = 2 * time.Minute

// TestE2EOpenCodeRecovery starts two real OpenCode services through
// `omac start`, A in workdir WA and B in workdir WB, with one test home. A
// delegates a task to a child session whose model answer is held back. Only
// while that child runs does B start. In the global data scope both share one
// database, and B's startup recovery tries to take over A's running child. In
// the workdir scope B must leave it alone.
//
// Evidence comes from the databases and the processes, not from waiting: a
// trigger records every increase of resume_attempts in order. Markers M_A and
// M_B are interrupted sessions in A's and B's database; their rows show that
// the service's recovery ran in that database, so a run without them decides
// nothing. The files each service holds open tell whether they share one.
func TestE2EOpenCodeRecovery(t *testing.T) {
	skipUnlessOpenCodeSelected(t)
	if nestedInOmacSandbox() {
		t.Skip("nested runs use --no-sandbox, so no data scope would separate the services")
	}
	if unavailable, reason := sandboxUnavailableForLaunch(); unavailable {
		t.Skipf("omac sandbox unavailable in this environment: %s", reason)
	}
	omacBin := buildOmac(t)
	for _, version := range recoveryVersions {
		t.Run(version, func(t *testing.T) {
			for _, tc := range []struct {
				scope  string
				shared bool
			}{
				{scope: "global", shared: true},
				{scope: "workdir", shared: false},
			} {
				t.Run(tc.scope, func(t *testing.T) {
					runRecovery(t, omacBin, version, tc.scope, tc.shared)
				})
			}
		})
	}
}

func runRecovery(t *testing.T, omacBin, version, scope string, shared bool) {
	home := e2eShortBase(t, "omac-e2e-rec-")
	wa, wb := filepath.Join(home, "wa"), filepath.Join(home, "wb")
	for _, w := range []string{wa, wb} {
		gitRepoWithOwnRoot(t, w)
	}
	opencode := installOpenCodeRelease(t, home, version)
	model := startRecoveryModel(t)
	writeRecoveryConfig(t, home, model.port)

	hostData := filepath.Join(home, ".local", "share")
	dataA, dataB := hostData, hostData
	if scope == "workdir" {
		dataA, dataB = appdata.WorkdirDataDir(hostData, wa), appdata.WorkdirDataDir(hostData, wb)
	}
	dbA, dbB := filepath.Join(dataA, "opencode", "opencode.db"), filepath.Join(dataB, "opencode", "opencode.db")
	createOpenCodeDB(t, home, opencode, dataA, wa)
	createOpenCodeDB(t, home, opencode, dataB, wb)
	addResumeTrigger(t, dbA)
	if dbB != dbA {
		addResumeTrigger(t, dbB)
	}
	tag := strings.ToUpper(strings.ReplaceAll(scope+version, ".", ""))
	markA, markB := "ses_zzmarkera"+strings.ToLower(tag), "ses_zzmarkerb"+strings.ToLower(tag)
	addInterruptedSession(t, dbA, wa, markA, version)

	launch := func(workdir string) *ptyTerminal {
		args := []string{"start", "opencode", "--open-port", strconv.Itoa(model.port)}
		if scope == "global" {
			args = append(args, "--data-scope", "global")
		}
		return startOpenCodeTUI(t, omacBin, home, workdir, args...)
	}

	termA := launch(wa)
	waitTUIReady(t, termA, "A")
	markerA := waitUntil(recoveryWait, func() bool { return hasResumeAttempt(t, dbA, markA) })
	servicesA := openCodeServices(home)
	typePrompt(t, termA, "MARK-"+tag)
	child := ""
	childRunningBeforeB := waitUntil(recoveryWait, func() bool {
		child = runningChild(t, dbA)
		return child != "" && model.held()
	})

	addInterruptedSession(t, dbB, wb, markB, version)
	if hasResumeAttempt(t, dbB, markB) {
		t.Fatal("marker B got a resume attempt before B started, so it cannot show B's recovery")
	}
	waitTUIReady(t, launch(wb), "B")
	waitUntil(recoveryWait, func() bool { return hasResumeAttempt(t, dbB, markB) })

	services := openCodeServices(home)
	var openA, openB []string
	for pid, open := range services {
		if _, ok := servicesA[pid]; ok {
			openA = open
		} else {
			openB = open
		}
	}
	if len(servicesA) != 1 || len(services) != 2 || len(openA) != 1 || len(openB) != 1 ||
		openA[0] != fileID(t, dbA) || openB[0] != fileID(t, dbB) {
		t.Fatalf("cannot tell which database each service uses: services after A %v, after B %v; %s is %s, %s is %s",
			servicesA, services, dbA, fileID(t, dbA), dbB, fileID(t, dbB))
	}
	sameDatabase := openA[0] == openB[0]
	snapB := snapshotDB(t, dbB)
	markerB, attemptedRecovery := recoveryInB(t, snapB, child, markB)

	withoutMarkB := snapshotDB(t, snapB)
	execDB(t, withoutMarkB, `DELETE FROM probe_attempt WHERE session_id = ?`, markB)
	if markerBInCopy, _ := recoveryInB(t, withoutMarkB, child, markB); childRunningBeforeB && markerA && markerBInCopy {
		t.Fatal("the measurements without marker B's row still make a conclusive run")
	}

	model.releaseChild()
	finishedAfterRelease := waitUntil(recoveryWait, func() bool { return model.count("parent-final", true) > 0 })
	secondRequest := model.count("child-again", false) > 0
	earlyResult := model.count("parent-final", false) > 0
	if !sameDatabase {
		_, triedInA := resumeAttempt(t, snapshotDB(t, dbA), child)
		attemptedRecovery = attemptedRecovery || triedInA
	}

	t.Logf("OpenCode %s on %s, data scope %s: A holds %s, B holds %s; child %s", version, runtime.GOOS, scope, dbA, dbB, child)
	t.Logf("resume attempts in B's database, in order: %s", resumeAttempts(t, snapB))
	t.Logf("model requests in order: %s", strings.Join(model.timeline(), ", "))
	t.Logf("childRunningBeforeB=%v markerA=%v markerB=%v sameDatabase=%v attemptedRecovery=%v secondRequest=%v earlyResult=%v finishedAfterRelease=%v",
		childRunningBeforeB, markerA, markerB, sameDatabase, attemptedRecovery, secondRequest, earlyResult, finishedAfterRelease)
	if !childRunningBeforeB || !markerA || !markerB {
		t.Fatal("inconclusive recovery run")
	}
	if shared != sameDatabase || shared != attemptedRecovery {
		t.Fatal("wrong recovery outcome")
	}
	if !shared && (secondRequest || earlyResult || !finishedAfterRelease) {
		t.Fatal("unexpected child lifecycle")
	}
}

func skipUnlessOpenCodeSelected(t *testing.T) {
	t.Helper()
	if name := os.Getenv("E2E_HARNESS"); name != "" && name != "opencode" {
		t.Skipf("E2E_HARNESS=%s: this check drives OpenCode only", name)
	}
}

// recoveryInB reads a copy of B's database: markerB tells whether B's
// recovery ran there, attempted whether it tried to take over the child
// before it reached marker B.
func recoveryInB(t *testing.T, snapshot, child, markB string) (markerB, attempted bool) {
	t.Helper()
	markSeq, markerB := resumeAttempt(t, snapshot, markB)
	childSeq, childTried := resumeAttempt(t, snapshot, child)
	return markerB, markerB && childTried && childSeq < markSeq
}

func startOpenCodeTUI(t *testing.T, omacBin, home, workdir string, args ...string) *ptyTerminal {
	t.Helper()
	cmd := exec.Command(omacBin, args...)
	cmd.Dir = workdir
	cmd.Env = append(withHome(os.Environ(), home), "PWD="+workdir, "TERM=xterm-256color",
		"OPENCODE_DISABLE_MODELS_FETCH=1", "OPENCODE_DISABLE_AUTOUPDATE=1")
	return startTUI(t, cmd, 40, 120)
}

// testOpenCodeContinuation chats with a real OpenCode in a workdir, then
// continues that session with `omac continue -s`: the model must get the
// earlier message, and the new one must be stored in the workdir's database.
func testOpenCodeContinuation(t *testing.T, omacBin string) {
	skipUnlessOpenCodeSelected(t)
	home := e2eShortBase(t, "omac-e2e-cont-")
	workdir := filepath.Join(home, "w")
	gitRepoWithOwnRoot(t, workdir)
	installOpenCodeRelease(t, home, recoveryVersions[len(recoveryVersions)-1])
	model := startRecoveryModel(t)
	writeRecoveryConfig(t, home, model.port)
	db := filepath.Join(appdata.WorkdirDataDir(filepath.Join(home, ".local", "share"), workdir), "opencode", "opencode.db")
	port := strconv.Itoa(model.port)

	first := startOpenCodeTUI(t, omacBin, home, workdir, "start", "opencode", "--open-port", port)
	waitTUIReady(t, first, "first")
	typePrompt(t, first, "REMEMBER-ALPHA")
	session := ""
	if !waitUntil(recoveryWait, func() bool {
		session = sessionWithText(t, db, "REMEMBER-ALPHA")
		return session != "" && model.sawRequestWith("REMEMBER-ALPHA")
	}) {
		t.Fatalf("the first message never reached %s and the model; output tail:\n%q", db, tailBytes(first.output(), 2000))
	}
	quitTUI(t, first)

	second := startOpenCodeTUI(t, omacBin, home, workdir, "continue", "opencode", "-s", session, "--open-port", port)
	waitTUIReady(t, second, "continued")
	typePrompt(t, second, "SECOND-BETA")
	if !waitUntil(recoveryWait, func() bool {
		return model.sawRequestWith("REMEMBER-ALPHA", "SECOND-BETA") && sessionWithText(t, db, "SECOND-BETA") == session
	}) {
		t.Fatalf("continuing %s did not send the earlier message with the new one, or did not store the new one in %s; model requests: %s",
			session, db, strings.Join(model.timeline(), ", "))
	}
}

// quitTUI presses Ctrl+C until OpenCode and omac have exited.
func quitTUI(t *testing.T, term *ptyTerminal) {
	t.Helper()
	exited := waitUntil(30*time.Second, func() bool {
		select {
		case <-term.exited:
			return true
		default:
			_, _ = term.master.Write([]byte{3})
			time.Sleep(500 * time.Millisecond)
			return false
		}
	})
	if !exited {
		t.Fatalf("OpenCode did not quit on Ctrl+C; output tail:\n%q", tailBytes(term.output(), 2000))
	}
}

// sessionWithText is the session of db that stored text, "" while none has.
func sessionWithText(t *testing.T, path, text string) string {
	t.Helper()
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	db := openDB(t, path, true)
	defer db.Close()
	var id string
	err := db.QueryRow(`SELECT session_id FROM session_part WHERE data LIKE ?
		UNION SELECT session_id FROM session_message WHERE data LIKE ? LIMIT 1`, "%"+text+"%", "%"+text+"%").Scan(&id)
	if err != nil && err != sql.ErrNoRows {
		t.Fatalf("messages in %s: %v", path, err)
	}
	return id
}

// installOpenCodeRelease installs OpenCode version into home and returns the
// binary.
func installOpenCodeRelease(t *testing.T, home, version string) string {
	t.Helper()
	h := opencodeConfig()
	h.InstallCmd = []string{"bun", "install", "-g", "@opencode/cli@" + version}
	// bun skips the install script that puts the platform binary in place.
	t.Setenv("E2E_RECOVER_INSTALL", "1")
	installHarness(t, h, home)
	if got := harnessVersion(t, h, home); !strings.Contains(got, version) {
		t.Fatalf("installed OpenCode reports %q, want %s", got, version)
	}
	return lookPathInHome(t, h.BinaryName, withHome(os.Environ(), home))
}

// writeRecoveryConfig points OpenCode at the model stand-in and lets the
// sandbox reach the installed release.
func writeRecoveryConfig(t *testing.T, home string, port int) {
	t.Helper()
	config := map[string]any{
		"provider": map[string]any{"standin": map[string]any{
			"npm":     "@ai-sdk/openai-compatible",
			"name":    "Stand-in",
			"options": map[string]any{"baseURL": fmt.Sprintf("http://127.0.0.1:%d/v1", port), "apiKey": "not-a-secret"},
			"models":  map[string]any{"m1": map[string]any{"name": "M1", "tool_call": true}},
		}},
		"model":       "standin/m1",
		"small_model": "standin/m1",
		"permission":  map[string]string{"*": "allow"},
		"autoupdate":  false,
		"share":       "disabled",
	}
	writeJSON(t, filepath.Join(home, ".config", "opencode", "opencode.json"), config)

	profile := sandboxprofile.DefaultProfile()
	profile.Filesystem.Read = append(profile.Filesystem.Read, filepath.Join(home, ".bun"))
	profile.Environment.AllowVars = append(profile.Environment.AllowVars, "OPENCODE_DISABLE_MODELS_FETCH", "OPENCODE_DISABLE_AUTOUPDATE")
	data, err := sandboxprofile.MarshalPretty(profile)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(home, ".config", "omac", "sandbox-profiles", "default.json"), data)
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, data)
}

// createOpenCodeDB lets OpenCode itself create its database in dataHome and
// register workdir's project there.
func createOpenCodeDB(t *testing.T, home, opencode, dataHome, workdir string) {
	t.Helper()
	if err := os.MkdirAll(dataHome, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(opencode, "session", "list", "--standalone")
	cmd.Dir = workdir
	cmd.Env = withEnv(append(withHome(os.Environ(), home), "OPENCODE_DISABLE_MODELS_FETCH=1", "OPENCODE_DISABLE_AUTOUPDATE=1"), "XDG_DATA_HOME", dataHome)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("opencode session list --standalone in %s: %v\n%s", workdir, err, out)
	}
}

func openDB(t *testing.T, path string, readOnly bool) *sql.DB {
	t.Helper()
	dsn := "file:" + path + "?_pragma=busy_timeout(10000)"
	if readOnly {
		dsn += "&mode=ro"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func execDB(t *testing.T, path, query string, args ...any) {
	t.Helper()
	db := openDB(t, path, false)
	defer db.Close()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatalf("%s on %s: %v", query, path, err)
	}
}

// addResumeTrigger records every increase of a session's resume_attempts
// with an increasing sequence number.
func addResumeTrigger(t *testing.T, path string) {
	t.Helper()
	execDB(t, path, `CREATE TABLE probe_attempt (seq INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, attempts INTEGER NOT NULL)`)
	execDB(t, path, `CREATE TRIGGER probe_attempt_trg AFTER UPDATE OF resume_attempts ON session_v2
		WHEN NEW.resume_attempts > OLD.resume_attempts
		BEGIN INSERT INTO probe_attempt (session_id, attempts) VALUES (NEW.id, NEW.resume_attempts); END`)
}

// addInterruptedSession adds a main session of workdir that looks
// interrupted, so a starting service's recovery counts an attempt for it.
func addInterruptedSession(t *testing.T, path, workdir, id, version string) {
	t.Helper()
	var project string
	db := openDB(t, path, true)
	defer db.Close()
	if err := db.QueryRow(`SELECT id FROM project WHERE worktree = ?`, workdir).Scan(&project); err != nil {
		t.Fatalf("project of %s in %s: %v", workdir, path, err)
	}
	now := time.Now().UnixMilli()
	execDB(t, path, `INSERT INTO session_v2 (id, project_id, slug, directory, version, time_created, time_updated, time_suspended)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, id, project, "marker", workdir, version, now, now, now)
}

func resumeAttempt(t *testing.T, path, id string) (seq int, found bool) {
	t.Helper()
	var first sql.NullInt64
	db := openDB(t, path, true)
	defer db.Close()
	if err := db.QueryRow(`SELECT MIN(seq) FROM probe_attempt WHERE session_id = ?`, id).Scan(&first); err != nil {
		t.Fatalf("resume attempts in %s: %v", path, err)
	}
	return int(first.Int64), first.Valid
}

func hasResumeAttempt(t *testing.T, path, id string) bool {
	_, found := resumeAttempt(t, path, id)
	return found
}

func resumeAttempts(t *testing.T, path string) string {
	t.Helper()
	db := openDB(t, path, true)
	defer db.Close()
	rows, err := db.Query(`SELECT seq, session_id FROM probe_attempt ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var seq int
		var id string
		if err := rows.Scan(&seq, &id); err != nil {
			t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%d:%s", seq, id))
	}
	return strings.Join(out, " ")
}

// runningChild is the child session that holds its claim while its job
// runs, "" while there is none.
func runningChild(t *testing.T, path string) string {
	t.Helper()
	var id string
	db := openDB(t, path, true)
	defer db.Close()
	err := db.QueryRow(`SELECT s.id FROM session_v2 s JOIN job j ON j.child_session_id = s.id
		WHERE s.parent_id IS NOT NULL AND s.time_suspended IS NOT NULL AND j.status = 'running'`).Scan(&id)
	if err != nil && err != sql.ErrNoRows {
		t.Fatalf("running child in %s: %v", path, err)
	}
	return id
}

// snapshotDB copies the database at path, write-ahead log included, into a
// file of its own and returns it.
func snapshotDB(t *testing.T, path string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "snapshot.db")
	db := openDB(t, path, true)
	defer db.Close()
	if _, err := db.Exec(`VACUUM INTO ?`, dst); err != nil {
		t.Fatalf("copy %s: %v", path, err)
	}
	return dst
}

// openCodeServices maps each OpenCode service of the test home to the
// device and inode of the opencode.db files it holds open. A service runs
// detached from the terminal that started it.
func openCodeServices(home string) map[int][]string {
	services := map[int][]string{}
	procs, _ := filepath.Glob("/proc/[0-9]*")
	for _, proc := range procs {
		cmdline, err := os.ReadFile(filepath.Join(proc, "cmdline"))
		if err != nil || !strings.Contains(string(cmdline), "\x00--service") {
			continue
		}
		pid, _ := strconv.Atoi(filepath.Base(proc))
		fds, _ := filepath.Glob(filepath.Join(proc, "fd", "*"))
		for _, fd := range fds {
			target, err := os.Readlink(fd)
			if err != nil || filepath.Base(target) != "opencode.db" || !strings.HasPrefix(target, home+"/") {
				continue
			}
			if info, err := os.Stat(fd); err == nil {
				st := info.Sys().(*syscall.Stat_t)
				if id := fmt.Sprintf("%d:%d", st.Dev, st.Ino); !slices.Contains(services[pid], id) {
					services[pid] = append(services[pid], id)
				}
			}
		}
	}
	return services
}

func fileID(t *testing.T, path string) string {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%d:%d", st.Dev, st.Ino)
}

func waitUntil(timeout time.Duration, done func() bool) bool {
	deadline := time.Now().Add(timeout)
	for !done() {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(200 * time.Millisecond)
	}
	return true
}

var ansiSequence = regexp.MustCompile(`\x1b\[[0-9;?$]*[a-zA-Z]|\x1b\][^\x07]*\x07|\x1b[()][A-Z0-9]|\x1b[=>]|\x1bP[^\x1b]*\x1b\\`)

// waitTUIReady waits until OpenCode shows its footer and has stopped
// drawing, so typed input reaches the prompt.
func waitTUIReady(t *testing.T, term *ptyTerminal, name string) {
	t.Helper()
	footer := func(out []byte) bool {
		return strings.Contains(ansiSequence.ReplaceAllString(string(out), ""), "ctrl+p")
	}
	if !term.waitFor(recoveryWait, 0, footer) {
		t.Fatalf("OpenCode %s never showed its prompt; output tail:\n%q", name, tailBytes(term.output(), 2000))
	}
	last := len(term.output())
	settled := waitUntil(recoveryWait, func() bool {
		time.Sleep(2 * time.Second)
		now := len(term.output())
		quiet := now == last
		last = now
		return quiet
	})
	if !settled {
		t.Fatalf("OpenCode %s kept drawing; output tail:\n%q", name, tailBytes(term.output(), 2000))
	}
}

func typePrompt(t *testing.T, term *ptyTerminal, prompt string) {
	t.Helper()
	for _, b := range []byte(prompt) {
		if _, err := term.master.Write([]byte{b}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
	if _, err := term.master.Write([]byte("\r")); err != nil {
		t.Fatal(err)
	}
}

// recoveryModel is an OpenAI-compatible model stand-in on loopback. A
// prompt MARK-<tag> makes the parent delegate CHILD-<tag> to a child
// session; the child's first request is held until releaseChild. Each
// request is recorded with whether it came before or after the release.
type recoveryModel struct {
	port     int
	release  chan struct{}
	mu       sync.Mutex
	isHeld   bool
	released bool
	events   []modelEvent
	bodies   []string
}

// sawRequestWith reports whether one request carried all texts.
func (m *recoveryModel) sawRequestWith(texts ...string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, body := range m.bodies {
		if !slices.ContainsFunc(texts, func(text string) bool { return !strings.Contains(body, text) }) {
			return true
		}
	}
	return false
}

type modelEvent struct {
	kind         string
	afterRelease bool
}

func startRecoveryModel(t *testing.T) *recoveryModel {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := &recoveryModel{port: l.Addr().(*net.TCPAddr).Port, release: make(chan struct{})}
	srv := &http.Server{Handler: m}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() {
		m.releaseChild()
		_ = srv.Close()
	})
	return m
}

func (m *recoveryModel) releaseChild() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.released {
		m.released = true
		close(m.release)
	}
}

func (m *recoveryModel) held() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.isHeld
}

func (m *recoveryModel) record(kind string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, modelEvent{kind, m.released})
}

func (m *recoveryModel) count(kind string, afterRelease bool) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, e := range m.events {
		if e.kind == kind && e.afterRelease == afterRelease {
			n++
		}
	}
	return n
}

func (m *recoveryModel) timeline() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, e := range m.events {
		when := "before release"
		if e.afterRelease {
			when = "after release"
		}
		out = append(out, e.kind+" ("+when+")")
	}
	return out
}

type chatRequest struct {
	Messages []struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	} `json:"messages"`
	Tools []struct {
		Function struct {
			Name string `json:"name"`
		} `json:"function"`
	} `json:"tools"`
	Stream bool `json:"stream"`
}

func (r chatRequest) userTexts() []string {
	var texts []string
	for _, msg := range r.Messages {
		if msg.Role == "user" {
			texts = append(texts, messageText(msg.Content))
		}
	}
	return texts
}

func messageText(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var parts []struct {
		Text string `json:"text"`
	}
	_ = json.Unmarshal(raw, &parts)
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(p.Text + " ")
	}
	return b.String()
}

func (r chatRequest) tool(names ...string) string {
	for _, name := range names {
		for _, tool := range r.Tools {
			if tool.Function.Name == name {
				return name
			}
		}
	}
	return ""
}

var (
	childPrompt  = regexp.MustCompile(`CHILD-[A-Z0-9]+`)
	parentPrompt = regexp.MustCompile(`MARK-[A-Z0-9]+`)
)

func (m *recoveryModel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": []map[string]string{{"id": "m1", "object": "model"}}})
		return
	}
	body, _ := io.ReadAll(r.Body)
	m.mu.Lock()
	m.bodies = append(m.bodies, string(body))
	m.mu.Unlock()
	var req chatRequest
	_ = json.Unmarshal(body, &req)
	last := ""
	if users := req.userTexts(); len(users) > 0 {
		last = users[len(users)-1]
	}
	lastRole := ""
	if len(req.Messages) > 0 {
		lastRole = req.Messages[len(req.Messages)-1].Role
	}
	// The parent's conversation contains the child's prompt as a tool
	// argument; the child's contains no parent prompt.
	parent := parentPrompt.Find(body)
	child := parent == nil && childPrompt.Match(body)
	var text string
	var call map[string]any
	switch {
	case len(req.Tools) == 0:
		m.record("title")
		text = "Title"
	case child && lastRole == "tool":
		m.record("child-after-tool")
		text = "child done"
	case child:
		m.mu.Lock()
		again := m.isHeld
		m.isHeld = true
		m.mu.Unlock()
		if again {
			m.record("child-again")
		} else {
			m.record("child-held")
			select {
			case <-m.release:
			case <-r.Context().Done():
				return
			}
		}
		text = "child done"
	case parent != nil && strings.Contains(last, "<background-result"):
		m.record("parent-final")
		text = "parent done"
	case parent != nil && lastRole == "tool":
		m.record("parent-waiting")
		text = "waiting for the child"
	case parent != nil:
		m.record("parent-delegates")
		tag := strings.TrimPrefix(string(parent), "MARK-")
		call = map[string]any{"name": req.tool("subagent", "task"),
			"args": map[string]string{"description": "child", "prompt": "CHILD-" + tag, "agent": "general"}}
	default:
		m.record(fmt.Sprintf("other %.60q", last))
		text = "ok"
	}
	writeChatAnswer(w, req.Stream, text, call)
}

// writeChatAnswer answers with text, or with one tool call when call is set.
func writeChatAnswer(w http.ResponseWriter, stream bool, text string, call map[string]any) {
	usage := map[string]int{"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
	if !stream {
		msg := map[string]any{"role": "assistant", "content": text}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "c1", "object": "chat.completion", "model": "m1", "usage": usage,
			"choices": []map[string]any{{"index": 0, "message": msg, "finish_reason": "stop"}}})
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	delta, finish := map[string]any{"role": "assistant", "content": text}, "stop"
	if call != nil {
		args, _ := json.Marshal(call["args"])
		delta = map[string]any{"role": "assistant", "tool_calls": []map[string]any{{"index": 0, "id": "call_" + strconv.FormatInt(time.Now().UnixNano(), 10),
			"type": "function", "function": map[string]any{"name": call["name"], "arguments": string(args)}}}}
		finish = "tool_calls"
	}
	for _, chunk := range []map[string]any{
		{"choices": []map[string]any{{"index": 0, "delta": delta}}},
		{"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": finish}}, "usage": usage},
	} {
		chunk["id"], chunk["object"], chunk["model"] = "c1", "chat.completion.chunk", "m1"
		data, _ := json.Marshal(chunk)
		fmt.Fprintf(w, "data: %s\n\n", data)
	}
	fmt.Fprint(w, "data: [DONE]\n\n")
}
