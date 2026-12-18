package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/audit"
	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
	"github.com/TNG/oh-my-agentic-coder/internal/prefs"
	"github.com/TNG/oh-my-agentic-coder/internal/privatetmp"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxdeny"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxrun"
)

// newReportableWatch returns a watch whose goroutine exits as soon as report
// closes stop. report must be called once.
func newReportableWatch() *protectedWatch {
	w := &protectedWatch{stop: make(chan struct{}), exited: make(chan struct{})}
	go func() {
		<-w.stop
		close(w.exited)
	}()
	return w
}

func TestProtectedWatchReport(t *testing.T) {
	w := newReportableWatch()
	w.recordPath("/workdir/.env")

	var buf bytes.Buffer
	w.report(false, func(format string, args ...any) {
		fmt.Fprintf(&buf, format+"\n", args...)
	})
	if !strings.Contains(buf.String(), "/workdir/.env") {
		t.Fatalf("report missing notice: %q", buf.String())
	}
	if strings.Count(buf.String(), "\n") != 1 {
		t.Fatalf("report should print exactly the recorded notices: %q", buf.String())
	}
}

func TestProtectedWatchReportCollapsesBurst(t *testing.T) {
	w := newReportableWatch()
	w.recordPath("/workdir/a/.env.local")
	w.recordPath("/workdir/b/.env.local")
	w.recordPath("/workdir/c/.env")

	var buf bytes.Buffer
	w.report(false, func(format string, args ...any) {
		fmt.Fprintf(&buf, format+"\n", args...)
	})
	if got := buf.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "3 protected-pattern files") {
		t.Fatalf("burst must collapse to one summary line, got %q", got)
	}
	if strings.Contains(buf.String(), "/workdir/b/.env.local") {
		t.Fatalf("summary must not list every path, got %q", buf.String())
	}
}

func TestProtectedWatchReportVerboseListsBurst(t *testing.T) {
	w := newReportableWatch()
	w.recordPath("/workdir/a/.env.local")
	w.recordPath("/workdir/b/.env.local")

	var buf bytes.Buffer
	w.report(true, func(format string, args ...any) {
		fmt.Fprintf(&buf, format+"\n", args...)
	})
	if got := buf.String(); strings.Count(got, "\n") != 2 ||
		!strings.Contains(got, "/workdir/a/.env.local") || !strings.Contains(got, "/workdir/b/.env.local") {
		t.Fatalf("verbose must list every path, got %q", got)
	}
}

func TestProtectedWatchReportNilSafe(t *testing.T) {
	var w *protectedWatch
	w.report(false, func(format string, args ...any) {
		t.Fatal("nil watch must not report")
	})
}

func TestProtectedBatchNotice(t *testing.T) {
	title, msg := protectedBatchNotice([]string{"/work/.env.local"})
	if title != "omac: protected file created" || !strings.Contains(msg, "/work/.env.local") {
		t.Fatalf("single notice = %q / %q", title, msg)
	}

	var many []string
	for i := range maxAlertPaths + 2 {
		many = append(many, fmt.Sprintf("/work/%d/.env", i))
	}
	title, msg = protectedBatchNotice(many)
	if title != "omac: protected files created" {
		t.Fatalf("batch title = %q", title)
	}
	if !strings.Contains(msg, "10 files match") {
		t.Fatalf("batch must state the full count, got %q", msg)
	}
	if strings.Count(msg, "/work/") != maxAlertPaths {
		t.Fatalf("batch must list at most %d paths, got %q", maxAlertPaths, msg)
	}
	if !strings.Contains(msg, "and 2 more") {
		t.Fatalf("batch must account for the hidden paths, got %q", msg)
	}
}

// newExceptionWatch returns a watch whose dialog answers are scripted. Each
// step receives the option labels and returns the chosen label.
func newExceptionWatch(t *testing.T, steps ...func([]string) string) (*protectedWatch, *[]string) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	store, err := prefs.Load()
	if err != nil {
		t.Fatal(err)
	}
	var alerts []string
	i := 0
	w := &protectedWatch{
		ctx:     context.Background(),
		prefs:   store,
		ignored: map[string]bool{},
		alert:   func(title, _ string) { alerts = append(alerts, title) },
		notify:  func(string, string) {},
		choose: func(_ context.Context, _ string, _ string, options []string) (string, error) {
			if i >= len(steps) {
				return options[0], nil
			}
			step := steps[i]
			i++
			return step(options), nil
		},
	}
	return w, &alerts
}

func TestAskExceptionsIgnoresOneThenKeepsRest(t *testing.T) {
	w, _ := newExceptionWatch(t,
		func(options []string) string { return options[1] }, // first file
		func(options []string) string { return options[0] }, // keep warning
	)
	kept := w.askExceptions([]string{"/a/.env.local", "/b/.env.local"})
	if len(kept) != 1 || kept[0] != "/b/.env.local" {
		t.Fatalf("kept = %v, want only /b/.env.local", kept)
	}
	store, err := prefs.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !store.IgnoresProtectedPath("/a/.env.local") || store.IgnoresProtectedPath("/b/.env.local") {
		t.Fatalf("persisted exceptions = %v", store.ProtectedWatchIgnore)
	}
}

func TestAskExceptionsIgnoresAll(t *testing.T) {
	w, _ := newExceptionWatch(t, func(options []string) string {
		for _, option := range options {
			if strings.HasPrefix(option, "Suppress warnings for all ") {
				return option
			}
		}
		t.Fatalf("all option missing from %v", options)
		return ""
	})
	kept := w.askExceptions([]string{"/a/.env", "/b/.env", "/c/.env"})
	if len(kept) != 0 {
		t.Fatalf("kept = %v, want none", kept)
	}
	store, err := prefs.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(store.ProtectedWatchIgnore) != 3 {
		t.Fatalf("persisted exceptions = %v, want 3", store.ProtectedWatchIgnore)
	}
}

func TestAskExceptionsIgnoresAllLargerThanDialog(t *testing.T) {
	w, _ := newExceptionWatch(t, func(options []string) string {
		for _, option := range options {
			if strings.HasPrefix(option, "Suppress warnings for all ") {
				return option
			}
		}
		t.Fatalf("all option missing from %v", options)
		return ""
	})
	var paths []string
	for i := range 10 {
		paths = append(paths, fmt.Sprintf("/w/%d/.env", i))
	}
	if kept := w.askExceptions(paths); len(kept) != 0 {
		t.Fatalf("kept = %v, want none", kept)
	}
	store, err := prefs.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(store.ProtectedWatchIgnore) != 10 {
		t.Fatalf("persisted exceptions = %v, want all 10", store.ProtectedWatchIgnore)
	}
}

// TestAskExceptionsUnknownAnswerStopsLoop guards the dialog loop against an
// answer that is not one of the offered labels: it must keep the remaining
// warnings and return, not reopen the dialog forever.
func TestAskExceptionsUnknownAnswerStopsLoop(t *testing.T) {
	for _, answer := range []string{"", "not-an-option"} {
		calls := 0
		w, _ := newExceptionWatch(t)
		w.choose = func(context.Context, string, string, []string) (string, error) {
			calls++
			return answer, nil
		}
		paths := []string{"/a/.env", "/b/.env"}
		kept := w.askExceptions(paths)
		if calls != 1 {
			t.Fatalf("answer %q reopened the dialog %d times", answer, calls)
		}
		if len(kept) != len(paths) {
			t.Fatalf("answer %q kept %v, want both paths", answer, kept)
		}
	}
}

func TestAskExceptionsKeepAll(t *testing.T) {
	w, _ := newExceptionWatch(t, func(options []string) string { return options[0] })
	paths := []string{"/a/.env", "/b/.env"}
	kept := w.askExceptions(paths)
	if len(kept) != 2 {
		t.Fatalf("kept = %v, want both", kept)
	}
	store, err := prefs.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(store.ProtectedWatchIgnore) != 0 {
		t.Fatalf("persisted exceptions = %v, want none", store.ProtectedWatchIgnore)
	}
}

func TestAskExceptionsFallsBackWhenDialogFails(t *testing.T) {
	w, alerts := newExceptionWatch(t)
	w.choose = func(context.Context, string, string, []string) (string, error) {
		return "", errors.New("no backend")
	}
	paths := []string{"/a/.env"}
	kept := w.askExceptions(paths)
	if len(kept) != 1 || kept[0] != "/a/.env" {
		t.Fatalf("kept = %v, want the path", kept)
	}
	if len(*alerts) != 1 {
		t.Fatalf("fallback alerts = %v, want one", *alerts)
	}
}

func TestAskExceptionsTimeoutKeepsWarningsWithoutFallback(t *testing.T) {
	w, alerts := newExceptionWatch(t)
	w.choose = func(context.Context, string, string, []string) (string, error) {
		return "", context.DeadlineExceeded
	}
	paths := []string{"/a/.env"}
	if kept := w.askExceptions(paths); !slices.Equal(kept, paths) || len(*alerts) != 0 {
		t.Fatalf("timeout kept %v and showed %v; want kept warnings without fallback", kept, *alerts)
	}
}

// TestLoadWatchPrefsCorruptFileStaysUnread protects the "never silently
// replace a broken prefs.yaml" rule: a parse error must produce an
// in-memory-only watch and a session notice, and a later exception must not
// overwrite the file.
func TestLoadWatchPrefsCorruptFileStaysUnread(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	path := prefs.Path()
	if path == "" {
		t.Fatal("prefs.Path() empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	corrupt := []byte("version: [unclosed\n")
	if err := os.WriteFile(path, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}

	store, notice := loadWatchPrefs()
	if store != nil {
		t.Fatalf("store = %+v, want nil for an unreadable prefs file", store)
	}
	if !strings.Contains(notice, "will not be saved") {
		t.Fatalf("notice = %q, want the exceptions-not-saved warning", notice)
	}

	w := &protectedWatch{
		ctx:     context.Background(),
		ignored: map[string]bool{},
		alert:   func(string, string) {},
		notify:  func(string, string) {},
		choose: func(_ context.Context, _ string, _ string, options []string) (string, error) {
			return options[1], nil
		},
	}
	w.askExceptions([]string{"/a/.env"})
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, corrupt) {
		t.Fatalf("prefs.yaml was rewritten from a nil store:\n%s", data)
	}
	if !w.ignored["/a/.env"] {
		t.Fatal("the exception must still be remembered in memory for this session")
	}
}

func TestProtectedExceptionOptions(t *testing.T) {
	options, choices := protectedExceptionOptions([]string{"/a/.env"}, []string{"/a/.env"}, nil)
	if len(options) != 2 || options[0] != "Keep warning every time (default)" ||
		options[1] != "Suppress warnings for this path permanently: /a/.env" {
		t.Fatalf("options = %v", options)
	}
	if c := choices["Suppress warnings for this path permanently: /a/.env"]; c.kind != ignoreExactPath || c.value != "/a/.env" {
		t.Fatalf("exact choice = %+v", c)
	}
	options, choices = protectedExceptionOptions([]string{"/a/.env", "/b/.env"}, []string{"/a/.env", "/b/.env"}, nil)
	if options[len(options)-1] != "Suppress warnings for all 2 files permanently" {
		t.Fatalf("all option should be last, got %v", options)
	}
	if c := choices["Suppress warnings for all 2 files permanently"]; c.kind != ignoreAllListed {
		t.Fatalf("all choice = %+v", c)
	}

	var many []string
	for i := range 10 {
		many = append(many, fmt.Sprintf("/w/%d/.env", i))
	}
	options, choices = protectedExceptionOptions(many[:maxAlertPaths], many, nil)
	want := "Suppress warnings for all 10 files permanently (8 listed)"
	if c, ok := choices[want]; !ok || c.kind != ignoreAllListed {
		t.Fatalf("batch label = %v, want %q with the listed count", options, want)
	}
}

func writeProtectedFile(t *testing.T, root, rel string) string {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestProtectedExceptionOptionsProjectLast(t *testing.T) {
	root := t.TempDir()
	paths := []string{
		writeProtectedFile(t, root, ".worktrees/a/.env.local"),
		writeProtectedFile(t, root, ".worktrees/b/.env.local"),
		writeProtectedFile(t, root, ".worktrees/a/.env"),
	}
	options, choices := protectedExceptionOptions(paths, paths, []string{root})
	if len(options) < 3 {
		t.Fatalf("options = %v", options)
	}
	if options[len(options)-2] != "Suppress warnings for every file .env under "+root ||
		options[len(options)-1] != "Suppress warnings for every file .env.local under "+root {
		t.Fatalf("project options must be last and sorted, got %v", options)
	}
	for _, option := range options {
		if strings.Contains(option, "all projects") {
			t.Fatalf("global option must not exist: %q", option)
		}
	}
	if c := choices[options[len(options)-1]]; c.kind != ignoreProjectName || c.value != ".env.local" {
		t.Fatalf("project choice = %+v", c)
	}
}

func TestAskExceptionsProjectChoice(t *testing.T) {
	root := t.TempDir()
	a := writeProtectedFile(t, root, ".worktrees/a/.env.local")
	b := writeProtectedFile(t, root, ".worktrees/b/.env.local")
	other := writeProtectedFile(t, root, ".worktrees/a/.env")
	w, _ := newExceptionWatch(t, func(options []string) string {
		for _, option := range options {
			if option == "Suppress warnings for every file .env.local under "+root {
				return option
			}
		}
		t.Fatalf("project option missing from %v", options)
		return ""
	})
	w.workdir = root
	kept := w.askExceptions([]string{a, b, other})
	if len(kept) != 1 || kept[0] != other {
		t.Fatalf("kept = %v, want only %s", kept, other)
	}
	store, err := prefs.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(store.ProtectedWatchProjectIgnores) != 1 {
		t.Fatalf("project exceptions = %v", store.ProtectedWatchProjectIgnores)
	}
	if !store.IgnoresProtectedProjectPath(b) {
		t.Fatal("a sibling worktree path must match the project exception")
	}
	if store.IgnoresProtectedProjectPath(other) {
		t.Fatal("a different basename must stay reported")
	}
}

func TestAskExceptionsWorkspaceAndExplicitParent(t *testing.T) {
	for _, parent := range []bool{false, true} {
		t.Run(fmt.Sprintf("parent=%v", parent), func(t *testing.T) {
			home := pathutil.Canonical(t.TempDir())
			t.Setenv("HOME", home)
			root := filepath.Join(home, "repo")
			workdir := filepath.Join(root, ".worktrees", "A")
			path := writeProtectedFile(t, workdir, ".env.local")
			selectedRoot := workdir
			if parent {
				selectedRoot = root
			}
			w, _ := newExceptionWatch(t, func(options []string) string {
				want := "Suppress warnings for every file .env.local under " + selectedRoot
				var scopes []string
				for _, option := range options {
					if strings.HasPrefix(option, "Suppress warnings for every file ") {
						scopes = append(scopes, option)
					}
				}
				if len(scopes) != 3 || scopes[0] != "Suppress warnings for every file .env.local under "+workdir ||
					scopes[1] != "Suppress warnings for every file .env.local under "+filepath.Dir(workdir) ||
					scopes[2] != "Suppress warnings for every file .env.local under "+root {
					t.Fatalf("scopes must run from workspace to parent, stopping before HOME: %v", scopes)
				}
				return want
			})
			w.workdir = workdir
			if kept := w.askExceptions([]string{path}); len(kept) != 0 {
				t.Fatalf("selected folder exception did not dismiss file: %v", kept)
			}
			got, err := prefs.Load()
			if err != nil {
				t.Fatal(err)
			}
			if len(got.ProtectedWatchProjectIgnores) != 1 || got.ProtectedWatchProjectIgnores[0].Root != selectedRoot {
				t.Fatalf("stored scope = %v, want %s", got.ProtectedWatchProjectIgnores, selectedRoot)
			}
			sibling := filepath.Join(root, ".worktrees", "B", ".env.local")
			if got.IgnoresProtectedProjectPath(sibling) != parent {
				t.Fatal("sibling worktree must only be ignored after explicit parent selection")
			}
			if got.IgnoresProtectedProjectPath(filepath.Join(home, "other-repo", ".env.local")) {
				t.Fatal("selected folder must not silence a sibling project")
			}
		})
	}
}

func TestAskExceptionsMetadataCannotChooseScope(t *testing.T) {
	home := pathutil.Canonical(t.TempDir())
	t.Setenv("HOME", home)
	root := filepath.Join(home, "repos", "proj")
	path := writeProtectedFile(t, root, ".env.local")
	// Both ends of this apparently valid worktree link are agent-controlled.
	writeProtectedFile(t, root, "worktrees/n/commondir")
	if err := os.WriteFile(filepath.Join(root, "worktrees/n/commondir"), []byte("../..\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "worktrees/n/gitdir"), []byte(filepath.Join(root, ".git")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git"), []byte("gitdir: "+filepath.Join(root, "worktrees/n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w, _ := newExceptionWatch(t, func(options []string) string {
		for _, option := range options {
			if strings.HasPrefix(option, "Suppress warnings for every file ") {
				if option != "Suppress warnings for every file .env.local under "+root {
					t.Fatalf("metadata changed the first folder scope: %q", option)
				}
				return option
			}
		}
		t.Fatal("workspace exception missing")
		return ""
	})
	w.workdir = root
	w.askExceptions([]string{path})
}

func TestProtectedWorkspaceRootsBoundaries(t *testing.T) {
	home := pathutil.Canonical(t.TempDir())
	t.Setenv("HOME", home)
	for _, workdir := range []string{"", "relative/path", "/", home} {
		if roots := protectedWorkspaceRoots(workdir); len(roots) != 0 {
			t.Errorf("unsafe workspace %q offered %v", workdir, roots)
		}
	}
	if roots := protectedWorkspaceRoots("/repo/.worktrees/A"); !slices.Equal(roots, []string{"/repo/.worktrees/A", "/repo/.worktrees", "/repo"}) {
		t.Fatalf("workspace outside HOME = %v", roots)
	}
}

func TestProjectExceptionCoversNewWorktreeAndKeepsAudit(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	store, err := prefs.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddProtectedWatchProjectIgnore(root, ".env.local"); err != nil {
		t.Fatal(err)
	}
	w := &protectedWatch{prefs: store, ignored: map[string]bool{}, workdir: root}
	auditor := &recordingAuditor{}
	checker := sandboxrun.UnrestrictedProtectedPathSet()
	newWorktreePath := writeProtectedFile(t, root, ".worktrees/not-seen-yet/.env.local")
	fresh := w.observe([]string{newWorktreePath}, checker, auditor)
	if len(fresh) != 0 {
		t.Fatalf("fresh = %v, want none", fresh)
	}
	if len(auditor.events) != 1 {
		t.Fatalf("audit events = %d, want one", len(auditor.events))
	}
	if _, ok := checker.IsProtected(newWorktreePath); !ok {
		t.Fatal("an ignored project path must stay in the facade protected set")
	}
}

// TestObserveSilencesSessionScratch pins the exemption: files the session
// writes in its own TMPDIR are still audited and still protected, but never
// reported, while a path outside that directory warns as before. The prefix
// sibling guards the separator boundary.
func TestObserveSilencesSessionScratch(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	scratch := t.TempDir()
	w := &protectedWatch{ignored: map[string]bool{}, sessionScratch: []string{pathutil.Canonical(scratch)}}
	auditor := &recordingAuditor{}
	checker := sandboxrun.UnrestrictedProtectedPathSet()

	inside := writeProtectedFile(t, scratch, "clone/.env")
	outside := writeProtectedFile(t, t.TempDir(), ".env")
	sibling := writeProtectedFile(t, scratch+"-other", ".env")

	fresh := w.observe([]string{inside, outside, sibling}, checker, auditor)
	if !slices.Equal(fresh, []string{outside, sibling}) {
		t.Fatalf("fresh = %v, want only the paths outside the scratch dir", fresh)
	}
	if len(auditor.events) != 3 {
		t.Fatalf("audit events = %d, want one per detected path", len(auditor.events))
	}
	for i, want := range []string{inside, outside, sibling} {
		ev := auditor.events[i]
		if ev.Action != "protected-file-watch" || ev.Dir != want {
			t.Errorf("event %d = %+v, want protected-file-watch on %s", i, ev, want)
		}
	}
	if rule, ok := checker.IsProtected(inside); !ok || rule != sandboxdeny.RuleMidSession {
		t.Fatalf("scratch lookup = %q %v, want the mid-session rule", rule, ok)
	}
}

// TestObserveScratchSymlinkEscapingItStillWarns pins that containment is
// decided on the target: a link inside the scratch dir that points outside
// it still warns, because the file really lives outside.
func TestObserveScratchSymlinkEscapingItStillWarns(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	scratch := t.TempDir()
	target := writeProtectedFile(t, t.TempDir(), "real/.env")
	link := filepath.Join(scratch, ".env")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	w := &protectedWatch{ignored: map[string]bool{}, sessionScratch: []string{pathutil.Canonical(scratch)}}
	if fresh := w.observe([]string{link}, nil, nil); !slices.Equal(fresh, []string{link}) {
		t.Fatalf("fresh = %v, want the link to a path outside the scratch dir", fresh)
	}
}

// TestObserveLinkIntoScratchStillWarns pins the other direction: a .env
// placed outside the scratch dir as a link into it is a new protected file in
// that outside folder, so it warns even though its target is exempt.
func TestObserveLinkIntoScratchStillWarns(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	scratch := t.TempDir()
	target := writeProtectedFile(t, scratch, "x/.env")
	link := filepath.Join(t.TempDir(), ".env")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	w := &protectedWatch{ignored: map[string]bool{}, sessionScratch: []string{pathutil.Canonical(scratch)}}
	if fresh := w.observe([]string{link}, nil, nil); !slices.Equal(fresh, []string{link}) {
		t.Fatalf("fresh = %v, want the link outside the scratch dir reported", fresh)
	}
}

// TestObserveSilencesSessionCacheDirectory: the session's cache directory is
// scratch space like its temp directory.
func TestObserveSilencesSessionCacheDirectory(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	pair, err := privatetmp.CreateIn(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	w := &protectedWatch{ignored: map[string]bool{}, sessionScratch: []string{pathutil.Canonical(pair.Temp), pathutil.Canonical(pair.Cache)}}

	inTemp := writeProtectedFile(t, pair.Temp, "clone/.env")
	inCache := writeProtectedFile(t, pair.Cache, "clang/.env")
	outside := writeProtectedFile(t, t.TempDir(), ".env")

	if fresh := w.observe([]string{inTemp, inCache, outside}, nil, nil); !slices.Equal(fresh, []string{outside}) {
		t.Fatalf("fresh = %v, want only the path outside the session's temp and cache directory", fresh)
	}
}

// TestObserveReplacedScratchRootDoesNotWiden pins that the root is resolved
// once at launch. An agent can replace its scratch directory with a symlink:
// the grant on the directory covers removing the directory itself. The
// exemption must not follow that link to a broader tree.
func TestObserveReplacedScratchRootDoesNotWiden(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	scratch := pathutil.Canonical(t.TempDir())
	w := &protectedWatch{ignored: map[string]bool{}, sessionScratch: []string{scratch}}
	workdir := t.TempDir()
	if err := os.RemoveAll(scratch); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(workdir, scratch); err != nil {
		t.Skipf("symlink not available: %v", err)
	}
	path := writeProtectedFile(t, workdir, ".env")
	if fresh := w.observe([]string{path}, nil, nil); !slices.Equal(fresh, []string{path}) {
		t.Fatalf("fresh = %v, want the path under the link target reported", fresh)
	}
}

// TestHandleScratchBatchNeitherAsksNorReports walks the production path: no
// dialog, no fallback popup, and an empty session-end report.
func TestHandleScratchBatchNeitherAsksNorReports(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	scratch := t.TempDir()
	w := newReportableWatch()
	w.ignored = map[string]bool{}
	w.ctx = context.Background()
	w.sessionScratch = []string{pathutil.Canonical(scratch)}
	w.choose = func(context.Context, string, string, []string) (string, error) {
		t.Fatal("a scratch detection must not open the dialog")
		return "", nil
	}
	w.alert = func(string, string) { t.Fatal("a scratch detection must not show an alert") }
	w.notify = func(string, string) { t.Fatal("a scratch detection must not notify") }

	auditor := &recordingAuditor{}
	path := writeProtectedFile(t, scratch, "clone/.env")
	w.handle([]string{path}, sandboxrun.UnrestrictedProtectedPathSet(), auditor)
	if len(w.paths) != 0 {
		t.Fatalf("recorded paths = %v, want none", w.paths)
	}
	if got := reportText(w); got != "" {
		t.Fatalf("session-end report = %q, want no line", got)
	}
	if len(auditor.events) != 1 {
		t.Fatalf("audit events = %d, want one", len(auditor.events))
	}
}

func TestObserveWithoutSessionScratchReportsEverything(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	w := &protectedWatch{ignored: map[string]bool{}}
	path := writeProtectedFile(t, t.TempDir(), ".env")
	if fresh := w.observe([]string{path}, nil, nil); !slices.Equal(fresh, []string{path}) {
		t.Fatalf("fresh = %v, want the path without a scratch dir configured", fresh)
	}
}

// TestStartProtectedWatchRequiresSessionScratch keeps a call site from
// silently losing the exemption: a native launch must pass the directory it
// created.
func TestStartProtectedWatchRequiresSessionScratch(t *testing.T) {
	isolateHome(t)
	plan := sandboxPlan{Native: true, Policy: &sandboxprofile.Profile{}}
	argv := []string{"/omac", "sandbox", "run", "--", "true"}
	w, _, err := startProtectedWatch(&Env{}, audit.Nop(), nil, plan, argv, t.TempDir(), privatetmp.Dirs{}, sandboxrun.WatchTuning{})
	if w != nil || err == nil || !strings.Contains(err.Error(), "session scratch") {
		t.Fatalf("watch=%v err=%v, want a refusal naming the scratch directory", w, err)
	}
}

type recordingAuditor struct {
	events []audit.Event
}

func (r *recordingAuditor) Emit(ev audit.Event) { r.events = append(r.events, ev) }
func (r *recordingAuditor) Close() error        { return nil }
func (r *recordingAuditor) RunID() string       { return "" }
func (r *recordingAuditor) NextSeq() uint64     { return 0 }

func TestStartProtectedWatchSkipsNonNative(t *testing.T) {
	env := &Env{}
	if w, _, err := startProtectedWatch(env, audit.Nop(), nil, sandboxPlan{Name: "ext-sandbox"}, nil, "/workdir", privatetmp.Dirs{}, sandboxrun.WatchTuning{}); w != nil || err != nil {
		t.Fatalf("non-native plan must not start a watch: %v", err)
	}
	argv := []string{"/omac", "not-sandbox", "run"}
	plan := sandboxPlan{Name: "builtin", Native: true, Policy: &sandboxprofile.Profile{}}
	w, got, err := startProtectedWatch(env, audit.Nop(), nil, plan, argv, "/workdir", privatetmp.Dirs{}, sandboxrun.WatchTuning{})
	if w != nil || err != nil {
		t.Fatalf("argv that is not a sandbox run must not start a watch: %v", err)
	}
	if !slices.Equal(got, argv) {
		t.Errorf("argv = %v, want it unchanged", got)
	}
}

// overLimitWorkdir returns a workdir holding more entries than the profile's
// max_entries of 100. The override_deny entry inside it keeps the macOS name
// rule from covering the folder, so the limit asks on every platform.
func overLimitWorkdir(t *testing.T, entries int) (string, *sandboxprofile.Profile) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for i := range entries {
		if err := os.WriteFile(filepath.Join(root, fmt.Sprintf("f%03d", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	limit := int64(100)
	p := &sandboxprofile.Profile{
		Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		Filesystem: sandboxprofile.Filesystem{
			DenyScan:     &sandboxprofile.DenyScan{MaxEntries: &limit},
			OverrideDeny: []string{filepath.Join(root, ".env")},
		},
	}
	return root, p
}

func stubScanAsk(t *testing.T, choices ...sandboxrun.ScanChoice) *int {
	t.Helper()
	calls := 0
	orig := scanAskFor
	scanAskFor = func(*Env, string) sandboxrun.ScanAsk {
		return func([]string, int64) sandboxrun.ScanChoice {
			calls++
			if calls > len(choices) {
				return sandboxrun.ScanAbort
			}
			return choices[calls-1]
		}
	}
	t.Cleanup(func() { scanAskFor = orig })
	return &calls
}

func reportText(w *protectedWatch) string {
	var buf bytes.Buffer
	w.report(false, func(format string, args ...any) { fmt.Fprintf(&buf, format+"\n", args...) })
	return buf.String()
}

func TestStartProtectedWatchInjectsDecision(t *testing.T) {
	isolateHome(t)
	root, p := overLimitWorkdir(t, 150)
	scratch, err := privatetmp.CreateIn(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	calls := stubScanAsk(t, sandboxrun.ScanContinue)
	argv := []string{"/omac", "sandbox", "run", "--profile", "default", "--", "true"}

	w, got, err := startProtectedWatch(&Env{}, audit.Nop(), nil, sandboxPlan{Native: true, Policy: p}, argv, root, scratch, sandboxrun.WatchTuning{})
	if err != nil {
		t.Fatalf("startProtectedWatch: %v", err)
	}
	defer reportText(w)
	if want := []string{pathutil.Canonical(scratch.Temp), pathutil.Canonical(scratch.Cache)}; !slices.Equal(w.sessionScratch, want) {
		t.Errorf("sessionScratch = %q, want the canonical temp and cache directory %q", w.sessionScratch, want)
	}
	if *calls != 1 {
		t.Errorf("ask calls = %d, want 1", *calls)
	}
	limit := slices.Index(got, "--deny-scan-limit")
	if limit < 0 || limit+1 >= len(got) || got[limit+1] != "200" {
		t.Fatalf("argv = %v, want --deny-scan-limit 200", got)
	}
	if sep := slices.Index(got, "--"); sep < limit {
		t.Errorf("argv = %v, decision flags must come before --", got)
	}
}

func TestStartProtectedWatchNoTerminalRefuses(t *testing.T) {
	isolateHome(t)
	root, p := overLimitWorkdir(t, 150)
	stdin, stdinWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	defer stdinWrite.Close()
	stderr, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	defer stderr.Close()
	plan := sandboxPlan{Native: true, Policy: p, PolicyPath: "/p/default.json"}
	argv := []string{"/omac", "sandbox", "run", "--", "true"}

	w, _, err := startProtectedWatch(&Env{Stdin: stdin, Stderr: stderr}, audit.Nop(), nil, plan, argv, root, privatetmp.Dirs{Temp: t.TempDir()}, sandboxrun.WatchTuning{})
	if w != nil {
		reportText(w)
		t.Fatal("a refused scan must not start the watch")
	}
	if err == nil || !strings.Contains(err.Error(), "no terminal") || !strings.Contains(err.Error(), "/p/default.json") {
		t.Fatalf("err = %v, want the no-terminal refusal naming the profile", err)
	}
}

func TestStartProtectedWatchNotesAfterContinue(t *testing.T) {
	isolateHome(t)
	argv := []string{"/omac", "sandbox", "run", "--", "true"}

	root, p := overLimitWorkdir(t, 150)
	stubScanAsk(t, sandboxrun.ScanContinue)
	w, _, err := startProtectedWatch(&Env{}, audit.Nop(), nil, sandboxPlan{Native: true, Policy: p}, argv, root, privatetmp.Dirs{Temp: t.TempDir()}, sandboxrun.WatchTuning{})
	if err != nil {
		t.Fatalf("startProtectedWatch: %v", err)
	}
	if got := reportText(w); !strings.Contains(got, "needed") {
		t.Errorf("report after continue = %q, want the entries the scan needed", got)
	}

	root, p = overLimitWorkdir(t, 50)
	calls := stubScanAsk(t)
	w, _, err = startProtectedWatch(&Env{}, audit.Nop(), nil, sandboxPlan{Native: true, Policy: p}, argv, root, privatetmp.Dirs{Temp: t.TempDir()}, sandboxrun.WatchTuning{})
	if err != nil {
		t.Fatalf("startProtectedWatch: %v", err)
	}
	if got := reportText(w); *calls != 0 || strings.Contains(got, "needed") {
		t.Errorf("report without a question = %q (ask calls %d), want no note", got, *calls)
	}
}
