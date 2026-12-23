//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/appdata"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

// stateMarker is OpenCode's prompt history, relative to a state home.
const stateMarker = "opencode/prompt-history.jsonl"

// openCodeDataMarkers are files where OpenCode keeps chats, logs, file
// snapshots and shell output, relative to a data home.
var openCodeDataMarkers = map[string]string{
	"chat":     "opencode/storage/session/marker.json",
	"log":      "opencode/log/marker.log",
	"snapshot": "opencode/snapshot/marker",
	"shell":    "opencode/tool-output/marker",
}

// TestE2EWorkdirData launches through the real `omac start` and `omac
// serve` with a shell in place of OpenCode, in one test home with
// workdirs A and B, and checks which application data each launch reaches.
func TestE2EWorkdirData(t *testing.T) {
	if nestedInOmacSandbox() {
		t.Skip("nested runs use --no-sandbox, which has no workdir data scope")
	}
	skipIfSandboxUnavailable(t)
	d := newDataToolHome(t)
	h := workdirDataHome{omac: buildOmac(t), home: d.home, share: d.share, a: d.workdir, b: filepath.Join(filepath.Dir(d.workdir), "work-b")}
	if err := os.MkdirAll(h.b, 0o755); err != nil {
		t.Fatal(err)
	}
	profilePath := filepath.Join(h.home, ".config", "omac", "sandbox-profiles", "default.json")
	writeDefaultProfile := func(t *testing.T, allow ...string) {
		t.Helper()
		profile := sandboxprofile.DefaultProfile()
		profile.Filesystem.Allow = append(profile.Filesystem.Allow, allow...)
		data, err := sandboxprofile.MarshalPretty(profile)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, profilePath, data)
	}
	writeDefaultProfile(t)

	t.Run("without a chosen scope the agent uses the host data", func(t *testing.T) {
		out := h.launch(t, h.a, []string{"start", "opencode"}, `printf 'data=%s\n' "$XDG_DATA_HOME"; echo default >> "$HOME/.local/share/opencode/default-scope" && echo write=ok`)
		if data := field(out, "data"); data != "" && data != h.share || field(out, "write") != "ok" {
			t.Errorf("the agent's data is %q (write %q), want the host data %s\n%s", data, field(out, "write"), h.share, out)
		}
	})
	setLauncherDataScope(t, h.home, "workdir")

	t.Run("access from both sandboxes", func(t *testing.T) {
		homes := map[string]string{"A": h.dataOf(h.a), "B": h.dataOf(h.b), "global": h.share}
		for _, tc := range []struct {
			name, from    string
			args          []string
			writable      string
			grantDataBase bool
			grantState    bool
		}{
			{name: "control: global scope reaches the host data", from: h.a, args: []string{"--data-scope", "global"}, writable: "global"},
			{name: "global scope with a grant on the data base", from: h.a, args: []string{"--data-scope", "global"}, writable: "global", grantDataBase: true},
			{name: "A", from: h.a, writable: "A"},
			{name: "B", from: h.b, writable: "B"},
			{name: "B with a grant on the shared state", from: h.b, writable: "B", grantState: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if tc.grantDataBase {
					writeDefaultProfile(t, h.share)
					t.Cleanup(func() { writeDefaultProfile(t) })
				}
				if tc.grantState {
					writeDefaultProfile(t, filepath.Join(h.home, ".local", "state", "opencode"))
					t.Cleanup(func() { writeDefaultProfile(t) })
				}
				var script strings.Builder
				for owner, dataHome := range homes {
					for category, rel := range openCodeDataMarkers {
						path := filepath.Join(dataHome, rel)
						writeFile(t, path, []byte("seed\n"))
						label := category + "/" + owner
						fmt.Fprintf(&script, "cat %[1]s >/dev/null 2>&1 && echo read:%[2]s=ok || echo read:%[2]s=denied; "+
							"{ echo %[3]q >> %[1]s; } 2>/dev/null && echo write:%[2]s=ok || echo write:%[2]s=denied; ",
							shellQuote(path), label, tc.name)
					}
				}
				sharedPrompts := filepath.Join(h.home, ".local", "state", stateMarker)
				writeFile(t, sharedPrompts, []byte("seed\n"))
				fmt.Fprintf(&script, `cat %s >/dev/null 2>&1 && echo prompts=ok || echo prompts=denied; `+
					`mkdir -p "$XDG_STATE_HOME/opencode" && echo typed >> "$XDG_STATE_HOME/%s" && echo own-prompts=ok; `, shellQuote(sharedPrompts), stateMarker)
				out := h.launch(t, tc.from, append([]string{"start", "opencode"}, tc.args...), script.String())
				wantPrompts, promptsHome := "denied", filepath.Join(homes[tc.writable], "state")
				if tc.writable == "global" {
					wantPrompts, promptsHome = "ok", filepath.Join(h.home, ".local", "state")
				}
				if field(out, "prompts") != wantPrompts || field(out, "own-prompts") != "ok" {
					t.Errorf("shared prompt history %q, want %s; own %q, want ok", field(out, "prompts"), wantPrompts, field(out, "own-prompts"))
				}
				if got, err := os.ReadFile(filepath.Join(promptsHome, stateMarker)); err != nil || !strings.HasSuffix(string(got), "typed\n") {
					t.Errorf("prompts typed in the session are not in %s: %q, %v", promptsHome, got, err)
				}
				for owner, dataHome := range homes {
					for category, rel := range openCodeDataMarkers {
						label := category + "/" + owner
						want, content := "denied", "seed\n"
						if owner == tc.writable {
							want, content = "ok", "seed\n"+tc.name+"\n"
						}
						for _, access := range []string{"read", "write"} {
							if got := field(out, access+":"+label); got != want {
								t.Errorf("%s %s = %q, want %s", access, label, got, want)
							}
						}
						if got := readFile(t, filepath.Join(dataHome, rel)); got != content {
							t.Errorf("host sees %s as %q, want %q", label, got, content)
						}
					}
				}
				if t.Failed() {
					t.Log(out)
				}
			})
		}
	})

	t.Run("the workdir keeps its data", func(t *testing.T) {
		gitRepoWithOwnRoot(t, h.a)
		own := h.dataOf(h.a)
		alias := filepath.Join(filepath.Dir(h.a), "alias-of-a")
		if err := os.Symlink(h.a, alias); err != nil {
			t.Fatal(err)
		}
		start := []string{"start", "opencode"}
		visits := []struct {
			name, from string
			args       []string
			before     func(t *testing.T)
		}{
			{name: "first start", from: h.a, args: start},
			{name: "restart", from: h.a, args: start},
			{name: "through a symlink", from: alias, args: start},
			{name: "from B with --workdir", from: h.b, args: []string{"--workdir", alias, "start", "opencode"}},
			{name: "after a branch switch", from: h.a, args: start, before: func(t *testing.T) { git(t, h.a, "checkout", "-q", "-b", "other") }},
			{name: "another cache scope", from: h.a, args: []string{"start", "opencode", "--cache-scope", "global"}},
			{name: "ephemeral cache", from: h.a, args: []string{"start", "opencode", "--ephemeral-cache"}},
			{name: "after cache clear", from: h.a, args: start, before: func(t *testing.T) { h.omacOK(t, h.a, []string{"cache", "clear"}) }},
			{name: "back from the global scope", from: h.a, args: start, before: func(t *testing.T) {
				if got := field(h.launch(t, h.a, []string{"start", "opencode", "--data-scope", "global"}, `printf 'data=%s\n' "$XDG_DATA_HOME"`), "data"); got != h.share {
					t.Fatalf("global scope gave the agent %q, want the host data %s", got, h.share)
				}
			}},
			{name: "recreated at the same path", from: h.a, args: start, before: func(t *testing.T) {
				if err := os.Rename(h.a, h.a+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(h.a, 0o755); err != nil {
					t.Fatal(err)
				}
			}},
		}
		var history []string
		for _, v := range visits {
			if v.before != nil {
				v.before(t)
			}
			out := h.launch(t, v.from, v.args, historyScript(v.name))
			history = append(history, v.name)
			if got := field(out, "data"); got != own {
				t.Errorf("%s: the agent's data is %q, want %s", v.name, got, own)
			}
			if got := field(out, "history"); got != strings.Join(history, ",") {
				t.Errorf("%s: the agent saw history %q, want %q", v.name, got, strings.Join(history, ","))
			}
		}
	})

	t.Run("parallel starts in one workdir share it", func(t *testing.T) {
		dir := filepath.Join(filepath.Dir(h.a), "parallel")
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		// Each launch waits until the other one has written, so both run at once.
		script := `echo "$OMAC_TEST_NAME" >> "$XDG_DATA_HOME/history"; ` +
			`i=0; while [ "$(wc -l < "$XDG_DATA_HOME/history")" -lt 2 ] && [ $i -lt 600 ]; do sleep 0.1; i=$((i+1)); done; ` +
			`printf 'data=%s\nhistory=%s\n' "$XDG_DATA_HOME" "$(sort "$XDG_DATA_HOME/history" | tr '\n' ',' | sed 's/,$//')"`
		outs := make([]string, 2)
		var wg sync.WaitGroup
		for i, name := range []string{"first", "second"} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				outs[i] = h.launch(t, dir, []string{"start", "opencode"}, script, "OMAC_TEST_NAME="+name)
			}()
		}
		wg.Wait()
		for _, out := range outs {
			if field(out, "data") != h.dataOf(dir) || field(out, "history") != "first,second" {
				t.Errorf("a parallel start saw data %q and history %q, want %s and first,second\n%s", field(out, "data"), field(out, "history"), h.dataOf(dir), out)
			}
		}
	})

	t.Run("delegation keeps the data, independent workers get their own", func(t *testing.T) {
		sub := filepath.Join(h.a, "sub")
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		delegated := h.launch(t, h.a, []string{"start", "opencode"}, `cd sub && sh -c 'printf "data=%s\n" "$XDG_DATA_HOME"'`)
		if got := field(delegated, "data"); got != h.dataOf(h.a) {
			t.Errorf("a program the agent starts in a subfolder uses %q, want %s", got, h.dataOf(h.a))
		}
		gitRepoWithOwnRoot(t, h.a)
		worktree := filepath.Join(filepath.Dir(h.a), "worktree-of-a")
		git(t, h.a, "worktree", "add", "-q", worktree)
		for _, worker := range []string{sub, worktree} {
			if got := field(h.launch(t, worker, []string{"start", "opencode"}, historyScript("worker")), "data"); got != h.dataOf(worker) || got == h.dataOf(h.a) {
				t.Errorf("a worker started in %s uses %q, want its own %s", worker, got, h.dataOf(worker))
			}
		}
	})

	t.Run("agents start in the workdir scope", func(t *testing.T) {
		agents := []harnessConfig{opencodeConfig(), claudeCodeConfig()}
		if name := os.Getenv("E2E_HARNESS"); name != "" {
			agents = slices.DeleteFunc(agents, func(h harnessConfig) bool { return h.Name != name })
			if len(agents) == 0 {
				t.Skipf("E2E_HARNESS=%s: this check launches OpenCode and Claude Code only", name)
			}
		}
		for _, agent := range agents {
			t.Run(agent.Name, func(t *testing.T) {
				d := newDataToolHome(t)
				installHarness(t, agent, d.home)
				version := strings.SplitN(strings.TrimSpace(harnessVersion(t, agent, d.home)), "\n", 2)[0]
				agentHome := workdirDataHome{omac: h.omac, home: d.home, share: d.share}
				setLauncherDataScope(t, d.home, "workdir")
				launch := []string{"start", agent.Name, "--", "--version"}
				writeProfile := func(extraReads ...string) {
					profile := sandboxprofile.DefaultProfile()
					profile.Filesystem.Read = append(append(profile.Filesystem.Read, agent.Sandbox.ExtraReadPaths...), extraReads...)
					data, err := sandboxprofile.MarshalPretty(profile)
					if err != nil {
						t.Fatal(err)
					}
					writeFile(t, filepath.Join(d.home, ".config", "omac", "sandbox-profiles", "default.json"), data)
				}

				writeProfile()
				if out := agentHome.omacOK(t, d.workdir, launch); !strings.Contains(out, version) {
					t.Errorf("%s in the workdir scope did not print its version %q:\n%s", agent.Name, version, out)
				}

				writeProfile(d.home)
				out, err := agentHome.run(d.workdir, launch)
				if err == nil || !strings.Contains(out, "where omac keeps the data of every workdir") || strings.Contains(out, version) {
					t.Errorf("a profile that grants the home folder still started %s (err %v):\n%s", agent.Name, err, out)
				}
				t.Logf("%s %s started in the workdir scope and was refused with a home grant", agent.Name, version)
			})
		}
	})

	t.Run("a continued OpenCode session reads and stores its messages", func(t *testing.T) {
		testOpenCodeContinuation(t, h.omac)
	})

	t.Run("desktop and terminal share the workdir's data", func(t *testing.T) {
		terminal := h.launch(t, h.b, []string{"start", "opencode"}, historyScript("terminal"))
		// The server launch puts OpenCode's own arguments first, so the
		// stand-in is a script that ignores its arguments.
		server := filepath.Join(h.b, "server.sh")
		if err := os.WriteFile(server, []byte("#!/bin/sh\n"+historyScript("desktop")+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		desktop := h.omacOK(t, h.b, []string{"serve", "opencode", "--for-opencode-desktop", "--inner", server})
		if field(terminal, "data") != h.dataOf(h.b) || field(desktop, "data") != h.dataOf(h.b) || field(desktop, "history") != "terminal,desktop" {
			t.Errorf("terminal data %q, desktop data %q and history %q; want %s twice and terminal,desktop\n%s\n%s",
				field(terminal, "data"), field(desktop, "data"), field(desktop, "history"), h.dataOf(h.b), terminal, desktop)
		}
	})
}

type workdirDataHome struct {
	omac, home, share, a, b string
}

func (h workdirDataHome) dataOf(workdir string) string {
	return appdata.WorkdirDataDir(h.share, workdir)
}

// launch runs `omac <args> --inner /bin/sh -- -c script` in dir and returns
// what omac and the script printed. It fails the test when omac fails.
func (h workdirDataHome) launch(t *testing.T, dir string, args []string, script string, env ...string) string {
	t.Helper()
	return h.omacOK(t, dir, append(args, "--inner", "/bin/sh", "--", "-c", script), env...)
}

func (h workdirDataHome) omacOK(t *testing.T, dir string, args []string, env ...string) string {
	t.Helper()
	out, err := h.run(dir, args, env...)
	if err != nil {
		t.Errorf("omac %s in %s: %v\n%s", strings.Join(args, " "), dir, err, out)
	}
	return out
}

func (h workdirDataHome) run(dir string, args []string, env ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cacheRunTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, h.omac, args...)
	cmd.Dir = dir
	cmd.Env = append(append(withHome(os.Environ(), h.home), env...), "PWD="+dir)
	cmd.Stdin = strings.NewReader("")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// historyScript prints the agent's data home and appends name to the
// history kept there.
func historyScript(name string) string {
	return `echo ` + shellQuote(name) + ` >> "$XDG_DATA_HOME/history" && ` +
		`printf 'data=%s\nhistory=%s\n' "$XDG_DATA_HOME" "$(tr '\n' ',' < "$XDG_DATA_HOME/history" | sed 's/,$//')"`
}

// field returns the value of the last line key=value in out.
func field(out, key string) string {
	value := ""
	for _, line := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), key+"="); ok {
			value = v
		}
	}
	return value
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// gitRepoWithOwnRoot makes dir a Git repository with a root commit of its
// own: OpenCode derives a workdir's project from it.
func gitRepoWithOwnRoot(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "init", "-q", "-b", "main")
	git(t, dir, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", "root of "+dir)
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
