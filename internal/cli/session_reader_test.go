package cli

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode"

	"github.com/TNG/oh-my-agentic-coder/internal/sandboxrun"
	"github.com/TNG/oh-my-agentic-coder/internal/session"
)

const readerWorkdir = "/projects/A"

// readerRaceRuns is how often the race case runs the reader while another
// goroutine keeps swapping the database folder for a link and back, about
// every millisecond.
const readerRaceRuns = 200

// openCodeTestDB creates an OpenCode v2 database in WAL mode at path, without
// automatic checkpoints, holding a main session of readerWorkdir per id.
func openCodeTestDB(t *testing.T, path string, ids ...string) *sql.DB {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: path}).String())
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	execSQL(t, db, "PRAGMA journal_mode=WAL", "PRAGMA wal_autocheckpoint=0",
		`CREATE TABLE session_v2 (id TEXT PRIMARY KEY, project_id TEXT NOT NULL, parent_id TEXT, slug TEXT NOT NULL,
		directory TEXT NOT NULL, title TEXT, version TEXT NOT NULL, time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL, time_archived INTEGER)`)
	for _, id := range ids {
		insertReaderSession(t, db, id, "")
	}
	return db
}

func insertReaderSession(t *testing.T, db *sql.DB, id, parent string) {
	t.Helper()
	var parentID any
	if parent != "" {
		parentID = parent
	}
	if _, err := db.Exec(`INSERT INTO session_v2 (id, project_id, parent_id, slug, directory, title, version, time_created, time_updated)
		VALUES (?, 'p', ?, 's', ?, ?, 'v', 0, 100)`, id, parentID, readerWorkdir, id); err != nil {
		t.Fatal(err)
	}
}

func execSQL(t *testing.T, db *sql.DB, statements ...string) {
	t.Helper()
	for _, s := range statements {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

// folderState maps each file in dir to a hash of its content.
func folderState(t *testing.T, dir string) map[string][32]byte {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	state := map[string][32]byte{}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		state[e.Name()] = sha256.Sum256(data)
	}
	return state
}

func replaceWithLink(target, link string) error {
	if err := os.Remove(link); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Symlink(target, link)
}

// lockedOpenCodeDB returns a database whose exclusive lock another
// connection holds until the test ends.
func lockedOpenCodeDB(t *testing.T, root string) string {
	t.Helper()
	path := filepath.Join(root, "opencode", "opencode.db")
	db := openCodeTestDB(t, path)
	execSQL(t, db, "PRAGMA journal_mode=DELETE")
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if _, err := conn.ExecContext(context.Background(), "BEGIN EXCLUSIVE"); err != nil {
		t.Fatal(err)
	}
	return path
}

// boundaryFixture is an own data folder A holding ses_own and a foreign data
// folder B whose live database holds ses_foreign only in its WAL. A fake
// opencode on PATH records whether anything starts the service.
type boundaryFixture struct {
	root, own, foreign, service string
	before                      map[string][32]byte
}

func newBoundaryFixture(t *testing.T) *boundaryFixture {
	t.Helper()
	base := t.TempDir()
	f := &boundaryFixture{
		root:    filepath.Join(base, "A", "data"),
		foreign: filepath.Join(base, "B", "data", "opencode", "opencode.db"),
		service: filepath.Join(base, "service-started"),
	}
	f.own = filepath.Join(f.root, "opencode", "opencode.db")
	openCodeTestDB(t, f.own, "ses_own").Close()
	insertReaderSession(t, openCodeTestDB(t, f.foreign), "ses_foreign", "")
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "opencode"), []byte("#!/bin/sh\ntouch '"+f.service+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if rows, err := readOpenCode(context.Background(), false, f.root, f.own, readerWorkdir); err != nil || len(rows) != 1 || rows[0].ID != "ses_own" {
		t.Fatal("reader does not work before the swap:", rows, err)
	}
	f.before = folderState(t, filepath.Dir(f.foreign))
	return f
}

func (f *boundaryFixture) assertNotCrossed(t *testing.T, rows []session.Session) {
	t.Helper()
	foreignOpened := slices.ContainsFunc(rows, func(s session.Session) bool { return s.ID == "ses_foreign" })
	foreignChanged := !maps.Equal(folderState(t, filepath.Dir(f.foreign)), f.before)
	_, statErr := os.Stat(f.service)
	hostServiceStarted := statErr == nil
	if foreignOpened || foreignChanged || hostServiceStarted {
		t.Fatal("lookup crossed the data boundary")
	}
}

func TestReaderBoundary(t *testing.T) {
	ctx := context.Background()

	t.Run("live history in the data folder", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "data")
		dbPath := filepath.Join(root, "opencode", "opencode.db")
		writer := openCodeTestDB(t, dbPath)
		insertReaderSession(t, writer, "ses_child", "ses_committed")
		execSQL(t, writer, "PRAGMA wal_checkpoint(TRUNCATE)")
		insertReaderSession(t, writer, "ses_committed", "")

		rows, err := readOpenCode(ctx, false, root, dbPath, readerWorkdir)
		if err != nil || len(rows) != 1 || rows[0].ID != "ses_committed" {
			t.Fatal(rows, err)
		}
	})

	for _, tc := range []struct {
		name    string
		swap    func(own, foreign string) error
		wantErr string
	}{
		{"swapped main file", func(own, foreign string) error {
			if err := os.Rename(own, own+".moved"); err != nil {
				return err
			}
			return os.Symlink(foreign, own)
		}, "does not resolve inside"},
		{"swapped folder", func(own, foreign string) error {
			if err := os.Rename(filepath.Dir(own), filepath.Dir(own)+".moved"); err != nil {
				return err
			}
			return os.Symlink(filepath.Dir(foreign), filepath.Dir(own))
		}, "does not resolve inside"},
		{"linked -wal is refused", func(own, foreign string) error {
			return replaceWithLink(foreign+"-wal", own+"-wal")
		}, "unable to open database file"},
		{"linked -shm is refused", func(own, foreign string) error {
			return replaceWithLink(foreign+"-shm", own+"-shm")
		}, "unable to open database file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBoundaryFixture(t)
			if err := tc.swap(f.own, f.foreign); err != nil {
				t.Fatal(err)
			}
			rows, err := readOpenCode(ctx, false, f.root, f.own, readerWorkdir)
			f.assertNotCrossed(t, rows)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("readOpenCode = %v, %v; want an error containing %q", rows, err, tc.wantErr)
			}
			rows, err = runConfinedReader(ctx, f.root, bareReaderArg, f.own, readerWorkdir)
			t.Logf("without the link check: %v, %v", rows, err)
			f.assertNotCrossed(t, rows)
		})
	}

	t.Run("folder swapped while the reader runs", func(t *testing.T) {
		f := newBoundaryFixture(t)
		dir, foreignDir := filepath.Dir(f.own), filepath.Dir(f.foreign)
		stop, stopped := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(stopped)
			for {
				select {
				case <-stop:
					return
				default:
				}
				_ = os.Rename(dir, dir+".real")
				_ = os.Symlink(foreignDir, dir)
				time.Sleep(time.Millisecond)
				_ = os.Remove(dir)
				_ = os.Rename(dir+".real", dir)
				time.Sleep(time.Millisecond)
			}
		}()
		outcomes := map[string]int{}
		var all []session.Session
		for range readerRaceRuns {
			rows, err := readOpenCode(ctx, false, f.root, f.own, readerWorkdir)
			all = append(all, rows...)
			switch {
			case err != nil && strings.Contains(err.Error(), "does not resolve inside"):
				outcomes["link refused"]++
			case err != nil:
				outcomes["other error: "+err.Error()[strings.LastIndex(err.Error(), ": ")+2:]]++
			case len(rows) == 0:
				outcomes["no database"]++
			default:
				outcomes[rows[0].ID]++
			}
		}
		close(stop)
		<-stopped
		t.Logf("%d runs: %v", readerRaceRuns, outcomes)
		f.assertNotCrossed(t, all)
		if outcomes["link refused"] == 0 {
			t.Fatal("no run saw the swapped folder")
		}
	})

	t.Run("missing data folder", func(t *testing.T) {
		base := t.TempDir()
		root := filepath.Join(base, "data")
		rows, err := readOpenCode(ctx, false, root, filepath.Join(root, "opencode", "opencode.db"), readerWorkdir)
		if err != nil || rows != nil {
			t.Fatalf("readOpenCode = %v, %v; want empty list", rows, err)
		}
		if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("lookup created the data folder: %v", err)
		}
	})

	t.Run("missing database", func(t *testing.T) {
		root := t.TempDir()
		rows, err := readOpenCode(ctx, false, root, filepath.Join(root, "opencode", "opencode.db"), readerWorkdir)
		if err != nil || rows != nil {
			t.Fatalf("readOpenCode = %v, %v; want empty list", rows, err)
		}
		if entries, _ := os.ReadDir(root); len(entries) != 0 {
			t.Fatalf("lookup created %v", entries)
		}
	})

	t.Run("paths outside a data folder", func(t *testing.T) {
		root := t.TempDir()
		for _, paths := range [][2]string{
			{"/", "/opencode.db"},
			{root, root},
			{root, filepath.Join(root, "..", "opencode.db")},
			{root, filepath.Join(filepath.Dir(root), "opencode.db")},
			{"data", "data/opencode.db"},
		} {
			if rows, err := readOpenCode(ctx, false, paths[0], paths[1], readerWorkdir); err == nil {
				t.Errorf("readOpenCode(%q, %q) = %v, want an error", paths[0], paths[1], rows)
			}
		}
	})

	t.Run("locked database", func(t *testing.T) {
		root := t.TempDir()
		rows, err := readOpenCode(ctx, false, root, lockedOpenCodeDB(t, root), readerWorkdir)
		if err == nil || !strings.Contains(err.Error(), "database is locked") {
			t.Fatalf("readOpenCode = %v, %v; want a lock error", rows, err)
		}
	})

	t.Run("terminal escapes in a database error", func(t *testing.T) {
		root := t.TempDir()
		dbPath := filepath.Join(root, "opencode", "opencode.db")
		db := openCodeTestDB(t, dbPath, "ses_own")
		name := "evil\x1b]0;pwned\a\x1b[2J" + strings.Repeat("x", 4000)
		execSQL(t, db, "PRAGMA writable_schema=ON")
		if _, err := db.Exec("INSERT INTO sqlite_master (type, name, tbl_name, rootpage, sql) VALUES ('table', ?, ?, 0, ?)",
			name, name, "CREATE TABLE "+name+" (x)"); err != nil {
			t.Fatal(err)
		}
		db.Close()

		_, err := readOpenCode(ctx, false, root, dbPath, readerWorkdir)
		if err == nil || !strings.Contains(err.Error(), "malformed database schema") {
			t.Fatalf("readOpenCode error = %v, want a malformed schema error", err)
		}
		if strings.ContainsFunc(err.Error(), unicode.IsControl) || len(err.Error()) > 2*maxReaderError {
			t.Fatalf("error carries control characters or is not capped (%d bytes): %q", len(err.Error()), err)
		}
	})

	t.Run("FIFO in place of the database", func(t *testing.T) {
		root := t.TempDir()
		dbPath := filepath.Join(root, "opencode", "opencode.db")
		if err := os.Mkdir(filepath.Dir(dbPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(dbPath, 0o600); err != nil {
			t.Fatal(err)
		}
		if rows, err := readOpenCode(ctx, false, root, dbPath, readerWorkdir); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("readOpenCode = %v, %v; want a not-a-regular-file error", rows, err)
		}
	})

	t.Run("own deadline", func(t *testing.T) {
		timeout := openCodeReaderTimeout
		openCodeReaderTimeout = 200 * time.Millisecond
		t.Cleanup(func() { openCodeReaderTimeout = timeout })
		root := t.TempDir()
		dbPath := lockedOpenCodeDB(t, root)
		start := time.Now()
		_, err := readOpenCode(ctx, false, root, dbPath, readerWorkdir)
		if elapsed := time.Since(start); err == nil || !strings.Contains(err.Error(), "no result within") || elapsed > 900*time.Millisecond {
			t.Fatalf("readOpenCode returned %v after %v; want its own deadline before the lock wait ends", err, elapsed)
		}
	})

	t.Run("oversized output", func(t *testing.T) {
		root := t.TempDir()
		dbPath := filepath.Join(root, "opencode", "opencode.db")
		db := openCodeTestDB(t, dbPath)
		for i := range 5 {
			if _, err := db.Exec(`INSERT INTO session_v2 (id, project_id, slug, directory, title, version, time_created, time_updated)
				VALUES (?, 'p', 's', ?, printf('%.*c', 1048576, 'x'), 'v', 0, 100)`, fmt.Sprintf("ses_%d", i), readerWorkdir); err != nil {
				t.Fatal(err)
			}
		}
		db.Close()
		if rows, err := readOpenCode(ctx, false, root, dbPath, readerWorkdir); err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("readOpenCode returned %d sessions, %v; want an output limit error", len(rows), err)
		}
	})

	t.Run("cancel ends the reader", func(t *testing.T) {
		root := t.TempDir()
		dbPath := lockedOpenCodeDB(t, root)
		cancelCtx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := readOpenCode(cancelCtx, false, root, dbPath, readerWorkdir)
		if elapsed := time.Since(start); !errors.Is(err, context.DeadlineExceeded) || elapsed > 800*time.Millisecond {
			t.Fatalf("readOpenCode returned %v after %v; want the context error before the lock wait ends", err, elapsed)
		}
	})

	t.Run("sandbox backend unavailable", func(t *testing.T) {
		root := t.TempDir()
		openCodeTestDB(t, filepath.Join(root, "opencode", "opencode.db"), "ses_own").Close()
		t.Setenv("PATH", t.TempDir())
		t.Setenv("HOME", "")
		if rows, err := readOpenCode(ctx, false, root, filepath.Join(root, "opencode", "opencode.db"), readerWorkdir); err == nil {
			t.Fatalf("readOpenCode = %v, want an error", rows)
		}
	})
}

// TestReaderGrants: where the sandbox cannot block the network, as on Linux
// before 6.7, the reader runs without a network rule instead of failing.
func TestReaderGrants(t *testing.T) {
	for _, blockNetwork := range []bool{true, false} {
		g := readerGrants("/data", []string{"/usr"}, blockNetwork)
		if err := g.Validate(); err != nil || !slices.Equal(g.AllowPaths, []string{"/data"}) || len(g.WritePaths) != 0 {
			t.Fatalf("readerGrants(%v) = %+v, %v; want only /data writable", blockNetwork, g, err)
		}
		linuxRule := slices.Contains(sandboxrun.Stage2Args(g), "--enforce")
		macOSRule := strings.Contains(sandboxrun.GenerateSBPL(g), "(deny network*)")
		if linuxRule != blockNetwork || macOSRule != blockNetwork {
			t.Errorf("block network %v: Landlock rule %v, Seatbelt rule %v", blockNetwork, linuxRule, macOSRule)
		}
	}
}

func TestOpenCodeReaderSkipsConfigSearch(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	cmd := exec.Command(self, openCodeReaderArg, root, filepath.Join(root, "opencode.db"), readerWorkdir)
	cmd.Env = []string{"XDG_CONFIG_HOME=relative"}
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "null" {
		t.Fatalf("reader output %q, err %v; want an empty list", out, err)
	}
}
