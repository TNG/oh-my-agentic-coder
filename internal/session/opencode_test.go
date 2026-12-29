package session

import (
	"bytes"
	"context"
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

const ocWorkdir = "/projects/A"

// ocSchemas are the session tables of OpenCode v1 and v2.
var ocSchemas = map[string]string{
	"session": `CREATE TABLE session (id TEXT PRIMARY KEY, project_id TEXT NOT NULL, parent_id TEXT, slug TEXT NOT NULL,
		directory TEXT NOT NULL, title TEXT NOT NULL, version TEXT NOT NULL, time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL)`,
	"session_v2": `CREATE TABLE session_v2 (id TEXT PRIMARY KEY, project_id TEXT NOT NULL, parent_id TEXT, slug TEXT NOT NULL,
		directory TEXT NOT NULL, title TEXT, version TEXT NOT NULL, time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL, time_archived INTEGER)`,
}

// openTestDB opens path for writing, creating it, and checks that the file
// SQLite created is exactly path.
func openTestDB(t *testing.T, path string) *sql.DB {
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
	if err := db.Ping(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("test database not created at %q: %v", path, err)
	}
	return db
}

func insertSession(t *testing.T, db interface {
	Exec(string, ...any) (sql.Result, error)
}, table, id, title, directory, parent string, updated int64) {
	t.Helper()
	var parentID any
	if parent != "" {
		parentID = parent
	}
	if _, err := db.Exec("INSERT INTO "+table+" (id, project_id, parent_id, slug, directory, title, version, time_created, time_updated) VALUES (?, 'p', ?, 's', ?, ?, 'v', 0, ?)",
		id, parentID, directory, title, updated); err != nil {
		t.Fatal(err)
	}
}

func mustExec(t *testing.T, db *sql.DB, statements ...string) {
	t.Helper()
	for _, s := range statements {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

func TestReadOpenCodeWAL(t *testing.T) {
	for table, schema := range ocSchemas {
		t.Run(table, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "a b?c#d%e'f", "open code?#%'.db")
			writer := openTestDB(t, path)
			mustExec(t, writer, "PRAGMA journal_mode=WAL", "PRAGMA wal_autocheckpoint=0", schema)
			insertSession(t, writer, table, "ses_child", "child", ocWorkdir, "ses_committed", 900)
			insertSession(t, writer, table, "ses_sub", "subfolder", ocWorkdir+"/sub", "", 900)
			insertSession(t, writer, table, "ses_other", "other folder", "/projects/B", "", 900)
			insertSession(t, writer, table, "-bad", "flag-shaped id", ocWorkdir, "", 900)
			mustExec(t, writer, "PRAGMA wal_checkpoint(TRUNCATE)")
			insertSession(t, writer, table, "ses_committed", "fix\x1b[31m\u202e it\n", ocWorkdir, "", 300)
			tx, err := writer.Begin()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { tx.Rollback() })
			insertSession(t, tx, table, "ses_open", "uncommitted", ocWorkdir, "", 400)

			rows, err := ReadOpenCode(path, ocWorkdir)
			if err != nil || len(rows) != 1 || rows[0].ID != "ses_committed" {
				t.Fatal(rows, err)
			}
			if rows[0].Title != "fix[31m it" || !rows[0].When.Equal(time.UnixMilli(300)) {
				t.Errorf("session = %+v, want title without control characters at epoch-ms 300", rows[0])
			}
		})
	}
}

// TestReadOpenCodeLeavesMainFile reads a database whose last commit is only in
// the WAL and that no other connection holds open, as after a writer crash. A
// read-write open would copy the WAL into the main file when it closes.
func TestReadOpenCodeLeavesMainFile(t *testing.T) {
	live := filepath.Join(t.TempDir(), "opencode.db")
	writer := openTestDB(t, live)
	mustExec(t, writer, "PRAGMA journal_mode=WAL", "PRAGMA wal_autocheckpoint=0", ocSchemas["session_v2"])
	mustExec(t, writer, "PRAGMA wal_checkpoint(TRUNCATE)")
	insertSession(t, writer, "session_v2", "ses_committed", "c", ocWorkdir, "", 300)
	path := filepath.Join(t.TempDir(), "opencode.db")
	for _, suffix := range []string{"", "-wal"} {
		data, err := os.ReadFile(live + suffix)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path+suffix, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	rows, err := ReadOpenCode(path, ocWorkdir)
	if err != nil || len(rows) != 1 || rows[0].ID != "ses_committed" {
		t.Fatal(rows, err)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, before) {
		t.Fatalf("the lookup changed the main database file (err %v)", err)
	}
}

func TestReadOpenCodeSameTime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "opencode.db")
	db := openTestDB(t, path)
	mustExec(t, db, ocSchemas["session_v2"])
	insertSession(t, db, "session_v2", "ses_a", "a", ocWorkdir, "", 100)
	insertSession(t, db, "session_v2", "ses_c", "c", ocWorkdir, "", 50)
	insertSession(t, db, "session_v2", "ses_b", "b", ocWorkdir, "", 100)

	rows, err := ReadOpenCode(path, ocWorkdir)
	var ids []string
	for _, r := range rows {
		ids = append(ids, r.ID)
	}
	if err != nil || !slices.Equal(ids, []string{"ses_b", "ses_a", "ses_c"}) {
		t.Fatalf("ids = %v, err = %v; want [ses_b ses_a ses_c]", ids, err)
	}
}

func TestReadOpenCodeEmpty(t *testing.T) {
	t.Run("missing file", func(t *testing.T) {
		dir := t.TempDir()
		for _, path := range []string{filepath.Join(dir, "opencode.db"), filepath.Join(dir, "opencode", "opencode.db")} {
			rows, err := ReadOpenCode(path, ocWorkdir)
			if err != nil || rows != nil {
				t.Fatalf("ReadOpenCode(%q) = %v, %v; want empty list", path, rows, err)
			}
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 0 {
			t.Fatalf("lookup created %v", entries)
		}
	})
	t.Run("no match", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "opencode.db")
		db := openTestDB(t, path)
		mustExec(t, db, ocSchemas["session"])
		insertSession(t, db, "session", "ses_other", "other", "/projects/B", "", 100)
		rows, err := ReadOpenCode(path, ocWorkdir)
		if err != nil || rows != nil {
			t.Fatalf("ReadOpenCode = %v, %v; want empty list", rows, err)
		}
	})
}

func TestReadOpenCodeFailures(t *testing.T) {
	dir := t.TempDir()

	locked := filepath.Join(dir, "locked.db")
	lockedDB := openTestDB(t, locked)
	mustExec(t, lockedDB, ocSchemas["session_v2"])
	conn, err := lockedDB.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(context.Background(), "BEGIN EXCLUSIVE"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })

	corrupt := filepath.Join(dir, "corrupt.db")
	if err := os.WriteFile(corrupt, []byte(strings.Repeat("not a database ", 300)), 0o600); err != nil {
		t.Fatal(err)
	}

	unknown := filepath.Join(dir, "unknown.db")
	mustExec(t, openTestDB(t, unknown), "CREATE TABLE conversations (id TEXT)")

	virtual := filepath.Join(dir, "virtual.db")
	mustExec(t, openTestDB(t, virtual), "CREATE VIRTUAL TABLE session_v2 USING fts5(id, title, directory)")

	fifo := filepath.Join(dir, "fifo.db")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}

	for path, want := range map[string]string{
		locked:  "database is locked",
		corrupt: "file is not a database",
		unknown: "no OpenCode session table",
		virtual: "no OpenCode session table",
		fifo:    "not a regular file",
	} {
		rows, err := ReadOpenCode(path, ocWorkdir)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ReadOpenCode(%s) = %v, %v; want error containing %q", filepath.Base(path), rows, err, want)
		}
	}
}

func TestSafeSessionsTitle(t *testing.T) {
	got := SafeSessions([]Session{{ID: "ses_1", Title: "\x1b[2J👩\u200d💻 fix\u202e parser"}})
	if want := "[2J👩\u200d💻 fix parser"; len(got) != 1 || got[0].Title != want {
		t.Fatalf("SafeSessions title = %q, want %q", got, want)
	}
}
