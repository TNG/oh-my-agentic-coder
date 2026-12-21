package cli

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/session"
)

const readerWorkdir = "/projects/A"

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

func TestReaderBoundary(t *testing.T) {
	ctx := context.Background()

	t.Run("live history in the data folder", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "data")
		dbPath := filepath.Join(root, "opencode", "opencode.db")
		writer := openCodeTestDB(t, dbPath)
		insertReaderSession(t, writer, "ses_child", "ses_committed")
		execSQL(t, writer, "PRAGMA wal_checkpoint(TRUNCATE)")
		insertReaderSession(t, writer, "ses_committed", "")

		rows, err := readOpenCode(ctx, root, dbPath, readerWorkdir)
		if err != nil || len(rows) != 1 || rows[0].ID != "ses_committed" {
			t.Fatal(rows, err)
		}
	})

	swaps := map[string]func(own, foreign string) error{
		"main file": func(own, foreign string) error {
			if err := os.Rename(own, own+".moved"); err != nil {
				return err
			}
			return os.Symlink(foreign, own)
		},
		"folder": func(own, foreign string) error {
			if err := os.Rename(filepath.Dir(own), filepath.Dir(own)+".moved"); err != nil {
				return err
			}
			return os.Symlink(filepath.Dir(foreign), filepath.Dir(own))
		},
		"wal": func(own, foreign string) error { return replaceWithLink(foreign+"-wal", own+"-wal") },
		"shm": func(own, foreign string) error { return replaceWithLink(foreign+"-shm", own+"-shm") },
	}
	for name, swap := range swaps {
		t.Run("swapped "+name, func(t *testing.T) {
			base := t.TempDir()
			root := filepath.Join(base, "A", "data")
			own := filepath.Join(root, "opencode", "opencode.db")
			foreign := filepath.Join(base, "B", "data", "opencode", "opencode.db")
			openCodeTestDB(t, own, "ses_own").Close()
			insertReaderSession(t, openCodeTestDB(t, foreign), "ses_foreign", "")
			bin := t.TempDir()
			service := filepath.Join(base, "service-started")
			if err := os.WriteFile(filepath.Join(bin, "opencode"), []byte("#!/bin/sh\ntouch '"+service+"'\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			if rows, err := readOpenCode(ctx, root, own, readerWorkdir); err != nil || len(rows) != 1 || rows[0].ID != "ses_own" {
				t.Fatal("reader does not work before the swap:", rows, err)
			}
			before := folderState(t, filepath.Dir(foreign))
			if err := swap(own, foreign); err != nil {
				t.Fatal(err)
			}

			rows, err := readOpenCode(ctx, root, own, readerWorkdir)
			foreignOpened := slices.ContainsFunc(rows, func(s session.Session) bool { return s.ID == "ses_foreign" })
			foreignChanged := !maps.Equal(folderState(t, filepath.Dir(foreign)), before)
			_, statErr := os.Stat(service)
			hostServiceStarted := statErr == nil
			if foreignOpened || foreignChanged || hostServiceStarted {
				t.Fatal("lookup crossed the data boundary")
			}
			t.Logf("rows %v, err %v", rows, err)
		})
	}

	t.Run("missing data folder", func(t *testing.T) {
		base := t.TempDir()
		root := filepath.Join(base, "data")
		rows, err := readOpenCode(ctx, root, filepath.Join(root, "opencode", "opencode.db"), readerWorkdir)
		if err != nil || rows != nil {
			t.Fatalf("readOpenCode = %v, %v; want empty list", rows, err)
		}
		if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("lookup created the data folder: %v", err)
		}
	})

	t.Run("missing database", func(t *testing.T) {
		root := t.TempDir()
		rows, err := readOpenCode(ctx, root, filepath.Join(root, "opencode", "opencode.db"), readerWorkdir)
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
			if rows, err := readOpenCode(ctx, paths[0], paths[1], readerWorkdir); err == nil {
				t.Errorf("readOpenCode(%q, %q) = %v, want an error", paths[0], paths[1], rows)
			}
		}
	})

	t.Run("locked database", func(t *testing.T) {
		root := t.TempDir()
		rows, err := readOpenCode(ctx, root, lockedOpenCodeDB(t, root), readerWorkdir)
		if err == nil || !strings.Contains(err.Error(), "database is locked") {
			t.Fatalf("readOpenCode = %v, %v; want a lock error", rows, err)
		}
	})

	t.Run("cancel ends the reader", func(t *testing.T) {
		root := t.TempDir()
		dbPath := lockedOpenCodeDB(t, root)
		cancelCtx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := readOpenCode(cancelCtx, root, dbPath, readerWorkdir)
		if elapsed := time.Since(start); !errors.Is(err, context.DeadlineExceeded) || elapsed > 800*time.Millisecond {
			t.Fatalf("readOpenCode returned %v after %v; want the context error before the lock wait ends", err, elapsed)
		}
	})

	t.Run("sandbox backend unavailable", func(t *testing.T) {
		root := t.TempDir()
		openCodeTestDB(t, filepath.Join(root, "opencode", "opencode.db"), "ses_own").Close()
		t.Setenv("PATH", t.TempDir())
		t.Setenv("HOME", "")
		if rows, err := readOpenCode(ctx, root, filepath.Join(root, "opencode", "opencode.db"), readerWorkdir); err == nil {
			t.Fatalf("readOpenCode = %v, want an error", rows)
		}
	})
}

func TestOpenCodeReaderSkipsConfigSearch(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, openCodeReaderArg, filepath.Join(t.TempDir(), "opencode.db"), readerWorkdir)
	cmd.Env = []string{"XDG_CONFIG_HOME=relative"}
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "null" {
		t.Fatalf("reader output %q, err %v; want an empty list", out, err)
	}
}
