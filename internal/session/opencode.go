package session

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode"
)

const (
	openCodeSchemaQuery = `SELECT
		EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'session_v2'),
		EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'session')`
	openCodeV2SessionsQuery = `SELECT id, COALESCE(title, ''), time_updated FROM session_v2
		WHERE directory = ? AND parent_id IS NULL ORDER BY time_updated DESC, id DESC`
	openCodeV1SessionsQuery = `SELECT id, COALESCE(title, ''), time_updated FROM session
		WHERE directory = ? AND parent_id IS NULL ORDER BY time_updated DESC, id DESC`
)

// ReadOpenCode lists the main OpenCode sessions started in exactly workdir,
// newest first. It reads the database at dbPath read-only together with its
// write-ahead log, so SQLite may create or update the -wal and -shm files next
// to it. A missing database yields an empty list and is not created.
func ReadOpenCode(dbPath, workdir string) ([]Session, error) {
	if _, err := os.Stat(dbPath); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	db, err := sql.Open("sqlite", readOnlyURI(dbPath))
	if err != nil {
		return nil, err
	}
	defer db.Close()
	sessions, err := readOpenCodeSessions(db, workdir)
	if err != nil {
		return nil, fmt.Errorf("read OpenCode sessions from %s: %w", dbPath, err)
	}
	return sessions, nil
}

// readOnlyURI keeps SQLite's temporary files in memory because the confined
// reader may write only next to the database.
func readOnlyURI(path string) string {
	u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&_pragma=busy_timeout(1000)&_pragma=temp_store(memory)"}
	return u.String()
}

func readOpenCodeSessions(db *sql.DB, workdir string) ([]Session, error) {
	var hasV2, hasV1 bool
	if err := db.QueryRow(openCodeSchemaQuery).Scan(&hasV2, &hasV1); err != nil {
		return nil, err
	}
	var query string
	switch {
	case hasV2:
		query = openCodeV2SessionsQuery
	case hasV1:
		query = openCodeV1SessionsQuery
	default:
		return nil, errors.New("no OpenCode session table (session_v2 or session)")
	}
	rows, err := db.Query(query, workdir)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var sessions []Session
	for rows.Next() {
		var id, title string
		var updated sql.NullInt64
		if err := rows.Scan(&id, &title, &updated); err != nil {
			return nil, err
		}
		if !validSessionID(id) {
			continue
		}
		s := Session{ID: id, Title: withoutControlChars(title)}
		if updated.Int64 > 0 {
			s.When = time.UnixMilli(updated.Int64)
		}
		sessions = append(sessions, s)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return sessions, nil
}

func withoutControlChars(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}
