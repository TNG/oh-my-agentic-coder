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
		EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'session_v2' AND sql LIKE 'CREATE TABLE%'),
		EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'session' AND sql LIKE 'CREATE TABLE%')`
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
	info, err := os.Stat(dbPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("OpenCode database %s is not a regular file", dbPath)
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
	return SafeSessions(sessions), nil
}

// readOnlyURI keeps SQLite's temporary files in memory because the confined
// reader may write only inside the data folder.
func readOnlyURI(path string) string {
	u := url.URL{Scheme: "file", Path: path,
		RawQuery: "mode=ro&_pragma=busy_timeout(1000)&_pragma=temp_store(memory)&_pragma=trusted_schema(0)"}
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
		var s Session
		var updated sql.NullInt64
		if err := rows.Scan(&s.ID, &s.Title, &updated); err != nil {
			return nil, err
		}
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

// SafeSessions keeps the sessions whose ID is safe to pass on a command line
// and makes their titles Printable.
func SafeSessions(sessions []Session) []Session {
	var safe []Session
	for _, s := range sessions {
		if validSessionID(s.ID) {
			s.Title = Printable(s.Title)
			safe = append(safe, s)
		}
	}
	return safe
}

// Printable removes control and format characters, which could move the
// cursor, change the terminal or reorder the displayed text.
func Printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}
