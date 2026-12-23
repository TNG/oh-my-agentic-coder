// Package appdata decides, once per launch, where the agent's persistent
// application data lives.
package appdata

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/TNG/oh-my-agentic-coder/internal/config"
)

// Input is what the launcher has settled before the data source is chosen.
type Input struct {
	// Workdir is the canonical launch folder, HostData the absolute host
	// data base (XDG_DATA_HOME or ~/.local/share). DefaultDB is the default
	// database file name of the installed OpenCode release channel.
	Workdir, HostData, DefaultDB string
	// Flag is --data-scope, User the user config's data.scope, OpenCodeDB
	// the OPENCODE_DB value that reaches the service. nil means unset.
	Flag, User, OpenCodeDB *string
	// CanIsolate reports whether omac's built-in sandbox can confine the
	// agent to a data folder of its own. It is false for external
	// launchers, --no-inner, --no-sandbox, classic multi-folder serve and
	// learn mode.
	CanIsolate, OpenCode bool
	// OtherData reports whether the agent may use another data home or
	// database than HostData and OpenCodeDB say.
	OtherData bool
}

// Source is where one launch keeps its data. DBPath and ReaderRoot are empty
// for agents other than OpenCode and when OpenCode keeps no persistent
// history (OPENCODE_DB empty or ":memory:"), and when DBUnknown says that
// OpenCode may use a database omac cannot name.
type Source struct {
	Dir, DBPath, ReaderRoot string
	Isolated, DBUnknown     bool
}

// Resolve picks the data scope from the flag, then the user config, then the
// global default, and the OpenCode database within it. It does not touch the
// file system.
func Resolve(in Input) (Source, error) {
	if !IsCleanAbs(in.Workdir) || !IsCleanAbs(in.HostData) {
		return Source{}, fmt.Errorf("data scope needs clean absolute paths, got workdir %q and host data %q", in.Workdir, in.HostData)
	}
	scope := config.DataScopeGlobal
	if in.Flag != nil {
		scope = *in.Flag
	} else if in.User != nil {
		scope = *in.User
	}
	if err := config.ValidateDataScope(scope); err != nil {
		return Source{}, err
	}

	var src Source
	switch {
	case scope == config.DataScopeGlobal:
		src = Source{Dir: in.HostData}
	case in.CanIsolate:
		src = Source{Dir: WorkdirDataDir(in.HostData, in.Workdir), Isolated: true}
	default:
		asked, wayOut := "--data-scope workdir", "use --data-scope global"
		if in.Flag == nil {
			asked, wayOut = "data.scope: workdir in your user config", "add --data-scope global to this command, or remove data.scope from the config"
		}
		return Source{}, fmt.Errorf("%s is not possible here: --no-sandbox, custom launchers, omac serve --learn and omac serve without --for-opencode-desktop cannot give the agent a data folder of its own; %s", asked, wayOut)
	}
	if !in.OpenCode {
		return src, nil
	}
	return withOpenCodeDB(src, in)
}

// HostDataBase is the host's data base: XDG_DATA_HOME, or ~/.local/share when
// XDG_DATA_HOME is empty. It returns an error when the chosen value is not an
// absolute folder.
func HostDataBase(getenv func(string) string) (string, error) {
	base := getenv("XDG_DATA_HOME")
	if base == "" && getenv("HOME") != "" {
		base = filepath.Join(getenv("HOME"), ".local", "share")
	}
	if !filepath.IsAbs(base) {
		return "", fmt.Errorf("cannot tell this host's data base: XDG_DATA_HOME=%q and HOME=%q name no absolute folder", getenv("XDG_DATA_HOME"), getenv("HOME"))
	}
	return filepath.Clean(base), nil
}

// ErrUnknownDefaultDB means the default database file name of the agent's
// OpenCode build is not known.
var ErrUnknownDefaultDB = errors.New("cannot tell which database this OpenCode release uses")

// DefaultDBName is the database file name of OpenCode's release builds.
const DefaultDBName = "opencode.db"

// OtherDataWays tells a user whose settings lead to other data than the
// launch chose how to get there.
const OtherDataWays = "to move all application data, set XDG_DATA_HOME before starting omac; " +
	"to use a specific database, name one the sandbox may already access with OPENCODE_DB in the global data scope (--data-scope global)"

// WorkdirDataDir is the data folder of the workdir scope for one canonical
// workdir under the host data base.
func WorkdirDataDir(hostData, workdir string) string {
	sum := sha256.Sum256([]byte(workdir))
	return filepath.Join(hostData, "omac", "workdirs", hex.EncodeToString(sum[:]), "data")
}

// SharedDir returns <host data>/omac, which holds the data of every workdir,
// for a folder that WorkdirDataDir built.
func SharedDir(dataDir string) string {
	return filepath.Dir(filepath.Dir(filepath.Dir(dataDir)))
}

// HostDataOf returns the host data base a WorkdirDataDir folder lies in.
func HostDataOf(dataDir string) string {
	return filepath.Dir(SharedDir(dataDir))
}

// withOpenCodeDB resolves OPENCODE_DB against OpenCode's data folder, as
// OpenCode does for relative names. A value is always a file name, never a URL.
// The default file name matters only when no OPENCODE_DB reaches OpenCode or
// when the workdir scope compares the value with its own database.
func withOpenCodeDB(src Source, in Input) (Source, error) {
	name := in.DefaultDB
	unnamed := (in.OpenCodeDB == nil || src.Isolated) && (name != filepath.Base(name) || name == "." || name == "..")
	if !src.Isolated && (unnamed || in.OtherData) {
		src.DBUnknown = true
		return src, nil
	}
	if unnamed {
		return Source{}, fmt.Errorf("%w: default database file name %q is not a plain file name", ErrUnknownDefaultDB, name)
	}
	openCodeDir := filepath.Join(src.Dir, "opencode")
	defaultPath := filepath.Join(openCodeDir, in.DefaultDB)
	dbPath, persistent := defaultPath, true
	if in.OpenCodeDB != nil {
		switch value := *in.OpenCodeDB; {
		case value == "" || value == ":memory:":
			persistent = false
		case filepath.IsAbs(value):
			dbPath = filepath.Clean(value)
		default:
			dbPath = filepath.Join(openCodeDir, value)
		}
	}

	if src.Isolated {
		if !persistent || dbPath != defaultPath {
			return Source{}, fmt.Errorf("OPENCODE_DB=%q selects another database than this workdir's own %s; %s",
				*in.OpenCodeDB, defaultPath, OtherDataWays)
		}
		src.DBPath, src.ReaderRoot = dbPath, src.Dir
		return src, nil
	}
	if persistent {
		src.DBPath, src.ReaderRoot = dbPath, filepath.Dir(dbPath)
	}
	return src, nil
}

// IsCleanAbs reports whether path is absolute and has a single spelling, so
// one folder cannot get two histories through /projects/A/ and /projects/A.
func IsCleanAbs(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path
}
