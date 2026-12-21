package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxrun"
	"github.com/TNG/oh-my-agentic-coder/internal/session"
)

// openCodeReaderArg makes omac run as the confined reader that readOpenCode
// starts.
const openCodeReaderArg = "__read-opencode-sessions"

// openCodeReaderTimeout bounds one lookup: the agent can make SQLite's open
// block, for example with a FIFO in place of the database.
var openCodeReaderTimeout = 5 * time.Second

const (
	maxReaderOutput = 4 << 20
	maxReaderError  = 1 << 10
)

// readOpenCode lists workdir's OpenCode sessions from dbPath in a short-lived
// omac process that may access only root. The agent can replace files and
// folders below root with links. SQLite follows a linked database or folder,
// also when it opens the -wal and -shm files later, so only the sandbox keeps
// the lookup out of other data folders.
func readOpenCode(parent context.Context, root, dbPath, workdir string) ([]session.Session, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || filepath.Dir(root) == root {
		return nil, fmt.Errorf("OpenCode session lookup: %q is not a data folder", root)
	}
	if !strictlyInside(root, dbPath) {
		return nil, fmt.Errorf("OpenCode session lookup: database %q is not inside %q", dbPath, root)
	}
	info, err := os.Stat(root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("OpenCode session lookup: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("OpenCode session lookup: %s is not a directory", root)
	}
	return runConfinedReader(parent, root, openCodeReaderArg, root, dbPath, workdir)
}

// runConfinedReader runs this binary with args in a sandbox that grants only
// root, and decodes the sessions it prints.
func runConfinedReader(parent context.Context, root string, args ...string) ([]session.Session, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("OpenCode session lookup: %w", err)
	}
	libraries, err := sandboxprofile.ExpandExisting("/", readerLibraryPaths(), nil)
	if err != nil {
		return nil, fmt.Errorf("OpenCode session lookup: %w", err)
	}
	grants := &sandboxrun.Grants{
		Workdir:     "/",
		ReadPaths:   libraries,
		AllowPaths:  []string{root},
		NetworkMode: sandboxprofile.ModeBlocked,
		Enforcement: sandboxprofile.EnforceKernel,
	}
	argv, err := sandboxrun.BuildChildArgv(grants, append([]string{self}, args...))
	if err != nil {
		return nil, fmt.Errorf("OpenCode session lookup: %w", err)
	}
	ctx, cancel := context.WithTimeout(parent, openCodeReaderTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.WaitDelay = time.Second
	stdout, stderr := &cappedBuffer{limit: maxReaderOutput}, &cappedBuffer{limit: maxReaderError}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err = cmd.Run()
	switch {
	case parent.Err() != nil:
		return nil, parent.Err()
	case ctx.Err() != nil:
		return nil, fmt.Errorf("OpenCode session lookup: no result within %s", openCodeReaderTimeout)
	case err != nil:
		return nil, fmt.Errorf("OpenCode session lookup: %v: %s", err, strings.TrimSpace(session.Printable(stderr.buf.String())))
	case stdout.exceeded:
		return nil, fmt.Errorf("OpenCode session lookup: the reader's output exceeds %d bytes", maxReaderOutput)
	}
	var sessions []session.Session
	if err := json.Unmarshal(stdout.buf.Bytes(), &sessions); err != nil {
		return nil, fmt.Errorf("OpenCode session lookup: unreadable reader output: %w", err)
	}
	return session.SafeSessions(sessions), nil
}

// cappedBuffer keeps the first limit bytes written to it and records whether
// more arrived.
type cappedBuffer struct {
	buf      bytes.Buffer
	limit    int
	exceeded bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if room := b.limit - b.buf.Len(); len(p) > room {
		b.exceeded = true
		b.buf.Write(p[:room])
	} else {
		b.buf.Write(p)
	}
	return len(p), nil
}

func strictlyInside(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && filepath.Clean(path) == path && rel != "." && filepath.IsLocal(rel)
}

// readerLibraryPaths are the system folders the omac binary loads its shared
// libraries from.
func readerLibraryPaths() []string {
	if runtime.GOOS == "darwin" {
		return []string{"/usr/lib", "/System"}
	}
	return []string{"/usr", "/lib", "/lib64"}
}

// runOpenCodeReader is the confined side of readOpenCode: it prints the
// sessions as JSON.
func runOpenCodeReader(args []string, env *Env) int {
	if len(args) != 3 {
		fmt.Fprintln(env.Stderr, "omac: the OpenCode session reader needs a data folder, a database path and a workdir")
		return ExitMisuse
	}
	root, dbPath, workdir := args[0], args[1], args[2]
	present, err := openCodeDBPresent(root, dbPath)
	var sessions []session.Session
	if err == nil && present {
		sessions, err = session.ReadOpenCode(dbPath, workdir)
	}
	if err != nil {
		fmt.Fprintln(env.Stderr, err)
		return ExitIOError
	}
	if err := json.NewEncoder(env.Stdout).Encode(sessions); err != nil {
		fmt.Fprintln(env.Stderr, err)
		return ExitIOError
	}
	return ExitOK
}

// openCodeDBPresent walks from root to dbPath. A missing part means there is
// no database. A link that does not resolve inside root is an error, so a
// redirected database is reported instead of shown as an empty history.
func openCodeDBPresent(root, dbPath string) (bool, error) {
	if !strictlyInside(root, dbPath) {
		return false, fmt.Errorf("database %s is not inside %s", dbPath, root)
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return false, err
	}
	rel, _ := filepath.Rel(root, dbPath)
	path := root
	for _, name := range strings.Split(rel, string(filepath.Separator)) {
		path = filepath.Join(path, name)
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			continue
		}
		if target, err := filepath.EvalSymlinks(path); err != nil || !strictlyInside(realRoot, target) {
			return false, fmt.Errorf("%s is a link that does not resolve inside %s", path, root)
		}
	}
	return true, nil
}
