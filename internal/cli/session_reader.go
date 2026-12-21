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

	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxrun"
	"github.com/TNG/oh-my-agentic-coder/internal/session"
)

// openCodeReaderArg makes omac run as the confined reader that readOpenCode
// starts.
const openCodeReaderArg = "__read-opencode-sessions"

// readOpenCode lists workdir's OpenCode sessions from dbPath in a short-lived
// omac process that may access only root. The agent can replace files and
// folders below root with links. SQLite follows a linked database or folder,
// also when it opens the -wal and -shm files later, so only the sandbox keeps
// the lookup out of other data folders.
func readOpenCode(ctx context.Context, root, dbPath, workdir string) ([]session.Session, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || filepath.Dir(root) == root {
		return nil, fmt.Errorf("OpenCode session lookup: %q is not a data folder", root)
	}
	if rel, err := filepath.Rel(root, dbPath); err != nil || filepath.Clean(dbPath) != dbPath || rel == "." || !filepath.IsLocal(rel) {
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
	argv, err := sandboxrun.BuildChildArgv(grants, []string{self, openCodeReaderArg, dbPath, workdir})
	if err != nil {
		return nil, fmt.Errorf("OpenCode session lookup: %w", err)
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = []string{}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("OpenCode session lookup: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	var sessions []session.Session
	if err := json.Unmarshal(stdout.Bytes(), &sessions); err != nil {
		return nil, fmt.Errorf("OpenCode session lookup: unreadable reader output: %w", err)
	}
	return sessions, nil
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
	if len(args) != 2 {
		fmt.Fprintln(env.Stderr, "omac: the OpenCode session reader needs a database path and a workdir")
		return ExitMisuse
	}
	sessions, err := session.ReadOpenCode(args[0], args[1])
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
