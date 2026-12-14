package toolcache

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
)

type Mode string

const (
	ModePersistent Mode = "persistent"
	ModeEphemeral  Mode = "ephemeral"
)

type Domain string

const (
	DomainWorkdir Domain = "workdir"
	DomainServe   Domain = "serve"
	// DomainShared is a single persistent cache reused across every workdir.
	// It backs the "global" cache scope and the "config" scope fallback when
	// no config file is on disk.
	DomainShared Domain = "shared"
	// DomainConfig keys the cache on a launcher config file path, so all
	// workdirs governed by that config share one cache ("config" scope).
	DomainConfig Domain = "config"
)

type Scope struct {
	Domain        Domain
	Mode          Mode
	CanonicalPath string
	Identity      string
	Digest        string
	Dir           string
	lock          *os.File
}

func DescribePersistent(domain Domain, path string) (Scope, error) {
	abs, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return Scope{}, err
	}
	canonical, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return Scope{}, err
	}
	return describe(domain, "v1:"+string(domain)+":"+canonical, canonical)
}

// DescribeShared returns the single shared persistent scope, independent of
// any workdir. Its identity is a constant so all callers resolve to one dir.
func DescribeShared() (Scope, error) {
	return describe(DomainShared, "v1:"+string(DomainShared), "")
}

func describe(domain Domain, identity, canonical string) (Scope, error) {
	digest := sha256.Sum256([]byte(identity))
	root, err := pathutil.CacheDir()
	if err != nil {
		return Scope{}, err
	}
	return Scope{
		Domain:        domain,
		Mode:          ModePersistent,
		CanonicalPath: canonical,
		Identity:      identity,
		Digest:        hex.EncodeToString(digest[:]),
		Dir:           filepath.Join(root, hex.EncodeToString(digest[:])),
	}, nil
}

func PreparePersistent(domain Domain, path string) (*Scope, error) {
	scope, err := DescribePersistent(domain, path)
	if err != nil {
		return nil, err
	}
	return prepare(scope)
}

// PrepareShared locks and prepares the single shared persistent scope.
func PrepareShared() (*Scope, error) {
	scope, err := DescribeShared()
	if err != nil {
		return nil, err
	}
	return prepare(scope)
}

func prepare(scope Scope) (*Scope, error) {
	lock, err := acquireLock(filepath.Dir(scope.Dir), scope.Digest, syscall.LOCK_SH)
	if err != nil {
		return nil, err
	}
	if err := ensurePrivateDir(scope.Dir); err != nil {
		_ = releaseLock(lock)
		return nil, err
	}
	scope.lock = lock
	return &scope, nil
}

func PrepareEphemeral(sandboxTmp string) (*Scope, error) {
	dir := filepath.Join(sandboxTmp, "cache")
	if err := ensurePrivateDir(dir); err != nil {
		return nil, err
	}
	return &Scope{
		Mode: ModeEphemeral,
		Dir:  dir,
	}, nil
}

func Environment(dir string, mode Mode) map[string]string {
	return map[string]string{
		"XDG_CACHE_HOME":   filepath.Join(dir, "xdg"),
		"GOCACHE":          filepath.Join(dir, "go-build"),
		"GOMODCACHE":       filepath.Join(dir, "go-mod"),
		"NPM_CONFIG_CACHE": filepath.Join(dir, "npm"),
		"PIP_CACHE_DIR":    filepath.Join(dir, "pip"),
		"CARGO_HOME":       filepath.Join(dir, "cargo"),
		"UV_CACHE_DIR":     filepath.Join(dir, "uv", "cache"),
		"UV_TOOL_DIR":      filepath.Join(dir, "uv", "tools"),
		"UV_TOOL_BIN_DIR":  filepath.Join(dir, "uv", "bin"),
		"OMAC_CACHE_DIR":   dir,
		"OMAC_CACHE_MODE":  string(mode),
	}
}

func (s *Scope) Close() error {
	if s == nil || s.lock == nil {
		return nil
	}
	err := releaseLock(s.lock)
	s.lock = nil
	return err
}

func ensurePrivateDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.MkdirAll(path, 0o700); err != nil {
			return err
		}
		info, err = os.Lstat(path)
		if err != nil {
			return err
		}
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("cache directory %q is a symlink", path)
	}
	if !info.IsDir() {
		return fmt.Errorf("cache path %q is not a directory", path)
	}
	dir, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open cache directory for chmod: %w", err)
	}
	defer dir.Close()
	if err := dir.Chmod(0o700); err != nil {
		return fmt.Errorf("chmod cache directory: %w", err)
	}
	return nil
}
