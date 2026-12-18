// Package privatetmp creates the temp and cache directories that one
// sandboxed session gets for itself.
package privatetmp

import (
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
)

const NamePrefix = "omac-sandbox-tmp-"

// SuffixEnv makes macOS append its value to the per-user temp and cache
// directory it reports to a program. Set to a pair's name, the program ends
// up in the pair. macOS ignores the variable in a program signed with the
// hardened runtime that lacks the entitlement
// com.apple.security.cs.allow-dyld-environment-variables, and on some
// systems in the programs it ships itself.
const SuffixEnv = "DIRHELPER_USER_DIR_SUFFIX"

const nameAttempts = 3

// Dirs is one session's private scratch space.
type Dirs struct {
	// Temp is exported to the session as TMPDIR.
	Temp string
	// Cache is the session's cache directory on macOS and empty elsewhere.
	// It has the same name as Temp, because SuffixEnv names both.
	Cache string
}

// Create makes a fresh pair. On macOS the two directories lie in the
// user's temp and cache directory; elsewhere there is one directory in the
// default temp directory and no cache directory.
func Create() (Dirs, error) {
	return create()
}

// CreateIn makes a fresh pair with one random name below the given roots.
func CreateIn(tempRoot, cacheRoot string) (Dirs, error) {
	var err error
	for range nameAttempts {
		var d Dirs
		d, err = createNamed(tempRoot, cacheRoot, fmt.Sprintf("%s%d", NamePrefix, rand.Uint32()))
		if err == nil {
			return d, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			break
		}
	}
	return Dirs{}, err
}

// createNamed never adopts a directory that already exists: somebody else
// may have prepared it.
func createNamed(tempRoot, cacheRoot, name string) (Dirs, error) {
	d := Dirs{Temp: filepath.Join(tempRoot, name), Cache: filepath.Join(cacheRoot, name)}
	if err := os.Mkdir(d.Temp, 0o700); err != nil {
		return Dirs{}, fmt.Errorf("create private temp directory in %s: %w", tempRoot, err)
	}
	if err := os.Mkdir(d.Cache, 0o700); err != nil {
		_ = os.Remove(d.Temp)
		return Dirs{}, fmt.Errorf("create private cache directory in %s: %w", cacheRoot, err)
	}
	return d, nil
}

func (d Dirs) Remove() {
	for _, p := range d.Paths() {
		_ = os.RemoveAll(p)
	}
}

// Suffix is the value SuffixEnv needs to point at this pair, or empty when
// there is no cache directory to point at.
func (d Dirs) Suffix() string {
	if d.Cache == "" {
		return ""
	}
	return filepath.Base(d.Temp)
}

func (d Dirs) Paths() []string {
	var out []string
	for _, p := range []string{d.Temp, d.Cache} {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
