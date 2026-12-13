//go:build darwin

package fsserver

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/hugelgupf/p9/p9"
	"golang.org/x/sys/unix"
)

// Access is what the guest may do in an export.
type Access int

const (
	ReadOnly Access = iota
	ReadWrite
	// WriteOnly lets the guest create, write, rename and remove entries
	// and look them up, but not read contents, list folders or read links,
	// like a write-only grant under Seatbelt.
	WriteOnly
)

func (a Access) canWrite() bool { return a == ReadWrite || a == WriteOnly }
func (a Access) canRead() bool  { return a == ReadWrite || a == ReadOnly }

// Export is one host folder offered to the guest.
type Export struct {
	// Name selects the export in the connection header.
	Name     string
	HostPath string
	Access   Access
	// File marks a single-file export (see fileExport).
	File bool `json:",omitempty"`
}

type export struct {
	name   string
	root   string // symlink-resolved
	access Access
	rootFD int
	policy compiledPolicy
	// onDenied, when set, hears of every request the policy refused.
	onDenied func(hostPath string, write bool)
}

// Server serves a fixed set of exports. A connection starts with one
// header line naming the export ("<name>\n"), followed by 9P messages.
// The guest can only choose among the exports the host configured.
type Server struct {
	mu      sync.Mutex
	exports map[string]*export
	files   map[string]*fileExport
}

// maxHeader bounds the connection header so a guest cannot make the
// server buffer without limit.
const maxHeader = 256

func New(exports []Export, policy Policy) (*Server, error) {
	cp := compilePolicy(policy)
	s := &Server{exports: map[string]*export{}, files: map[string]*fileExport{}}
	for _, e := range exports {
		_, dirDup := s.exports[e.Name]
		_, fileDup := s.files[e.Name]
		if dirDup || fileDup {
			s.Close()
			return nil, fmt.Errorf("fsserver: export %q listed twice", e.Name)
		}
		if e.File {
			fx, err := openFileExport(e, cp)
			if err != nil {
				s.Close()
				return nil, err
			}
			s.files[e.Name] = fx
			continue
		}
		ex, err := openExport(e, cp)
		if err != nil {
			s.Close()
			return nil, err
		}
		s.exports[e.Name] = ex
	}
	return s, nil
}

func openExport(e Export, cp compiledPolicy) (*export, error) {
	if e.Name == "" || !filepath.IsAbs(e.HostPath) {
		return nil, fmt.Errorf("fsserver: export %q needs a name and an absolute host path", e.HostPath)
	}
	root, err := filepath.EvalSymlinks(e.HostPath)
	if err != nil {
		return nil, fmt.Errorf("fsserver: export %s: %w", e.HostPath, err)
	}
	if cp.denied(root, nil) {
		return nil, fmt.Errorf("fsserver: export %s is a protected path", e.HostPath)
	}
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("fsserver: export %s must be a folder: %w", e.HostPath, err)
	}
	return &export{name: e.Name, root: root, access: e.Access, rootFD: fd, policy: cp}, nil
}

// OnDenied registers f to hear of every request the policy refuses, with
// the host path and whether the guest wanted to change it. Call it
// before serving.
func (s *Server) OnDenied(f func(hostPath string, write bool)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ex := range s.exports {
		ex.onDenied = f
	}
	for _, fx := range s.files {
		fx.onDenied = f
	}
}

// ServeConn reads the export header and serves 9P on conn until the
// guest disconnects.
func (s *Server) ServeConn(conn io.ReadWriteCloser) error {
	name, err := ReadHeader(conn)
	if err != nil {
		conn.Close()
		return err
	}
	return s.ServeExport(name, conn)
}

// ServeExport serves 9P for export name on conn, whose header has been
// read already (see ReadHeader).
func (s *Server) ServeExport(name string, conn io.ReadWriteCloser) error {
	s.mu.Lock()
	var attacher p9.Attacher
	if ex := s.exports[name]; ex != nil {
		attacher = ex
	} else if fx := s.files[name]; fx != nil {
		attacher = fx
	}
	s.mu.Unlock()
	if attacher == nil {
		conn.Close()
		return fmt.Errorf("fsserver: unknown export %q", name)
	}
	var opts []p9.ServerOpt
	if os.Getenv("OMAC_FS_DEBUG") != "" {
		opts = append(opts, p9.WithServerLogger(newDebugLog(os.Stderr)))
	}
	return p9.NewServer(attacher, opts...).Handle(conn, conn)
}

// ReadHeader reads a connection's header, the export name, byte by byte
// so no 9P bytes are consumed with it.
func ReadHeader(r io.Reader) (string, error) {
	var buf []byte
	one := make([]byte, 1)
	for len(buf) < maxHeader {
		if _, err := io.ReadFull(r, one); err != nil {
			return "", fmt.Errorf("fsserver: read header: %w", err)
		}
		if one[0] == '\n' {
			return string(buf), nil
		}
		buf = append(buf, one[0])
	}
	return "", errors.New("fsserver: header too long")
}

func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, ex := range s.exports {
		unix.Close(ex.rootFD)
		delete(s.exports, name)
	}
	for name, fx := range s.files {
		fx.file.Close()
		delete(s.files, name)
	}
}

// Attach implements p9.Attacher.
func (ex *export) Attach() (p9.File, error) {
	fd, err := unix.Dup(ex.rootFD)
	if err != nil {
		return nil, errno(err)
	}
	return &node{ex: ex, parentFD: -1, dirFD: fd}, nil
}
