//go:build darwin

package fsserver

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/hugelgupf/p9/linux"
	"github.com/hugelgupf/p9/p9"
	"golang.org/x/sys/unix"
)

// fileExport offers one host file. The guest sees a folder holding only
// that file, under its own name, and bind-mounts the file to its host
// path. The server opens the file once, with the granted access, and
// never looks up a path again: it needs no access to the file's folder,
// and a symlink swapped in later cannot redirect it. A file the host
// replaces during the session (an editor's atomic save) is not seen.
type fileExport struct {
	name     string
	base     string
	hostPath string
	access   Access
	file     *os.File
	onDenied func(hostPath string, write bool)
}

func openFileExport(e Export, cp compiledPolicy) (*fileExport, error) {
	if e.Name == "" || !filepath.IsAbs(e.HostPath) {
		return nil, fmt.Errorf("fsserver: export %q needs a name and an absolute host path", e.HostPath)
	}
	path, err := filepath.EvalSymlinks(e.HostPath)
	if err != nil {
		return nil, fmt.Errorf("fsserver: export %s: %w", e.HostPath, err)
	}
	if cp.denied(filepath.Dir(path), []string{filepath.Base(path)}) {
		return nil, fmt.Errorf("fsserver: export %s is a protected path", e.HostPath)
	}
	flags := unix.O_RDONLY
	switch e.Access {
	case ReadWrite:
		flags = unix.O_RDWR
	case WriteOnly:
		flags = unix.O_WRONLY
	}
	fd, err := unix.Open(path, flags|unix.O_NOFOLLOW_ANY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("fsserver: export %s: %w", e.HostPath, err)
	}
	f := os.NewFile(uintptr(fd), path)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		f.Close()
		return nil, fmt.Errorf("fsserver: export %s must be a regular file", e.HostPath)
	}
	return &fileExport{name: e.Name, base: filepath.Base(e.HostPath), hostPath: path, access: e.Access, file: f}, nil
}

func (fx *fileExport) Attach() (p9.File, error) { return &fileDir{fx: fx}, nil }

func (fx *fileExport) stat() (unix.Stat_t, error) {
	var st unix.Stat_t
	return st, errno(unix.Fstat(int(fx.file.Fd()), &st))
}

func (fx *fileExport) statFS() (p9.FSStat, error) {
	var s unix.Statfs_t
	if err := unix.Fstatfs(int(fx.file.Fd()), &s); err != nil {
		return p9.FSStat{}, errno(err)
	}
	return p9.FSStat{
		Type: v9fsMagic, BlockSize: s.Bsize, Blocks: s.Blocks, BlocksFree: s.Bfree,
		BlocksAvailable: s.Bavail, Files: s.Files, FilesFree: s.Ffree, NameLength: 255,
	}, nil
}

// noXattrs and noChildren answer the requests neither node type supports.
type noXattrs struct{}

func (noXattrs) GetXattr(string) ([]byte, error)              { return nil, linux.ENODATA }
func (noXattrs) ListXattrs() ([]string, error)                { return nil, linux.EOPNOTSUPP }
func (noXattrs) SetXattr(string, []byte, p9.XattrFlags) error { return linux.EOPNOTSUPP }
func (noXattrs) RemoveXattr(string) error                     { return linux.ENODATA }

type noChanges struct{}

func (noChanges) Create(string, p9.OpenFlags, p9.FileMode, p9.UID, p9.GID) (p9.File, p9.QID, uint32, error) {
	return nil, p9.QID{}, 0, linux.EPERM
}
func (noChanges) Mkdir(string, p9.FileMode, p9.UID, p9.GID) (p9.QID, error) {
	return p9.QID{}, linux.EPERM
}
func (noChanges) Symlink(string, string, p9.UID, p9.GID) (p9.QID, error) {
	return p9.QID{}, linux.EPERM
}
func (noChanges) Link(p9.File, string) error { return linux.EPERM }
func (noChanges) Mknod(string, p9.FileMode, uint32, uint32, p9.UID, p9.GID) (p9.QID, error) {
	return p9.QID{}, linux.EPERM
}
func (noChanges) Rename(p9.File, string) error           { return linux.EPERM }
func (noChanges) RenameAt(string, p9.File, string) error { return linux.EPERM }
func (noChanges) UnlinkAt(string, uint32) error          { return linux.EPERM }
func (noChanges) Renamed(p9.File, string)                {}
func (noChanges) Lock(int, p9.LockType, p9.LockFlags, uint64, uint64, string) (p9.LockStatus, error) {
	return p9.LockStatusOK, nil
}

// fileDirQIDPath marks the synthetic folder; host inode numbers do not
// reach it.
const fileDirQIDPath = ^uint64(0)

// fileDir is the synthetic folder holding the exported file.
type fileDir struct {
	p9.DefaultWalkGetAttr
	noXattrs
	noChanges
	fx *fileExport
}

var _ p9.File = (*fileDir)(nil)

func (d *fileDir) Walk(names []string) ([]p9.QID, p9.File, error) {
	switch {
	case len(names) == 0:
		return nil, &fileDir{fx: d.fx}, nil
	case len(names) == 1 && names[0] == d.fx.base:
		st, err := d.fx.stat()
		if err != nil {
			return nil, nil, err
		}
		return []p9.QID{qidOf(&st)}, &fileNode{fx: d.fx}, nil
	case len(names) == 1 && names[0] == "..":
		return []p9.QID{d.qid()}, &fileDir{fx: d.fx}, nil
	}
	return nil, nil, linux.ENOENT
}

func (d *fileDir) qid() p9.QID { return p9.QID{Type: p9.TypeDir, Path: fileDirQIDPath} }

func (d *fileDir) GetAttr(p9.AttrMask) (p9.QID, p9.AttrMask, p9.Attr, error) {
	st, err := d.fx.stat()
	if err != nil {
		return p9.QID{}, p9.AttrMask{}, p9.Attr{}, err
	}
	_, valid, attr := attrOf(&st)
	attr.Mode = p9.ModeDirectory | 0o555
	attr.NLink, attr.Size, attr.Blocks = 2, 0, 0
	return d.qid(), valid, attr, nil
}

func (d *fileDir) Open(mode p9.OpenFlags) (p9.QID, uint32, error) {
	if mode.Mode() != p9.ReadOnly {
		return p9.QID{}, 0, linux.EISDIR
	}
	return d.qid(), 0, nil
}

func (d *fileDir) Readdir(offset uint64, _ uint32) (p9.Dirents, error) {
	if offset > 0 {
		return nil, nil
	}
	st, err := d.fx.stat()
	if err != nil {
		return nil, err
	}
	return p9.Dirents{{QID: qidOf(&st), Offset: 1, Type: p9.TypeRegular, Name: d.fx.base}}, nil
}

func (d *fileDir) ReadAt([]byte, int64) (int, error)        { return 0, linux.EISDIR }
func (d *fileDir) WriteAt([]byte, int64) (int, error)       { return 0, linux.EISDIR }
func (d *fileDir) SetAttr(p9.SetAttrMask, p9.SetAttr) error { return linux.EPERM }
func (d *fileDir) StatFS() (p9.FSStat, error)               { return d.fx.statFS() }
func (d *fileDir) FSync() error                             { return nil }
func (d *fileDir) Readlink() (string, error)                { return "", linux.EINVAL }
func (d *fileDir) Close() error                             { return nil }

// fileNode is the exported file. Every fid shares the export's open
// file; each remembers the mode the guest opened it with.
type fileNode struct {
	p9.DefaultWalkGetAttr
	noXattrs
	noChanges
	fx *fileExport

	mu     sync.Mutex
	opened bool
	mode   p9.OpenFlags
}

var _ p9.File = (*fileNode)(nil)

func (n *fileNode) Walk(names []string) ([]p9.QID, p9.File, error) {
	if len(names) == 0 {
		return nil, &fileNode{fx: n.fx}, nil
	}
	return nil, nil, linux.ENOTDIR
}

func (n *fileNode) GetAttr(p9.AttrMask) (p9.QID, p9.AttrMask, p9.Attr, error) {
	st, err := n.fx.stat()
	if err != nil {
		return p9.QID{}, p9.AttrMask{}, p9.Attr{}, err
	}
	qid, valid, attr := attrOf(&st)
	return qid, valid, attr, nil
}

func (n *fileNode) Open(mode p9.OpenFlags) (p9.QID, uint32, error) {
	trunc := uint32(mode)&dotlTrunc != 0
	if (mode.Mode() != p9.ReadOnly || trunc) && !n.fx.access.canWrite() {
		return p9.QID{}, 0, linux.EROFS
	}
	if mode.Mode() != p9.WriteOnly && !n.fx.access.canRead() {
		if n.fx.onDenied != nil {
			n.fx.onDenied(n.fx.hostPath, false)
		}
		return p9.QID{}, 0, linux.EACCES
	}
	if trunc {
		if err := n.fx.file.Truncate(0); err != nil {
			return p9.QID{}, 0, errno(err)
		}
	}
	n.mu.Lock()
	n.opened, n.mode = true, mode
	n.mu.Unlock()
	st, err := n.fx.stat()
	return qidOf(&st), 0, err
}

func (n *fileNode) openedFor(read bool) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.opened {
		return false
	}
	if read {
		return n.mode.Mode() != p9.WriteOnly
	}
	return n.mode.Mode() != p9.ReadOnly
}

func (n *fileNode) ReadAt(p []byte, offset int64) (int, error) {
	if !n.openedFor(true) {
		return 0, linux.EBADF
	}
	c, err := n.fx.file.ReadAt(p, offset)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return c, errno(err)
}

func (n *fileNode) WriteAt(p []byte, offset int64) (int, error) {
	if !n.openedFor(false) {
		return 0, linux.EBADF
	}
	c, err := n.fx.file.WriteAt(p, offset)
	return c, errno(err)
}

// SetAttr changes mode, size and times on the open file; owner changes
// are accepted and ignored, as in folders.
func (n *fileNode) SetAttr(valid p9.SetAttrMask, attr p9.SetAttr) error {
	if !n.fx.access.canWrite() {
		return linux.EROFS
	}
	fd := int(n.fx.file.Fd())
	if valid.Permissions {
		if err := unix.Fchmod(fd, uint32(attr.Permissions)&0o7777); err != nil {
			return errno(err)
		}
	}
	if valid.Size {
		if err := unix.Ftruncate(fd, int64(attr.Size)); err != nil {
			return errno(err)
		}
	}
	if valid.ATime || valid.MTime {
		st, err := n.fx.stat()
		if err != nil {
			return err
		}
		tv := []unix.Timeval{unix.NsecToTimeval(unix.TimespecToNsec(st.Atim)), unix.NsecToTimeval(unix.TimespecToNsec(st.Mtim))}
		if valid.ATime {
			tv[0] = timevalFor(valid.ATimeNotSystemTime, attr.ATimeSeconds, attr.ATimeNanoSeconds)
		}
		if valid.MTime {
			tv[1] = timevalFor(valid.MTimeNotSystemTime, attr.MTimeSeconds, attr.MTimeNanoSeconds)
		}
		if err := unix.Futimes(fd, tv); err != nil {
			return errno(err)
		}
	}
	return nil
}

func timevalFor(given bool, sec, nsec uint64) unix.Timeval {
	if !given {
		var now unix.Timeval
		_ = unix.Gettimeofday(&now)
		return now
	}
	return unix.NsecToTimeval(int64(sec)*1e9 + int64(nsec))
}

func (n *fileNode) StatFS() (p9.FSStat, error) { return n.fx.statFS() }
func (n *fileNode) FSync() error {
	if !n.fx.access.canWrite() {
		return nil
	}
	return errno(n.fx.file.Sync())
}
func (n *fileNode) Readdir(uint64, uint32) (p9.Dirents, error) { return nil, linux.ENOTDIR }
func (n *fileNode) Readlink() (string, error)                  { return "", linux.EINVAL }
func (n *fileNode) Close() error                               { return nil }
