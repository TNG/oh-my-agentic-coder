//go:build darwin

package fsserver

import (
	"errors"
	"hash/fnv"
	"io"
	"io/fs"
	"os"
	"slices"
	"sort"
	"sync"

	"github.com/hugelgupf/p9/linux"
	"github.com/hugelgupf/p9/p9"
	"golang.org/x/sys/unix"
)

// Linux values the guest kernel sends; they differ from macOS's.
const (
	dotlTrunc        = 0o1000 // P9_DOTL_TRUNC in Tlopen/Tlcreate flags
	linuxAtRemoveDir = 0x200  // AT_REMOVEDIR in Tunlinkat flags
	v9fsMagic        = 0x01021997
)

// From macOS <sys/stat.h>; golang.org/x/sys/unix does not define them
// for darwin.
const (
	utimeNow  = -1
	utimeOmit = -2
)

// node is one walked path below an export. A folder holds its own
// descriptor; every other node is reached through its parent folder's
// descriptor and its name, so no call ever resolves more than one name.
type node struct {
	p9.DefaultWalkGetAttr

	ex  *export
	rel []string // components below the export root

	parentFD int // -1 for the export root
	name     string
	dirFD    int // -1 unless a folder

	mu      sync.Mutex
	file    *os.File   // set by Open/Create for non-folders
	listing []dirEntry // Readdir snapshot, taken at offset 0
}

var _ p9.File = (*node)(nil)

func (n *node) isRoot() bool { return n.parentFD < 0 }

// at returns a descriptor and name that address this node without
// following a symlink.
func (n *node) at() (int, string) {
	if n.isRoot() {
		return n.dirFD, "."
	}
	return n.parentFD, n.name
}

func (n *node) stat() (unix.Stat_t, error) {
	var st unix.Stat_t
	var err error
	if n.dirFD >= 0 {
		err = unix.Fstat(n.dirFD, &st)
	} else {
		err = unix.Fstatat(n.parentFD, n.name, &st, unix.AT_SYMLINK_NOFOLLOW)
	}
	return st, errno(err)
}

func qidOf(st *unix.Stat_t) p9.QID {
	return p9.QID{Type: p9.FileMode(st.Mode).QIDType(), Path: st.Ino}
}

func isDir(st *unix.Stat_t) bool { return st.Mode&unix.S_IFMT == unix.S_IFDIR }

func (n *node) childRel(name string) []string {
	return append(slices.Clip(n.rel), name)
}

// checkChild validates a name the guest wants to create, remove or
// look up inside this folder.
func (n *node) checkChild(name string, write bool) error {
	if n.dirFD < 0 {
		return linux.ENOTDIR
	}
	if name == "" || name == "." || name == ".." || containsSlash(name) {
		return linux.EINVAL
	}
	if write && !n.ex.access.canWrite() {
		return linux.EROFS
	}
	if rel := n.childRel(name); n.ex.policy.denied(n.ex.root, rel) {
		n.report(rel, write)
		return linux.EACCES
	}
	return nil
}

func (n *node) report(rel []string, write bool) {
	if n.ex.onDenied != nil {
		n.ex.onDenied(joinHost(n.ex.root, rel), write)
	}
}

// refuseRead answers a read in a write-only export.
func (n *node) refuseRead(rel []string) error {
	n.report(rel, false)
	return linux.EACCES
}

func containsSlash(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '/' || s[i] == 0 {
			return true
		}
	}
	return false
}

func (n *node) clone() (*node, error) {
	c := &node{ex: n.ex, rel: slices.Clone(n.rel), parentFD: -1, name: n.name, dirFD: -1}
	var err error
	if n.parentFD >= 0 {
		if c.parentFD, err = unix.Dup(n.parentFD); err != nil {
			return nil, errno(err)
		}
	}
	if n.dirFD >= 0 {
		if c.dirFD, err = unix.Dup(n.dirFD); err != nil {
			c.Close()
			return nil, errno(err)
		}
	}
	return c, nil
}

// child looks up one name below this folder. A folder is opened with
// O_NOFOLLOW and checked against the stat result, so a folder swapped
// for a link between the two calls is refused.
func (n *node) child(name string) (*node, p9.QID, error) {
	if err := n.checkChild(name, false); err != nil {
		return nil, p9.QID{}, err
	}
	var st unix.Stat_t
	if err := unix.Fstatat(n.dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, p9.QID{}, errno(err)
	}
	parent, err := unix.Dup(n.dirFD)
	if err != nil {
		return nil, p9.QID{}, errno(err)
	}
	c := &node{ex: n.ex, rel: n.childRel(name), parentFD: parent, name: name, dirFD: -1}
	if isDir(&st) {
		fd, err := unix.Openat(n.dirFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			c.Close()
			return nil, p9.QID{}, errno(err)
		}
		c.dirFD = fd
		var again unix.Stat_t
		if err := unix.Fstat(fd, &again); err != nil || again.Ino != st.Ino || again.Dev != st.Dev {
			c.Close()
			return nil, p9.QID{}, linux.ENOENT
		}
	}
	return c, qidOf(&st), nil
}

func (n *node) Walk(names []string) ([]p9.QID, p9.File, error) {
	cur, err := n.clone()
	if err != nil {
		return nil, nil, err
	}
	qids := make([]p9.QID, 0, len(names))
	for _, name := range names {
		next, qid, err := cur.child(name)
		cur.Close()
		if err != nil {
			return nil, nil, err
		}
		qids = append(qids, qid)
		cur = next
	}
	return qids, cur, nil
}

func (n *node) GetAttr(req p9.AttrMask) (p9.QID, p9.AttrMask, p9.Attr, error) {
	st, err := n.stat()
	if err != nil {
		return p9.QID{}, p9.AttrMask{}, p9.Attr{}, err
	}
	qid, valid, attr := attrOf(&st)
	return qid, valid, attr, nil
}

func attrOf(st *unix.Stat_t) (p9.QID, p9.AttrMask, p9.Attr) {
	attr := p9.Attr{
		Mode:             p9.FileMode(st.Mode),
		UID:              p9.UID(st.Uid),
		GID:              p9.GID(st.Gid),
		NLink:            p9.NLink(st.Nlink),
		RDev:             p9.Dev(st.Rdev),
		Size:             uint64(st.Size),
		BlockSize:        uint64(st.Blksize),
		Blocks:           uint64(st.Blocks),
		ATimeSeconds:     uint64(st.Atim.Sec),
		ATimeNanoSeconds: uint64(st.Atim.Nsec),
		MTimeSeconds:     uint64(st.Mtim.Sec),
		MTimeNanoSeconds: uint64(st.Mtim.Nsec),
		CTimeSeconds:     uint64(st.Ctim.Sec),
		CTimeNanoSeconds: uint64(st.Ctim.Nsec),
	}
	valid := p9.AttrMask{
		Mode: true, NLink: true, UID: true, GID: true, RDev: true, ATime: true,
		MTime: true, CTime: true, INo: true, Size: true, Blocks: true,
	}
	return qidOf(st), valid, attr
}

func (n *node) Open(mode p9.OpenFlags) (p9.QID, uint32, error) {
	write := mode.Mode() != p9.ReadOnly || uint32(mode)&dotlTrunc != 0
	if write && !n.ex.access.canWrite() {
		return p9.QID{}, 0, linux.EROFS
	}
	if n.dirFD >= 0 {
		st, err := n.stat()
		return qidOf(&st), 0, err
	}
	if mode.Mode() != p9.WriteOnly && !n.ex.access.canRead() {
		return p9.QID{}, 0, n.refuseRead(n.rel)
	}
	flags := mode.OSFlags() | unix.O_NOFOLLOW | unix.O_CLOEXEC
	if uint32(mode)&dotlTrunc != 0 {
		flags |= unix.O_TRUNC
	}
	fd, err := unix.Openat(n.parentFD, n.name, flags, 0)
	if err != nil {
		return p9.QID{}, 0, errno(err)
	}
	n.mu.Lock()
	n.file = os.NewFile(uintptr(fd), joinHost(n.ex.root, n.rel))
	n.mu.Unlock()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return p9.QID{}, 0, errno(err)
	}
	return qidOf(&st), 0, nil
}

func (n *node) ReadAt(p []byte, offset int64) (int, error) {
	if n.file == nil {
		return 0, linux.EBADF
	}
	c, err := n.file.ReadAt(p, offset)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return c, errno(err)
}

func (n *node) WriteAt(p []byte, offset int64) (int, error) {
	if n.file == nil {
		return 0, linux.EBADF
	}
	c, err := n.file.WriteAt(p, offset)
	return c, errno(err)
}

func (n *node) Create(name string, flags p9.OpenFlags, perm p9.FileMode, _ p9.UID, _ p9.GID) (p9.File, p9.QID, uint32, error) {
	if err := n.checkChild(name, true); err != nil {
		return nil, p9.QID{}, 0, err
	}
	if flags.Mode() != p9.WriteOnly && !n.ex.access.canRead() {
		return nil, p9.QID{}, 0, n.refuseRead(n.childRel(name))
	}
	oflags := flags.OSFlags() | unix.O_CREAT | unix.O_EXCL | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Openat(n.dirFD, name, oflags, uint32(perm)&0o7777)
	if err != nil {
		return nil, p9.QID{}, 0, errno(err)
	}
	parent, err := unix.Dup(n.dirFD)
	if err != nil {
		unix.Close(fd)
		return nil, p9.QID{}, 0, errno(err)
	}
	rel := n.childRel(name)
	c := &node{ex: n.ex, rel: rel, parentFD: parent, name: name, dirFD: -1,
		file: os.NewFile(uintptr(fd), joinHost(n.ex.root, rel))}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		c.Close()
		return nil, p9.QID{}, 0, errno(err)
	}
	return c, qidOf(&st), 0, nil
}

func (n *node) childQID(name string) (p9.QID, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(n.dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return p9.QID{}, errno(err)
	}
	return qidOf(&st), nil
}

func (n *node) Mkdir(name string, perm p9.FileMode, _ p9.UID, _ p9.GID) (p9.QID, error) {
	if err := n.checkChild(name, true); err != nil {
		return p9.QID{}, err
	}
	if err := unix.Mkdirat(n.dirFD, name, uint32(perm)&0o7777); err != nil {
		return p9.QID{}, errno(err)
	}
	return n.childQID(name)
}

// Symlink stores target as given. It is only ever resolved in the guest.
func (n *node) Symlink(target, name string, _ p9.UID, _ p9.GID) (p9.QID, error) {
	if err := n.checkChild(name, true); err != nil {
		return p9.QID{}, err
	}
	if err := unix.Symlinkat(target, n.dirFD, name); err != nil {
		return p9.QID{}, errno(err)
	}
	return n.childQID(name)
}

func (n *node) Link(target p9.File, name string) error {
	t, ok := target.(*node)
	if !ok || t.ex != n.ex {
		return linux.EXDEV
	}
	if t.dirFD >= 0 {
		return linux.EPERM
	}
	if err := n.checkChild(name, true); err != nil {
		return err
	}
	return errno(unix.Linkat(t.parentFD, t.name, n.dirFD, name, 0))
}

// Mknod is refused: device nodes and FIFOs have no use on the host side.
func (n *node) Mknod(string, p9.FileMode, uint32, uint32, p9.UID, p9.GID) (p9.QID, error) {
	return p9.QID{}, linux.EPERM
}

func (n *node) Rename(newDir p9.File, newName string) error {
	if n.isRoot() {
		return linux.EBUSY
	}
	nd, ok := newDir.(*node)
	if !ok || nd.ex != n.ex {
		return linux.EXDEV
	}
	if !n.ex.access.canWrite() {
		return linux.EROFS
	}
	if err := nd.checkChild(newName, true); err != nil {
		return err
	}
	return errno(unix.Renameat(n.parentFD, n.name, nd.dirFD, newName))
}

func (n *node) RenameAt(oldName string, newDir p9.File, newName string) error {
	nd, ok := newDir.(*node)
	if !ok || nd.ex != n.ex {
		return linux.EXDEV
	}
	if err := n.checkChild(oldName, true); err != nil {
		return err
	}
	if err := nd.checkChild(newName, true); err != nil {
		return err
	}
	return errno(unix.Renameat(n.dirFD, oldName, nd.dirFD, newName))
}

func (n *node) UnlinkAt(name string, flags uint32) error {
	if err := n.checkChild(name, true); err != nil {
		return err
	}
	f := 0
	if flags&linuxAtRemoveDir != 0 {
		f = unix.AT_REMOVEDIR
	}
	return errno(unix.Unlinkat(n.dirFD, name, f))
}

type dirEntry struct {
	name  string
	dtype uint8 // Linux DT_* value
}

// Linux d_type values. The guest kernel passes the Rreaddir type field
// straight to getdents, so it must be one of these, not a QID type.
const (
	dtUnknown = 0
	dtFIFO    = 1
	dtChr     = 2
	dtDir     = 4
	dtBlk     = 6
	dtReg     = 8
	dtLnk     = 10
	dtSock    = 12
)

func dtypeOf(m fs.FileMode) uint8 {
	switch {
	case m.IsRegular():
		return dtReg
	case m&fs.ModeDir != 0:
		return dtDir
	case m&fs.ModeSymlink != 0:
		return dtLnk
	case m&fs.ModeNamedPipe != 0:
		return dtFIFO
	case m&fs.ModeSocket != 0:
		return dtSock
	case m&fs.ModeCharDevice != 0:
		return dtChr
	case m&fs.ModeDevice != 0:
		return dtBlk
	}
	return dtUnknown
}

func qidTypeOf(dtype uint8) p9.QIDType {
	switch dtype {
	case dtDir:
		return p9.TypeDir
	case dtLnk:
		return p9.TypeSymlink
	}
	return p9.TypeRegular
}

// Readdir lists entries with their types taken from the host's folder
// listing, so the guest needs no lookup per entry. Entries the policy
// denies are listed too, as Seatbelt lists them, but never looked up;
// their QID path is derived from the name.
func (n *node) Readdir(offset uint64, count uint32) (p9.Dirents, error) {
	if n.dirFD < 0 {
		return nil, linux.ENOTDIR
	}
	if !n.ex.access.canRead() {
		return nil, n.refuseRead(n.rel)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if offset == 0 || n.listing == nil {
		entries, err := n.readEntries()
		if err != nil {
			return nil, err
		}
		n.listing = entries
	}
	var out p9.Dirents
	for i := offset; i < uint64(len(n.listing)) && uint32(len(out)) < count; i++ {
		e := n.listing[i]
		qid := syntheticQID(e.name, e.dtype)
		if !n.ex.policy.denied(n.ex.root, n.childRel(e.name)) {
			if q, err := n.childQID(e.name); err == nil {
				qid = q
			}
		}
		out = append(out, p9.Dirent{QID: qid, Offset: i + 1, Type: p9.QIDType(e.dtype), Name: e.name})
	}
	return out, nil
}

func (n *node) readEntries() ([]dirEntry, error) {
	fd, err := unix.Openat(n.dirFD, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errno(err)
	}
	f := os.NewFile(uintptr(fd), ".")
	defer f.Close()
	ents, err := f.ReadDir(-1)
	if err != nil {
		return nil, errno(err)
	}
	out := make([]dirEntry, 0, len(ents))
	for _, e := range ents {
		out = append(out, dirEntry{name: e.Name(), dtype: dtypeOf(e.Type())})
	}
	sort.Slice(out, func(a, b int) bool { return out[a].name < out[b].name })
	return out, nil
}

func syntheticQID(name string, dtype uint8) p9.QID {
	h := fnv.New64a()
	h.Write([]byte(name))
	return p9.QID{Type: qidTypeOf(dtype), Path: h.Sum64()}
}

func (n *node) Readlink() (string, error) {
	if n.isRoot() {
		return "", linux.EINVAL
	}
	if !n.ex.access.canRead() {
		return "", n.refuseRead(n.rel)
	}
	buf := make([]byte, 256)
	for {
		c, err := unix.Readlinkat(n.parentFD, n.name, buf)
		if err != nil {
			return "", errno(err)
		}
		if c < len(buf) {
			return string(buf[:c]), nil
		}
		if len(buf) >= 1<<16 {
			return "", linux.ENAMETOOLONG
		}
		buf = make([]byte, len(buf)*2)
	}
}

// SetAttr changes mode, size and times. Owner changes are accepted and
// ignored: files in an export always belong to the host user, and
// failing chown would break tools run as root in the guest.
func (n *node) SetAttr(valid p9.SetAttrMask, attr p9.SetAttr) error {
	if !n.ex.access.canWrite() {
		return linux.EROFS
	}
	fd, name := n.at()
	if valid.Permissions {
		if err := unix.Fchmodat(fd, name, uint32(attr.Permissions)&0o7777, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return errno(err)
		}
	}
	if valid.Size {
		if err := n.truncate(int64(attr.Size)); err != nil {
			return err
		}
	}
	if valid.ATime || valid.MTime {
		ts := []unix.Timespec{{Nsec: utimeOmit}, {Nsec: utimeOmit}}
		if valid.ATime {
			ts[0] = timespec(valid.ATimeNotSystemTime, attr.ATimeSeconds, attr.ATimeNanoSeconds)
		}
		if valid.MTime {
			ts[1] = timespec(valid.MTimeNotSystemTime, attr.MTimeSeconds, attr.MTimeNanoSeconds)
		}
		if err := unix.UtimesNanoAt(fd, name, ts, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return errno(err)
		}
	}
	return nil
}

func timespec(given bool, sec, nsec uint64) unix.Timespec {
	if !given {
		return unix.Timespec{Nsec: utimeNow}
	}
	return unix.Timespec{Sec: int64(sec), Nsec: int64(nsec)}
}

func (n *node) truncate(size int64) error {
	if n.dirFD >= 0 {
		return linux.EISDIR
	}
	fd, err := unix.Openat(n.parentFD, n.name, unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return errno(err)
	}
	defer unix.Close(fd)
	return errno(unix.Ftruncate(fd, size))
}

func (n *node) StatFS() (p9.FSStat, error) {
	fd, _ := n.at()
	var s unix.Statfs_t
	if err := unix.Fstatfs(fd, &s); err != nil {
		return p9.FSStat{}, errno(err)
	}
	return p9.FSStat{
		Type:            v9fsMagic,
		BlockSize:       s.Bsize,
		Blocks:          s.Blocks,
		BlocksFree:      s.Bfree,
		BlocksAvailable: s.Bavail,
		Files:           s.Files,
		FilesFree:       s.Ffree,
		NameLength:      255,
	}, nil
}

func (n *node) FSync() error {
	n.mu.Lock()
	f := n.file
	n.mu.Unlock()
	if f != nil {
		return errno(f.Sync())
	}
	if n.dirFD >= 0 {
		return errno(unix.Fsync(n.dirFD))
	}
	return nil
}

// Lock grants every request: locks are not shared with host processes.
func (n *node) Lock(int, p9.LockType, p9.LockFlags, uint64, uint64, string) (p9.LockStatus, error) {
	return p9.LockStatusOK, nil
}

// Exports have no extended attributes. ListXattrs must fail rather than
// return an empty list: on success, hugelgupf/p9 (v0.5.1) gives the xattr
// fid this node itself and closes it when that fid is clunked, which
// would close the folder under the guest's other fids.
func (n *node) GetXattr(string) ([]byte, error)              { return nil, linux.ENODATA }
func (n *node) ListXattrs() ([]string, error)                { return nil, linux.EOPNOTSUPP }
func (n *node) SetXattr(string, []byte, p9.XattrFlags) error { return linux.EOPNOTSUPP }
func (n *node) RemoveXattr(string) error                     { return linux.ENODATA }

func (n *node) Renamed(newDir p9.File, newName string) {
	nd, ok := newDir.(*node)
	if !ok || nd.dirFD < 0 {
		return
	}
	fd, err := unix.Dup(nd.dirFD)
	if err != nil {
		return
	}
	if n.parentFD >= 0 {
		unix.Close(n.parentFD)
	}
	n.parentFD = fd
	n.name = newName
	n.rel = nd.childRel(newName)
}

func (n *node) Close() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.file != nil {
		n.file.Close()
		n.file = nil
	}
	for _, fd := range []*int{&n.parentFD, &n.dirFD} {
		if *fd >= 0 {
			unix.Close(*fd)
			*fd = -1
		}
	}
	return nil
}
