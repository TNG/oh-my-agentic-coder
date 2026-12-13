//go:build darwin

package fsserver

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/hugelgupf/p9/linux"
	"github.com/hugelgupf/p9/p9"
)

// fixture is a host folder tree with an export "ws" (read-write) over
// work/ and "docs" (read-only) over docs/, plus a folder outside both.
type fixture struct {
	work, docs, outside string
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := fixture{
		work:    filepath.Join(base, "work"),
		docs:    filepath.Join(base, "docs"),
		outside: filepath.Join(base, "outside"),
	}
	files := map[string]string{
		"work/main.go":         "package main\n",
		"work/.env":            "TOKEN=secret\n",
		"work/sub/deep/.env":   "TOKEN=deep\n",
		"work/creds.key/value": "inside a denied folder\n",
		"work/deploy.key":      "key\n",
		"work/lifted/.env":     "lifted\n",
		"work/secret/plan.txt": "protected by path\n",
		"work/nonempty/x":      "x\n",
		"docs/readme.md":       "# docs\n",
		"outside/id_ed25519":   "private key\n",
	}
	for rel, content := range files {
		p := filepath.Join(base, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(f.outside, filepath.Join(f.work, "keys")); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f fixture) server(t *testing.T) *Server {
	t.Helper()
	s, err := New([]Export{
		{Name: "ws", HostPath: f.work, Access: ReadWrite},
		{Name: "docs", HostPath: f.docs, Access: ReadOnly},
	}, Policy{
		Protected: []string{filepath.Join(f.work, "secret")},
		NameGlobs: []string{".env", "*.key"},
		Lifted:    []string{filepath.Join(f.work, "lifted", ".env")},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

// attach connects a 9P client to export name and returns its root.
func attach(t *testing.T, s *Server, name string) p9.File {
	t.Helper()
	guest, host := net.Pipe()
	go s.ServeConn(host)
	if _, err := guest.Write([]byte(name + "\n")); err != nil {
		t.Fatal(err)
	}
	c, err := p9.NewClient(guest)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	root, err := c.Attach("")
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func walk(t *testing.T, root p9.File, names ...string) (p9.File, error) {
	t.Helper()
	_, f, err := root.Walk(names)
	return f, err
}

func readAll(t *testing.T, root p9.File, names ...string) (string, error) {
	t.Helper()
	f, err := walk(t, root, names...)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if _, _, err := f.Open(p9.ReadOnly); err != nil {
		return "", err
	}
	buf := make([]byte, 4096)
	n, err := f.ReadAt(buf, 0)
	return string(buf[:n]), err
}

func wantErrno(t *testing.T, what string, err error, want linux.Errno) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("%s: got error %v, want %v", what, err, want)
	}
}

func TestReadAndWriteInReadWriteExport(t *testing.T) {
	f := newFixture(t)
	root := attach(t, f.server(t), "ws")

	got, err := readAll(t, root, "main.go")
	if err != nil || got != "package main\n" {
		t.Fatalf("read main.go = %q, %v", got, err)
	}

	nf, _, _, err := root.Create("new.txt", p9.WriteOnly, 0o644, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nf.WriteAt([]byte("hello"), 0); err != nil {
		t.Fatal(err)
	}
	nf.Close()
	host, err := os.ReadFile(filepath.Join(f.work, "new.txt"))
	if err != nil || string(host) != "hello" {
		t.Fatalf("host sees %q, %v", host, err)
	}
}

func TestReadOnlyExportRefusesWrites(t *testing.T) {
	f := newFixture(t)
	root := attach(t, f.server(t), "docs")

	if got, err := readAll(t, root, "readme.md"); err != nil || got != "# docs\n" {
		t.Fatalf("read = %q, %v", got, err)
	}
	_, _, _, err := root.Create("x", p9.WriteOnly, 0o644, 0, 0)
	wantErrno(t, "create", err, linux.EROFS)

	file, err := walk(t, root, "readme.md")
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = file.Open(p9.ReadWrite)
	wantErrno(t, "open for writing", err, linux.EROFS)
}

func TestProtectedNamesAreDenied(t *testing.T) {
	f := newFixture(t)
	root := attach(t, f.server(t), "ws")

	for _, path := range [][]string{
		{".env"},
		{".ENV"}, // the macOS disk ignores case
		{"sub", "deep", ".env"},
		{"creds.key", "value"},
		{"deploy.key"},
		{"secret"},
		{"secret", "plan.txt"},
	} {
		_, err := readAll(t, root, path...)
		wantErrno(t, filepath.Join(path...), err, linux.EACCES)
	}

	if got, err := readAll(t, root, "lifted", ".env"); err != nil || got != "lifted\n" {
		t.Fatalf("lifted .env = %q, %v", got, err)
	}
}

func TestProtectedNamesCannotBeCreatedOrRenamed(t *testing.T) {
	f := newFixture(t)
	root := attach(t, f.server(t), "ws")

	_, _, _, err := root.Create(".env", p9.WriteOnly, 0o644, 0, 0)
	wantErrno(t, "create .env", err, linux.EACCES)

	_, err = root.Mkdir("x.key", 0o755, 0, 0)
	wantErrno(t, "mkdir x.key", err, linux.EACCES)

	wantErrno(t, "rename onto .env", root.RenameAt("main.go", root, ".env"), linux.EACCES)
	wantErrno(t, "rename .env away", root.RenameAt(".env", root, "plain"), linux.EACCES)
	wantErrno(t, "unlink .env", root.UnlinkAt(".env", 0), linux.EACCES)

	main, err := walk(t, root, "main.go")
	if err != nil {
		t.Fatal(err)
	}
	wantErrno(t, "hard link as .env", root.Link(main, ".env"), linux.EACCES)

	if _, err := os.Stat(filepath.Join(f.work, ".env")); err != nil {
		t.Fatalf(".env on the host changed: %v", err)
	}
}

func TestSymlinksAreNotFollowedOnTheHost(t *testing.T) {
	f := newFixture(t)
	root := attach(t, f.server(t), "ws")

	if _, err := walk(t, root, "keys", "id_ed25519"); !errors.Is(err, linux.ENOTDIR) && !errors.Is(err, linux.EINVAL) {
		t.Fatalf("walk through link: got %v, want ENOTDIR or EINVAL", err)
	}

	link, err := walk(t, root, "keys")
	if err != nil {
		t.Fatal(err)
	}
	target, err := link.Readlink()
	if err != nil || target != f.outside {
		t.Fatalf("readlink = %q, %v", target, err)
	}
	if _, _, err := link.Open(p9.ReadOnly); err == nil {
		t.Fatal("opening the link succeeded")
	}
}

func TestDotDotIsRefused(t *testing.T) {
	f := newFixture(t)
	root := attach(t, f.server(t), "ws")
	if _, err := walk(t, root, ".."); err == nil {
		t.Fatal("walking .. from the export root succeeded")
	}
	if _, err := walk(t, root, "sub", "..", ".."); err == nil {
		t.Fatal("walking sub/../.. succeeded")
	}
}

func TestReaddirListsDeniedNamesWithoutOpeningThem(t *testing.T) {
	f := newFixture(t)
	root := attach(t, f.server(t), "ws")
	dir, err := walk(t, root)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := dir.Open(p9.ReadOnly); err != nil {
		t.Fatal(err)
	}
	var ents p9.Dirents
	for offset := uint64(0); ; {
		page, err := dir.Readdir(offset, 4096)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		ents = append(ents, page...)
		offset = page[len(page)-1].Offset
	}
	for _, want := range []string{"main.go", ".env", "keys", "sub"} {
		if ents.Find(want) == nil {
			t.Errorf("listing lacks %q: %v", want, ents)
		}
	}
	// The guest kernel hands Type to getdents unchanged, so it must be a
	// Linux DT_* value. Denied entries get it from the listing, without a
	// lookup; otherwise a guest program would stat them and fail.
	for name, want := range map[string]uint8{"sub": dtDir, "main.go": dtReg, "keys": dtLnk, ".env": dtReg, "creds.key": dtDir} {
		if d := ents.Find(name); d == nil || uint8(d.Type) != want {
			t.Errorf("%s: got %+v, want d_type %d", name, d, want)
		}
	}
}

func TestErrorsUseLinuxNumbers(t *testing.T) {
	f := newFixture(t)
	root := attach(t, f.server(t), "ws")
	wantErrno(t, "rmdir non-empty", root.UnlinkAt("nonempty", linuxAtRemoveDir), linux.ENOTEMPTY)
}

func TestUnknownExportIsRefused(t *testing.T) {
	f := newFixture(t)
	s := f.server(t)
	guest, host := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- s.ServeConn(host) }()
	if _, err := guest.Write([]byte("home\n")); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil {
		t.Fatal("ServeConn accepted an export the host did not configure")
	}
}

func TestProtectedExportRootIsRefused(t *testing.T) {
	f := newFixture(t)
	_, err := New([]Export{{Name: "s", HostPath: filepath.Join(f.work, "secret"), Access: ReadOnly}},
		Policy{Protected: []string{filepath.Join(f.work, "secret")}})
	if err == nil {
		t.Fatal("exporting a protected folder succeeded")
	}
}

// The 9P server already refuses to open a symlink; this checks that the
// node does not rely on that.
func TestNodeOpenDoesNotFollowSymlink(t *testing.T) {
	f := newFixture(t)
	s := f.server(t)
	root, err := s.exports["ws"].Attach()
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	_, link, err := root.Walk([]string{"keys"})
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	_, _, err = link.Open(p9.ReadOnly)
	wantErrno(t, "open link", err, linux.ELOOP)
}

// The 9P library gives an xattr walk's new fid the same File as the
// original and closes that File when the new fid is clunked. A folder fid
// must stay usable after the guest asked for its extended attributes, as
// Linux's 9P client does often with cache=loose.
func TestFolderUsableAfterXattrRequests(t *testing.T) {
	f := newFixture(t)
	root := attach(t, f.server(t), "ws")
	sub, err := walk(t, root, "sub")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = sub.ListXattrs()
	_, _ = sub.GetXattr("security.capability")
	if _, err := walk(t, sub, "deep"); err != nil {
		t.Fatalf("walk from the folder after xattr requests: %v", err)
	}
	clone, err := walk(t, sub)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := clone.Open(p9.ReadOnly); err != nil {
		t.Fatalf("open a clone of the folder after xattr requests: %v", err)
	}
}

func TestDenialsAreReported(t *testing.T) {
	f := newFixture(t)
	s := f.server(t)
	type denial struct {
		path  string
		write bool
	}
	got := make(chan denial, 4)
	s.OnDenied(func(path string, write bool) { got <- denial{path, write} })
	root := attach(t, s, "ws")

	readAll(t, root, "sub", "deep", ".env")
	root.Create(".env", p9.WriteOnly, 0o644, 0, 0)
	readAll(t, root, "main.go")

	for _, want := range []denial{
		{filepath.Join(f.work, "sub", "deep", ".env"), false},
		{filepath.Join(f.work, ".env"), true},
	} {
		if d := <-got; d != want {
			t.Fatalf("reported %+v, want %+v", d, want)
		}
	}
	select {
	case d := <-got:
		t.Fatalf("allowed read reported as denied: %+v", d)
	default:
	}
}

func TestWriteOnlyExportWritesButNeverReads(t *testing.T) {
	f := newFixture(t)
	s, err := New([]Export{{Name: "drop", HostPath: f.docs, Access: WriteOnly}}, Policy{NameGlobs: []string{".env"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	root := attach(t, s, "drop")

	_, err = readAll(t, root, "readme.md")
	wantErrno(t, "read existing file", err, linux.EACCES)
	dir, err := walk(t, root)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := dir.Open(p9.ReadOnly); err != nil {
		t.Fatalf("opening the folder: %v", err)
	}
	_, err = dir.Readdir(0, 100)
	wantErrno(t, "list folder", err, linux.EACCES)
	_, _, _, err = clone(t, root).Create("both.txt", p9.ReadWrite, 0o644, 0, 0)
	wantErrno(t, "create for reading and writing", err, linux.EACCES)
	if _, err := os.Stat(filepath.Join(f.docs, "both.txt")); err == nil {
		t.Fatal("a refused create left a file behind")
	}

	nf, _, _, err := clone(t, root).Create("log.txt", p9.WriteOnly, 0o644, 0, 0)
	if err != nil {
		t.Fatalf("create for writing: %v", err)
	}
	if _, err := nf.WriteAt([]byte("entry\n"), 0); err != nil {
		t.Fatal(err)
	}
	nf.Close()
	if b, _ := os.ReadFile(filepath.Join(f.docs, "log.txt")); string(b) != "entry\n" {
		t.Fatalf("host file = %q", b)
	}
	if _, err := root.Mkdir("sub", 0o755, 0, 0); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	_, _, _, err = clone(t, root).Create(".env", p9.WriteOnly, 0o644, 0, 0)
	wantErrno(t, "create a protected name", err, linux.EACCES)
}

// clone is a second handle on f: a 9P create turns the handle it is
// called on into the new file's.
func clone(t *testing.T, f p9.File) p9.File {
	t.Helper()
	c, err := walk(t, f)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func fileServer(t *testing.T, path string, access Access) *Server {
	t.Helper()
	s, err := New([]Export{{Name: "f", HostPath: path, Access: access, File: true}}, Policy{NameGlobs: []string{".env"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func TestFileExportShowsOnlyThatFile(t *testing.T) {
	f := newFixture(t)
	root := attach(t, fileServer(t, filepath.Join(f.work, "main.go"), ReadOnly), "f")

	if got, err := readAll(t, root, "main.go"); err != nil || got != "package main\n" {
		t.Fatalf("read = %q, %v", got, err)
	}
	for _, name := range []string{".env", "sub", "keys"} {
		_, err := walk(t, root, name)
		wantErrno(t, "walk to sibling "+name, err, linux.ENOENT)
	}
	dir := clone(t, root)
	if _, _, err := dir.Open(p9.ReadOnly); err != nil {
		t.Fatal(err)
	}
	ents, err := dir.Readdir(0, 100)
	if err != nil || len(ents) != 1 || ents[0].Name != "main.go" {
		t.Fatalf("listing = %+v, %v", ents, err)
	}
	_, _, _, err = clone(t, root).Create("new", p9.WriteOnly, 0o644, 0, 0)
	wantErrno(t, "create next to the file", err, linux.EPERM)

	file, _ := walk(t, root, "main.go")
	_, _, err = file.Open(p9.WriteOnly)
	wantErrno(t, "open read-only file for writing", err, linux.EROFS)
}

func TestFileExportReadWrite(t *testing.T) {
	f := newFixture(t)
	path := filepath.Join(f.work, "main.go")
	root := attach(t, fileServer(t, path, ReadWrite), "f")
	file, err := walk(t, root, "main.go")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := file.Open(p9.OpenFlags(uint32(p9.WriteOnly) | dotlTrunc)); err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteAt([]byte("package changed\n"), 0); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "package changed\n" {
		t.Fatalf("host file = %q", b)
	}
	if _, err := file.ReadAt(make([]byte, 4), 0); err == nil {
		t.Fatalf("read through a fid opened for writing: %v", err)
	}
	if err := file.SetAttr(p9.SetAttrMask{Size: true}, p9.SetAttr{Size: 3}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "pac" {
		t.Fatalf("after truncate: %q", b)
	}
}

func TestFileExportWriteOnly(t *testing.T) {
	f := newFixture(t)
	s := fileServer(t, filepath.Join(f.work, "main.go"), WriteOnly)
	var denied []string
	s.OnDenied(func(p string, _ bool) { denied = append(denied, p) })
	root := attach(t, s, "f")
	_, err := readAll(t, root, "main.go")
	wantErrno(t, "read write-only file", err, linux.EACCES)
	if len(denied) != 1 || denied[0] != filepath.Join(f.work, "main.go") {
		t.Fatalf("denials = %v", denied)
	}
	file, _ := walk(t, root, "main.go")
	if _, _, err := file.Open(p9.WriteOnly); err != nil {
		t.Fatalf("open for writing: %v", err)
	}
}

func TestFileExportRefusesProtectedFilesAndFolders(t *testing.T) {
	f := newFixture(t)
	if _, err := New([]Export{{Name: "f", HostPath: filepath.Join(f.work, ".env"), File: true}}, Policy{NameGlobs: []string{".env"}}); err == nil {
		t.Fatal(".env offered as a file export")
	}
	if _, err := New([]Export{{Name: "f", HostPath: f.work, File: true}}, Policy{}); err == nil {
		t.Fatal("a folder accepted as a file export")
	}
}
