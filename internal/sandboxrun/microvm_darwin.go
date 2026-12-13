//go:build darwin

package sandboxrun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/audit"
	"github.com/TNG/oh-my-agentic-coder/internal/config"
	"github.com/TNG/oh-my-agentic-coder/internal/microvm"
	"github.com/TNG/oh-my-agentic-coder/internal/microvm/fsserver"
	"github.com/TNG/oh-my-agentic-coder/internal/microvm/host"
	"github.com/TNG/oh-my-agentic-coder/internal/microvm/protocol"
	"github.com/TNG/oh-my-agentic-coder/internal/netproxy"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
	"github.com/TNG/oh-my-agentic-coder/internal/toolcache"
)

// Guest bundle files, in the image folder (see resolveMicroVMSettings).
const (
	guestKernel    = "Image"
	guestInitramfs = "initramfs.cpio"
	guestRootDisk  = "rootfs.img"
	guestPath      = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)

// microVMSettings are the runtime's resolved settings.
type microVMSettings struct {
	ImageDir      string
	CPUs          uint
	MemoryMiB     uint64
	Vfkit         string
	CacheDiskGiB  int
	CacheConflict string
	// CacheDisksDir holds the persistent cache disks, one per cache scope.
	CacheDisksDir string
	// ImageExplicit is set when the config or OMAC_MICROVM_IMAGE names
	// ImageDir; otherwise ImageDir is where build.sh puts a local build.
	ImageExplicit bool
	// DownloadsDir holds downloaded images, one folder per image release.
	DownloadsDir string
}

// resolveMicroVMSettings applies, per setting, the OMAC_MICROVM_*
// environment variable, else sandbox.microvm in the global config, else
// the default.
func resolveMicroVMSettings(workdir string) (microVMSettings, error) {
	lc, _, err := config.LoadLauncher(workdir)
	if err != nil {
		return microVMSettings{}, err
	}
	c := lc.Sandbox.MicroVM
	home, err := os.UserHomeDir()
	if err != nil {
		return microVMSettings{}, err
	}
	expand := func(p string) string {
		if rest, ok := strings.CutPrefix(p, "~/"); ok {
			return filepath.Join(home, rest)
		}
		return p
	}
	data := os.Getenv("XDG_DATA_HOME")
	if data == "" {
		data = filepath.Join(home, ".local", "share")
	}
	s := microVMSettings{
		ImageDir: expand(c.Image), CPUs: 4, MemoryMiB: 6144, Vfkit: expand(c.Vfkit),
		CacheDiskGiB: 64, CacheConflict: config.CacheConflictError,
		CacheDisksDir: filepath.Join(data, "omac", "microvm-cache"),
	}
	s.ImageExplicit = s.ImageDir != ""
	if s.ImageDir == "" {
		s.ImageDir = filepath.Join(data, "omac", "microvm")
	}
	cacheHome := os.Getenv("XDG_CACHE_HOME")
	if cacheHome == "" {
		cacheHome = filepath.Join(home, ".cache")
	}
	s.DownloadsDir = filepath.Join(cacheHome, "omac", "microvm", "images")
	if c.CacheDiskGiB > 0 {
		s.CacheDiskGiB = c.CacheDiskGiB
	}
	if c.CacheConflict != "" {
		s.CacheConflict = c.CacheConflict
	}
	if c.CPUs > 0 {
		s.CPUs = uint(c.CPUs)
	}
	if c.MemoryMiB > 0 {
		s.MemoryMiB = uint64(c.MemoryMiB)
	}
	if s.Vfkit == "" {
		s.Vfkit = "vfkit"
	}
	if v := os.Getenv("OMAC_MICROVM_IMAGE"); v != "" {
		s.ImageDir, s.ImageExplicit = v, true
	}
	if v := os.Getenv("OMAC_VFKIT"); v != "" {
		s.Vfkit = v
	}
	if v := os.Getenv("OMAC_MICROVM_CPUS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return microVMSettings{}, fmt.Errorf("OMAC_MICROVM_CPUS: want a positive number, got %q", v)
		}
		s.CPUs = uint(n)
	}
	if v := os.Getenv("OMAC_MICROVM_MEMORY_MIB"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < config.MinMicroVMMemoryMiB {
			return microVMSettings{}, fmt.Errorf("OMAC_MICROVM_MEMORY_MIB: want a number of at least %d, got %q", config.MinMicroVMMemoryMiB, v)
		}
		s.MemoryMiB = uint64(n)
	}
	return s, nil
}

// checkMicroVMProfile rejects settings the microVM runtime cannot honor.
func checkMicroVMProfile(p *sandboxprofile.Profile, learn bool) error {
	var problems []string
	if learn {
		problems = append(problems, "--learn records host file access and has no meaning in a VM")
	}
	if p.Network.EffectiveEnforcement() == sandboxprofile.EnforceEnvOnly {
		problems = append(problems, `network.enforcement "env-only" is a Linux fallback; the VM has no network device at all`)
	}
	if len(problems) == 0 {
		return nil
	}
	return fmt.Errorf("the microvm runtime cannot run this profile:\n  - %s", strings.Join(problems, "\n  - "))
}

// microVMExports are what the guest mounts: the profile's own grants
// and the workdir, not the system paths the builtin runtime grants on
// top (the guest has its own system), and not omac's plumbing (the
// guest provides the facade socket itself). As under Seatbelt, the
// access to a path is the union of every grant covering it, so a grant
// inside an exported folder becomes its own export only when it adds
// access. Folders come first, parents before children; single files
// last, mounted over them. Paths that are neither a folder nor a
// regular file (sockets) are returned as skipped. Grants at or below a
// protected path are left out, as Seatbelt hides them; protected paths
// below an export are hidden by the file server.
func microVMExports(p *sandboxprofile.Profile, workdir string, plumbing, protected []string) ([]fsserver.Export, []string, error) {
	type rights struct{ read, write bool }
	granted := map[string]rights{}
	add := func(raw []string, r rights) error {
		paths, err := sandboxprofile.ExpandExisting(raw, nil)
		if err != nil {
			return err
		}
		for _, path := range paths {
			if slices.Contains(plumbing, path) || isProtected(path, protected) {
				continue
			}
			cur := granted[path]
			granted[path] = rights{cur.read || r.read, cur.write || r.write}
		}
		return nil
	}
	for _, step := range []struct {
		raw []string
		r   rights
	}{
		{p.Filesystem.Allow, rights{true, true}},
		{p.Filesystem.Read, rights{read: true}},
		{p.Filesystem.Write, rights{write: true}},
	} {
		if err := add(step.raw, step.r); err != nil {
			return nil, nil, err
		}
	}
	switch p.Workdir.Access {
	case sandboxprofile.AccessReadWrite:
		granted[workdir] = rights{true, true}
	case sandboxprofile.AccessRead:
		granted[workdir] = rights{true, granted[workdir].write}
	}

	// effective adds the rights of every granted folder above path.
	effective := func(path string) rights {
		r := granted[path]
		for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
			if g, ok := granted[dir]; ok {
				r = rights{r.read || g.read, r.write || g.write}
			}
			if dir == filepath.Dir(dir) {
				return r
			}
		}
	}
	// covered reports whether a folder above path already gives it r.
	covered := func(path string, r rights) bool {
		for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
			if _, ok := granted[dir]; ok {
				return effective(dir) == r
			}
			if dir == filepath.Dir(dir) {
				return false
			}
		}
	}

	var folders, files, skipped []string
	for path := range granted {
		fi, err := os.Stat(path)
		switch {
		case err != nil:
		case fi.IsDir():
			folders = append(folders, path)
		case fi.Mode().IsRegular():
			files = append(files, path)
		default:
			skipped = append(skipped, path)
		}
	}
	byDepth := func(a, b string) int {
		if len(a) != len(b) {
			return len(a) - len(b)
		}
		return strings.Compare(a, b)
	}
	slices.SortFunc(folders, byDepth)
	slices.SortFunc(files, byDepth)
	slices.Sort(skipped)

	var exports []fsserver.Export
	for _, path := range append(folders, files...) {
		r := effective(path)
		if covered(path, r) {
			continue
		}
		access := fsserver.ReadOnly
		switch {
		case r.read && r.write:
			access = fsserver.ReadWrite
		case r.write:
			access = fsserver.WriteOnly
		}
		exports = append(exports, fsserver.Export{
			Name: "e" + strconv.Itoa(len(exports)), HostPath: path, Access: access,
			File: !slices.Contains(folders, path),
		})
	}
	return exports, skipped, nil
}

// facadeTargets reads the facade's addresses from the environment the
// launcher prepared: OMAC_BASE (TCP) and OMAC_SOCKET (Unix socket).
func facadeTargets(env []string) (tcpAddr string, port int, socket string) {
	for _, kv := range env {
		name, value, _ := strings.Cut(kv, "=")
		switch name {
		case "OMAC_BASE":
			if u, err := url.Parse(value); err == nil && u.Hostname() == "127.0.0.1" {
				if p, err := strconv.Atoi(u.Port()); err == nil {
					tcpAddr, port = u.Host, p
				}
			}
		case "OMAC_SOCKET":
			socket = value
		}
	}
	return tcpAddr, port, socket
}

// guestEnv adapts the harness environment for Linux: the guest's own PATH
// and temp folder, no host-only socket folders.
//
// Variables naming the host's tool cache folder (cacheDir) name the same
// place on the guest's cache disk instead, so Linux builds never land in
// the Mac's cache.
func guestEnv(env []string, cacheDir string) []string {
	out := make([]string, 0, len(env)+2)
	hasTerm := false
	path := guestPath
	for _, kv := range env {
		name, value, _ := strings.Cut(kv, "=")
		switch name {
		case "PATH", "TMPDIR", "OPENCODE_PTY_SOCKET_DIR":
			continue
		case "TERM":
			hasTerm = true
		}
		if cacheDir != "" && (value == cacheDir || strings.HasPrefix(value, cacheDir+"/")) {
			value = protocol.CacheToolsPath + strings.TrimPrefix(value, cacheDir)
			kv = name + "=" + value
			if name == "UV_TOOL_BIN_DIR" {
				path += ":" + value
			}
		}
		out = append(out, kv)
	}
	out = append(out, "PATH="+path, "TMPDIR=/tmp")
	if !hasTerm {
		out = append(out, "TERM=xterm-256color")
	}
	return out
}

// runMicroVM runs the inner command in a microVM instead of under
// Seatbelt. env is the harness environment as the builtin runtime would
// pass it.
func runMicroVM(opts Options, p *sandboxprofile.Profile, g *Grants, env []string, proxy *netproxy.Server, auditor audit.Auditor, logf func(string, ...any), stderr io.Writer) (int, error) {
	settings, err := resolveMicroVMSettings(g.Workdir)
	if err != nil {
		return 1, err
	}
	bundle, err := resolveGuestBundle(settings)
	if err != nil {
		return 1, err
	}
	imageDir := bundle.Dir

	facadeAddr, facadePort, facadeSocket := facadeTargets(env)
	var plumbing []string
	if facadeSocket != "" {
		plumbing = []string{facadeSocket, filepath.Dir(facadeSocket)}
	}
	cacheDir, persistentCache := toolCacheDir(env)
	if cacheDir != "" {
		plumbing = append(plumbing, cacheDir)
	}
	exports, skipped, err := microVMExports(p, g.Workdir, plumbing, g.ProtectedPaths)
	if err != nil {
		return 1, err
	}
	for _, path := range skipped {
		fmt.Fprintf(stderr, "omac sandbox: microvm: %s is neither a folder nor a regular file; it is not shared with the VM\n", path)
	}
	var roots []string
	mounts := make([]protocol.Mount, 0, len(exports))
	for _, e := range exports {
		if !e.File {
			root, err := filepath.EvalSymlinks(e.HostPath)
			if err != nil {
				return 1, err
			}
			roots = append(roots, root)
		}
		m := protocol.Mount{
			Export: e.Name, Path: e.HostPath, ReadOnly: e.Access == fsserver.ReadOnly, File: e.File,
			Aliases: hostPathAliases(e.HostPath),
		}
		if e.Access == fsserver.WriteOnly {
			m.Cache = "none"
		}
		mounts = append(mounts, m)
	}

	self, err := os.Executable()
	if err != nil {
		return 1, err
	}
	fsArgv, policy, err := FileServerConfinement(p, g, roots, []string{self, "sandbox", "fs-server"})
	if err != nil {
		return 1, err
	}
	fsCfg, err := json.Marshal(microvm.FileServerConfig{Exports: exports, Policy: policy})
	if err != nil {
		return 1, err
	}
	fsArgv = append(fsArgv, "--config", string(fsCfg))
	fsDir := g.Workdir
	if len(roots) > 0 {
		fsDir = roots[0]
	}

	u, err := user.Current()
	if err != nil {
		return 1, err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)

	openPorts := hostPortsForGuest(g.OpenPorts, g.ListenPorts, facadePort)

	guestCfg := protocol.Config{
		Hostname:     "omac",
		Cache:        "mmap",
		Mounts:       mounts,
		User:         protocol.User{Name: u.Username, UID: uid, GID: gid, Home: u.HomeDir},
		Docker:       true,
		OpenPorts:    openPorts,
		FacadePort:   facadePort,
		FacadeSocket: facadeSocket,
	}
	guestCfg.CacheDisk = true
	harness, err := guestHarness(opts.Flags.InnerArgv, u.HomeDir, hostVersion, stderr)
	if err != nil {
		return 1, err
	}
	if harness != nil {
		guestCfg.Harness = harness
		defer placeholderCleanup(harness.GuestOnly)()
	}
	host.CleanupStaleSessions()
	cacheDisk, err := openMicroVMCacheDisk(settings, cacheDir, persistentCache, stderr)
	if err != nil {
		return 1, err
	}
	if cacheDisk != nil {
		defer cacheDisk.Close()
	}
	targets := host.Targets{Facade: facadeAddr, FacadeUnix: facadeSocket, OpenPorts: openPorts}
	if proxy != nil {
		guestCfg.ProxyPort = proxy.Port()
		guestCfg.ProxyURL = proxy.ProxyURL()
		targets.Proxy = net.JoinHostPort("127.0.0.1", strconv.Itoa(proxy.Port()))
	}

	argv := slices.Clone(opts.Flags.InnerArgv)
	argv[0] = filepath.Base(argv[0])

	mode := os.Getenv("OMAC_MICROVM_VFKIT_SANDBOX")
	if mode == vfkitSandboxOff {
		fmt.Fprintln(stderr, "omac sandbox: microvm: WARNING: OMAC_MICROVM_VFKIT_SANDBOX=off, vfkit runs without its Seatbelt profile")
	}
	vfkitCommand, err := vfkitConfinement(mode, settings.Vfkit, imageDir, cacheDiskPath(cacheDisk))
	if err != nil {
		return 1, err
	}

	cfg := host.VMConfig{
		Kernel:         bundle.Kernel,
		Initramfs:      bundle.Initramfs,
		RootImage:      bundle.RootDisk,
		VfkitPath:      settings.Vfkit,
		VfkitCommand:   vfkitCommand,
		InheritFiles:   cacheDiskLock(cacheDisk),
		CacheDisk:      cacheDiskPath(cacheDisk),
		CacheDiskGiB:   settings.CacheDiskGiB,
		CPUs:           settings.CPUs,
		MemoryMiB:      settings.MemoryMiB,
		FileServerArgv: fsArgv,
		FileServerDir:  fsDir,
		Session: host.SessionConfig{
			Guest:    guestCfg,
			Start:    protocol.Start{Argv: argv, Env: guestEnv(env, cacheDir), Dir: g.Workdir},
			Targets:  targets,
			Forwards: g.ListenPorts,
			Logf:     logf,
			Warn: func(message string) {
				fmt.Fprintln(stderr, "omac sandbox: microvm:", message)
			},
			Progress: func(message string) {
				fmt.Fprintln(stderr, "omac sandbox: microvm:", message)
			},
			Refused: func(service string) {
				logf("omac sandbox: microvm: refused a guest connection for %q", service)
				auditor.Emit(audit.MicroVMVsockRefused(service))
			},
		},
		FileServerStderr: &microvm.DenialFilter{Out: stderr, Report: func(d microvm.Denial) {
			auditor.Emit(audit.MicroVMFileDenied(d.Path, d.Write))
		}},
		Stdin:  os.Stdin,
		Stdout: os.Stdout,
		Stderr: stderr,
	}
	auditor.Emit(audit.MicroVMStart(audit.MicroVMInfo{
		Image: imageDir, CPUs: int(cfg.CPUs), MemoryMiB: cfg.MemoryMiB,
		Exports: describeExports(exports), Forwards: g.ListenPorts,
	}))
	started := time.Now()
	code, err := host.Run(context.Background(), cfg)
	reason := ""
	if err != nil {
		reason, _, _ = strings.Cut(err.Error(), "\n")
	}
	auditor.Emit(audit.MicroVMStop(code, time.Since(started).Milliseconds(), reason))
	return code, err
}

func describeExports(exports []fsserver.Export) []string {
	out := make([]string, 0, len(exports))
	for _, e := range exports {
		access := "rw"
		if e.Access == fsserver.ReadOnly {
			access = "ro"
		}
		out = append(out, e.HostPath+" ("+access+")")
	}
	return out
}

// toolCacheDir is the host's tool cache folder from the harness
// environment, and whether it persists across sessions.
func toolCacheDir(env []string) (dir string, persistent bool) {
	for _, kv := range env {
		name, value, _ := strings.Cut(kv, "=")
		switch name {
		case "OMAC_CACHE_DIR":
			dir = value
		case "OMAC_CACHE_MODE":
			persistent = value == string(toolcache.ModePersistent)
		}
	}
	return dir, persistent && dir != ""
}

// openMicroVMCacheDisk locks the persistent cache disk of the tool cache
// scope. It returns nil, for a temporary disk, when the cache is not
// persistent or, with cache_conflict: temporary, when another session
// holds the disk.
func openMicroVMCacheDisk(s microVMSettings, cacheDir string, persistent bool, stderr io.Writer) (*host.CacheDisk, error) {
	if !persistent {
		return nil, nil
	}
	sum := sha256.Sum256([]byte(cacheDir))
	path := filepath.Join(s.CacheDisksDir, hex.EncodeToString(sum[:8])+".img")
	d, err := host.OpenCacheDisk(path, s.CacheDiskGiB)
	var inUse *host.CacheDiskInUseError
	if errors.As(err, &inUse) && s.CacheConflict == config.CacheConflictTemporary {
		fmt.Fprintf(stderr, "omac sandbox: microvm: %v; using a temporary cache disk for this session\n", err)
		return nil, nil
	}
	return d, err
}

func cacheDiskPath(d *host.CacheDisk) string {
	if d == nil {
		return ""
	}
	return d.Path
}

// hostPortsForGuest are the open ports the guest reaches on the host. A
// port the sandbox listens on belongs to the guest (the host forwards it
// in), and the facade has its own service.
func hostPortsForGuest(open, listen []int, facadePort int) []int {
	return slices.DeleteFunc(slices.Clone(open), func(port int) bool {
		return port == facadePort || slices.Contains(listen, port)
	})
}

func cacheDiskLock(d *host.CacheDisk) []*os.File {
	if d == nil {
		return nil
	}
	return []*os.File{d.LockFile()}
}

// isProtected reports whether path, in its written or symlink-resolved
// form, is at or below one of protected.
func isProtected(path string, protected []string) bool {
	for _, form := range pathForms(path) {
		for _, prot := range protected {
			for _, pf := range pathForms(prot) {
				if form == pf || strings.HasPrefix(form, strings.TrimSuffix(pf, "/")+"/") {
					return true
				}
			}
		}
	}
	return false
}

// hostPathAliases are the other names of path on the Mac: its
// symlink-resolved form, and the short form of a path below macOS's
// /private/tmp, /private/var or /private/etc, which programs reach as
// /tmp, /var and /etc.
func hostPathAliases(path string) []string {
	forms := []string{path}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		forms = append(forms, resolved)
	}
	for _, f := range slices.Clone(forms) {
		for _, top := range []string{"tmp", "var", "etc"} {
			prefix := "/private/" + top
			if f == prefix || strings.HasPrefix(f, prefix+"/") {
				forms = append(forms, strings.TrimPrefix(f, "/private"))
			}
		}
	}
	var aliases []string
	for _, f := range forms {
		if f != path && !slices.Contains(aliases, f) {
			aliases = append(aliases, f)
		}
	}
	return aliases
}
