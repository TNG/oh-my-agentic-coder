//go:build darwin

package sandboxrun

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"sort"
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
	ImageDir  string
	CPUs      uint
	MemoryMiB uint64
	Vfkit     string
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
	s := microVMSettings{ImageDir: expand(c.Image), CPUs: 4, MemoryMiB: 6144, Vfkit: expand(c.Vfkit)}
	if s.ImageDir == "" {
		data := os.Getenv("XDG_DATA_HOME")
		if data == "" {
			data = filepath.Join(home, ".local", "share")
		}
		s.ImageDir = filepath.Join(data, "omac", "microvm")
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
		s.ImageDir = v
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
func checkMicroVMProfile(p *sandboxprofile.Profile, g *Grants, learn bool) error {
	var problems []string
	if learn {
		problems = append(problems, "--learn records host file access and has no meaning in a VM")
	}
	if p.Network.EffectiveEnforcement() == sandboxprofile.EnforceEnvOnly {
		problems = append(problems, `network.enforcement "env-only" is a Linux fallback; the VM has no network device at all`)
	}
	if len(p.Filesystem.Write) > 0 {
		problems = append(problems, "filesystem.write (write-only grants) is not supported yet")
	}
	if len(g.AllowTCPConnect) > 0 {
		problems = append(problems, "network.allow_tcp_connect is not supported yet (planned: tunnels through the proxy)")
	}
	if len(problems) == 0 {
		return nil
	}
	return fmt.Errorf("the microvm runtime cannot run this profile:\n  - %s", strings.Join(problems, "\n  - "))
}

// microVMExports are the folders the guest mounts: the profile's own
// grants and the workdir, not the system paths the builtin runtime
// grants on top (the guest has its own system).
func microVMExports(p *sandboxprofile.Profile, workdir string) ([]fsserver.Export, []string, error) {
	type grant struct {
		path string
		rw   bool
	}
	var grants []grant
	add := func(raw []string, rw bool) error {
		paths, err := sandboxprofile.ExpandExisting(raw, nil)
		if err != nil {
			return err
		}
		for _, path := range paths {
			grants = append(grants, grant{path, rw})
		}
		return nil
	}
	if err := add(p.Filesystem.Allow, true); err != nil {
		return nil, nil, err
	}
	if err := add(p.Filesystem.Read, false); err != nil {
		return nil, nil, err
	}
	switch p.Workdir.Access {
	case sandboxprofile.AccessReadWrite:
		grants = append(grants, grant{workdir, true})
	case sandboxprofile.AccessRead:
		grants = append(grants, grant{workdir, false})
	}

	best := map[string]bool{} // path -> read-write
	var skipped []string
	for _, g := range grants {
		fi, err := os.Stat(g.path)
		if err != nil {
			continue
		}
		if !fi.IsDir() {
			skipped = append(skipped, g.path)
			continue
		}
		best[g.path] = best[g.path] || g.rw
	}
	paths := make([]string, 0, len(best))
	for path := range best {
		paths = append(paths, path)
	}
	// Parents first, so a nested export is mounted over its parent.
	sort.Slice(paths, func(i, j int) bool {
		if len(paths[i]) != len(paths[j]) {
			return len(paths[i]) < len(paths[j])
		}
		return paths[i] < paths[j]
	})
	exports := make([]fsserver.Export, 0, len(paths))
	for i, path := range paths {
		access := fsserver.ReadOnly
		if best[path] {
			access = fsserver.ReadWrite
		}
		exports = append(exports, fsserver.Export{Name: "e" + strconv.Itoa(i), HostPath: path, Access: access})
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
func guestEnv(env []string) []string {
	out := make([]string, 0, len(env)+2)
	hasTerm := false
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		switch name {
		case "PATH", "TMPDIR", "OPENCODE_PTY_SOCKET_DIR":
			continue
		case "TERM":
			hasTerm = true
		}
		out = append(out, kv)
	}
	out = append(out, "PATH="+guestPath, "TMPDIR=/tmp")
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
	imageDir := settings.ImageDir
	bundle := map[string]string{}
	for _, name := range []string{guestKernel, guestInitramfs, guestRootDisk} {
		path := filepath.Join(imageDir, name)
		if _, err := os.Stat(path); err != nil {
			return 1, fmt.Errorf("guest image incomplete: %s is missing; build it with scripts/guest-image/build.sh, or point sandbox.microvm.image or OMAC_MICROVM_IMAGE at it", path)
		}
		bundle[name] = path
	}

	exports, skipped, err := microVMExports(p, g.Workdir)
	if err != nil {
		return 1, err
	}
	for _, path := range skipped {
		fmt.Fprintf(stderr, "omac sandbox: microvm: %s is a single file; single-file grants are not shared with the VM yet\n", path)
	}
	roots := make([]string, 0, len(exports))
	mounts := make([]protocol.Mount, 0, len(exports))
	for _, e := range exports {
		root, err := filepath.EvalSymlinks(e.HostPath)
		if err != nil {
			return 1, err
		}
		roots = append(roots, root)
		mounts = append(mounts, protocol.Mount{Export: e.Name, Path: e.HostPath, ReadOnly: e.Access == fsserver.ReadOnly})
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

	facadeAddr, facadePort, facadeSocket := facadeTargets(env)
	openPorts := slices.DeleteFunc(slices.Clone(g.OpenPorts), func(port int) bool { return port == facadePort })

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
	targets := host.Targets{Facade: facadeAddr, FacadeUnix: facadeSocket, OpenPorts: openPorts}
	if proxy != nil {
		guestCfg.ProxyPort = proxy.Port()
		guestCfg.ProxyURL = proxy.ProxyURL()
		targets.Proxy = net.JoinHostPort("127.0.0.1", strconv.Itoa(proxy.Port()))
	}

	argv := slices.Clone(opts.Flags.InnerArgv)
	argv[0] = filepath.Base(argv[0])

	cfg := host.VMConfig{
		Kernel:         bundle[guestKernel],
		Initramfs:      bundle[guestInitramfs],
		RootImage:      bundle[guestRootDisk],
		VfkitPath:      settings.Vfkit,
		CPUs:           settings.CPUs,
		MemoryMiB:      settings.MemoryMiB,
		FileServerArgv: fsArgv,
		FileServerDir:  fsDir,
		Session: host.SessionConfig{
			Guest:    guestCfg,
			Start:    protocol.Start{Argv: argv, Env: guestEnv(env), Dir: g.Workdir},
			Targets:  targets,
			Forwards: g.ListenPorts,
			Logf:     logf,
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
