//go:build darwin

package host

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/term"

	"github.com/TNG/oh-my-agentic-coder/internal/microvm"
	"github.com/TNG/oh-my-agentic-coder/internal/microvm/mux"
	"github.com/TNG/oh-my-agentic-coder/internal/microvm/protocol"
)

// VMConfig is one microVM session.
type VMConfig struct {
	// The guest bundle: a kernel, an initramfs holding omac's Linux build
	// as /init, and the root disk image, cloned for this session.
	Kernel, Initramfs, RootImage string
	// CacheDisk is the persistent cache disk image, attached as the second
	// disk; empty uses a temporary one of CacheDiskGiB (default 64).
	CacheDisk    string
	CacheDiskGiB int
	// InheritFiles are passed to vfkit, which keeps them open for as long
	// as the VM runs: the cache disk's lock outlives a killed omac.
	InheritFiles []*os.File
	// VfkitPath is the vfkit binary; empty looks it up on PATH.
	VfkitPath string
	// VfkitCommand, when set, returns the command that starts vfkit for a
	// session folder (vfkit's arguments are appended), e.g. sandbox-exec
	// with a profile, then vfkit's path. It replaces VfkitPath.
	VfkitCommand func(sessionDir string) []string
	CPUs         uint
	MemoryMiB    uint64

	// FileServerArgv starts one confined file server per guest connection,
	// in FileServerDir (see microvm.ServeUnix).
	FileServerArgv []string
	FileServerDir  string
	// FileServerStderr receives the file servers' stderr; nil uses Stderr.
	// A microvm.ChildStderr gets one writer per file-server process.
	FileServerStderr io.Writer

	Session SessionConfig

	Stdin          *os.File
	Stdout, Stderr io.Writer
	// BootTimeout bounds the wait for the guest to connect.
	BootTimeout time.Duration
}

const panicMarker = "Kernel panic - not syncing"

// Run boots the VM, runs the session and stops the VM. It returns the
// harness's exit code.
func Run(ctx context.Context, cfg VMConfig) (int, error) {
	if cfg.BootTimeout == 0 {
		cfg.BootTimeout = time.Minute
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Short base path: Unix socket paths must stay below 104 bytes.
	dir, err := os.MkdirTemp("/tmp", "omac-vm-")
	if err != nil {
		return 1, err
	}
	defer os.RemoveAll(dir)
	console := filepath.Join(dir, "console.log")

	root := filepath.Join(dir, "root.img")
	if err := cloneFile(cfg.RootImage, root); err != nil {
		return 1, fmt.Errorf("root disk: %w", err)
	}
	if cfg.CacheDisk == "" {
		size := cfg.CacheDiskGiB
		if size == 0 {
			size = 64
		}
		cfg.CacheDisk = filepath.Join(dir, "cache.img")
		if err := createSparse(cfg.CacheDisk, size); err != nil {
			return 1, fmt.Errorf("cache disk: %w", err)
		}
	}

	filesLn, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "files.sock"), Net: "unix"})
	if err != nil {
		return 1, err
	}
	defer filesLn.Close()
	fsStderr := cfg.FileServerStderr
	if fsStderr == nil {
		fsStderr = cfg.Stderr
	}
	go microvm.ServeUnix(ctx, filesLn, cfg.FileServerArgv, cfg.FileServerDir, fsStderr)

	sessionLn, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "session.sock"), Net: "unix"})
	if err != nil {
		return 1, err
	}
	defer sessionLn.Close()

	args, err := vfkitArgs(cfg, dir)
	if err != nil {
		return 1, err
	}
	vfkit := cfg.VfkitPath
	if vfkit == "" {
		vfkit = "vfkit"
	}
	vmLog, err := os.Create(filepath.Join(dir, "vfkit.log"))
	if err != nil {
		return 1, err
	}
	defer vmLog.Close()
	command := append([]string{vfkit}, args...)
	if cfg.VfkitCommand != nil {
		command = append(cfg.VfkitCommand(dir), args...)
	}
	vm := exec.Command(command[0], command[1:]...)
	vm.Stdout, vm.Stderr = vmLog, vmLog
	vm.ExtraFiles = cfg.InheritFiles
	if err := vm.Start(); err != nil {
		return 1, fmt.Errorf("start vfkit: %w", err)
	}
	if err := writeOwner(dir, vm.Process.Pid); err != nil {
		fmt.Fprintln(cfg.Stderr, "omac microvm: record the session owner:", err)
	}
	vmExited := make(chan struct{})
	go func() { vm.Wait(); close(vmExited) }()
	defer stopVM(vm, vmExited)

	panicked := make(chan struct{})
	go watchConsole(ctx, console, panicked)

	started := time.Now()
	failure := func(what string) error {
		msg := fmt.Sprintf("%s\n%s", what, diagnostics(console, filepath.Join(dir, "vfkit.log")))
		if cfg.VfkitCommand != nil {
			msg += sandboxDenials(vm.Process.Pid, started)
		}
		return errors.New(msg)
	}

	conn, err := acceptOne(sessionLn, cfg.BootTimeout, vmExited, panicked)
	if err != nil {
		return 1, failure(err.Error())
	}
	sess := mux.Server(conn)
	defer sess.Close()

	term, restore := attachTerminal(cfg.Stdin, cfg.Stdout, &cfg.Session.Start)
	defer restore()

	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, err := RunSession(sess, cfg.Session, term)
		done <- result{code, err}
	}()
	select {
	case res := <-done:
		if res.err != nil {
			return 1, failure(res.err.Error())
		}
		return res.code, nil
	case <-panicked:
		return 1, failure("the guest kernel panicked")
	case <-vmExited:
		return 1, failure("the VM stopped")
	}
}

// vfkitArgs builds vfkit's command line. The kernel passes everything
// after "--" to /init, which is omac.
func vfkitArgs(cfg VMConfig, dir string) ([]string, error) {
	for _, p := range []string{cfg.Kernel, cfg.Initramfs, cfg.CacheDisk, dir} {
		if strings.ContainsAny(p, `,"`) {
			return nil, fmt.Errorf("path %q contains a comma or quote, which vfkit's options cannot hold", p)
		}
	}
	cpus := cfg.CPUs
	if cpus == 0 {
		cpus = 2
	}
	mem := cfg.MemoryMiB
	if mem == 0 {
		mem = 4096
	}
	cmdline := "console=hvc0 -- guest init"
	return []string{
		"--cpus", fmt.Sprint(cpus),
		"--memory", fmt.Sprint(mem),
		"--bootloader", fmt.Sprintf(`linux,kernel=%s,initrd=%s,cmdline="%s"`, cfg.Kernel, cfg.Initramfs, cmdline),
		"--device", "virtio-serial,logFilePath=" + filepath.Join(dir, "console.log"),
		"--device", "virtio-rng",
		"--device", "virtio-blk,path=" + filepath.Join(dir, "root.img"),
		"--device", "virtio-blk,path=" + cfg.CacheDisk,
		"--device", fmt.Sprintf("virtio-vsock,port=%d,socketURL=%s", protocol.FilesPort, filepath.Join(dir, "files.sock")),
		"--device", fmt.Sprintf("virtio-vsock,port=%d,socketURL=%s", protocol.SessionPort, filepath.Join(dir, "session.sock")),
	}, nil
}

// cloneFile makes a copy-on-write clone of src at dst (instant on APFS),
// or a plain copy where the volume cannot clone.
func cloneFile(src, dst string) error {
	err := unix.Clonefile(src, dst, 0)
	if err == nil {
		return nil
	}
	if !errors.Is(err, unix.ENOTSUP) && !errors.Is(err, unix.EXDEV) {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func acceptOne(ln *net.UnixListener, timeout time.Duration, vmExited, panicked <-chan struct{}) (net.Conn, error) {
	type accepted struct {
		c   net.Conn
		err error
	}
	ch := make(chan accepted, 1)
	go func() {
		c, err := ln.Accept()
		ch <- accepted{c, err}
	}()
	select {
	case a := <-ch:
		return a.c, a.err
	case <-vmExited:
		return nil, errors.New("the VM stopped before the guest connected")
	case <-panicked:
		return nil, errors.New("the guest kernel panicked during boot")
	case <-time.After(timeout):
		return nil, fmt.Errorf("the guest did not connect within %v", timeout)
	}
}

// watchConsole closes panicked once the guest console shows a kernel
// panic. A panicking guest cannot stop the VM, and Apple's hypervisor
// restarts a guest that reboots.
func watchConsole(ctx context.Context, path string, panicked chan<- struct{}) {
	t := time.NewTicker(200 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		data, err := os.ReadFile(path)
		if err == nil && bytes.Contains(data, []byte(panicMarker)) {
			close(panicked)
			return
		}
	}
}

// stopVM waits briefly for the guest to power off, then stops vfkit.
func stopVM(vm *exec.Cmd, exited <-chan struct{}) {
	select {
	case <-exited:
		return
	case <-time.After(10 * time.Second):
	}
	_ = vm.Process.Signal(syscall.SIGTERM)
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		_ = vm.Process.Kill()
	}
}

// diagnostics returns the end of the guest console and vfkit's log.
func diagnostics(console, vmLog string) string {
	var b strings.Builder
	for _, f := range []struct{ name, path string }{{"guest console", console}, {"vfkit", vmLog}} {
		data, err := os.ReadFile(f.path)
		if err != nil || len(data) == 0 {
			continue
		}
		lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
		if len(lines) > 20 {
			lines = lines[len(lines)-20:]
		}
		fmt.Fprintf(&b, "--- last lines of the %s ---\n%s\n", f.name, strings.Join(lines, "\n"))
	}
	return b.String()
}

// attachTerminal relays stdin and stdout. When stdin is a terminal it is
// put in raw mode, its size goes into start, and size changes and
// signals are forwarded. restore undoes all of it.
func attachTerminal(stdin *os.File, stdout io.Writer, start *protocol.Start) (Terminal, func()) {
	t := Terminal{In: stdin, Out: stdout}
	signals := make(chan string, 4)
	t.Signals = signals
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case s := <-sigCh:
				name := map[os.Signal]string{syscall.SIGINT: "INT", syscall.SIGTERM: "TERM", syscall.SIGHUP: "HUP"}[s]
				select {
				case signals <- name:
				default:
				}
			case <-stop:
				return
			}
		}
	}()
	cleanup := func() {
		signal.Stop(sigCh)
		close(stop)
	}
	if stdin == nil || !term.IsTerminal(int(stdin.Fd())) {
		start.TTY = false
		return t, cleanup
	}
	fd := int(stdin.Fd())
	start.TTY = true
	if cols, rows, err := term.GetSize(fd); err == nil {
		start.Rows, start.Cols = uint16(rows), uint16(cols)
	}
	state, err := term.MakeRaw(fd)
	if err != nil {
		return t, cleanup
	}
	resize := make(chan [2]uint16, 1)
	t.Resize = resize
	winch := make(chan os.Signal, 1)
	signal.Notify(winch, syscall.SIGWINCH)
	go func() {
		for {
			select {
			case <-winch:
				if cols, rows, err := term.GetSize(fd); err == nil {
					select {
					case resize <- [2]uint16{uint16(rows), uint16(cols)}:
					default:
					}
				}
			case <-stop:
				return
			}
		}
	}()
	return t, func() {
		signal.Stop(winch)
		cleanup()
		_ = term.Restore(fd, state)
	}
}

// sandboxDenials returns what Seatbelt refused vfkit (process pid) since
// started, from the system log, so a profile that lacks a rule names it.
func sandboxDenials(pid int, started time.Time) string {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	since := started.Add(-time.Second).Format("2006-01-02 15:04:05")
	out, err := exec.CommandContext(ctx, "/usr/bin/log", "show", "--style", "compact", "--start", since,
		"--predicate", fmt.Sprintf(`eventMessage CONTAINS "Sandbox: vfkit(%d)"`, pid)).Output()
	if err != nil {
		return ""
	}
	var lines []string
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "deny") {
			lines = append(lines, strings.TrimSpace(line))
		}
	}
	if len(lines) == 0 {
		return ""
	}
	if len(lines) > 30 {
		lines = lines[len(lines)-30:]
	}
	return "--- what the sandbox refused vfkit (see OMAC_MICROVM_VFKIT_SANDBOX in the docs) ---\n" + strings.Join(lines, "\n") + "\n"
}
