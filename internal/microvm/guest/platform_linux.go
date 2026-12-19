//go:build linux

package guest

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/TNG/oh-my-agentic-coder/internal/microvm/protocol"
)

// linuxPlatform works on the root file system mounted at root; the harness
// is chrooted there.
type linuxPlatform struct {
	root string
	// user owns the folders the guest creates for mount points (set by
	// PrepareUser, which runs before the mounts).
	user protocol.User
	// cacheMounted is set once the cache disk is mounted.
	cacheMounted bool
}

func (p *linuxPlatform) SetClock(s int64) error {
	tv := unix.NsecToTimeval(time.Unix(s, 0).UnixNano())
	return unix.Settimeofday(&tv)
}

func (p *linuxPlatform) SetHostname(name string) error {
	return unix.Sethostname([]byte(name))
}

// Mount connects to the host's file server, names the export, and hands
// the connection to the kernel's 9P client.
func (p *linuxPlatform) Mount(m protocol.Mount, cache string) error {
	target := filepath.Join(p.root, m.Path)
	mountAt := target
	if m.File {
		mountAt = filepath.Join(p.root, "run/omac/files", m.Export)
		if err := os.MkdirAll(mountAt, 0o755); err != nil {
			return err
		}
	} else if err := p.mkdirs(mountAt); err != nil {
		return err
	}
	if m.Cache != "" {
		cache = m.Cache
	}
	if cache == "" {
		cache = "mmap"
	}
	var flags uintptr
	if m.ReadOnly {
		flags |= unix.MS_RDONLY
	}
	if err := mount9P(m.Export, mountAt, flags, cache); err != nil {
		return err
	}
	if m.File {
		if err := p.bindFile(filepath.Join(mountAt, filepath.Base(m.Path)), target); err != nil {
			return err
		}
	}
	for _, alias := range m.Aliases {
		if err := p.bindAlias(target, filepath.Join(p.root, alias), m.File); err != nil {
			return fmt.Errorf("show it at %s too: %w", alias, err)
		}
	}
	return nil
}

// bindAlias shows target at alias as well, unless alias exists already.
func (p *linuxPlatform) bindAlias(target, alias string, file bool) error {
	if _, err := os.Lstat(alias); err == nil {
		return nil
	}
	if file {
		return p.bindFile(target, alias)
	}
	if err := p.mkdirs(alias); err != nil {
		return err
	}
	return unix.Mount(target, alias, "", unix.MS_BIND, "")
}

// mount9P connects to the host's file server for export and mounts it.
// A signal can interrupt the mount while the kernel waits for the
// server; the connection is then in an unknown state, so a retry starts
// over on a new one.
func mount9P(export, at string, flags uintptr, cache string) error {
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		err = mount9POnce(export, at, flags, cache)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
	return err
}

func mount9POnce(export, at string, flags uintptr, cache string) error {
	fd, err := vsockDial(protocol.FilesPort)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if _, err := unix.Write(fd, []byte(export+"\n")); err != nil {
		return err
	}
	data := fmt.Sprintf("trans=fd,rfdno=%d,wfdno=%d,version=9p2000.L,msize=524288,cache=%s", fd, fd, cache)
	return unix.Mount(export, at, "9p", flags, data)
}

// bindFile mounts the file src over target, creating an empty target
// (and its folders) in the guest when the path does not exist there yet.
func (p *linuxPlatform) bindFile(src, target string) error {
	if _, err := os.Lstat(target); errors.Is(err, os.ErrNotExist) {
		if err := p.mkdirs(filepath.Dir(target)); err != nil {
			return err
		}
		f, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return fmt.Errorf("create the mount point: %w", err)
		}
		f.Close()
	}
	return unix.Mount(src, target, "", unix.MS_BIND, "")
}

func vsockDial(port uint32) (int, error) {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	if err := unix.Connect(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_HOST, Port: port}); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// PrepareUser adds the host user's account to the guest, with
// passwordless sudo and membership in the docker group, and creates its
// home folder.
func (p *linuxPlatform) PrepareUser(u protocol.User) error {
	p.user = u
	if u.UID == 0 {
		return nil
	}
	name := u.Name
	passwd := filepath.Join(p.root, "etc/passwd")
	if owner, ok := lookupColon(passwd, 2, strconv.Itoa(u.UID)); ok {
		name = owner
	} else {
		if _, taken := lookupColon(passwd, 0, name); taken || name == "" {
			name = "agent"
		}
		line := fmt.Sprintf("%s:x:%d:%d::%s:/bin/bash\n", name, u.UID, u.GID, u.Home)
		if err := appendFile(passwd, line); err != nil {
			return err
		}
	}
	// PAM's account check (sudo) rejects a user without a shadow entry.
	// "*" allows no password login; sudo needs none.
	shadow := filepath.Join(p.root, "etc/shadow")
	if _, ok := lookupColon(shadow, 0, name); !ok {
		if err := appendFile(shadow, name+":*:20000:0:99999:7:::\n"); err != nil {
			return err
		}
	}
	group := filepath.Join(p.root, "etc/group")
	if _, ok := lookupColon(group, 2, strconv.Itoa(u.GID)); !ok {
		if err := appendFile(group, fmt.Sprintf("%s:x:%d:\n", name, u.GID)); err != nil {
			return err
		}
	}
	if err := addToGroup(group, "docker", name); err != nil {
		return err
	}
	sudoers := filepath.Join(p.root, "etc/sudoers.d")
	if err := os.MkdirAll(sudoers, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(sudoers, "omac"), []byte(name+" ALL=(ALL) NOPASSWD:ALL\n"), 0o440); err != nil {
		return err
	}
	home := filepath.Join(p.root, u.Home)
	if err := os.MkdirAll(home, 0o755); err != nil {
		return err
	}
	return os.Lchown(home, u.UID, u.GID)
}

// lookupColon finds the line of a colon-separated file whose field col is
// value, and returns its first field.
func lookupColon(path string, col int, value string) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Split(sc.Text(), ":")
		if len(fields) > col && fields[col] == value {
			return fields[0], true
		}
	}
	return "", false
}

func appendFile(path, line string) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(line)
	return err
}

func addToGroup(path, group, user string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := strings.Split(string(data), "\n")
	changed := false
	for i, line := range lines {
		fields := strings.Split(line, ":")
		if len(fields) != 4 || fields[0] != group {
			continue
		}
		members := strings.FieldsFunc(fields[3], func(r rune) bool { return r == ',' })
		for _, m := range members {
			if m == user {
				return nil
			}
		}
		fields[3] = strings.Join(append(members, user), ",")
		lines[i] = strings.Join(fields, ":")
		changed = true
	}
	if !changed {
		return nil
	}
	return os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o644)
}

// StartDocker configures Docker for the proxy and starts the daemon. The
// guest has no network device, so Docker sets up no NAT; containers reach
// the proxy at the bridge address.
func (p *linuxPlatform) StartDocker(proxyURL string, u protocol.User) error {
	dockerd := findInRoot(p.root, "dockerd", "/usr/sbin", "/usr/bin", "/usr/local/bin")
	if dockerd == "" {
		return &DockerUnavailable{Reason: "the VM image has no dockerd; rebuild it with scripts/guest-image/build.sh"}
	}
	daemon := map[string]any{"iptables": false, "ip6tables": false}
	if p.cacheMounted {
		daemon["data-root"] = protocol.CacheDiskPath + "/docker"
	}
	client := map[string]any{}
	if proxyURL != "" {
		daemon["proxies"] = map[string]string{
			"http-proxy": proxyURL, "https-proxy": proxyURL, "no-proxy": "localhost,127.0.0.1",
		}
		forContainers := bridgeURL(proxyURL)
		client["proxies"] = map[string]any{"default": map[string]string{
			"httpProxy": forContainers, "httpsProxy": forContainers, "noProxy": "localhost,127.0.0.1",
		}}
	}
	if err := writeJSON(filepath.Join(p.root, "etc/docker/daemon.json"), daemon, 0, 0); err != nil {
		return err
	}
	if u.Home != "" {
		if err := writeJSON(filepath.Join(p.root, u.Home, ".docker/config.json"), client, u.UID, u.GID); err != nil {
			return err
		}
	}
	logf, err := os.OpenFile(filepath.Join(p.root, "var/log/omac-dockerd.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	cmd := exec.Command(dockerd)
	cmd.Path = dockerd
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Chroot: p.root, Setsid: true}
	if err := cmd.Start(); err != nil {
		logf.Close()
		return err
	}
	exited := make(chan struct{})
	go func() { cmd.Wait(); logf.Close(); close(exited) }()
	return p.waitForDocker(exited, 20*time.Second)
}

// waitForDocker waits until dockerd accepts connections, so the harness
// can use Docker from its first command. A dockerd that exits or does
// not come up is reported, with the end of its log, but does not stop
// the session.
func (p *linuxPlatform) waitForDocker(exited <-chan struct{}, timeout time.Duration) error {
	sock := filepath.Join(p.root, "run/docker.sock")
	logPath := filepath.Join(p.root, "var/log/omac-dockerd.log")
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if dockerAnswers(sock) {
			return nil
		}
		select {
		case <-exited:
			return &DockerUnavailable{Reason: "dockerd exited:\n" + lastLines(logPath, 15)}
		case <-time.After(100 * time.Millisecond):
		}
	}
	return &DockerUnavailable{Reason: fmt.Sprintf("dockerd did not accept connections within %v:\n%s", timeout, lastLines(logPath, 15))}
}

func lastLines(path string, n int) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "(no log: " + err.Error() + ")"
	}
	return lastLinesOf(string(data), n)
}

// bridgeURL is proxyURL with its host replaced by the Docker bridge
// address, where containers reach the guest's proxy listener.
func bridgeURL(proxyURL string) string {
	u, err := url.Parse(proxyURL)
	if err != nil {
		return proxyURL
	}
	u.Host = "172.17.0.1:" + u.Port()
	return u.String()
}

func writeJSON(path string, v any, uid, gid int) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		return err
	}
	if uid != 0 {
		_ = os.Lchown(filepath.Dir(path), uid, gid)
		return os.Lchown(path, uid, gid)
	}
	return nil
}

// Start runs the harness chrooted into the root file system as u, on a
// terminal connected to tty when s.TTY is set, otherwise with its output
// on tty.
func (p *linuxPlatform) Start(s protocol.Start, u protocol.User, tty io.ReadWriter) (Process, error) {
	if len(s.Argv) == 0 {
		return nil, errors.New("empty command")
	}
	path, err := p.lookPath(s.Argv[0], s.Env)
	if err != nil {
		return nil, err
	}
	cmd := &exec.Cmd{Path: path, Args: s.Argv, Env: guestShell(s.Env, p.root), Dir: s.Dir}
	attr := &syscall.SysProcAttr{Chroot: p.root, Setsid: true}
	if u.UID != 0 {
		groups := []uint32{}
		if gid, ok := groupID(filepath.Join(p.root, "etc/group"), "docker"); ok {
			groups = append(groups, uint32(gid))
		}
		attr.Credential = &syscall.Credential{Uid: uint32(u.UID), Gid: uint32(u.GID), Groups: groups}
	}
	cmd.SysProcAttr = attr

	proc := &linuxProcess{cmd: cmd, copied: make(chan struct{})}
	if s.TTY {
		master, slave, err := openPTY()
		if err != nil {
			return nil, err
		}
		if s.Rows > 0 && s.Cols > 0 {
			_ = unix.IoctlSetWinsize(int(master.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: s.Rows, Col: s.Cols})
		}
		cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
		attr.Setctty = true
		attr.Ctty = 0
		if err := cmd.Start(); err != nil {
			master.Close()
			slave.Close()
			return nil, err
		}
		slave.Close()
		proc.master = master
		go func() { io.Copy(master, tty) }()
		go func() {
			io.Copy(tty, master) // ends with EIO once the terminal's last user exits
			close(proc.copied)
		}()
		return proc, nil
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out := &lockedWriter{w: tty}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	go func() { io.Copy(stdin, tty); stdin.Close() }()
	close(proc.copied)
	return proc, nil
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// lookPath finds name in the harness's PATH inside the root file system.
func (p *linuxPlatform) lookPath(name string, env []string) (string, error) {
	if strings.Contains(name, "/") {
		return name, nil
	}
	pathVar := "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "PATH="); ok {
			pathVar = v
		}
	}
	for _, dir := range filepath.SplitList(pathVar) {
		candidate := filepath.Join(dir, name)
		if fi, err := os.Stat(filepath.Join(p.root, candidate)); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("%s is not installed in the guest (searched %s)", name, pathVar)
}

func groupID(path, name string) (int, bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Split(sc.Text(), ":")
		if len(fields) >= 3 && fields[0] == name {
			id, err := strconv.Atoi(fields[2])
			return id, err == nil
		}
	}
	return 0, false
}

// openPTY opens a new pseudo-terminal from the devpts instance at /dev/pts.
func openPTY() (master, slave *os.File, err error) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, err
	}
	fd := int(m.Fd())
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		m.Close()
		return nil, nil, fmt.Errorf("unlock pty: %w", err)
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		m.Close()
		return nil, nil, fmt.Errorf("pty number: %w", err)
	}
	s, err := os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		m.Close()
		return nil, nil, err
	}
	return m, s, nil
}

type linuxProcess struct {
	cmd    *exec.Cmd
	master *os.File
	copied chan struct{}
}

func (p *linuxProcess) Resize(rows, cols uint16) error {
	if p.master == nil {
		return nil
	}
	return unix.IoctlSetWinsize(int(p.master.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: rows, Col: cols})
}

var signals = map[string]syscall.Signal{
	"INT": syscall.SIGINT, "TERM": syscall.SIGTERM, "HUP": syscall.SIGHUP, "KILL": syscall.SIGKILL,
}

// Signal sends the signal to the harness's process group.
func (p *linuxProcess) Signal(name string) error {
	sig, ok := signals[name]
	if !ok {
		return fmt.Errorf("unknown signal %q", name)
	}
	return syscall.Kill(-p.cmd.Process.Pid, sig)
}

func (p *linuxProcess) Wait() (int, error) {
	err := p.cmd.Wait()
	select {
	case <-p.copied:
	case <-time.After(2 * time.Second):
	}
	if p.master != nil {
		p.master.Close()
	}
	if err == nil {
		return 0, nil
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return 1, err
	}
	if ws, ok := exit.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal()), nil
	}
	return exit.ExitCode(), nil
}

// guestOmac is where the guest's root disk gets a copy of omac, for
// commands the harness runs (the initramfs is not visible to it).
const guestOmac = "/usr/local/bin/omac"

// sshProxyConfig sends every SSH connection through omac's proxy.
// Debian's ssh_config includes ssh_config.d first, so this applies
// unless the user's own config names another ProxyCommand.
const sshProxyConfig = `# Written by omac: the VM has no network device, so SSH reaches hosts
# through omac's proxy, which applies the sandbox profile's host rules.
Host *
    ProxyCommand ` + guestOmac + ` guest connect %h %p
`

// proxyVars are the proxy variables sudo keeps, so `sudo apt-get`,
// `sudo pip` and the like reach the network: the guest has no other way.
const proxyVars = "HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy no_proxy"

func (p *linuxPlatform) SetupProxyClients(proxyURL string) error {
	if err := copyFile("/proc/self/exe", filepath.Join(p.root, guestOmac), 0o755); err != nil {
		return err
	}
	sudoers := filepath.Join(p.root, "etc/sudoers.d")
	if err := os.MkdirAll(sudoers, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(sudoers, "omac-proxy"), []byte("Defaults env_keep += \""+proxyVars+"\"\n"), 0o440); err != nil {
		return err
	}
	// apt reads no environment in a root shell (sudo -i); give it the
	// proxy in its own configuration.
	aptConf := fmt.Sprintf("Acquire::http::Proxy %q;\nAcquire::https::Proxy %q;\n", proxyURL, proxyURL)
	if err := os.MkdirAll(filepath.Join(p.root, "etc/apt/apt.conf.d"), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(p.root, "etc/apt/apt.conf.d/95omac-proxy"), []byte(aptConf), 0o644); err != nil {
		return err
	}
	dir := filepath.Join(p.root, "etc/ssh/ssh_config.d")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "00-omac-proxy.conf"), []byte(sshProxyConfig), 0o644)
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

const (
	cacheDevice = "/dev/vdb"
	// ext4's superblock starts at byte 1024; its magic is at offset 56.
	ext4MagicOffset = 1024 + 56
	ext4Magic       = 0xEF53
)

func (p *linuxPlatform) MountCacheDisk(u protocol.User) error {
	formatted, err := hasExt4(cacheDevice)
	if err != nil {
		return err
	}
	if !formatted {
		mkfs := findInRoot(p.root, "mkfs.ext4", "/usr/sbin", "/sbin")
		if mkfs == "" {
			if err := p.toolsOnRootDisk(u); err != nil {
				return err
			}
			return &CacheDiskUnavailable{Reason: "the VM image has no mkfs.ext4 to format it; rebuild the image with scripts/guest-image/build.sh"}
		}
		cmd := exec.Command(mkfs, "-q", "-L", "omac-cache", cacheDevice)
		cmd.Dir = "/"
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
		cmd.SysProcAttr = &syscall.SysProcAttr{Chroot: p.root}
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("format: %v: %s", err, out)
		}
	}
	target := filepath.Join(p.root, protocol.CacheDiskPath)
	if err := os.MkdirAll(target, 0o755); err != nil {
		return err
	}
	if err := unix.Mount(cacheDevice, target, "ext4", unix.MS_NOATIME, ""); err != nil {
		return fmt.Errorf("mount: %w", err)
	}
	p.cacheMounted = true
	return p.toolsOnRootDisk(u)
}

// toolsOnRootDisk creates the user's tools folder: on the cache disk once
// it is mounted, else on the root disk.
func (p *linuxPlatform) toolsOnRootDisk(u protocol.User) error {
	tools := filepath.Join(p.root, protocol.CacheToolsPath)
	if err := os.MkdirAll(tools, 0o755); err != nil {
		return err
	}
	return os.Chown(tools, u.UID, u.GID)
}

func hasExt4(device string) (bool, error) {
	f, err := os.Open(device)
	if err != nil {
		return false, err
	}
	defer f.Close()
	b := make([]byte, 2)
	if _, err := f.ReadAt(b, ext4MagicOffset); err != nil {
		return false, err
	}
	return uint16(b[0])|uint16(b[1])<<8 == ext4Magic, nil
}

// findInRoot returns the first of dirs/name that exists below root, as a
// path inside root, or "". Debian keeps daemons in /usr/sbin.
func findInRoot(root, name string, dirs ...string) string {
	for _, dir := range dirs {
		path := filepath.Join(dir, name)
		if _, err := os.Stat(filepath.Join(root, path)); err == nil {
			return path
		}
	}
	return ""
}

// harnessDir holds installed harnesses, one folder per package version,
// on the cache disk (or the session's root disk without one).
const harnessDir = protocol.CacheDiskPath + "/harness"

func (p *linuxPlatform) InstallHarness(h protocol.Harness, proxyURL string, progress func(string)) (string, error) {
	dir := filepath.Join(harnessDir, pathSafe(h.Package))
	bin := filepath.Join(dir, "bin")
	if _, err := os.Stat(filepath.Join(p.root, bin, h.Command)); err == nil {
		return bin, nil
	}
	npm := findInRoot(p.root, "npm", "/usr/bin", "/usr/local/bin")
	if npm == "" {
		return "", errors.New("the VM image has no npm; rebuild it with scripts/guest-image/build.sh")
	}
	progress(fmt.Sprintf("installing %s in the VM (once per version; through the proxy)", h.Package))
	tmp := dir + ".tmp"
	if err := os.RemoveAll(filepath.Join(p.root, tmp)); err != nil {
		return "", err
	}
	cmd := exec.Command(npm, "install", "--global", "--prefix", tmp, "--no-fund", "--no-audit", h.Package)
	cmd.Dir = "/"
	cmd.Env = []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/root",
		"npm_config_cache=" + filepath.Join(harnessDir, ".npm"),
		"npm_config_update_notifier=false",
		"NO_PROXY=localhost,127.0.0.1", "no_proxy=localhost,127.0.0.1",
	}
	if proxyURL != "" {
		cmd.Env = append(cmd.Env, "HTTPS_PROXY="+proxyURL, "HTTP_PROXY="+proxyURL, "https_proxy="+proxyURL, "http_proxy="+proxyURL)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Chroot: p.root}
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("npm install failed: %v\n%s", err, lastLinesOf(string(out), 15))
	}
	if _, err := os.Stat(filepath.Join(p.root, tmp, "bin", h.Command)); err != nil {
		return "", fmt.Errorf("the package installed no %s program", h.Command)
	}
	if err := os.Rename(filepath.Join(p.root, tmp), filepath.Join(p.root, dir)); err != nil {
		return "", err
	}
	return bin, nil
}

// guestOnlyDir holds the files that stand in for h.GuestOnly paths.
const guestOnlyDir = protocol.CacheDiskPath + "/guest-only"

func (p *linuxPlatform) KeepGuestOnly(h protocol.Harness, u protocol.User) error {
	for _, d := range h.GuestOnlyDirs {
		if err := p.keepGuestOnlyDir(h.Name, d, u); err != nil {
			return fmt.Errorf("%s: %w", d.Path, err)
		}
	}
	for _, path := range h.GuestOnly {
		backing := filepath.Join(p.root, guestOnlyDir, h.Name, pathSafe(path))
		if err := os.MkdirAll(filepath.Dir(backing), 0o700); err != nil {
			return err
		}
		if err := os.Chown(filepath.Dir(backing), u.UID, u.GID); err != nil {
			return err
		}
		f, err := os.OpenFile(backing, os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		f.Close()
		if err := os.Chown(backing, u.UID, u.GID); err != nil {
			return err
		}
		if err := p.bindFile(backing, filepath.Join(p.root, path)); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	return nil
}

// pathSafe turns a package spec or path into one file name.
func pathSafe(s string) string {
	return strings.NewReplacer("/", "%", "@", "_").Replace(strings.TrimPrefix(s, "/"))
}

func lastLinesOf(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// mkdirs creates path's missing folders for a mount point. They mirror
// folders the user owns on the Mac (a home subfolder, a temp folder), so
// the user owns them in the guest too and the harness can create files
// next to its mounts; a folder directly below / (such as /Users) stays
// root's.
func (p *linuxPlatform) mkdirs(path string) error {
	rel, err := filepath.Rel(p.root, path)
	if err != nil || strings.HasPrefix(rel, "..") {
		return fmt.Errorf("%s is outside the guest root", path)
	}
	cur := p.root
	for i, part := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		if _, err := os.Lstat(cur); err == nil {
			continue
		}
		if err := os.Mkdir(cur, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		if i > 0 {
			if err := os.Lchown(cur, p.user.UID, p.user.GID); err != nil {
				return err
			}
		}
	}
	return nil
}

// keepGuestOnlyDir lays a folder from the cache disk over d.Path. Each
// d.Shared file the Mac has is bind-mounted from the Mac's folder into it
// first, and carried along by the recursive bind, so it stays shared; one
// the Mac does not have stays the guest's.
func (p *linuxPlatform) keepGuestOnlyDir(harness string, d protocol.GuestOnlyDir, u protocol.User) error {
	target := filepath.Join(p.root, d.Path)
	backing := filepath.Join(p.root, guestOnlyDir, harness, pathSafe(d.Path))
	if err := os.MkdirAll(backing, 0o700); err != nil {
		return err
	}
	if err := os.Chown(backing, u.UID, u.GID); err != nil {
		return err
	}
	if err := p.mkdirs(target); err != nil {
		return err
	}
	for _, name := range d.Shared {
		src := filepath.Join(target, name)
		if fi, err := os.Lstat(src); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		dst := filepath.Join(backing, name)
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		f.Close()
		if err := os.Chown(dst, u.UID, u.GID); err != nil {
			return err
		}
		if err := unix.Mount(src, dst, "", unix.MS_BIND, ""); err != nil {
			return fmt.Errorf("share %s: %w", name, err)
		}
	}
	return unix.Mount(backing, target, "", unix.MS_BIND|unix.MS_REC, "")
}
