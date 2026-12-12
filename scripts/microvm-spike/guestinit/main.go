//go:build linux

// Command guestinit is PID 1 of the microVM spike guest. It checks what
// spike tasks 1.1 to 1.3 need to know, prints one "SPIKE <key>: <value>"
// line per result on the console, and powers the VM off.
package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/TNG/oh-my-agentic-coder/scripts/microvm-spike/internal/bench"
)

const (
	fsPort      = 1024 // guest -> host: omac file server
	echoPort    = 1025 // guest -> host: echo server for round-trip timing
	pingPort    = 2000 // host -> guest: reachability of a guest listener
	unknownPort = 9999 // guest -> host: nothing configured
)

func report(key, format string, args ...any) {
	fmt.Printf("SPIKE %s: %s\n", key, fmt.Sprintf(format, args...))
}

func main() {
	mounts := []struct{ src, dst, typ string }{
		{"proc", "/proc", "proc"},
		{"sysfs", "/sys", "sysfs"},
		{"devtmpfs", "/dev", "devtmpfs"},
		{"tmpfs", "/tmp", "tmpfs"},
	}
	for _, m := range mounts {
		_ = os.MkdirAll(m.dst, 0o755)
		if err := unix.Mount(m.src, m.dst, m.typ, 0, ""); err != nil {
			report("mount-"+m.typ, "FAIL %v", err)
		}
	}
	report("start", "ok")
	report("kernel", "%s", kernelRelease())
	report("uptime-at-init", "%s s", uptime())
	report("interfaces", "%s", interfaces())

	setClock()
	if err := loopbackUp(); err != nil {
		report("loopback", "FAIL %v", err)
	}
	if mode, ok := map[string]func(){"load": load, "disk": diskLoad, "mix": mixLoad, "hostclose": hostClose}[cmdlineValue("omac.mode", "")]; ok {
		mode()
		report("done", "ok")
		_ = unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
		return
	}
	if cmdlineValue("omac.mode", "") == "churn" {
		churn()
		report("done", "ok")
		_ = unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
		return
	}
	if cmdlineValue("omac.mode", "") == "realwork" {
		realwork()
		report("done", "ok")
		unix.Sync()
		_ = unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
		return
	}

	pinged := make(chan string, 1)
	go servePing(pinged)

	cache := cmdlineValue("omac.cache", "mmap")
	if err := mount9p("ws", "/mnt/ws", cache); err != nil {
		report("9p-mount", "FAIL %v", err)
	} else {
		report("9p-mount", "ok (cache=%s)", cache)
		fileChecks("/mnt/ws")
		perf("9p", "/mnt/ws/perf")
	}
	if tag := cmdlineValue("omac.virtiofs", ""); tag != "" {
		_ = os.MkdirAll("/mnt/vfs", 0o755)
		if err := unix.Mount(tag, "/mnt/vfs", "virtiofs", 0, ""); err != nil {
			report("virtiofs-mount", "FAIL %v", err)
		} else {
			perf("virtiofs", "/mnt/vfs/perf")
		}
	}
	perf("tmpfs", "/tmp/perf")
	report("vsock-echo", "%s", echoRoundTrip())
	report("vsock-unknown-port", "%s", dialUnknown())

	select {
	case msg := <-pinged:
		report("vsock-host-to-guest", "%s", msg)
	case <-time.After(30 * time.Second):
		report("vsock-host-to-guest", "FAIL no connection within 30 s")
	}
	report("done", "ok")
	unix.Sync()
	_ = unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
}

func kernelRelease() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return err.Error()
	}
	return unix.ByteSliceToString(u.Release[:])
}

func uptime() string {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return err.Error()
	}
	return strings.Fields(string(b))[0]
}

func interfaces() string {
	ifs, err := net.Interfaces()
	if err != nil {
		return "FAIL " + err.Error()
	}
	var names []string
	for _, i := range ifs {
		names = append(names, i.Name)
	}
	return strings.Join(names, ",")
}

func cmdlineValue(key, def string) string {
	b, _ := os.ReadFile("/proc/cmdline")
	for _, f := range strings.Fields(string(b)) {
		if v, ok := strings.CutPrefix(f, key+"="); ok {
			return v
		}
	}
	return def
}

func vsockDial(port uint32) (int, error) {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM, 0)
	if err != nil {
		return -1, err
	}
	if err := unix.Connect(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_HOST, Port: port}); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// mount9p connects to the host file server, names the export, and hands
// the connected socket to the kernel's 9P client (trans=fd).
func mount9p(export, dir, cache string) error {
	fd, err := vsockDial(fsPort)
	if err != nil {
		return fmt.Errorf("vsock connect: %w", err)
	}
	defer unix.Close(fd)
	if _, err := unix.Write(fd, []byte(export+"\n")); err != nil {
		return fmt.Errorf("header: %w", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data := fmt.Sprintf("trans=fd,rfdno=%d,wfdno=%d,version=9p2000.L,msize=524288,cache=%s", fd, fd, cache)
	return unix.Mount(export, dir, "9p", 0, data)
}

func errnoName(err error) string {
	var en unix.Errno
	if errors.As(err, &en) {
		return unix.ErrnoName(en)
	}
	return err.Error()
}

func expectDenied(key, path string, do func(string) error) {
	err := do(path)
	switch {
	case err == nil:
		report(key, "FAIL allowed")
	case errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM):
		report(key, "ok denied (%s)", errnoName(err))
	default:
		report(key, "FAIL unexpected error %s", errnoName(err))
	}
}

func readFile(p string) error { _, err := os.ReadFile(p); return err }

func createFile(p string) error { return os.WriteFile(p, []byte("x"), 0o644) }

func fileChecks(root string) {
	if b, err := os.ReadFile(filepath.Join(root, "main.go")); err != nil {
		report("read-plain", "FAIL %v", err)
	} else {
		report("read-plain", "ok %q", string(b))
	}
	expectDenied("read-.env", filepath.Join(root, ".env"), readFile)
	expectDenied("read-.ENV", filepath.Join(root, ".ENV"), readFile)
	expectDenied("read-sub/.env", filepath.Join(root, "sub", ".env"), readFile)
	expectDenied("create-.envrc", filepath.Join(root, ".envrc"), createFile)
	expectDenied("create-sub/.env.local", filepath.Join(root, "sub", ".env.local"), createFile)

	// Listing a folder that holds a denied file must still work: Go's
	// os.ReadDir fails as a whole if it has to stat an entry and cannot.
	if ents, err := os.ReadDir(root); err != nil {
		report("list-with-denied-entry", "FAIL %v", err)
	} else {
		report("list-with-denied-entry", "ok %d entries", len(ents))
	}
	if target, err := os.Readlink(filepath.Join(root, "keys")); err != nil {
		report("symlink-readlink", "FAIL %v", err)
	} else {
		report("symlink-readlink", "ok -> %s", target)
	}
	if _, err := os.ReadDir(filepath.Join(root, "keys")); err == nil {
		report("symlink-follow", "FAIL host folder reachable through link")
	} else {
		report("symlink-follow", "ok not reachable (%s)", errnoName(err))
	}

	if err := os.WriteFile(filepath.Join(root, "from-guest.txt"), []byte("hello from the guest\n"), 0o644); err != nil {
		report("write", "FAIL %v", err)
	} else {
		report("write", "ok")
	}
	var st unix.Stat_t
	if err := unix.Stat(filepath.Join(root, "from-guest.txt"), &st); err == nil {
		report("write-owner", "uid=%d gid=%d", st.Uid, st.Gid)
	}
}

// perf runs the shared benchmark in dir, once sequentially and once
// with 8 workers.
func perf(label, dir string) {
	for _, workers := range []int{1, 8} {
		line, err := bench.Run(dir, workers)
		if err != nil {
			report("perf-"+label, "FAIL %v", err)
			return
		}
		report("perf-"+label, "%s", line)
	}
}

// echoRoundTrip measures the vsock transport alone: 1000 round trips of
// 64 bytes to an echo server on the host.
func echoRoundTrip() string {
	fd, err := vsockDial(echoPort)
	if err != nil {
		return "FAIL " + errnoName(err)
	}
	defer unix.Close(fd)
	const rounds = 1000
	msg := make([]byte, 64)
	buf := make([]byte, 64)
	start := time.Now()
	for i := 0; i < rounds; i++ {
		if _, err := unix.Write(fd, msg); err != nil {
			return "FAIL write " + errnoName(err)
		}
		for got := 0; got < len(buf); {
			n, err := unix.Read(fd, buf[got:])
			if err != nil || n <= 0 {
				return fmt.Sprintf("FAIL read %v", err)
			}
			got += n
		}
	}
	return fmt.Sprintf("%d round trips of 64 bytes: %v per round trip", rounds, time.Since(start)/rounds)
}

func dialUnknown() string {
	fd, err := vsockDial(unknownPort)
	if err != nil {
		return "ok refused (" + errnoName(err) + ")"
	}
	defer unix.Close(fd)
	buf := make([]byte, 1)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2})
	if n, err := unix.Read(fd, buf); n <= 0 {
		return fmt.Sprintf("ok connected but closed at once (%v)", err)
	}
	return "FAIL an unconfigured port answered"
}

func servePing(done chan<- string) {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM, 0)
	if err != nil {
		done <- "FAIL socket " + err.Error()
		return
	}
	if err := unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: pingPort}); err != nil {
		done <- "FAIL bind " + err.Error()
		return
	}
	if err := unix.Listen(fd, 1); err != nil {
		done <- "FAIL listen " + err.Error()
		return
	}
	conn, _, err := unix.Accept(fd)
	if err != nil {
		done <- "FAIL accept " + err.Error()
		return
	}
	defer unix.Close(conn)
	buf := make([]byte, 16)
	n, _ := unix.Read(conn, buf)
	_, _ = unix.Write(conn, []byte("pong\n"))
	done <- fmt.Sprintf("ok received %q", strings.TrimSpace(string(buf[:n])))
}
