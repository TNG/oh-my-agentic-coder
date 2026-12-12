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
)

const (
	fsPort      = 1024 // guest -> host: omac file server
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
	perf("tmpfs", "/tmp/perf")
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

// perf times small-file and large-file work in dir.
func perf(label, dir string) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		report("perf-"+label, "FAIL %v", err)
		return
	}
	const files = 1000
	small := make([]byte, 1024)
	start := time.Now()
	for i := 0; i < files; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%04d", i)), small, 0o644); err != nil {
			report("perf-"+label, "FAIL write %v", err)
			return
		}
	}
	created := time.Since(start)
	start = time.Now()
	for i := 0; i < files; i++ {
		var st unix.Stat_t
		_ = unix.Stat(filepath.Join(dir, fmt.Sprintf("f%04d", i)), &st)
	}
	statted := time.Since(start)
	start = time.Now()
	for i := 0; i < files; i++ {
		_, _ = os.ReadFile(filepath.Join(dir, fmt.Sprintf("f%04d", i)))
	}
	read := time.Since(start)

	big := make([]byte, 64<<20)
	start = time.Now()
	bigErr := os.WriteFile(filepath.Join(dir, "big"), big, 0o644)
	wrote := time.Since(start)
	start = time.Now()
	_, _ = os.ReadFile(filepath.Join(dir, "big"))
	readBig := time.Since(start)
	if bigErr != nil {
		report("perf-"+label, "FAIL big write %v", bigErr)
	}
	report("perf-"+label, "create %d small: %v, stat: %v, read: %v; 64 MiB write: %v, read: %v",
		files, created.Round(time.Millisecond), statted.Round(time.Millisecond), read.Round(time.Millisecond),
		wrote.Round(time.Millisecond), readBig.Round(time.Millisecond))
	_ = os.RemoveAll(dir)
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
