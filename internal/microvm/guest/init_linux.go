//go:build linux

package guest

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"

	"golang.org/x/sys/unix"

	"github.com/TNG/oh-my-agentic-coder/internal/microvm/mux"
	"github.com/TNG/oh-my-agentic-coder/internal/microvm/protocol"
)

const (
	newRoot  = "/newroot"
	rootDisk = "/dev/vda"
)

// Init is PID 1 in the guest: it mounts the root disk at newRoot, starts
// the agent as a child process and reaps every orphaned process until the
// agent exits, then powers the VM off. It does not return.
func Init() {
	if err := setupRoot(); err != nil {
		fmt.Fprintln(os.Stderr, "omac guest:", err)
		powerOff()
	}
	agent := exec.Command("/proc/self/exe", "guest", "agent")
	// Go preempts goroutines with signals, and a signal aborts a 9P mount
	// that waits for the host's file server.
	agent.Env = append(os.Environ(), "GODEBUG=asyncpreemptoff=1")
	agent.Stdout, agent.Stderr = os.Stdout, os.Stderr
	if err := agent.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "omac guest: start agent:", err)
		powerOff()
	}
	for {
		var ws unix.WaitStatus
		pid, err := unix.Wait4(-1, &ws, 0, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || pid == agent.Process.Pid {
			break
		}
	}
	powerOff()
}

func powerOff() {
	unix.Sync()
	_ = unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
	select {}
}

func setupRoot() error {
	early := []struct{ src, dst, typ, data string }{
		{"proc", "/proc", "proc", ""},
		{"sysfs", "/sys", "sysfs", ""},
		{"devtmpfs", "/dev", "devtmpfs", ""},
		{"devpts", "/dev/pts", "devpts", "gid=5,mode=620,ptmxmode=666"},
		{"tmpfs", "/tmp", "tmpfs", ""},
	}
	for _, m := range early {
		if err := mount(m.src, m.dst, m.typ, 0, m.data); err != nil {
			return err
		}
	}
	if err := loopbackUp(); err != nil {
		return fmt.Errorf("loopback: %w", err)
	}
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(rootDisk); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := mount(rootDisk, newRoot, "ext4", 0, ""); err != nil {
		return err
	}
	for _, dir := range []string{"/proc", "/sys", "/dev"} {
		if err := mount(dir, newRoot+dir, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
			return err
		}
	}
	late := []struct{ src, dst, typ string }{
		{"tmpfs", newRoot + "/tmp", "tmpfs"},
		{"tmpfs", newRoot + "/run", "tmpfs"},
		{"tmpfs", newRoot + "/dev/shm", "tmpfs"},
		{"cgroup2", newRoot + "/sys/fs/cgroup", "cgroup2"},
	}
	for _, m := range late {
		if err := mount(m.src, m.dst, m.typ, 0, ""); err != nil {
			return err
		}
	}
	return os.Chmod(newRoot+"/tmp", 0o1777)
}

func mount(src, dst, typ string, flags uintptr, data string) error {
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	if err := unix.Mount(src, dst, typ, flags, data); err != nil {
		return fmt.Errorf("mount %s at %s: %w", typ, dst, err)
	}
	return nil
}

// loopbackUp brings lo up; the kernel then assigns 127.0.0.1.
func loopbackUp() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return err
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr)
}

// RunAgent connects to the host's session port and serves the session.
// It returns the harness's exit code.
func RunAgent() (int, error) {
	fd, err := vsockDial(protocol.SessionPort)
	if err != nil {
		return 1, fmt.Errorf("connect to the host: %w", err)
	}
	conn := os.NewFile(uintptr(fd), "vsock-session")
	session := mux.Client(conn)
	defer session.Close()
	a := &Agent{
		Session:  session,
		Platform: &linuxPlatform{root: newRoot},
		Root:     newRoot,
		Log:      os.Stderr,
	}
	return a.Run()
}
