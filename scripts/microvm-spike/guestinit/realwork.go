//go:build linux

package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/TNG/oh-my-agentic-coder/scripts/microvm-spike/mux"
)

const (
	proxyPort    = 1030 // guest -> host: the HTTP proxy, one vsock connection each
	proxyMuxPort = 1032 // guest -> host: the HTTP proxy, all over one vsock connection
	proxyListen  = "0.0.0.0:3128"
	newRoot      = "/newroot"
	rootDisk     = "/dev/vda"
	realworkRun  = "/work/spike-realwork.sh"
)

// setClock sets the guest clock from omac.time (Unix seconds from the
// host); TLS certificate checks fail with a clock at 1970.
func setClock() {
	sec, err := strconv.ParseInt(cmdlineValue("omac.time", ""), 10, 64)
	if err != nil {
		return
	}
	tv := unix.NsecToTimeval(time.Unix(sec, 0).UnixNano())
	if err := unix.Settimeofday(&tv); err != nil {
		report("clock", "FAIL %v", err)
	}
}

// loopbackUp brings lo up; the kernel then adds 127.0.0.1.
func loopbackUp() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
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

// serveProxyRelay makes the host's proxy reachable at proxyListen inside
// the guest. Every TCP connection is relayed either to its own vsock
// connection on proxyPort, or, with omac.proxymux=1, to a stream in one
// long-lived vsock connection on proxyMuxPort.
func serveProxyRelay() error {
	ln, err := net.Listen("tcp", proxyListen)
	if err != nil {
		return err
	}
	if cmdlineValue("omac.proxymux", "") == "1" {
		fd, err := vsockDial(proxyMuxPort)
		if err != nil {
			return fmt.Errorf("proxy mux: %w", err)
		}
		session := mux.Client(os.NewFile(uintptr(fd), "vsock-mux"))
		report("proxy-relay", "one vsock connection for all proxy traffic")
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					st, err := session.Open()
					if err != nil {
						return
					}
					defer st.Close()
					relay(c, st)
				}()
			}
		}()
		return nil
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				fd, err := vsockDial(proxyPort)
				if err != nil {
					return
				}
				v := os.NewFile(uintptr(fd), "vsock")
				defer v.Close()
				relay(c, v)
			}()
		}
	}()
	return nil
}

// relay copies both ways until one direction ends.
func relay(a, b io.ReadWriter) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(a, b); done <- struct{}{} }()
	go func() { io.Copy(b, a); done <- struct{}{} }()
	<-done
}

// realwork mounts the Debian disk and the project, then runs the
// spike's script inside the Debian system.
func realwork() {
	report("mode", "realwork")
	if err := serveProxyRelay(); err != nil {
		report("proxy-relay", "FAIL %v", err)
	}
	for i := 0; i < 50; i++ {
		if _, err := os.Stat(rootDisk); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = os.MkdirAll(newRoot, 0o755)
	if err := unix.Mount(rootDisk, newRoot, "ext4", 0, ""); err != nil {
		report("root-mount", "FAIL %v", err)
		return
	}
	binds := []string{"/proc", "/sys", "/dev"}
	for _, b := range binds {
		_ = os.MkdirAll(newRoot+b, 0o755)
		if err := unix.Mount(b, newRoot+b, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
			report("bind-"+b, "FAIL %v", err)
		}
	}
	extra := []struct{ src, dst, typ string }{
		{"tmpfs", newRoot + "/tmp", "tmpfs"},
		{"tmpfs", newRoot + "/run", "tmpfs"},
		{"devpts", newRoot + "/dev/pts", "devpts"},
		{"tmpfs", newRoot + "/dev/shm", "tmpfs"},
		{"cgroup2", newRoot + "/sys/fs/cgroup", "cgroup2"},
	}
	for _, m := range extra {
		_ = os.MkdirAll(m.dst, 0o755)
		if err := unix.Mount(m.src, m.dst, m.typ, 0, ""); err != nil {
			report("mount-"+m.dst, "FAIL %v", err)
		}
	}
	cache := cmdlineValue("omac.cache", "mmap")
	if err := mount9p("ws", newRoot+"/work", cache); err != nil {
		report("9p-mount", "FAIL %v", err)
		return
	}
	report("9p-mount", "ok (cache=%s)", cache)

	cmd := exec.Command("/bin/bash", realworkRun)
	cmd.SysProcAttr = &syscall.SysProcAttr{Chroot: newRoot}
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "TERM=dumb"}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stdout
	if err := cmd.Start(); err != nil {
		report("realwork", "FAIL %v", err)
		return
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		report("realwork", "exit %v", err)
	case <-time.After(20 * time.Minute):
		_ = cmd.Process.Kill()
		report("realwork", "FAIL timeout after 20 min")
	}
	_ = unix.Unmount(newRoot+"/work", 0)
	fmt.Println()
}
