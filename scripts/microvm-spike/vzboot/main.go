//go:build darwin

// Command vzboot boots the microVM spike guest with Virtualization.framework
// in its own process instead of vfkit (task 1.11). Guest connections to
// the file-server port are passed as file descriptors to
// `omac sandbox fs-listen --receive-fds`, so no process copies file-server
// bytes; the echo port is answered in-process to measure the round trip
// without vfkit's relay.
//
// It must be signed with the com.apple.security.virtualization
// entitlement (see run.sh). It lives in its own Go module so omac does not
// depend on cgo or the bindings.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/Code-Hex/vz/v3"
	"golang.org/x/sys/unix"
)

const (
	fsPort   = 1024
	echoPort = 1025
	pingPort = 2000
)

func main() {
	kernel := flag.String("kernel", "", "uncompressed arm64 kernel")
	initrd := flag.String("initrd", "", "initramfs")
	cmdline := flag.String("cmdline", "console=hvc0", "kernel command line")
	console := flag.String("console", "", "file for the guest console")
	cpus := flag.Uint("cpus", 2, "vCPUs")
	memory := flag.Uint64("memory", 2048, "memory in MiB")
	fdSocket := flag.String("fd-socket", "", "omac fs-listen --receive-fds socket")
	timeout := flag.Duration("timeout", 2*time.Minute, "stop the VM after this long")
	flag.Parse()
	if *kernel == "" || *initrd == "" || *console == "" || *fdSocket == "" {
		fmt.Fprintln(os.Stderr, "usage: vzboot -kernel K -initrd I -console LOG -fd-socket S [-cmdline ...]")
		os.Exit(2)
	}
	if err := run(*kernel, *initrd, *cmdline, *console, *cpus, *memory, *fdSocket, *timeout); err != nil {
		fmt.Fprintln(os.Stderr, "vzboot:", err)
		os.Exit(1)
	}
}

func run(kernel, initrd, cmdline, console string, cpus uint, memoryMiB uint64, fdSocket string, timeout time.Duration) error {
	boot, err := vz.NewLinuxBootLoader(kernel, vz.WithCommandLine(cmdline), vz.WithInitrd(initrd))
	if err != nil {
		return err
	}
	cfg, err := vz.NewVirtualMachineConfiguration(boot, cpus, memoryMiB<<20)
	if err != nil {
		return err
	}
	att, err := vz.NewFileSerialPortAttachment(console, false)
	if err != nil {
		return err
	}
	serial, err := vz.NewVirtioConsoleDeviceSerialPortConfiguration(att)
	if err != nil {
		return err
	}
	cfg.SetSerialPortsVirtualMachineConfiguration([]*vz.VirtioConsoleDeviceSerialPortConfiguration{serial})
	sock, err := vz.NewVirtioSocketDeviceConfiguration()
	if err != nil {
		return err
	}
	cfg.SetSocketDevicesVirtualMachineConfiguration([]vz.SocketDeviceConfiguration{sock})
	if ok, err := cfg.Validate(); !ok || err != nil {
		return fmt.Errorf("configuration: %v", err)
	}
	vm, err := vz.NewVirtualMachine(cfg)
	if err != nil {
		return err
	}

	ctl, err := net.Dial("unix", fdSocket)
	if err != nil {
		return fmt.Errorf("fs-listen: %w", err)
	}
	defer ctl.Close()
	ctlFD, err := connFD(ctl)
	if err != nil {
		return err
	}

	if err := vm.Start(); err != nil {
		return fmt.Errorf("start: %w", err)
	}
	dev := vm.SocketDevices()[0]

	fsLn, err := dev.Listen(fsPort)
	if err != nil {
		return err
	}
	go acceptLoop(fsLn, func(c *vz.VirtioSocketConnection) {
		defer c.Close()
		fd, err := connFD(c)
		if err != nil {
			fmt.Fprintln(os.Stderr, "vzboot: fs connection:", err)
			return
		}
		if err := unix.Sendmsg(ctlFD, []byte{0}, unix.UnixRights(fd), nil, 0); err != nil {
			fmt.Fprintln(os.Stderr, "vzboot: pass fs connection:", err)
		}
	})
	echoLn, err := dev.Listen(echoPort)
	if err != nil {
		return err
	}
	go acceptLoop(echoLn, func(c *vz.VirtioSocketConnection) {
		defer c.Close()
		io.Copy(c, c)
	})
	go ping(dev, timeout)

	deadline := time.After(timeout)
	for {
		select {
		case state := <-vm.StateChangedNotify():
			if state == vz.VirtualMachineStateStopped || state == vz.VirtualMachineStateError {
				fmt.Printf("vzboot: guest stopped (%v)\n", state)
				return nil
			}
		case <-deadline:
			_ = vm.Stop()
			return fmt.Errorf("guest did not stop within %v", timeout)
		}
	}
}

func acceptLoop(ln *vz.VirtioSocketListener, handle func(*vz.VirtioSocketConnection)) {
	for {
		c, err := ln.AcceptVirtioSocketConnection()
		if err != nil {
			return
		}
		go handle(c)
	}
}

// ping connects to the guest's listener until it answers.
func ping(dev *vz.VirtioSocketDevice, timeout time.Duration) {
	stop := time.Now().Add(timeout)
	for time.Now().Before(stop) {
		c, err := dev.Connect(pingPort)
		if err != nil {
			time.Sleep(200 * time.Millisecond)
			continue
		}
		fmt.Fprint(c, "ping\n")
		reply, _ := bufio.NewReader(c).ReadString('\n')
		c.Close()
		fmt.Printf("vzboot: ping reply: %s\n", strings.TrimSpace(reply))
		return
	}
	fmt.Println("vzboot: ping reply: <none>")
}

// connFD returns the socket descriptor behind conn. The vz package does
// not expose it for guest connections, so this reads the unexported
// rawConn field. Spike only; a product binding would expose the
// descriptor directly.
func connFD(conn net.Conn) (int, error) {
	if vc, ok := conn.(*vz.VirtioSocketConnection); ok {
		f := reflect.ValueOf(vc).Elem().FieldByName("rawConn")
		conn = reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem().Interface().(net.Conn)
	}
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return -1, fmt.Errorf("%T has no descriptor", conn)
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return -1, err
	}
	fd := -1
	if err := raw.Control(func(f uintptr) { fd = int(f) }); err != nil {
		return -1, err
	}
	return fd, nil
}
