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
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/Code-Hex/vz/v3"
	"golang.org/x/sys/unix"

	"github.com/TNG/oh-my-agentic-coder/scripts/microvm-spike/mux"
)

const (
	fsPort       = 1024
	echoPort     = 1025
	proxyPort    = 1030
	proxyMuxPort = 1032
	// The guest opens one vsock connection here; host connections to
	// -forward's port become streams in it.
	forwardMuxPort = 1033
	// Ports where the host ends connections first (guest mode hostclose).
	closeAfterReadPort  = 1026
	closeAfterWritePort = 1027
	halfClosePort       = 1028
	streamPort          = 1029
	slowReadPort        = 1031
	pingPort            = 2000
)

type options struct {
	kernel, initrd, cmdline, console string
	cpus                             uint
	memoryMiB                        uint64
	disk                             string // optional root disk image
	fdSocket                         string // optional: omac fs-listen --receive-fds
	proxySocket                      string // optional: host proxy for vsock port 1030
	ping                             bool
	forward                          string // host loopback port forwarded to the same guest port
	timeout                          time.Duration
}

func main() {
	var o options
	flag.StringVar(&o.kernel, "kernel", "", "uncompressed arm64 kernel")
	flag.StringVar(&o.initrd, "initrd", "", "initramfs")
	flag.StringVar(&o.cmdline, "cmdline", "console=hvc0", "kernel command line")
	flag.StringVar(&o.console, "console", "", "file for the guest console")
	flag.UintVar(&o.cpus, "cpus", 2, "vCPUs")
	flag.Uint64Var(&o.memoryMiB, "memory", 2048, "memory in MiB")
	flag.StringVar(&o.disk, "disk", "", "root disk image (virtio-blk)")
	flag.StringVar(&o.fdSocket, "fd-socket", "", "omac fs-listen --receive-fds socket")
	flag.StringVar(&o.proxySocket, "proxy-socket", "", "host proxy socket for the guest's proxy port")
	flag.BoolVar(&o.ping, "ping", true, "connect to the guest's ping listener")
	flag.StringVar(&o.forward, "forward", "", "forward host 127.0.0.1:PORT to the guest's PORT")
	flag.DurationVar(&o.timeout, "timeout", 2*time.Minute, "stop the VM after this long")
	flag.Parse()
	if o.kernel == "" || o.initrd == "" || o.console == "" {
		fmt.Fprintln(os.Stderr, "usage: vzboot -kernel K -initrd I -console LOG [-fd-socket S] [-disk D] [-proxy-socket P] [-cmdline ...]")
		os.Exit(2)
	}
	if err := run(o); err != nil {
		fmt.Fprintln(os.Stderr, "vzboot:", err)
		os.Exit(1)
	}
}

func run(o options) error {
	boot, err := vz.NewLinuxBootLoader(o.kernel, vz.WithCommandLine(o.cmdline), vz.WithInitrd(o.initrd))
	if err != nil {
		return err
	}
	cfg, err := vz.NewVirtualMachineConfiguration(boot, o.cpus, o.memoryMiB<<20)
	if err != nil {
		return err
	}
	entropy, err := vz.NewVirtioEntropyDeviceConfiguration()
	if err != nil {
		return err
	}
	cfg.SetEntropyDevicesVirtualMachineConfiguration([]*vz.VirtioEntropyDeviceConfiguration{entropy})
	if o.disk != "" {
		diskAtt, err := vz.NewDiskImageStorageDeviceAttachment(o.disk, false)
		if err != nil {
			return err
		}
		blk, err := vz.NewVirtioBlockDeviceConfiguration(diskAtt)
		if err != nil {
			return err
		}
		cfg.SetStorageDevicesVirtualMachineConfiguration([]vz.StorageDeviceConfiguration{blk})
	}
	att, err := vz.NewFileSerialPortAttachment(o.console, false)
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

	if err := vm.Start(); err != nil {
		return fmt.Errorf("start: %w", err)
	}
	dev := vm.SocketDevices()[0]

	if o.fdSocket != "" {
		ctl, err := net.Dial("unix", o.fdSocket)
		if err != nil {
			return fmt.Errorf("fs-listen: %w", err)
		}
		defer ctl.Close()
		ctlFD, err := connFD(ctl)
		if err != nil {
			return err
		}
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
	}
	if o.proxySocket != "" {
		proxyLn, err := dev.Listen(proxyPort)
		if err != nil {
			return err
		}
		go acceptLoop(proxyLn, func(c *vz.VirtioSocketConnection) {
			defer c.Close()
			toProxy(c, o.proxySocket)
		})
		// The same proxy, with all streams in one vsock connection.
		muxLn, err := dev.Listen(proxyMuxPort)
		if err != nil {
			return err
		}
		go acceptLoop(muxLn, func(c *vz.VirtioSocketConnection) {
			session := mux.Server(c)
			defer session.Close()
			for {
				st, err := session.Accept()
				if err != nil {
					return
				}
				go func() {
					defer st.Close()
					toProxy(st, o.proxySocket)
				}()
			}
		})
	}
	echoLn, err := dev.Listen(echoPort)
	if err != nil {
		return err
	}
	go acceptLoop(echoLn, func(c *vz.VirtioSocketConnection) {
		defer c.Close()
		io.Copy(c, c)
	})
	if o.forward != "" {
		if err := serveForward(dev, o.forward); err != nil {
			return err
		}
	}
	if err := serveHostClose(dev); err != nil {
		return err
	}
	if o.ping {
		go ping(dev, o.timeout)
	}
	panicked := make(chan struct{})
	go watchPanic(o.console, panicked)

	deadline := time.After(o.timeout)
	for {
		select {
		case state := <-vm.StateChangedNotify():
			if state == vz.VirtualMachineStateStopped || state == vz.VirtualMachineStateError {
				fmt.Printf("vzboot: guest stopped (%v)\n", state)
				return nil
			}
		case <-panicked:
			_ = vm.Stop()
			return fmt.Errorf("guest kernel panic (see console)")
		case <-deadline:
			_ = vm.Stop()
			return fmt.Errorf("guest did not stop within %v", o.timeout)
		}
	}
}

// serveHostClose serves the ports where the host side ends each connection
// first, in the three ways the guest's hostclose mode tests.
func serveHostClose(dev *vz.VirtioSocketDevice) error {
	handlers := map[uint32]func(*vz.VirtioSocketConnection){
		closeAfterReadPort: func(c *vz.VirtioSocketConnection) {
			io.ReadFull(c, make([]byte, 4096))
			c.Close()
		},
		closeAfterWritePort: func(c *vz.VirtioSocketConnection) {
			c.Write(make([]byte, 64<<10))
			c.Close()
		},
		streamPort: func(c *vz.VirtioSocketConnection) {
			defer c.Close()
			buf := make([]byte, 64<<10)
			for {
				if _, err := c.Write(buf); err != nil {
					return
				}
			}
		},
		slowReadPort: func(c *vz.VirtioSocketConnection) {
			defer c.Close()
			buf := make([]byte, 4096)
			for i := 0; ; i++ {
				if _, err := c.Read(buf); err != nil {
					return
				}
				if i%16 == 0 {
					time.Sleep(time.Millisecond)
				}
			}
		},
		halfClosePort: func(c *vz.VirtioSocketConnection) {
			defer c.Close()
			c.Write(make([]byte, 64<<10))
			if cw, ok := rawConn(c).(interface{ CloseWrite() error }); ok {
				cw.CloseWrite()
			}
			io.Copy(io.Discard, c)
		},
	}
	for port, h := range handlers {
		ln, err := dev.Listen(port)
		if err != nil {
			return err
		}
		go acceptLoop(ln, h)
	}
	return nil
}

// toProxy connects c to the host proxy and copies both ways until one
// direction ends.
func toProxy(c io.ReadWriter, proxySocket string) {
	up, err := net.Dial("unix", proxySocket)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vzboot: proxy:", err)
		return
	}
	defer up.Close()
	done := make(chan struct{}, 2)
	go func() { io.Copy(up, c); done <- struct{}{} }()
	go func() { io.Copy(c, up); done <- struct{}{} }()
	<-done
}

// serveForward accepts connections on host 127.0.0.1:port and carries
// each as a stream in the one vsock connection the guest opens to
// forwardMuxPort; the guest connects each stream to its own port.
func serveForward(dev *vz.VirtioSocketDevice, port string) error {
	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		return err
	}
	vln, err := dev.Listen(forwardMuxPort)
	if err != nil {
		return err
	}
	var (
		mu      sync.Mutex
		current *mux.Session
		ready   = make(chan struct{})
		once    sync.Once
	)
	go acceptLoop(vln, func(c *vz.VirtioSocketConnection) {
		// The session owns c from here; a later guest connection replaces it.
		session := mux.Client(c)
		mu.Lock()
		current = session
		mu.Unlock()
		once.Do(func() { close(ready) })
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				<-ready
				mu.Lock()
				session := current
				mu.Unlock()
				st, err := session.Open()
				if err != nil {
					return
				}
				defer st.Close()
				done := make(chan struct{}, 2)
				go func() { io.Copy(st, c); done <- struct{}{} }()
				go func() { io.Copy(c, st); done <- struct{}{} }()
				<-done
			}()
		}
	}()
	return nil
}

// watchPanic closes panicked once the guest console shows a kernel panic.
// The guest cannot stop the VM itself then, and a reboot would restart it.
func watchPanic(console string, panicked chan<- struct{}) {
	for {
		time.Sleep(200 * time.Millisecond)
		data, err := os.ReadFile(console)
		if err == nil && strings.Contains(string(data), "Kernel panic - not syncing") {
			close(panicked)
			return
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

// rawConn returns the net.Conn behind a vsock connection. The vz package
// keeps it unexported, so this reads the field through reflection. Spike
// only; a product binding would expose it directly.
func rawConn(conn net.Conn) net.Conn {
	vc, ok := conn.(*vz.VirtioSocketConnection)
	if !ok {
		return conn
	}
	f := reflect.ValueOf(vc).Elem().FieldByName("rawConn")
	return reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem().Interface().(net.Conn)
}

// connFD returns the socket descriptor behind conn.
func connFD(conn net.Conn) (int, error) {
	sc, ok := rawConn(conn).(syscall.Conn)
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
