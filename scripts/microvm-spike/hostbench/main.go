// Command hostbench is the host side of the microVM spike's benchmarks.
//
//	hostbench fs <dir>                 the file workload on the host disk
//	hostbench echo <socket>            echo server for the vsock round-trip test
//	hostbench 9p <socket> <export>     9P workload against omac's file server, no VM
//	hostbench proxy <socket> <log>     logging pass-through proxy for the guest
package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/hugelgupf/p9/p9"

	"github.com/TNG/oh-my-agentic-coder/scripts/microvm-spike/internal/bench"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: hostbench fs <dir> | echo <socket> | 9p <socket> <export> | proxy <socket> <log>")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "fs":
		err = runFS(os.Args[2])
	case "echo":
		err = runEcho(os.Args[2])
	case "proxy":
		if len(os.Args) < 4 {
			err = fmt.Errorf("proxy needs <socket> <log>")
		} else {
			err = runProxy(os.Args[2], os.Args[3])
		}
	case "9p":
		if len(os.Args) < 4 {
			err = fmt.Errorf("9p needs <socket> <export>")
		} else {
			var conn net.Conn
			if conn, err = net.Dial("unix", os.Args[2]); err == nil {
				err = run9P(conn, os.Args[3])
			}
		}
	default:
		err = fmt.Errorf("unknown mode %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostbench:", err)
		os.Exit(1)
	}
}

func runFS(dir string) error {
	for _, workers := range []int{1, 8} {
		line, err := bench.Run(dir, workers)
		if err != nil {
			return err
		}
		fmt.Println("host-native:", line)
	}
	return nil
}

func runEcho(socket string) error {
	_ = os.Remove(socket)
	ln, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			io.Copy(c, c)
		}()
	}
}

// run9P does the small-file part of the workload through a 9P client on
// the host, so the numbers contain the server and its Seatbelt
// confinement but no VM.
func run9P(conn net.Conn, export string) error {
	if _, err := conn.Write([]byte(export + "\n")); err != nil {
		return err
	}
	client, err := p9.NewClient(conn, p9.WithMessageSize(512<<10))
	if err != nil {
		return err
	}
	defer client.Close()
	root, err := client.Attach("")
	if err != nil {
		return err
	}
	const dirName, files = "hostbench-9p", 1000
	if _, err := root.Mkdir(dirName, 0o755, 0, 0); err != nil {
		return fmt.Errorf("mkdir: %w", err)
	}
	_, dir, err := root.Walk([]string{dirName})
	if err != nil {
		return err
	}
	name := func(i int) string { return fmt.Sprintf("f%04d", i) }
	small := make([]byte, 1024)

	start := time.Now()
	for i := 0; i < files; i++ {
		_, d, err := dir.Walk(nil)
		if err != nil {
			return err
		}
		f, _, _, err := d.Create(name(i), p9.WriteOnly, 0o644, 0, 0)
		if err != nil {
			return fmt.Errorf("create: %w", err)
		}
		if _, err := f.WriteAt(small, 0); err != nil {
			return err
		}
		f.Close()
	}
	create := time.Since(start)

	start = time.Now()
	for i := 0; i < files; i++ {
		_, f, err := dir.Walk([]string{name(i)})
		if err != nil {
			return err
		}
		if _, _, _, err := f.GetAttr(p9.AttrMaskAll); err != nil {
			return err
		}
		f.Close()
	}
	stat := time.Since(start)

	start = time.Now()
	buf := make([]byte, 4096)
	for i := 0; i < files; i++ {
		_, f, err := dir.Walk([]string{name(i)})
		if err != nil {
			return err
		}
		if _, _, err := f.Open(p9.ReadOnly); err != nil {
			return err
		}
		if _, err := f.ReadAt(buf, 0); err != nil {
			return err
		}
		f.Close()
	}
	read := time.Since(start)

	for i := 0; i < files; i++ {
		_ = dir.UnlinkAt(name(i), 0)
	}
	_ = root.UnlinkAt(dirName, 0x200)

	fmt.Printf("host-9p (no VM): workers=1, %d small files: create %.1fms, stat %.1fms, read %.1fms\n",
		files, msf(create), msf(stat), msf(read))
	return nil
}

func msf(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
