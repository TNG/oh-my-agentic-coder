// Command mkinitramfs writes an uncompressed newc cpio archive that
// holds a single static program as /init, plus the folders and the
// /dev/console node the kernel needs before /init runs.
//
//	mkinitramfs -init guestinit -o initramfs.cpio
package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
)

type entry struct {
	name       string
	mode       uint32
	rmaj, rmin uint32
	data       []byte
}

func main() {
	initPath := flag.String("init", "", "program to install as /init")
	out := flag.String("o", "initramfs.cpio", "output file")
	flag.Parse()
	if *initPath == "" {
		fmt.Fprintln(os.Stderr, "usage: mkinitramfs -init <program> [-o file]")
		os.Exit(2)
	}
	prog, err := os.ReadFile(*initPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	entries := []entry{
		{name: "dev", mode: 0o040755},
		{name: "dev/console", mode: 0o020600, rmaj: 5, rmin: 1},
		{name: "proc", mode: 0o040755},
		{name: "sys", mode: 0o040755},
		{name: "tmp", mode: 0o041777},
		{name: "mnt", mode: 0o040755},
		{name: "init", mode: 0o100755, data: prog},
	}
	f, err := os.Create(*out)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	w := bufio.NewWriter(f)
	for i, e := range entries {
		writeEntry(w, uint32(i+1), e)
	}
	writeEntry(w, 0, entry{name: "TRAILER!!!"})
	if err := w.Flush(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := f.Close(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func writeEntry(w *bufio.Writer, ino uint32, e entry) {
	nlink := uint32(1)
	if e.mode&0o170000 == 0o040000 {
		nlink = 2
	}
	fmt.Fprintf(w, "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
		ino, e.mode, 0, 0, nlink, 0, len(e.data), 0, 0, e.rmaj, e.rmin, len(e.name)+1, 0)
	w.WriteString(e.name)
	w.WriteByte(0)
	pad(w, 110+len(e.name)+1)
	w.Write(e.data)
	pad(w, len(e.data))
}

func pad(w *bufio.Writer, n int) {
	for ; n%4 != 0; n++ {
		w.WriteByte(0)
	}
}
