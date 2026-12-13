// Package initramfs writes the guest's initramfs: an uncompressed newc
// cpio archive that holds a single static program as /init, plus the
// folders and the /dev/console node the kernel needs before /init runs.
package initramfs

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

type entry struct {
	name       string
	mode       uint32
	rmaj, rmin uint32
	data       []byte
}

// Write writes the archive with init as /init.
func Write(out io.Writer, init []byte) error {
	entries := []entry{
		{name: "dev", mode: 0o040755},
		{name: "dev/console", mode: 0o020600, rmaj: 5, rmin: 1},
		{name: "proc", mode: 0o040755},
		{name: "sys", mode: 0o040755},
		{name: "tmp", mode: 0o041777},
		{name: "mnt", mode: 0o040755},
		{name: "init", mode: 0o100755, data: init},
	}
	w := bufio.NewWriter(out)
	for i, e := range entries {
		writeEntry(w, uint32(i+1), e)
	}
	writeEntry(w, 0, entry{name: "TRAILER!!!"})
	return w.Flush()
}

// WriteFile writes the archive to path, through a temporary file so a
// reader never sees half an archive.
func WriteFile(path string, init []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".initramfs-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := Write(tmp, init); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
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
