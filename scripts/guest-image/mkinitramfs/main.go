// Command mkinitramfs writes the guest's initramfs with a program as /init
// (see internal/microvm/initramfs).
//
//	mkinitramfs -init guestinit -o initramfs.cpio
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/TNG/oh-my-agentic-coder/internal/microvm/initramfs"
)

func main() {
	initPath := flag.String("init", "", "program to install as /init")
	out := flag.String("o", "initramfs.cpio", "output file")
	flag.Parse()
	if *initPath == "" {
		fmt.Fprintln(os.Stderr, "usage: mkinitramfs -init <program> [-o file]")
		os.Exit(2)
	}
	prog, err := os.ReadFile(*initPath)
	if err == nil {
		err = initramfs.WriteFile(*out, prog)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
