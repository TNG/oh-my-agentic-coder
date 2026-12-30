// foreign-abi-probe is built for the 32-bit ABI of the test machine and
// reports whether it could create a UDP socket.
package main

import (
	"fmt"
	"os"
	"syscall"
)

func main() {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		fmt.Printf("FOREIGN-ABI-SOCKET refused: %v\n", err)
		os.Exit(1)
	}
	syscall.Close(fd)
	fmt.Println("FOREIGN-ABI-SOCKET created")
}
