//go:build linux

package sandboxrun

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// applyDatagramSeccomp installs a seccomp-BPF filter that confines socket
// creation to a TCP-only allowlist and denies the io_uring syscall family,
// closing the non-TCP egress path that Landlock (TCP-only) cannot express.
// Must be called after no_new_privs is set (ApplyLandlockNet does this).
//
// The filter is an allowlist over socket(2): AF_UNIX is unrestricted;
// AF_NETLINK is limited to SOCK_RAW/NETLINK_ROUTE; AF_INET and AF_INET6
// are limited to SOCK_STREAM with protocol 0 or IPPROTO_TCP. Every other
// socket(2) combination (SCTP, SOCK_SEQPACKET, SOCK_RAW, AF_PACKET,
// unrestricted AF_NETLINK, ...) returns EPERM, with one exception:
// IPPROTO_MPTCP returns EPROTONOSUPPORT. Landlock checks connect and bind
// only on sockets whose protocol is IPPROTO_TCP, so an MPTCP socket would
// reach any host and port; EPROTONOSUPPORT is what a kernel without MPTCP
// answers, and programs fall back to plain TCP on it. The three
// io_uring syscalls are denied before the socket(2) check so a socket
// cannot be created via IORING_OP_SOCKET, which never reaches socket(2).
//
// In front of the allowlist, sendto(2), sendmsg(2) and sendmmsg(2) with
// MSG_FASTOPEN return EOPNOTSUPP. That flag opens a TCP connection without
// connect(2), and not every kernel asks Landlock on that path. EOPNOTSUPP
// is what a kernel with TCP Fast Open turned off answers.
// All unrelated syscalls pass through.
//
// Syscall numbers mean different calls in different ABIs, so the numbers
// above only hold for the native one. The filter therefore starts with a
// guard that stops a process calling in through any other ABI, such as a
// 32-bit program on a 64-bit kernel.

// seccomp_data field offsets (kernel uapi/linux/seccomp.h):
//
//	0:  nr        (u32) — syscall number
//	4:  arch      (u32) — AUDIT_ARCH_* of the calling ABI
//	16: args[0]   (u64) — socket domain
//	24: args[1]   (u64) — socket type
//	32: args[2]   (u64) — socket protocol, sendmsg flags
//	40: args[3]   (u64) — sendto and sendmmsg flags
//
// BPF_LD|BPF_W|BPF_ABS reads a u32 at the given offset; on little-endian
// hosts the low 32 bits live at the field offset, which is sufficient
// since every value compared here fits in 32 bits.
const (
	offNR   = 0
	offArch = 4
	offArg0 = 16 // domain
	offArg1 = 24 // type
	offArg2 = 32 // protocol
	offArg3 = 40

	bpfLD   = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
	bpfJEQ  = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
	bpfJSET = unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K
	bpfJGE  = unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K
	bpfRET  = unix.BPF_RET | unix.BPF_K

	// sockTypeMask strips SOCK_CLOEXEC (0x80000) and SOCK_NONBLOCK
	// (0x800) from the type argument so comparisons hit the base type.
	sockTypeMask = 0xf

	retAllow             = unix.SECCOMP_RET_ALLOW
	retEPERM             = unix.SECCOMP_RET_ERRNO | uint32(syscall.EPERM)
	retProtoNotSupported = unix.SECCOMP_RET_ERRNO | uint32(syscall.EPROTONOSUPPORT)
	retNoSuchSyscall     = unix.SECCOMP_RET_ERRNO | uint32(syscall.ENOSYS)
	retOpNotSupported    = unix.SECCOMP_RET_ERRNO | uint32(syscall.EOPNOTSUPP)
	retKillProcess       = unix.SECCOMP_RET_KILL_PROCESS

	// x32SyscallBit marks a syscall made through the x32 ABI. Such a call
	// reports AUDIT_ARCH_X86_64, so the architecture alone does not exclude it.
	x32SyscallBit = 0x40000000
)

// foreignABIGuard returns the head of the filter: instructions that let a
// syscall continue to the rest of the program only when it comes in through
// the ABI named by auditArch. Any other ABI kills the process, because it
// could not even exit through a filter that refuses all of its syscalls. An
// x32 call is answered with ENOSYS, as on a kernel built without x32.
func foreignABIGuard(auditArch uint32, hasX32ABI bool) []unix.SockFilter {
	guard := []unix.SockFilter{
		{Code: bpfLD, K: offArch},
		{Code: bpfJEQ, Jt: 1, Jf: 0, K: auditArch},
		{Code: bpfRET, K: retKillProcess},
	}
	if hasX32ABI {
		guard = append(guard,
			unix.SockFilter{Code: bpfLD, K: offNR},
			unix.SockFilter{Code: bpfJGE, Jt: 0, Jf: 1, K: x32SyscallBit},
			unix.SockFilter{Code: bpfRET, K: retNoSuchSyscall},
		)
	}
	return guard
}

// fastOpenSends lists the syscalls that take MSG_FASTOPEN, each with the
// seccomp_data offset of its flags argument.
var fastOpenSends = []struct {
	nr       uint32
	offFlags uint32
}{
	{uint32(unix.SYS_SENDTO), offArg3},
	{uint32(unix.SYS_SENDMSG), offArg2},
	{uint32(unix.SYS_SENDMMSG), offArg3},
}

// fastOpenGuard returns one block of the same shape per syscall. A block
// jumps only within itself and otherwise falls through to what follows it.
func fastOpenGuard() []unix.SockFilter {
	var guard []unix.SockFilter
	for _, send := range fastOpenSends {
		guard = append(guard,
			unix.SockFilter{Code: bpfLD, K: offNR},
			unix.SockFilter{Code: bpfJEQ, Jt: 0, Jf: 3, K: send.nr},
			unix.SockFilter{Code: bpfLD, K: send.offFlags},
			unix.SockFilter{Code: bpfJSET, Jt: 0, Jf: 1, K: unix.MSG_FASTOPEN},
			unix.SockFilter{Code: bpfRET, K: retOpNotSupported},
		)
	}
	return guard
}

// datagramSeccompFilter returns the seccomp-BPF program installed by
// applyDatagramSeccomp. It is a separate function so the regression suite
// can load the exact production program into a userspace BPF walker and
// assert the action it returns for every (domain, type, protocol) the
// allowlist is supposed to cover, plus the io_uring numbers and unrelated
// syscalls — without depending on a kernel-enforced sandbox being runnable
// in CI.
func datagramSeccompFilter() []unix.SockFilter {
	program := foreignABIGuard(nativeAuditArch, nativeHasX32ABI)
	program = append(program, fastOpenGuard()...)
	return append(program, socketAllowlistProgram()...)
}

func socketAllowlistProgram() []unix.SockFilter {
	// Program layout (jt/jf are skips from the next instruction):
	//  0: load nr
	//  1-3: nr == io_uring_setup/enter/register → deny
	//  4: nr == socket → 5; else → allow (22)
	//  5: load domain
	//  6: AF_UNIX → allow (22)
	//  7: AF_NETLINK → 10 (netlink check); else fall through
	//  8: AF_INET → 15 (inet check); else fall through
	//  9: AF_INET6 → 15 (inet check); else → deny (23)
	// 10-12: netlink: type==SOCK_RAW → 13; else → deny
	// 13-14: protocol==NETLINK_ROUTE → allow; else → deny
	// 15-17: inet: type==SOCK_STREAM → 18; else → deny
	// 18-20: protocol in {0, IPPROTO_TCP} → allow
	// 21: protocol == IPPROTO_MPTCP → protocol not supported (24); else → deny
	// 22: allow
	// 23: deny
	// 24: protocol not supported
	filter := []unix.SockFilter{
		// 0: load syscall number
		{Code: bpfLD, K: offNR},
		// 1: io_uring_setup → deny
		{Code: bpfJEQ, Jt: 21, Jf: 0, K: uint32(unix.SYS_IO_URING_SETUP)},
		// 2: io_uring_enter → deny
		{Code: bpfJEQ, Jt: 20, Jf: 0, K: uint32(unix.SYS_IO_URING_ENTER)},
		// 3: io_uring_register → deny
		{Code: bpfJEQ, Jt: 19, Jf: 0, K: uint32(unix.SYS_IO_URING_REGISTER)},
		// 4: socket → continue; else allow
		{Code: bpfJEQ, Jt: 0, Jf: 17, K: uint32(unix.SYS_SOCKET)},
		// 5: load domain (args[0])
		{Code: bpfLD, K: offArg0},
		// 6: AF_UNIX → allow
		{Code: bpfJEQ, Jt: 15, Jf: 0, K: uint32(syscall.AF_UNIX)},
		// 7: AF_NETLINK → netlink check (10)
		{Code: bpfJEQ, Jt: 2, Jf: 0, K: uint32(syscall.AF_NETLINK)},
		// 8: AF_INET → inet check (15)
		{Code: bpfJEQ, Jt: 6, Jf: 0, K: uint32(syscall.AF_INET)},
		// 9: AF_INET6 → inet check (15); else deny
		{Code: bpfJEQ, Jt: 5, Jf: 13, K: uint32(syscall.AF_INET6)},
		// 10: load type (args[1])
		{Code: bpfLD, K: offArg1},
		// 11: strip SOCK_CLOEXEC / SOCK_NONBLOCK
		{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: sockTypeMask},
		// 12: SOCK_RAW → 13; else deny
		{Code: bpfJEQ, Jt: 0, Jf: 10, K: unix.SOCK_RAW},
		// 13: load protocol (args[2])
		{Code: bpfLD, K: offArg2},
		// 14: NETLINK_ROUTE → allow; else deny
		{Code: bpfJEQ, Jt: 7, Jf: 8, K: uint32(unix.NETLINK_ROUTE)},
		// 15: load type (args[1])
		{Code: bpfLD, K: offArg1},
		// 16: strip SOCK_CLOEXEC / SOCK_NONBLOCK
		{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: sockTypeMask},
		// 17: SOCK_STREAM → 18; else deny
		{Code: bpfJEQ, Jt: 0, Jf: 5, K: unix.SOCK_STREAM},
		// 18: load protocol (args[2])
		{Code: bpfLD, K: offArg2},
		// 19: protocol == 0 → allow
		{Code: bpfJEQ, Jt: 2, Jf: 0, K: 0},
		// 20: protocol == IPPROTO_TCP → allow
		{Code: bpfJEQ, Jt: 1, Jf: 0, K: unix.IPPROTO_TCP},
		// 21: protocol == IPPROTO_MPTCP → protocol not supported; else deny
		{Code: bpfJEQ, Jt: 2, Jf: 1, K: unix.IPPROTO_MPTCP},
		// 22: allow
		{Code: bpfRET, K: retAllow},
		// 23: deny
		{Code: bpfRET, K: retEPERM},
		// 24: protocol not supported
		{Code: bpfRET, K: retProtoNotSupported},
	}
	return filter
}

// socketFilterSupported reports whether omac has a seccomp filter for the
// architecture it is built for.
func socketFilterSupported() bool {
	return nativeAuditArch != 0
}

func applyDatagramSeccomp() error {
	if !socketFilterSupported() {
		return fmt.Errorf("seccomp: no socket filter for architecture %s", runtime.GOARCH)
	}
	filter := datagramSeccompFilter()

	prog := &unix.SockFprog{
		Len:    uint16(len(filter)),
		Filter: &filter[0],
	}

	// restrict_self already set no_new_privs via ApplyLandlockNet; the
	// prctl below only needs it set, which it already is.  Lock the OS
	// thread so the syscall is issued from the thread that will exec.
	runtime.LockOSThread()
	if _, _, errno := unix.Syscall(unix.SYS_PRCTL,
		unix.PR_SET_SECCOMP,
		unix.SECCOMP_MODE_FILTER,
		uintptr(unsafe.Pointer(prog)),
	); errno != 0 {
		return fmt.Errorf("seccomp(FILTER): %w", errno)
	}
	return nil
}
