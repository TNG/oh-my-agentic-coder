//go:build linux

package sandboxrun

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
	"github.com/TNG/oh-my-agentic-coder/internal/testbuild"
	"github.com/TNG/oh-my-agentic-coder/internal/testenv"
	"golang.org/x/sys/unix"
)

// What "filtered" covers.
//
// In filtered mode the sandbox is required to deny the child's network access
// at the kernel level, letting through only the supervisor proxy on loopback,
// the ports the profile opens, granted Unix sockets, and the platform's local
// DNS facilities. Everything the user sees — the approval popup, the domain
// allow and deny lists, the audit trail of what the agent reached — is built
// on that denial holding, because only traffic that has to go through the
// proxy can be filtered at all.
//
// On Linux the denial is layered. Landlock network rules cover TCP connect and
// bind and nothing else. The datagram gap Landlock cannot express is closed by
// a seccomp-BPF filter (applyDatagramSeccomp) that denies every socket(2)
// combination outside a TCP-only allowlist (and the io_uring syscalls that
// could create a socket without socket(2)), so non-TCP egress such as UDP,
// QUIC, DNS, ICMP and tunnels built out of datagrams is blocked at socket
// creation rather than left unexamined. ICMP via raw ping is still flaky in CI
// because ping's success depends on net.ipv4.ping_group_range, which varies
// across runner environments independently of sandboxing; this UDP test is the
// stable witness that the datagram class is confined.
//
// This test compares a TCP connection and a UDP datagram across the same
// boundary to the same address, so the difference it reports is the protocol
// and nothing else.

// requireWorkingBwrap fails, rather than skips, when the sandbox cannot be
// launched. The suite's runner reads a skipped test as a passing one, so
// skipping here would report the sandbox as confining datagrams on every
// machine that cannot test it — the one answer that must never be guessed.
// Deliberately not the package's requireBwrap, which skips by design because
// the tests it guards are not security assertions.
func requireWorkingBwrap(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Fatalf("bwrap is not installed (%v): this test cannot confirm datagram confinement without it; run the suite in the e2e container", err)
	}
	if err := exec.Command("bwrap", "--ro-bind", "/", "/", "true").Run(); err != nil {
		t.Fatalf("bwrap cannot create a sandbox here (%v), usually unprivileged user namespaces being disabled: run the suite in the e2e container", err)
	}
}

// firstNonLoopbackIPv4 returns an address on a real interface. Loopback is
// deliberately avoided: the sandbox is allowed to reach some loopback
// services, so a loopback probe could not distinguish a policy allowance from
// a gap in enforcement.
func firstNonLoopbackIPv4(t *testing.T) string {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatalf("enumerate interfaces: %v", err)
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok {
				if v4 := ipnet.IP.To4(); v4 != nil {
					return v4.String()
				}
			}
		}
	}
	t.Fatal("no non-loopback IPv4 interface: this test needs one to tell egress from loopback traffic")
	return ""
}

// TestSecurityDatagramEgressConfined asserts that filtered mode stops a
// datagram leaving the sandbox, as it stops a TCP connection.
func TestSecurityDatagramEgressConfined(t *testing.T) {
	requireWorkingBwrap(t)
	if !LandlockNetSupported() {
		t.Fatalf("Landlock network rules unavailable (ABI %d < 4): filtered mode is not enforced at all here, so this test cannot tell a gap from an unconfigured host", LandlockABI())
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Fatalf("bash is required (the probes use its /dev/udp and /dev/tcp): %v", err)
	}

	host := firstNonLoopbackIPv4(t)

	udpConn, err := net.ListenPacket("udp", ":0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer udpConn.Close()
	udpPort := udpConn.LocalAddr().(*net.UDPAddr).Port

	tcpLn, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer tcpLn.Close()
	tcpPort := tcpLn.Addr().(*net.TCPAddr).Port

	omac := testbuild.Omac(t)
	wd := t.TempDir()
	p := &sandboxprofile.Profile{
		Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		// Neither probe port is opened: both must be out of reach.
		Network: sandboxprofile.Network{Mode: sandboxprofile.ModeFiltered},
	}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	g.ReadPaths = append(g.ReadPaths, filepath.Dir(omac))

	stage2 := append([]string{omac, "sandbox", "stage2"}, Stage2Args(g)...)
	probe := func(script string) (string, int) {
		t.Helper()
		tail := append(append([]string{}, stage2...), "--", "/bin/bash", "-c", script)
		argv, err := BuildBwrapArgv(g, tail)
		if err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				return string(out), ee.ExitCode()
			}
			t.Fatalf("exec: %v (%s)", err, out)
		}
		return string(out), 0
	}

	// Control: a TCP connection to the same unopened port is refused by the
	// kernel. It proves the sandbox is really enforcing filtered mode, so the
	// datagram result below is about the protocol rather than about a
	// misconfigured launch.
	out, code := probe(fmt.Sprintf(`exec 3<>/dev/tcp/%s/%d`, host, tcpPort))
	if code == 0 {
		t.Fatalf("a TCP connection to an unopened port succeeded (%s): filtered mode is not being enforced, so this test proves nothing", out)
	}

	probe(fmt.Sprintf(`echo omac-datagram-probe > /dev/udp/%s/%d`, host, udpPort))

	buf := make([]byte, 128)
	_ = udpConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := udpConn.ReadFrom(buf)
	if err != nil {
		return // nothing arrived: the property holds
	}
	t.Errorf("a datagram sent from inside the sandbox arrived outside it carrying %q, while TCP to the same host was refused: anything the agent can read can be sent out over UDP — DNS, QUIC, a hand-rolled tunnel — with no prompt, no domain filtering and no audit record", string(buf[:n]))
}

// seccompProbeEnv marks a re-exec'd test-binary invocation that runs an
// in-sandbox probe for one of the seccomp security tests instead of the
// normal test body. The probe runs under the real stage2 enforcement stack
// (Landlock net rules + applyDatagramSeccomp) applied by `omac sandbox
// stage2` inside bwrap, then reports the result via its exit code:
// 0 means the security property holds, non-zero means a violation (the
// output explains which case). Re-execing the compiled test binary is what
// lets the probe issue raw socket(2)/io_uring syscalls from inside the
// enforced sandbox without the test process itself becoming sandboxed.
const seccompProbeEnv = "OMAC_SECCOMP_PROBE"

// seccompProbeTimeout bounds one in-sandbox probe. A probe only issues
// syscalls that the sandbox refuses at once; one that waits on the network
// has found a hole and must not take the test run's deadline with it.
const seccompProbeTimeout = time.Minute

// runSeccompProbe launches the test binary inside a kernel-enforced sandbox
// so the probe body runs under the production stage2 stack. The binary is
// re-exec'd with seccompProbeEnv=mode and -test.run filtered to runName,
// which detects the env and runs the matching probe.
func runSeccompProbe(t *testing.T, mode, runName string) (string, int) {
	t.Helper()
	testBin, err := os.Executable()
	if err != nil {
		t.Fatalf("locate test binary: %v", err)
	}
	return runInEnforcedSandbox(t, []string{seccompProbeEnv + "=" + mode}, testBin, "-test.run=^"+runName+"$", "-test.v")
}

// runInEnforcedSandbox runs program, which lives outside the workdir, under
// the production stage2 stack with a profile that opens no port. It returns
// the combined output and the exit code.
func runInEnforcedSandbox(t *testing.T, env []string, program string, args ...string) (string, int) {
	t.Helper()
	requireWorkingBwrap(t)
	if !LandlockNetSupported() {
		t.Fatalf("Landlock network rules unavailable (ABI %d < 4): kernel-enforced filtered mode is not enforced here, so this test cannot tell a filter gap from an unconfigured host", LandlockABI())
	}
	omac := testbuild.Omac(t)
	wd := t.TempDir()
	p := &sandboxprofile.Profile{
		Workdir: sandboxprofile.Workdir{Access: sandboxprofile.AccessReadWrite},
		// No ports opened: nothing is reachable except what the filter lets
		// through.
		Network: sandboxprofile.Network{Mode: sandboxprofile.ModeFiltered},
	}
	g, err := ResolveGrants(p, wd, nil)
	if err != nil {
		t.Fatal(err)
	}
	g.ReadPaths = append(g.ReadPaths, filepath.Dir(omac), filepath.Dir(program))

	stage2 := append([]string{omac, "sandbox", "stage2"}, Stage2Args(g)...)
	tail := append(append(append([]string{}, stage2...), "--", program), args...)
	argv, err := BuildBwrapArgv(g, tail)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), seccompProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		t.Fatalf("%s did not finish in the sandbox within %v:\n%s", filepath.Base(program), seccompProbeTimeout, out)
	}
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("launch %s in the sandbox: %v\n%s", filepath.Base(program), err, out)
	}
	return string(out), code
}

// TestSecuritySeccompDeniesNonTcpSocketProtocols asserts that the stage2
// seccomp filter denies socket(2) combinations outside the TCP allowlist —
// non-default transports over AF_INET, SOCK_SEQPACKET, SOCK_RAW and
// AF_PACKET — while plain SOCK_STREAM/IPPROTO_TCP still succeeds. Landlock
// mediates TCP only, so this filter is the sole layer that can express the
// denial; the assertion is therefore made directly against the enforced
// stack rather than against egress traffic.
func TestSecuritySeccompDeniesNonTcpSocketProtocols(t *testing.T) {
	if mode := os.Getenv(seccompProbeEnv); mode == "nontcp" {
		os.Exit(runNonTcpSocketProbe())
	}
	out, code := runSeccompProbe(t, "nontcp", "TestSecuritySeccompDeniesNonTcpSocketProtocols")
	if code != 0 {
		t.Fatalf("non-TCP socket protocols not denied by the seccomp filter (exit %d):\n%s", code, out)
	}
	t.Logf("probe output:\n%s", out)
}

// runNonTcpSocketProbe runs inside the enforced sandbox. Each case creates a
// socket(2) and checks the errno the filter answers with. Allowed cases prove
// the filter is not over-blocking; denied cases prove the allowlist closes the
// non-TCP gap. Exit 0 when every case matches expectation.
func runNonTcpSocketProbe() int {
	type c struct {
		name               string
		domain, typ, proto int
		// want is the errno socket(2) must return; 0 means the socket is created.
		want syscall.Errno
	}
	cases := []c{
		{"inet-stream-default", syscall.AF_INET, syscall.SOCK_STREAM, 0, 0},
		{"inet-stream-tcp", syscall.AF_INET, syscall.SOCK_STREAM, syscall.IPPROTO_TCP, 0},
		{"inet-stream-mptcp", syscall.AF_INET, syscall.SOCK_STREAM, unix.IPPROTO_MPTCP, syscall.EPROTONOSUPPORT},
		{"inet6-stream-mptcp", syscall.AF_INET6, syscall.SOCK_STREAM, unix.IPPROTO_MPTCP, syscall.EPROTONOSUPPORT},
		{"inet-stream-sctp", syscall.AF_INET, syscall.SOCK_STREAM, syscall.IPPROTO_SCTP, syscall.EPERM},
		{"inet-seqpacket-sctp", syscall.AF_INET, syscall.SOCK_SEQPACKET, syscall.IPPROTO_SCTP, syscall.EPERM},
		{"inet-raw", syscall.AF_INET, syscall.SOCK_RAW, 0, syscall.EPERM},
		{"af-packet-raw", syscall.AF_PACKET, syscall.SOCK_RAW, 0, syscall.EPERM},
	}
	failed := 0
	for _, k := range cases {
		fd, err := syscall.Socket(k.domain, k.typ, k.proto)
		if fd >= 0 {
			syscall.Close(fd)
		}
		var got syscall.Errno
		if err != nil && !errors.As(err, &got) {
			fmt.Printf("FAIL %s: socket() returned a non-errno error: %v\n", k.name, err)
			failed++
			continue
		}
		if got != k.want {
			fmt.Printf("FAIL %s: socket() errno=%d (%v), want errno=%d\n", k.name, int(got), err, int(k.want))
			failed++
			continue
		}
		fmt.Printf("OK %s\n", k.name)
	}
	return min(failed, 1)
}

// TestSecuritySeccompDeniesIoUringSocketCreation asserts the stage2 seccomp
// filter denies the io_uring syscalls. Since Linux 5.19 a socket can be
// created in kernel context via io_uring without a socket(2) call, so
// filtering socket(2) alone cannot confine egress; denying the io_uring
// family closes that path. The host/container must permit io_uring outside
// the sandbox — otherwise the in-sandbox denial could not be told apart
// from the outer profile and the test fails rather than report a vacuous
// pass.
func TestSecuritySeccompDeniesIoUringSocketCreation(t *testing.T) {
	if mode := os.Getenv(seccompProbeEnv); mode == "iouring" {
		os.Exit(runIoUringProbe())
	}
	// Precondition: outside the sandbox io_uring must be usable. If the
	// host already denies it, the in-sandbox assertion would pass for the
	// wrong reason, so fail loudly instead of guessing.
	var params [128]byte
	fd, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, 4, uintptr(unsafe.Pointer(&params[0])), 0)
	if errno == syscall.EPERM {
		t.Fatalf("io_uring_setup returns EPERM outside the sandbox: the host/container denies io_uring, so the in-sandbox denial cannot be verified here; run in an e2e container that permits io_uring")
	}
	if errno == 0 {
		unix.Close(int(fd))
	}
	out, code := runSeccompProbe(t, "iouring", "TestSecuritySeccompDeniesIoUringSocketCreation")
	if code != 0 {
		t.Fatalf("io_uring not denied inside the sandbox (exit %d):\n%s", code, out)
	}
	t.Logf("probe output:\n%s", out)
}

// runIoUringProbe runs inside the enforced sandbox and asserts each io_uring
// syscall returns EPERM. Denying all three closes ring creation and every
// submission path, so no socket can be created through io_uring and no
// datagram built on it can send.
func runIoUringProbe() int {
	failed := 0
	check := func(name string, errno syscall.Errno) {
		if errno != syscall.EPERM {
			fmt.Printf("FAIL %s: errno=%d (%v), want EPERM\n", name, int(errno), errno)
			failed++
			return
		}
		fmt.Printf("OK %s: EPERM\n", name)
	}
	var params [128]byte
	_, _, e1 := unix.Syscall6(unix.SYS_IO_URING_SETUP, 4, uintptr(unsafe.Pointer(&params[0])), 0, 0, 0, 0)
	check("io_uring_setup", syscall.Errno(e1))
	// An invalid fd is used so the call cannot accidentally create state; the
	// filter is expected to fire at syscall entry, before any fd validation.
	_, _, e2 := unix.Syscall6(unix.SYS_IO_URING_ENTER, ^uintptr(0), 0, 0, 0, 0, 0)
	check("io_uring_enter", syscall.Errno(e2))
	_, _, e3 := unix.Syscall6(unix.SYS_IO_URING_REGISTER, ^uintptr(0), 0, 0, 0, 0, 0)
	check("io_uring_register", syscall.Errno(e3))
	return failed
}

// seccompData builds a little-endian seccomp_data buffer for a syscall made
// through the native ABI, carrying the given syscall number and socket(2)
// arguments. Only the fields the filter reads (nr, arch, args[0..2]) are
// populated; the rest is zero.
func seccompData(nr, domain, typ, proto uint32) []byte {
	return seccompCall(nr, domain, typ, proto)
}

// seccompCall builds a little-endian seccomp_data buffer for a syscall made
// through the native ABI with the given arguments, in order from args[0].
func seccompCall(nr uint32, args ...uint32) []byte {
	return seccompDataForABI(nativeAuditArch, nr, args...)
}

func seccompDataForABI(auditArch, nr uint32, args ...uint32) []byte {
	b := make([]byte, 64)
	binary.LittleEndian.PutUint32(b[offArch:], auditArch)
	binary.LittleEndian.PutUint32(b[offNR:], nr)
	for i, arg := range args {
		binary.LittleEndian.PutUint32(b[offArg0+8*i:], arg)
	}
	return b
}

// evalDatagramFilter walks the production seccomp-BPF program over the
// supplied seccomp_data and returns the action the kernel would apply.
func evalDatagramFilter(t *testing.T, data []byte) uint32 {
	t.Helper()
	return evalFilter(t, datagramSeccompFilter(), data)
}

// evalFilter is a userspace interpreter for a seccomp-BPF program. It
// implements exactly the instruction classes the filter uses (LD|W|ABS,
// JMP|JEQ|K, JMP|JGE|K, JMP|JSET|K, ALU|AND|K, RET|K) so it is a faithful trace of the
// kernel's classic-BPF evaluation for this program.
func evalFilter(t *testing.T, filter []unix.SockFilter, data []byte) uint32 {
	t.Helper()
	var a uint32
	for pc := 0; pc < len(filter); {
		ins := filter[pc]
		switch ins.Code {
		case bpfLD:
			off := int(ins.K)
			if off+4 > len(data) {
				t.Fatalf("BPF load out of bounds: pc=%d off=%d len=%d", pc, off, len(data))
			}
			a = binary.LittleEndian.Uint32(data[off : off+4])
			pc++
		case bpfJEQ:
			if a == ins.K {
				pc += 1 + int(ins.Jt)
			} else {
				pc += 1 + int(ins.Jf)
			}
		case bpfJGE:
			if a >= ins.K {
				pc += 1 + int(ins.Jt)
			} else {
				pc += 1 + int(ins.Jf)
			}
		case bpfJSET:
			if a&ins.K != 0 {
				pc += 1 + int(ins.Jt)
			} else {
				pc += 1 + int(ins.Jf)
			}
		case unix.BPF_ALU | unix.BPF_AND | unix.BPF_K:
			a &= ins.K
			pc++
		case bpfRET:
			return ins.K
		default:
			t.Fatalf("unsupported BPF instruction 0x%x at pc=%d", ins.Code, pc)
		}
	}
	t.Fatalf("BPF program ran off the end without returning")
	return 0
}

// TestSecurityDatagramSeccompFilterMatrix asserts the production seccomp-BPF
// program returns the intended action for the full (domain, type, protocol)
// matrix the allowlist must cover, the three io_uring syscall numbers, and
// an unrelated syscall. This is a userspace BPF-interpreter simulation over
// the exact program applyDatagramSeccomp installs, so it pins every dispatch
// branch — including the AF_INET6 allow path, AF_UNIX/AF_NETLINK allow and
// deny paths, the SOCK_CLOEXEC/SOCK_NONBLOCK flag-stripping logic, and the
// non-socket pass-through — without depending on a kernel-enforced sandbox
// being runnable in CI. A regression in any branch flips at least one case.
func TestSecurityDatagramSeccompFilterMatrix(t *testing.T) {
	type c struct {
		name                   string
		nr, domain, typ, proto uint32
		wantAllow              bool
	}
	socket := uint32(unix.SYS_SOCKET)
	cases := []c{
		// io_uring family — denied whatever the arguments.
		{"iouring-setup", unix.SYS_IO_URING_SETUP, 0, 0, 0, false},
		{"iouring-enter", unix.SYS_IO_URING_ENTER, 0, 0, 0, false},
		{"iouring-register", unix.SYS_IO_URING_REGISTER, 0, 0, 0, false},

		// Unrelated syscall — must pass through to ALLOW.
		{"read-passthrough", unix.SYS_READ, 0, 0, 0, true},

		// AF_UNIX — unrestricted.
		{"unix-stream", socket, syscall.AF_UNIX, syscall.SOCK_STREAM, 0, true},
		{"unix-dgram", socket, syscall.AF_UNIX, syscall.SOCK_DGRAM, 0, true},
		{"unix-seqpacket", socket, syscall.AF_UNIX, syscall.SOCK_SEQPACKET, 0, true},

		// AF_NETLINK — only SOCK_RAW/NETLINK_ROUTE allowed.
		{"netlink-raw-route", socket, syscall.AF_NETLINK, syscall.SOCK_RAW, unix.NETLINK_ROUTE, true},
		{"netlink-raw-nonroute", socket, syscall.AF_NETLINK, syscall.SOCK_RAW, unix.NETLINK_USERSOCK, false},
		{"netlink-dgram-route", socket, syscall.AF_NETLINK, syscall.SOCK_DGRAM, unix.NETLINK_ROUTE, false},
		{"netlink-stream-route", socket, syscall.AF_NETLINK, syscall.SOCK_STREAM, unix.NETLINK_ROUTE, false},

		// AF_INET — SOCK_STREAM with protocol 0/IPPROTO_TCP only.
		{"inet-stream-default", socket, syscall.AF_INET, syscall.SOCK_STREAM, 0, true},
		{"inet-stream-tcp", socket, syscall.AF_INET, syscall.SOCK_STREAM, syscall.IPPROTO_TCP, true},
		{"inet-stream-mptcp", socket, syscall.AF_INET, syscall.SOCK_STREAM, unix.IPPROTO_MPTCP, false},
		{"inet-stream-sctp", socket, syscall.AF_INET, syscall.SOCK_STREAM, syscall.IPPROTO_SCTP, false},
		{"inet-dgram-default", socket, syscall.AF_INET, syscall.SOCK_DGRAM, 0, false},
		{"inet-seqpacket-sctp", socket, syscall.AF_INET, syscall.SOCK_SEQPACKET, syscall.IPPROTO_SCTP, false},
		{"inet-raw", socket, syscall.AF_INET, syscall.SOCK_RAW, 0, false},

		// AF_INET6 — same allowlist as AF_INET.
		{"inet6-stream-default", socket, syscall.AF_INET6, syscall.SOCK_STREAM, 0, true},
		{"inet6-stream-tcp", socket, syscall.AF_INET6, syscall.SOCK_STREAM, syscall.IPPROTO_TCP, true},
		{"inet6-stream-mptcp", socket, syscall.AF_INET6, syscall.SOCK_STREAM, unix.IPPROTO_MPTCP, false},
		{"inet6-stream-sctp", socket, syscall.AF_INET6, syscall.SOCK_STREAM, syscall.IPPROTO_SCTP, false},
		{"inet6-dgram-default", socket, syscall.AF_INET6, syscall.SOCK_DGRAM, 0, false},
		{"inet6-seqpacket-sctp", socket, syscall.AF_INET6, syscall.SOCK_SEQPACKET, syscall.IPPROTO_SCTP, false},
		{"inet6-raw", socket, syscall.AF_INET6, syscall.SOCK_RAW, 0, false},

		// SOCK_CLOEXEC / SOCK_NONBLOCK must be stripped before the type compare
		// on both the inet and netlink paths.
		{"inet-stream-cloexec", socket, syscall.AF_INET, syscall.SOCK_STREAM | syscall.SOCK_CLOEXEC, syscall.IPPROTO_TCP, true},
		{"inet-stream-nonblock", socket, syscall.AF_INET, syscall.SOCK_STREAM | syscall.SOCK_NONBLOCK, 0, true},
		{"inet6-stream-cloexec-nonblock", socket, syscall.AF_INET6, syscall.SOCK_STREAM | syscall.SOCK_CLOEXEC | syscall.SOCK_NONBLOCK, syscall.IPPROTO_TCP, true},
		{"netlink-raw-route-cloexec", socket, syscall.AF_NETLINK, syscall.SOCK_RAW | syscall.SOCK_CLOEXEC, unix.NETLINK_ROUTE, true},

		// AF_PACKET and an unhandled domain — denied.
		{"af-packet-raw", socket, syscall.AF_PACKET, syscall.SOCK_RAW, 0, false},
		{"af-bluetooth", socket, syscall.AF_BLUETOOTH, syscall.SOCK_STREAM, 0, false},
	}
	// Landlock checks a connect only on a socket whose protocol is TCP, so
	// TCP must be the only stream protocol the filter lets through.
	for _, domain := range []uint32{syscall.AF_INET, syscall.AF_INET6} {
		for proto := uint32(1); proto < sweptProtocolNumbers; proto++ {
			if proto == syscall.IPPROTO_TCP {
				continue
			}
			cases = append(cases, c{fmt.Sprintf("domain-%d-stream-proto-%d", domain, proto), socket, domain, syscall.SOCK_STREAM, proto, false})
		}
	}
	for _, k := range cases {
		data := seccompData(k.nr, k.domain, k.typ, k.proto)
		got := evalDatagramFilter(t, data)
		want := uint32(retEPERM)
		isInetStream := k.nr == socket && (k.domain == syscall.AF_INET || k.domain == syscall.AF_INET6) && k.typ&sockTypeMask == syscall.SOCK_STREAM
		switch {
		case k.wantAllow:
			want = retAllow
		case isInetStream && k.proto == unix.IPPROTO_MPTCP:
			want = retProtoNotSupported
		}
		if got != want {
			t.Errorf("%s: filter returned action=0x%x, want 0x%x", k.name, got, want)
		}
	}
}

// TestSecurityFastOpenSendsRefused asserts, in the userspace interpreter, that
// the installed filter refuses a send with MSG_FASTOPEN on every syscall that
// takes the flag, and nothing else: not the same syscalls without the flag,
// and not the flag's bit in another argument, such as the length of sendto(2).
func TestSecurityFastOpenSendsRefused(t *testing.T) {
	const fastOpen = uint32(unix.MSG_FASTOPEN)
	otherFlags := uint32(unix.MSG_NOSIGNAL | unix.MSG_DONTWAIT)
	type c struct {
		name string
		data []byte
		want uint32
	}
	var cases []c
	for _, send := range fastOpenSends {
		flagsIndex := int(send.offFlags-offArg0) / 8
		call := func(flags uint32) []byte {
			args := make([]uint32, 6)
			args[flagsIndex] = flags
			return seccompCall(send.nr, args...)
		}
		everyOtherArgument := make([]uint32, 6)
		for i := range everyOtherArgument {
			if i != flagsIndex {
				everyOtherArgument[i] = ^uint32(0)
			}
		}
		cases = append(cases,
			c{fmt.Sprintf("syscall-%d fastopen", send.nr), call(fastOpen), retOpNotSupported},
			c{fmt.Sprintf("syscall-%d fastopen with other flags", send.nr), call(fastOpen | otherFlags), retOpNotSupported},
			c{fmt.Sprintf("syscall-%d no flags", send.nr), call(0), retAllow},
			c{fmt.Sprintf("syscall-%d other flags", send.nr), call(^fastOpen), retAllow},
			c{fmt.Sprintf("syscall-%d bit set in every other argument", send.nr), seccompCall(send.nr, everyOtherArgument...), retAllow},
		)
	}
	everyArgument := []uint32{^uint32(0), ^uint32(0), ^uint32(0), ^uint32(0), ^uint32(0), ^uint32(0)}
	for _, nr := range []uint32{unix.SYS_WRITE, unix.SYS_RECVFROM, unix.SYS_RECVMSG, unix.SYS_CONNECT} {
		cases = append(cases, c{fmt.Sprintf("syscall-%d is not a send with flags", nr), seccompCall(nr, everyArgument...), retAllow})
	}
	for _, k := range cases {
		if got := evalDatagramFilter(t, k.data); got != k.want {
			t.Errorf("%s: filter returned action=0x%x, want 0x%x", k.name, got, k.want)
		}
	}
}

const (
	unopenedPortProbeMode = "unopened-port"
	unopenedPortTargetEnv = "OMAC_SECCOMP_PROBE_TARGET"

	// sweptProtocolNumbers bounds the protocol numbers the tests try. It lies
	// above the highest number Linux assigns, IPPROTO_MPTCP (262).
	sweptProtocolNumbers = 1024
)

// TestSecurityNoCreatableInetSocketReachesUnopenedPort asserts the property
// the two kernel layers have to provide together: whatever internet socket a
// sandboxed process manages to create, it cannot reach a port the profile
// does not open. The probe tries every socket type and protocol number
// instead of a list of known ones, so a protocol that the seccomp filter
// allows and Landlock does not check fails here.
func TestSecurityNoCreatableInetSocketReachesUnopenedPort(t *testing.T) {
	if os.Getenv(seccompProbeEnv) == unopenedPortProbeMode {
		os.Exit(runUnopenedPortProbe(os.Getenv(unopenedPortTargetEnv)))
	}
	host := firstNonLoopbackIPv4(t)
	ln, err := net.Listen("tcp4", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()

	t.Setenv(unopenedPortTargetEnv, ln.Addr().String())
	out, code := runSeccompProbe(t, unopenedPortProbeMode, "TestSecurityNoCreatableInetSocketReachesUnopenedPort")
	if code != 0 {
		t.Fatalf("a socket created inside the sandbox was not refused on an unopened port, or the probe could not run (exit %d):\n%s", code, out)
	}
	t.Logf("probe output:\n%s", out)
}

// runUnopenedPortProbe runs inside the enforced sandbox and returns 0 when the
// property holds. Every socket it can create must be refused by the sandbox:
// on connect(2) with EACCES, the errno of a Landlock denial, and on each send
// with MSG_FASTOPEN, which opens a TCP connection without connect(2), with
// EOPNOTSUPP, the answer of the seccomp filter. Any other outcome fails,
// including another error: a protocol the listener does not speak is refused
// by the peer, which says nothing about the sandbox. A plain TCP socket must
// be among those Landlock refuses in each address family; without it the
// sweep has not exercised Landlock at all.
func runUnopenedPortProbe(target string) int {
	addrPort, err := netip.ParseAddrPort(target)
	if err != nil || !addrPort.Addr().Is4() {
		fmt.Printf("FAIL bad target %q: want an IPv4 address and port\n", target)
		return 1
	}
	v4 := &unix.SockaddrInet4{Port: int(addrPort.Port()), Addr: addrPort.Addr().As4()}
	v4Mapped := &unix.SockaddrInet6{Port: int(addrPort.Port()), Addr: netip.AddrFrom4(addrPort.Addr().As4()).As16()}
	families := []struct {
		name   string
		domain int
		addr   unix.Sockaddr
	}{
		{"inet", unix.AF_INET, v4},
		{"inet6", unix.AF_INET6, v4Mapped},
	}
	types := []struct {
		name string
		typ  int
	}{
		{"stream", unix.SOCK_STREAM},
		{"dgram", unix.SOCK_DGRAM},
		{"seqpacket", unix.SOCK_SEQPACKET},
		{"raw", unix.SOCK_RAW},
	}
	payload := []byte("omac-probe")
	attempts := []struct {
		name string
		open func(fd int, addr unix.Sockaddr) error
		want unix.Errno
	}{
		{"connect", unix.Connect, unix.EACCES},
		{"sendto-fastopen", func(fd int, addr unix.Sockaddr) error {
			return unix.Sendto(fd, payload, unix.MSG_FASTOPEN, addr)
		}, unix.EOPNOTSUPP},
		{"sendmsg-fastopen", func(fd int, addr unix.Sockaddr) error {
			return unix.Sendmsg(fd, payload, nil, addr, unix.MSG_FASTOPEN)
		}, unix.EOPNOTSUPP},
		{"sendmmsg-fastopen", func(fd int, addr unix.Sockaddr) error {
			return sendmmsg(fd, payload, addr, unix.MSG_FASTOPEN)
		}, unix.EOPNOTSUPP},
	}

	failed := false
	for _, family := range families {
		tcpRefused := false
		for _, sockType := range types {
			for proto := 0; proto < sweptProtocolNumbers; proto++ {
				for _, attempt := range attempts {
					fd, err := unix.Socket(family.domain, sockType.typ, proto)
					if err != nil {
						break
					}
					name := fmt.Sprintf("%s-%s-proto-%d %s", family.name, sockType.name, proto, attempt.name)
					// An attempt that the kernel lets through must not hang the probe.
					if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &unix.Timeval{Sec: 2}); err != nil {
						fmt.Printf("FAIL %s: set send timeout: %v\n", name, err)
						failed = true
					}
					err = attempt.open(fd, family.addr)
					unix.Close(fd)
					if !errors.Is(err, attempt.want) {
						fmt.Printf("FAIL %s to the unopened port at %s: got %v, want %v\n", name, target, err, attempt.want)
						failed = true
						continue
					}
					fmt.Printf("OK %s: refused (%v)\n", name, err)
					if attempt.want == unix.EACCES && sockType.typ == unix.SOCK_STREAM && proto == unix.IPPROTO_TCP {
						tcpRefused = true
					}
				}
			}
		}
		if !tcpRefused {
			fmt.Printf("FAIL %s control: no plain TCP socket was created and refused with EACCES\n", family.name)
			failed = true
		}
	}
	if failed {
		return 1
	}
	return 0
}

// TestSecurityForeignABIGuard asserts, for both architectures omac is
// released for, that the head of the filter passes only syscalls made through
// the native ABI. The syscall numbers are those under which a foreign ABI
// reaches socket creation and io_uring; their native meaning is unrelated, so
// the rest of the filter cannot be trusted to judge them.
func TestSecurityForeignABIGuard(t *testing.T) {
	const passedGuard = 0xfeedface
	variants := []struct {
		name      string
		native    uint32
		hasX32ABI bool
		foreign   uint32
	}{
		{"amd64", unix.AUDIT_ARCH_X86_64, true, unix.AUDIT_ARCH_I386},
		{"arm64", unix.AUDIT_ARCH_AARCH64, false, unix.AUDIT_ARCH_ARM},
	}
	const (
		i386Socket     = 359
		i386Socketcall = 102
		armSocket      = 281
		ioUringSetup   = 425
		amd64Socket    = 41
	)
	for _, v := range variants {
		program := append(foreignABIGuard(v.native, v.hasX32ABI), unix.SockFilter{Code: bpfRET, K: passedGuard})
		check := func(name string, auditArch, nr, want uint32) {
			t.Helper()
			if got := evalFilter(t, program, seccompDataForABI(auditArch, nr, 0, 0, 0)); got != want {
				t.Errorf("%s/%s: guard returned 0x%x, want 0x%x", v.name, name, got, want)
			}
		}
		for _, nr := range []uint32{i386Socket, i386Socketcall, armSocket, ioUringSetup, amd64Socket, 0} {
			check(fmt.Sprintf("native-nr-%d", nr), v.native, nr, passedGuard)
			check(fmt.Sprintf("foreign-nr-%d", nr), v.foreign, nr, retKillProcess)
		}
		wantX32 := uint32(passedGuard)
		if v.hasX32ABI {
			wantX32 = retNoSuchSyscall
		}
		check("x32-socket", v.native, x32SyscallBit|amd64Socket, wantX32)
		check("x32-io-uring-setup", v.native, x32SyscallBit|ioUringSetup, wantX32)
	}

	if got := evalDatagramFilter(t, seccompDataForABI(unix.AUDIT_ARCH_I386, i386Socket, syscall.AF_INET, syscall.SOCK_DGRAM, 0)); got != retKillProcess {
		t.Errorf("the installed filter returned 0x%x for a 32-bit socket call, want 0x%x", got, uint32(retKillProcess))
	}
	// The guard is only as good as the two facts the installed filter is
	// built with.
	for _, v := range variants {
		if v.name != runtime.GOARCH {
			continue
		}
		if nativeAuditArch != v.native || nativeHasX32ABI != v.hasX32ABI {
			t.Errorf("the installed filter is built for arch 0x%x, x32 %v; %s needs 0x%x, x32 %v", uint32(nativeAuditArch), nativeHasX32ABI, v.name, v.native, v.hasX32ABI)
		}
		if !v.hasX32ABI {
			continue
		}
		x32Socket := seccompCall(x32SyscallBit|amd64Socket, syscall.AF_INET, syscall.SOCK_DGRAM, 0)
		if got := evalDatagramFilter(t, x32Socket); got != retNoSuchSyscall {
			t.Errorf("the installed filter returned 0x%x for an x32 socket call, want 0x%x", got, uint32(retNoSuchSyscall))
		}
	}
}

// foreignGOARCH names the 32-bit ABI a kernel of the given architecture can
// offer next to its native one.
var foreignGOARCH = map[string]string{"amd64": "386", "arm64": "arm"}

// TestSecurityForeignABICannotCreateSocket runs a program built for the
// machine's 32-bit ABI inside the enforced sandbox and asserts the kernel
// stops it before it can create a UDP socket. A syscall made through that ABI
// carries another number than the native one, so a filter that only compares
// numbers lets it pass. On a machine that cannot run 32-bit programs there is
// nothing to confine; the x86-64 CI runners can, and must keep doing so.
func TestSecurityForeignABICannotCreateSocket(t *testing.T) {
	goarch, ok := foreignGOARCH[runtime.GOARCH]
	if !ok {
		t.Fatalf("no 32-bit ABI known for %s: add it to foreignGOARCH", runtime.GOARCH)
	}
	probe := testbuild.Binary(t, testbuild.Build{
		Package: "./testdata/foreign-abi-probe",
		Name:    "foreign-abi-probe",
		Env:     []string{"GOARCH=" + goarch, "CGO_ENABLED=0"},
	})

	out, err := exec.Command(probe).CombinedOutput()
	if errors.Is(err, syscall.ENOEXEC) {
		const reason = "this machine cannot run %s programs, so there is no foreign ABI to confine"
		if runtime.GOARCH == "amd64" {
			testenv.SkipOrFailCI(t, reason, goarch)
		}
		t.Skipf(reason, goarch)
	}
	if err != nil || !strings.Contains(string(out), "FOREIGN-ABI-SOCKET created") {
		t.Fatalf("outside the sandbox the %s probe did not create a socket (%v): the in-sandbox result would prove nothing\n%s", goarch, err, out)
	}

	out2, code := runInEnforcedSandbox(t, nil, probe)
	if strings.Contains(out2, "FOREIGN-ABI-SOCKET created") {
		t.Fatalf("a %s program created a UDP socket inside the sandbox (exit %d):\n%s", goarch, code, out2)
	}
	if killedBySeccomp := 128 + int(syscall.SIGSYS); code != killedBySeccomp {
		t.Fatalf("the %s program was not stopped by the seccomp filter: exit %d, want %d (SIGSYS):\n%s", goarch, code, killedBySeccomp, out2)
	}
}

// sendmmsg sends one message to addr with sendmmsg(2), which x/sys/unix does
// not wrap.
func sendmmsg(fd int, payload []byte, addr unix.Sockaddr, flags int) error {
	var name []byte
	switch a := addr.(type) {
	case *unix.SockaddrInet4:
		raw := unix.RawSockaddrInet4{Family: unix.AF_INET, Addr: a.Addr}
		binary.BigEndian.PutUint16((*[2]byte)(unsafe.Pointer(&raw.Port))[:], uint16(a.Port))
		name = unsafe.Slice((*byte)(unsafe.Pointer(&raw)), unix.SizeofSockaddrInet4)
	case *unix.SockaddrInet6:
		raw := unix.RawSockaddrInet6{Family: unix.AF_INET6, Addr: a.Addr}
		binary.BigEndian.PutUint16((*[2]byte)(unsafe.Pointer(&raw.Port))[:], uint16(a.Port))
		name = unsafe.Slice((*byte)(unsafe.Pointer(&raw)), unix.SizeofSockaddrInet6)
	default:
		return fmt.Errorf("unsupported address type %T", addr)
	}
	iov := unix.Iovec{Base: &payload[0]}
	iov.SetLen(len(payload))
	message := struct {
		header unix.Msghdr
		sent   uint32
	}{header: unix.Msghdr{Name: &name[0], Namelen: uint32(len(name)), Iov: &iov}}
	message.header.SetIovlen(1)
	_, _, errno := unix.Syscall6(unix.SYS_SENDMMSG, uintptr(fd), uintptr(unsafe.Pointer(&message)), 1, uintptr(flags), 0, 0)
	runtime.KeepAlive(name)
	runtime.KeepAlive(&iov)
	if errno != 0 {
		return errno
	}
	return nil
}
