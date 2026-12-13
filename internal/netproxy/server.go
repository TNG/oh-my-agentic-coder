package netproxy

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/intent"
	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
)

// connectTimeout bounds the upstream dial (and the early DNS resolve).
// It is a var, not a const, only so tests can shorten it. The
// interactive prompt is bounded separately by prompt_timeout_secs and
// must never share this deadline — see checkAndDial.
var connectTimeout = 30 * time.Second

// sandboxDenyHeader marks deny responses as originating from the omac
// sandbox (not the destination server), so both humans and agents can
// tell a policy denial from a real upstream 403.
const sandboxDenyHeader = "X-Omac-Sandbox: denied\r\n"

// intentHintHeader is the response-header name carrying the intent remedy
// hint on a prompt-driven denial. An HTTPS/CONNECT client discards the deny
// body, so the hint rides here too — readable without a follow-up
// GET /sandbox/intent by any tooling that surfaces proxy headers. Only the
// authoritative, single-line-ASCII hint constants are ever emitted here; the
// agent-supplied intent reason is body-only (see intentHintFor).
const intentHintHeader = "X-Omac-Intent-Hint"

// intentHintFor returns the authoritative hint for a prompt-driven denial,
// or "" when the denial is not intent-related. It mirrors the state machine
// of the GET /sandbox/intent lookup so the two channels agree:
//   - needs_intent (the user clicked "Explain more") -> explain-more hint,
//     regardless of whether a reason was already on file;
//   - a plain deny with a reason on file -> the user reviewed a declared
//     intent and declined it, so tell the agent not to retry;
//   - anything else (undeclared deny, policy/allowlist deny) -> no hint,
//     since inviting a retry there would loop or is irrelevant.
func intentHintFor(v Verdict) string {
	switch {
	case strings.Contains(v.Reason, "needs_intent"):
		return intent.HintExplainMore
	case strings.Contains(v.Reason, "prompt:deny") && strings.TrimSpace(v.IntentReason) != "":
		return intent.HintDeclared
	default:
		return ""
	}
}

// denyHeaders builds the extra response headers for a filtered denial. Every
// denial is marked as sandbox-originated; a prompt-driven intent denial also
// carries the hint. Only the static hint constant is placed here — never the
// agent-supplied reason, which may contain CR/LF and is delivered in the body.
func denyHeaders(v Verdict) string {
	if hint := intentHintFor(v); hint != "" {
		return sandboxDenyHeader + intentHintHeader + ": " + hint + "\r\n"
	}
	return sandboxDenyHeader
}

// denyBody renders the body for a Deny verdict. Not every Deny is a policy
// decision, and the remedy has to match the cause, so the body is chosen per
// reason class:
//
//   - "Explain more" at the prompt: the state-aware intent hint inline, plus
//     the agent's own declared reason, so no second GET /sandbox/intent is
//     needed to assemble the remedy.
//   - a declined declared intent: the user reviewed the reason and said no.
//   - resolution failure: the name never resolved, so no policy knob applies —
//     the fix is DNS/reachability.
//   - hard deny (metadata hostnames, link-local addresses): checked before any
//     rule in Filter.Check, so allow_domain cannot override it and must not be
//     offered.
//   - everything else: a real policy denial, attributed to the sandbox and
//     pointing at the knobs that change it.
//
// The registry note is appended wherever a retry is the right move. It is
// deliberately absent from the declined-intent branch: that hint tells the
// agent not to retry, and install guidance there would invite the very loop
// the decision closed.
func denyBody(host string, v Verdict) string {
	prior := ""
	if r := sanitizeReason(v.IntentReason); r != "" {
		prior = fmt.Sprintf("\nYour declared intent on file: %q\n", r)
	}
	switch {
	case strings.Contains(v.Reason, "needs_intent"):
		return fmt.Sprintf("omac sandbox: access to %q was DENIED — the user asked for more explanation.\n\n%s\n%s%s",
			host, intent.HintExplainMore, prior, registryDenyHint(host, v.Reason))

	case strings.Contains(v.Reason, "prompt:deny") && prior != "":
		return fmt.Sprintf("omac sandbox: access to %q was DENIED — the user reviewed your declared intent and declined it.\n\n%s\n%s",
			host, intent.HintDeclared, prior)

	case strings.Contains(v.Reason, "dns resolution failed"):
		return fmt.Sprintf(`omac sandbox: access to %q was refused because the name did not resolve.

This response comes from the omac sandbox proxy, not from %s.
The sandbox network policy did not reject it — resolution failed before
any rule was consulted, so no sandbox setting changes this.

To fix this:
  - check the hostname for typos,
  - check that the name resolves from this machine (private and
    VPN-scoped names need the VPN connected),
  - check the DNS servers reachable from the sandbox.
%s`, host, host, registryDenyHint(host, v.Reason))

	case strings.HasPrefix(v.Reason, "session"):
		return fmt.Sprintf(`omac sandbox: access to %q was DENIED BY THE SANDBOX network policy (%s).

This response comes from the omac sandbox proxy, not from %s.
The destination was never contacted.

The user denied this destination for the rest of this session at the
network prompt. The choice is held in memory only — no profile or
policy file contains it, and editing one will not lift it. It also
suppresses further prompts for this host, so retrying is pointless.

To lift it, restart the sandbox and choose Allow at the prompt.
%s`, host, v.Reason, host, registryDenyHint(host, v.Reason))

	case strings.HasPrefix(v.Reason, "hard-deny"):
		return fmt.Sprintf(`omac sandbox: access to %q was DENIED BY THE SANDBOX built-in guard (%s).

This response comes from the omac sandbox proxy, not from %s.
The destination was never contacted.

Cloud-metadata hostnames and link-local addresses are blocked before any
rule is consulted, so this cannot be overridden by a sandbox profile.
If the host is not meant to be an internal address, check your DNS and
/etc/hosts for an entry pointing it at a link-local range.
%s`, host, v.Reason, host, registryDenyHint(host, v.Reason))

	default:
		return fmt.Sprintf(`omac sandbox: access to %q was DENIED BY THE SANDBOX network policy (%s).

This response comes from the omac sandbox proxy, not from %s.
The destination was never contacted.

To allow this host, either:
  - answer "Allow" in the network prompt (if enabled),
  - add it to network.allow_domain in your sandbox profile
    (%s),
  - or remove a matching deny entry from network.deny_domain or the
    <profile>.pages.json learned-policy file.
%s`, host, v.Reason, host, pathutil.SandboxProfileHint("<profile>.json"), registryDenyHint(host, v.Reason))
	}
}

// sanitizeReason makes an agent-supplied intent reason safe to embed in the
// deny body: CR/LF collapse to spaces so it cannot forge extra lines, and
// surrounding whitespace is trimmed.
func sanitizeReason(s string) string {
	return strings.TrimSpace(strings.NewReplacer("\r", " ", "\n", " ").Replace(s))
}

// upstreamErrorBody renders the body for an upstream-proxy error. It
// attributes the failure to the omac sandbox proxy (never the
// destination) and provides actionable fix guidance.
func upstreamErrorBody(proxyHost, statusLine string) string {
	if statusLine != "" {
		return fmt.Sprintf(`omac sandbox: upstream proxy %q rejected the tunnel (%s).

This error comes from the omac sandbox proxy, not from the destination.
The upstream proxy was contacted but refused the CONNECT.

To fix this:
  - verify the upstream proxy URL and credentials in your sandbox profile
  - check that the upstream proxy allows CONNECT to the target host:port
`, proxyHost, statusLine)
	}
	return fmt.Sprintf(`omac sandbox: could not connect to upstream proxy %q.

This error comes from the omac sandbox proxy.
The upstream proxy was unreachable.

To fix this:
  - verify the upstream proxy URL in your sandbox profile or HTTPS_PROXY env var
  - check that the upstream proxy host is reachable from this machine
`, proxyHost)
}

// upstreamFailureResponse renders the header and body for a dial that
// failed *after* the host was allowed. A registry hint, when one
// applies, is appended to the body rather than left to the log:
// diagnostics go to the sandbox log in omac's state directory (default
// ~/.local/state/omac/sandbox.log) whenever stderr is
// a terminal, so the response is the only channel the requesting agent
// can read.
func upstreamFailureResponse(host string, err error) (header, body string) {
	var ue *UpstreamError
	if errors.As(err, &ue) {
		header = "X-Omac-Sandbox: upstream-error\r\n"
		body = upstreamErrorBody(ue.ProxyHost, ue.StatusLine)
	} else {
		body = fmt.Sprintf("upstream dial failed: %v\n", err)
	}
	if hint := registryUpstreamHint(host); hint != "" {
		body += hint
	}
	return header, body
}

// Server is the filtering proxy. It binds 127.0.0.1:0 and serves
// CONNECT tunnels (HTTPS) and absolute-URI forwarding (plain HTTP).
type Server struct {
	filter *Filter
	dialer Dialer
	token  string
	ln     net.Listener
	logf   func(format string, args ...any)

	// tunnelPorts are the ports CONNECT may reach (DefaultTunnelPorts
	// plus AllowTunnelPorts). Set before Start.
	tunnelPorts map[int]bool

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
}

// DefaultTunnelPorts are the ports a CONNECT tunnel may reach without
// configuration: HTTPS, and 80 for WebSocket and other clients that
// tunnel plain HTTP. A tunnel carries any protocol, and the approval
// dialog asks about a host, not a port, so other ports (SSH, SMTP,
// databases) need the profile's say-so.
var DefaultTunnelPorts = []int{80, 443}

// NewServer creates a proxy with a fresh 256-bit session token.
func NewServer(filter *Filter, dialer Dialer, logf func(string, ...any)) (*Server, error) {
	tok := make([]byte, 32)
	if _, err := rand.Read(tok); err != nil {
		return nil, fmt.Errorf("generate proxy token: %w", err)
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	s := &Server{
		filter:      filter,
		dialer:      dialer,
		token:       hex.EncodeToString(tok),
		logf:        logf,
		conns:       map[net.Conn]struct{}{},
		tunnelPorts: map[int]bool{},
	}
	s.AllowTunnelPorts(DefaultTunnelPorts...)
	return s, nil
}

// AllowTunnelPorts lets CONNECT reach ports beyond DefaultTunnelPorts.
// Call it before Start.
func (s *Server) AllowTunnelPorts(ports ...int) {
	for _, p := range ports {
		s.tunnelPorts[p] = true
	}
}

func (s *Server) allowedTunnelPorts() string {
	ports := make([]int, 0, len(s.tunnelPorts))
	for p := range s.tunnelPorts {
		ports = append(ports, p)
	}
	slices.Sort(ports)
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ", ")
}

// Start binds the loopback listener and serves in a goroutine.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("bind proxy listener: %w", err)
	}
	s.ln = ln
	go s.acceptLoop()
	return nil
}

// Port returns the bound port (after Start).
func (s *Server) Port() int {
	if s.ln == nil {
		return 0
	}
	return s.ln.Addr().(*net.TCPAddr).Port
}

// Token returns the session token.
func (s *Server) Token() string { return s.token }

// ProxyURL is the value for HTTP_PROXY/HTTPS_PROXY: the token rides in
// the userinfo so standard clients send Proxy-Authorization.
func (s *Server) ProxyURL() string {
	return fmt.Sprintf("http://omac:%s@127.0.0.1:%d", s.token, s.Port())
}

// EnvVars returns the proxy environment for the sandboxed child.
func (s *Server) EnvVars() map[string]string {
	u := s.ProxyURL()
	return map[string]string{
		"HTTP_PROXY":  u,
		"HTTPS_PROXY": u,
		"http_proxy":  u,
		"https_proxy": u,
		"NO_PROXY":    "localhost,127.0.0.1,::1",
		"no_proxy":    "localhost,127.0.0.1,::1",
	}
}

// Close stops the listener and tears down active tunnels.
func (s *Server) Close() {
	s.mu.Lock()
	s.closed = true
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	if s.ln != nil {
		_ = s.ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
}

func (s *Server) acceptLoop() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return // listener closed
		}
		s.track(conn, true)
		go func() {
			defer s.track(conn, false)
			defer conn.Close()
			s.handle(conn)
		}()
	}
}

func (s *Server) track(c net.Conn, add bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if add {
		if s.closed {
			_ = c.Close()
			return
		}
		s.conns[c] = struct{}{}
		return
	}
	delete(s.conns, c)
}

// handle reads one request head and dispatches CONNECT vs forward.
func (s *Server) handle(conn net.Conn) {
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if !s.authorized(req) {
		s.logf("omac sandbox: net DENY %s (missing/invalid proxy token)", req.Host)
		writeRawResponse(conn, http.StatusProxyAuthRequired, "Proxy-Authenticate: Basic realm=\"omac\"\r\n",
			"proxy authentication required\n")
		return
	}
	if req.Method == http.MethodConnect {
		s.handleConnect(conn, req)
		return
	}
	s.handleForward(conn, br, req)
}

// authorized validates the session token from Proxy-Authorization
// (Basic user:token) constant-time.
func (s *Server) authorized(req *http.Request) bool {
	h := req.Header.Get("Proxy-Authorization")
	if h == "" {
		return false
	}
	parts := strings.SplitN(h, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Basic") {
		return false
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(parts[1]))
	if err != nil {
		return false
	}
	creds := string(dec)
	colon := strings.IndexByte(creds, ':')
	if colon < 0 {
		return false
	}
	pass := creds[colon+1:]
	if len(pass) != len(s.token) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(pass), []byte(s.token)) == 1
}

// admit runs the network filter for host:port, resolving locally only
// when the connection will be dialed directly. Hosts routed through an
// upstream proxy are admitted on the hostname (the proxy does its own DNS
// for any name it receives), but when ResolveOnCheckHost is set the
// hostname is also resolved locally so the resolved IPs can be pinned and
// handed to the dialer: the dialer CONNECTs to the literal IP, so the
// address the upstream proxy connects to is the address that was checked.
// Returns the verdict and the pinned addrs to dial (nil when no addresses
// were resolved, e.g. an internal-only host admitted by an allow rule
// without ResolveOnCheckHost).
func (s *Server) admit(ctx context.Context, host string, port int) (Verdict, []netip.Addr) {
	if planner, ok := s.dialer.(TunnelPlanner); ok && planner.ChainsHost(host) {
		return s.filter.checkHostPinned(ctx, host, port)
	}
	return s.filter.Check(ctx, host, port)
}

// handleConnect filters and splices a raw TCP tunnel. TLS bytes pass
// through untouched.
func (s *Server) handleConnect(conn net.Conn, req *http.Request) {
	host, port, err := splitConnectTarget(req.Host)
	if err != nil {
		writeRawResponse(conn, http.StatusBadRequest, "", "malformed CONNECT target\n")
		return
	}
	// Loopback CONNECTs are refused: in-sandbox loopback traffic goes
	// direct via open_port, not through the proxy.
	if isLoopbackHost(host) {
		writeRawResponse(conn, http.StatusForbidden, sandboxDenyHeader,
			fmt.Sprintf("omac sandbox: CONNECT to loopback %q refused by the sandbox (loopback traffic must use a granted open_port, not the proxy)\n", host))
		return
	}
	// The port is checked first, so a refused port never asks the user
	// about the host.
	if !s.tunnelPorts[port] {
		s.filter.log(host, port, Verdict{Decision: Deny, Reason: "port not allowed for tunnels"})
		writeRawResponse(conn, http.StatusForbidden, sandboxDenyHeader, fmt.Sprintf(
			"omac sandbox: CONNECT to %s:%d refused: tunnels through the proxy may reach ports %s only. "+
				"To allow port %d, the user can add it to network.tunnel_ports in the sandbox profile.\n",
			host, port, s.allowedTunnelPorts(), port))
		return
	}
	upstream, verdict, err := s.checkAndDial(clientSourceCtx(conn), host, port)
	if verdict.Decision != Allow {
		writeRawResponse(conn, http.StatusForbidden, denyHeaders(verdict), denyBody(host, verdict))
		return
	}
	if err != nil {
		if hint := registryUpstreamHint(host); hint != "" {
			s.logf("omac sandbox: %s", flattenForLog(hint))
		}
		var ue *UpstreamError
		if errors.As(err, &ue) {
			s.logf("omac sandbox: upstream error: %v", err)
		}
		header, body := upstreamFailureResponse(host, err)
		writeRawResponse(conn, http.StatusBadGateway, header, body)
		return
	}
	defer upstream.Close()
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	splice(conn, upstream)
}

// checkAndDial runs the filter — which may block on the interactive
// prompt for up to prompt_timeout_secs — and, on Allow, dials the
// upstream tunnel on a *fresh* connectTimeout deadline. The two phases
// use independent deadlines on purpose: a slow human approval must not
// spend the dial budget, or a granted host would fail on an
// already-expired context. verdict is always meaningful; upstream/err
// are only set when the verdict is Allow.
func (s *Server) checkAndDial(base context.Context, host string, port int) (net.Conn, Verdict, error) {
	// The check phase runs in its own scope so checkCancel is deferred
	// (fires even if the filter panics) yet still releases the check
	// context before the dial phase begins. It derives from base so the
	// per-connection ClientSource reaches the prompt.
	verdict, addrs := func() (Verdict, []netip.Addr) {
		checkCtx, checkCancel := context.WithTimeout(base, connectTimeout)
		defer checkCancel()
		return s.admit(checkCtx, host, port)
	}()
	if verdict.Decision != Allow {
		return nil, verdict, nil
	}
	dialCtx, dialCancel := context.WithTimeout(context.Background(), connectTimeout)
	defer dialCancel()
	upstream, err := s.dialer.DialTunnel(dialCtx, host, port, addrs)
	return upstream, verdict, err
}

// handleForward proxies a plain-HTTP absolute-URI request, streaming
// the response (SSE-safe: no buffering beyond the kernel socket).
func (s *Server) handleForward(conn net.Conn, br *bufio.Reader, req *http.Request) {
	if !req.URL.IsAbs() {
		writeRawResponse(conn, http.StatusBadRequest, "", "absolute-URI required on a proxy\n")
		return
	}
	if !strings.EqualFold(req.URL.Scheme, "http") {
		writeRawResponse(conn, http.StatusBadRequest, "", "only http:// forwarding is supported (use CONNECT for TLS)\n")
		return
	}
	host := req.URL.Hostname()
	port := 80
	if p := req.URL.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			port = n
		}
	}
	if isLoopbackHost(host) {
		writeRawResponse(conn, http.StatusForbidden, sandboxDenyHeader,
			fmt.Sprintf("omac sandbox: forward to loopback %q refused by the sandbox (loopback traffic must use a granted open_port, not the proxy)\n", host))
		return
	}
	upstream, verdict, err := s.checkAndDial(clientSourceCtx(conn), host, port)
	if verdict.Decision != Allow {
		writeRawResponse(conn, http.StatusForbidden, denyHeaders(verdict), denyBody(host, verdict))
		return
	}
	if err != nil {
		if hint := registryUpstreamHint(host); hint != "" {
			s.logf("omac sandbox: %s", flattenForLog(hint))
		}
		var ue *UpstreamError
		if errors.As(err, &ue) {
			s.logf("omac sandbox: upstream error: %v", err)
		}
		header, body := upstreamFailureResponse(host, err)
		writeRawResponse(conn, http.StatusBadGateway, header, body)
		return
	}
	defer upstream.Close()

	// Strip hop-by-hop proxy headers. Proxy-Authorization carries the
	// child's omac session token and must never reach an upstream proxy
	// or the origin; it is re-added below with the upstream's own creds
	// when the dialer is an upstream-proxy dialer.
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	req.RequestURI = ""
	outReq := req.Clone(context.Background())
	// Signal to the origin that we will not reuse this connection.
	// This makes the origin close its end after the response, which
	// terminates the response stream cleanly without raw splicing.
	outReq.Header.Set("Connection", "close")
	outReq.Close = true

	// Upstream-proxy path: forward in absolute-URI form and attach the
	// upstream's Proxy-Authorization — but only when the connection
	// actually terminates at the upstream proxy, not at the origin.
	// ChainsHost distinguishes the two cases: NO_PROXY and direct dialers
	// both return false, meaning the connection goes straight to the origin
	// and must never carry the proxy credential.
	planner, isChained := s.dialer.(TunnelPlanner)
	if isChained && planner.ChainsHost(host) {
		if pa, ok := s.dialer.(ProxyAuthenticator); ok {
			if h := pa.ProxyAuthHeader(); h != "" {
				outReq.Header.Set("Proxy-Authorization", h)
			}
		}
		// Keep absolute-URI so the upstream proxy knows the destination.
	} else {
		outReq.URL.Scheme = ""
		outReq.URL.Host = ""
	}
	if err := outReq.Write(upstream); err != nil {
		return
	}

	// Parse the response head so we can inject Connection: close before
	// forwarding it to the client. This tells the client the connection
	// will not be reused, preventing request pipelining on this socket.
	upstreamBr := bufio.NewReader(upstream)
	resp, err := http.ReadResponse(upstreamBr, outReq)
	if err != nil {
		return
	}
	resp.Header.Set("Connection", "close")
	resp.Close = true

	// Track upstream so s.Close() can tear it down, which unblocks
	// resp.Write when it is blocked reading a streaming response body.
	s.track(upstream, true)
	defer s.track(upstream, false)

	// Stream head+body upstream→client only. resp.Write reads from
	// resp.Body (the upstream) and writes to conn — no bytes flow from
	// conn to upstream, so a pipelined second request is never forwarded.
	_ = resp.Write(conn)
	resp.Body.Close()
}

// maxParallelDials caps how many pinned addresses are dialed at once.
// RFC 8305 recommends racing only a small number of connection attempts
// concurrently rather than an unbounded fan-out.
const maxParallelDials = 8

// dialPinned connects to the already-resolved addresses, racing them
// concurrently (Happy Eyeballs, RFC 8305) rather than in strict order.
// Only the pre-resolved IPs are dialed, so DNS pinning (anti-rebinding)
// is preserved — but a dead address family (e.g. an AAAA that resolves
// yet has no route) can no longer stall the whole connection ahead of a
// working address. The first successful connection wins; the losing
// dials are cancelled and any that still connected are closed.
// dialPinned connects to the already-resolved addresses. allowLoopback is a
// test seam: production always passes false; test helpers that route traffic
// through a local 127.0.0.1 origin pass true via NewDirectDialerAllowLoopback.
func dialPinned(ctx context.Context, addrs []netip.Addr, port int, allowLoopback bool) (net.Conn, error) {
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no addresses")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		conn net.Conn
		err  error
	}
	ch := make(chan result, len(addrs))
	sem := make(chan struct{}, maxParallelDials)
	for _, a := range addrs {
		// Pre-dial safety check: re-validate every address immediately
		// before connecting so dialPinned is safe by construction for any
		// caller, regardless of how the filter was configured.
		if !allowLoopback || !isHostLocal(a) {
			if reason, denied := hardDeniedAddr(a); denied {
				ch <- result{nil, fmt.Errorf("dial refused: %s", reason)}
				continue
			}
		}
		addr := net.JoinHostPort(a.String(), strconv.Itoa(port))
		go func() {
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				ch <- result{nil, ctx.Err()}
				return
			}
			var d net.Dialer
			conn, err := d.DialContext(ctx, "tcp", addr)
			ch <- result{conn, err}
		}()
	}
	var winner net.Conn
	var lastErr error
	for range addrs {
		r := <-ch
		switch {
		case r.err != nil:
			lastErr = r.err
		case winner == nil:
			winner = r.conn
			cancel() // let the remaining in-flight dials bail out fast
		default:
			_ = r.conn.Close() // connected but lost the race
		}
	}
	if winner != nil {
		return winner, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no addresses")
	}
	return nil, lastErr
}

// splice copies bytes in both directions until either side closes.
func splice(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(a, b); halfClose(a); done <- struct{}{} }()
	go func() { _, _ = io.Copy(b, a); halfClose(b); done <- struct{}{} }()
	<-done
	<-done
}

func halfClose(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
		return
	}
	_ = c.Close()
}

func splitConnectTarget(target string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid port %q", portStr)
	}
	host = NormalizeHost(host)
	if err := validateHostname(host); err != nil {
		return "", 0, err
	}
	return host, port, nil
}

// validateHostname rejects hostnames that are malformed after normalization.
// IP literals are exempt — net.SplitHostPort already strips brackets from
// IPv6 and netip.ParseAddr accepts the result. Non-canonical IPv4 spellings
// that netip.ParseAddr rejects but libc's inet_aton decodes (hex, octal,
// abbreviated forms) are also rejected so they never enter the DNS path,
// where a resolver that honours inet_aton would connect to the decoded
// address, bypassing every address-level check.
func validateHostname(host string) error {
	if _, err := netip.ParseAddr(host); err == nil {
		return nil // IP literal, not a DNS name
	}
	if _, ok := inetAtonDecode(host); ok {
		return fmt.Errorf("non-canonical IPv4 spelling")
	}
	if len(host) > 253 {
		return fmt.Errorf("hostname too long")
	}
	labels := strings.Split(host, ".")
	for _, l := range labels {
		if l == "" {
			return fmt.Errorf("hostname has empty label")
		}
		if len(l) > 63 {
			return fmt.Errorf("hostname label too long")
		}
		for _, c := range l {
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return fmt.Errorf("hostname has invalid character %q", c)
			}
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return fmt.Errorf("hostname label begins or ends with hyphen")
		}
	}
	return nil
}

// inetAtonDecode attempts to decode s as an IPv4 address using inet_aton
// rules, which accept hex (0x prefix), octal (0 prefix), and abbreviated
// forms (1-4 dot-separated parts) that netip.ParseAddr rejects. Canonical
// dotted-decimal is handled by the caller via netip.ParseAddr before this
// function is reached, so any successful decode here is a non-canonical
// spelling. Returns false if s is not a valid inet_aton address (including
// any non-numeric label, which covers ordinary hostnames).
func inetAtonDecode(s string) (netip.Addr, bool) {
	parts := strings.Split(s, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return netip.Addr{}, false
	}
	var vals [4]uint64
	for i, p := range parts {
		if p == "" {
			return netip.Addr{}, false
		}
		v, err := strconv.ParseUint(p, 0, 32)
		if err != nil {
			return netip.Addr{}, false
		}
		vals[i] = v
	}
	var addr uint32
	switch len(parts) {
	case 1:
		addr = uint32(vals[0])
	case 2:
		// a.b: a is the first byte, b is the remaining 24 bits (inet_aton).
		if vals[0] > 255 || vals[1] > 0xffffff {
			return netip.Addr{}, false
		}
		addr = uint32(vals[0])<<24 | uint32(vals[1])
	case 3:
		// a.b.c: a and b are the first two bytes, c is 16 bits (inet_aton).
		if vals[0] > 255 || vals[1] > 255 || vals[2] > 0xffff {
			return netip.Addr{}, false
		}
		addr = uint32(vals[0])<<24 | uint32(vals[1])<<16 | uint32(vals[2])
	case 4:
		for i := range parts {
			if vals[i] > 255 {
				return netip.Addr{}, false
			}
		}
		addr = uint32(vals[0])<<24 | uint32(vals[1])<<16 | uint32(vals[2])<<8 | uint32(vals[3])
	}
	return netip.AddrFrom4([4]byte{byte(addr >> 24), byte(addr >> 16), byte(addr >> 8), byte(addr)}), true
}

// IsLoopbackHost reports whether the host string names a local destination.
// It is called on the raw value from the CONNECT/forward request before DNS,
// so it must catch every syntactic variant: trailing dots, unspecified addrs,
// non-canonical IPv4 spellings that inet_aton decodes to loopback, and
// embedded-IPv4 spellings whose destination is local. This runtime refusal
// guard includes embedded link-local addresses, not only loopback/unspecified.
func IsLoopbackHost(host string) bool {
	h := NormalizeHost(host) // strips trailing dots, lowercases
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		if isHostLocal(ip) {
			return true
		}
		// An embedded-IPv4 spelling names the embedded destination; a
		// loopback, unspecified, or link-local destination is local in
		// every spelling that carries it.
		if v4, ok := embeddedIPv4(ip); ok {
			return isHostLocal(v4) || isLinkLocal(v4)
		}
		return false
	}
	// Catch spellings like 0x7f.0.0.1 or 2130706433 that netip.ParseAddr
	// rejects but libc's inet_aton decodes to 127.0.0.1.
	if ip, ok := inetAtonDecode(h); ok {
		return isHostLocal(ip)
	}
	return false
}

func isLoopbackHost(host string) bool { return IsLoopbackHost(host) }

// writeRawResponse emits a minimal HTTP/1.1 response on a raw conn.
func writeRawResponse(conn net.Conn, status int, extraHeaders, body string) {
	fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\n%sContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), extraHeaders, len(body), body)
}
