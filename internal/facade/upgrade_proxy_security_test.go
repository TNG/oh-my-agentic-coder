package facade

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/sectest"
	"github.com/TNG/oh-my-agentic-coder/internal/testenv"
	"golang.org/x/net/websocket"
)

// The Upgrade path.
//
// Sidecar ports are bound on loopback and kept out of the sandbox's network
// grants: the facade is meant to be the only way in, which is what lets a
// sidecar hold a skill's API token in its environment. Everything the facade
// promises about that front door — the request body limit, speaking HTTP to
// the sidecar rather than arbitrary bytes — is enforced on the ordinary
// proxy path.
//
// A request carrying "Connection: upgrade", "Upgrade: websocket" and a
// "Sec-WebSocket-Key" header (see isUpgrade) takes a different path instead,
// which dials the sidecar, forwards the request, hijacks the client
// connection and splices the two together. The switch is driven purely by
// three request headers the caller chooses, so a caller opts out of the
// ordinary path simply by asking to.
//
// These tests need real loopback listeners (the facade binds one, the fake
// sidecar another) and therefore cannot run in an environment that forbids
// binding. Run the suite on a normal host or in the e2e container.

// fakeSidecar stands in for a skill's sidecar process: it records every byte
// the facade sends it and replies with a fixed, raw response.
type fakeSidecar struct {
	port  int
	reply string

	mu       sync.Mutex
	received bytes.Buffer
}

const badHandshakeReply = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"

// wsHandshake reports whether r carries the two headers a real WebSocket
// server requires before it answers 101 (RFC 6455 §4.1). It reads only the
// first Connection line, as golang.org/x/net/websocket does. It is kept
// apart from the facade's own isUpgrade so the fixtures model a third-party
// server.
func wsHandshake(r *http.Request) bool {
	return headerHasToken(r.Header.Get("Connection"), "upgrade") &&
		strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

// startSidecar listens on loopback, reads each HTTP request, then writes
// reply. When reply is a 101 Switching Protocols response it answers 101
// only if the request carries Upgrade: websocket and a Connection token of
// upgrade; otherwise it answers 400. Empty reply means answer nothing.
// startSidecar probes loopback with the skip variant because non-security
// tests use it too. A TestSecurity* caller must call sectest first, so a
// missing capability fails instead of skipping.
func startSidecar(t *testing.T, reply string) *fakeSidecar {
	t.Helper()
	testenv.RequireLoopback(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("sidecar listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	s := &fakeSidecar{port: ln.Addr().(*net.TCPAddr).Port, reply: reply}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				body, _ := io.ReadAll(req.Body)
				_ = req.Body.Close()
				req.Body = io.NopCloser(bytes.NewReader(body))
				var dump bytes.Buffer
				_ = req.Write(&dump)
				s.mu.Lock()
				s.received.Write(dump.Bytes())
				s.mu.Unlock()

				out := s.reply
				if strings.HasPrefix(out, "HTTP/1.1 101") && !wsHandshake(req) {
					out = badHandshakeReply
				}
				if out != "" {
					_, _ = io.WriteString(c, out)
				}
				buf := make([]byte, 4096)
				for {
					n, err := br.Read(buf)
					if n > 0 {
						s.mu.Lock()
						s.received.Write(buf[:n])
						s.mu.Unlock()
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return s
}

func (s *fakeSidecar) saw() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.received.String()
}

// startFacade runs a facade on loopback TCP with one route to the sidecar.
func startFacade(t *testing.T, s *fakeSidecar, maxBody int64) int {
	t.Helper()
	return startFacadeOn(t, s.port, maxBody)
}

// startFacadeOn runs a facade on loopback TCP with one route to
// upstreamPort and returns the facade's own port.
func startFacadeOn(t *testing.T, upstreamPort int, maxBody int64) int {
	t.Helper()
	f := New("", "127.0.0.1:0", []Route{{
		Mount:        "skill",
		UpstreamPort: upstreamPort,
		State:        RouteReady,
	}}, maxBody, time.Minute, "", "test")
	if err := f.Start(context.Background()); err != nil {
		t.Fatalf("facade start: %v", err)
	}
	t.Cleanup(func() { f.Close() })
	return f.TCPPort()
}

// dialFacade opens a raw connection and writes req verbatim. Raw rather than
// net/http because these tests send requests a client library would refuse
// to construct.
func dialFacade(t *testing.T, port int, req string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("dial facade: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatalf("write request: %v", err)
	}
	return c
}

// TestSecurityUpgradeProxyEnforcesBodyLimit asserts that the request body
// limit holds whether or not the caller asks for an upgrade.
//
// The limit is the facade's only backstop against a caller pushing unbounded
// data into a sidecar, and against the facade itself buffering it. If two
// request headers turn it off, it protects only callers who were not trying
// to get around it.
func TestSecurityUpgradeProxyEnforcesBodyLimit(t *testing.T) {
	sectest.RequireLoopbackListener(t)

	const limit = 100
	// A marker rather than a repeated letter: the sidecar records the whole
	// byte stream, headers included, and any header carrying the filler
	// character would inflate the count.
	const marker = "omac-body-"
	const repeats = 6 * 1024
	bodyLen := len(marker) * repeats
	body := strings.Repeat(marker, repeats)

	request := func(extraHeaders string) string {
		return "POST /skill/ingest HTTP/1.1\r\n" +
			"Host: facade\r\n" +
			fmt.Sprintf("Content-Length: %d\r\n", bodyLen) +
			extraHeaders +
			"\r\n" + body
	}

	// Control: without the upgrade headers the limit holds. It is the same
	// request, the same body, the same route — the only difference below is
	// two headers, which is exactly the point being made.
	t.Run("plain request is limited", func(t *testing.T) {
		s := startSidecar(t, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
		port := startFacade(t, s, limit)
		c := dialFacade(t, port, request(""))
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.ReadAll(c)
		time.Sleep(100 * time.Millisecond)

		if got := strings.Count(s.saw(), marker) * len(marker); got > limit {
			t.Fatalf("the sidecar received %d body bytes through the ordinary path with a %d-byte limit: the limit is not enforced anywhere, so this test cannot show it being bypassed", got, limit)
		}
	})

	s := startSidecar(t, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
	port := startFacade(t, s, limit)
	c := dialFacade(t, port, request("Connection: upgrade\r\nUpgrade: websocket\r\n"))
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.ReadAll(c)
	time.Sleep(200 * time.Millisecond)

	if got := strings.Count(s.saw(), marker) * len(marker); got > limit {
		t.Errorf("the sidecar received %d body bytes despite a %d-byte limit: adding \"Connection: upgrade\" and \"Upgrade: websocket\" to any request switches the limit off", got, limit)
	}
}

// TestSecurityUpgradeProxyRequiresSwitchingProtocols asserts that the facade
// only starts splicing raw bytes once the sidecar has actually agreed to an
// upgrade by answering 101.
//
// Without that check the facade is a plain TCP tunnel to a sidecar port on
// request: the caller asks for an upgrade, the sidecar declines or says
// nothing, and the bytes flow anyway. Sidecar ports are withheld from the
// sandbox precisely so that only well-formed HTTP reaches them through the
// facade, and any sidecar speaking a non-HTTP protocol is then addressable
// directly at the byte level.
func TestSecurityUpgradeProxyRequiresSwitchingProtocols(t *testing.T) {
	sectest.RequireLoopbackListener(t)

	const probe = "PING\r\nnot-http\r\n"

	upgradeRequest := "GET /skill/socket HTTP/1.1\r\n" +
		"Host: facade\r\n" +
		"Connection: upgrade\r\n" +
		"Upgrade: websocket\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"\r\n"

	// Control: a sidecar that does agree to the upgrade still gets its bytes
	// spliced. Proves the harness can drive a working upgrade, so the
	// failure below is the missing check and not a broken fixture.
	t.Run("accepted upgrade still splices", func(t *testing.T) {
		s := startSidecar(t, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		port := startFacade(t, s, 0)
		c := dialFacade(t, port, upgradeRequest)
		time.Sleep(100 * time.Millisecond)
		if _, err := io.WriteString(c, probe); err != nil {
			t.Fatalf("write post-handshake bytes: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
		if !strings.Contains(s.saw(), probe) {
			t.Fatal("an accepted upgrade did not splice: the fixture cannot drive an upgrade at all, so the assertion below proves nothing")
		}
	})

	// The sidecar refuses the upgrade with an ordinary response.
	s := startSidecar(t, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	port := startFacade(t, s, 0)
	c := dialFacade(t, port, upgradeRequest)
	time.Sleep(100 * time.Millisecond)
	// A refused write is the property holding, not a test error: once the
	// facade stops splicing it closes the client connection.
	_, _ = io.WriteString(c, probe)
	time.Sleep(200 * time.Millisecond)

	if strings.Contains(s.saw(), probe) {
		t.Errorf("raw bytes %q reached the sidecar although it never answered 101: the facade is an on-demand TCP tunnel to a port the sandbox is not allowed to reach", probe)
	}
}

// upgradeThroughFacade sends a WebSocket handshake with the given Connection
// value through the facade and returns the facade's response.
func upgradeThroughFacade(t *testing.T, s *fakeSidecar, connection string) *http.Response {
	t.Helper()
	c := dialFacade(t, startFacade(t, s, 0), "GET /skill/live/7 HTTP/1.1\r\n"+
		"Host: facade\r\n"+
		"Connection: "+connection+"\r\n"+
		"Upgrade: websocket\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"+
		"Sec-WebSocket-Version: 13\r\n"+
		"\r\n")
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("read facade response: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status %d, want 101 (%s); sidecar saw:\n%s", resp.StatusCode, bytes.TrimSpace(body), s.saw())
	}
	return resp
}

func assertHandshakeHeaders(t *testing.T, resp *http.Response) {
	t.Helper()
	if got := resp.Header.Values("Connection"); len(got) != 1 || !strings.EqualFold(got[0], "upgrade") {
		t.Errorf("facade 101 Connection = %q, want exactly Upgrade", got)
	}
	if got := resp.Header.Values("Upgrade"); len(got) != 1 || !strings.EqualFold(got[0], "websocket") {
		t.Errorf("facade 101 Upgrade = %q, want exactly websocket", got)
	}
}

// TestUpgradeForwardsHandshakeHeaders asserts that the sidecar receives
// exactly "Connection: Upgrade" and "Upgrade: websocket" whatever other
// Connection tokens the client sent, and that the 101 carries them back.
func TestUpgradeForwardsHandshakeHeaders(t *testing.T) {
	sectest.RequireLoopbackListener(t)

	for _, connection := range []string{"Upgrade", "keep-alive, Upgrade", "close, Upgrade"} {
		t.Run(connection, func(t *testing.T) {
			s := startSidecar(t, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			assertHandshakeHeaders(t, upgradeThroughFacade(t, s, connection))

			saw := strings.ToLower(s.saw())
			if !strings.Contains(saw, "upgrade: websocket") {
				t.Errorf("sidecar request missing Upgrade: websocket:\n%s", saw)
			}
			if strings.Count(saw, "connection:") != 1 || !strings.Contains(saw, "connection: upgrade\r\n") {
				t.Errorf("sidecar request must carry exactly one Connection: Upgrade line:\n%s", saw)
			}
		})
	}
}

// TestUpgradeRestoresHandshakeHeadersOnBare101 covers a sidecar that answers
// 101 without Connection and Upgrade: the facade still sends both to the
// client, which would otherwise reject the handshake (RFC 6455 §4.1).
func TestUpgradeRestoresHandshakeHeadersOnBare101(t *testing.T) {
	sectest.RequireLoopbackListener(t)

	s := startSidecar(t, "HTTP/1.1 101 Switching Protocols\r\n\r\n")
	assertHandshakeHeaders(t, upgradeThroughFacade(t, s, "Upgrade"))
}

// TestWebSocketEchoThroughFacade drives a real golang.org/x/net/websocket
// server behind the facade: handshake plus one echoed text frame.
func TestWebSocketEchoThroughFacade(t *testing.T) {
	sectest.RequireLoopbackListener(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	mux := http.NewServeMux()
	mux.Handle("/echo", websocket.Handler(func(ws *websocket.Conn) {
		var msg string
		if err := websocket.Message.Receive(ws, &msg); err != nil {
			return
		}
		_ = websocket.Message.Send(ws, msg)
	}))
	srv := &http.Server{Handler: mux}
	t.Cleanup(func() { _ = srv.Close() })
	go func() { _ = srv.Serve(ln) }()

	port := startFacadeOn(t, ln.Addr().(*net.TCPAddr).Port, 0)

	origin := "http://127.0.0.1"
	url := fmt.Sprintf("ws://127.0.0.1:%d/skill/echo", port)
	ws, err := websocket.Dial(url, "", origin)
	if err != nil {
		t.Fatalf("websocket dial through facade: %v", err)
	}
	t.Cleanup(func() { _ = ws.Close() })

	const payload = "omac-ws-echo"
	if err := websocket.Message.Send(ws, payload); err != nil {
		t.Fatalf("send: %v", err)
	}
	var got string
	if err := websocket.Message.Receive(ws, &got); err != nil {
		t.Fatalf("receive: %v", err)
	}
	if got != payload {
		t.Errorf("echoed %q, want %q", got, payload)
	}
}
