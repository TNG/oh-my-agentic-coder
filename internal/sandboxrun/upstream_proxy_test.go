package sandboxrun

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/netproxy"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

// startCountingListener starts a TCP listener on 127.0.0.1:0 that counts
// accepted connections and immediately closes them.
func startCountingListener(t *testing.T) (net.Listener, func() int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var conns atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			c.Close()
		}
	}()
	return ln, conns.Load
}

func dialThroughOmacProxy(t *testing.T, srv *netproxy.Server, targetHost string, targetPort int) []byte {
	t.Helper()
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", srv.Port()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("omac:"+srv.Token()))
	fmt.Fprintf(conn, "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\nProxy-Authorization: %s\r\n\r\n",
		targetHost, targetPort, targetHost, targetPort, auth)
	buf := make([]byte, 4096)
	n, _ := conn.Read(buf)
	if n == 0 {
		t.Fatal("no response from omac proxy")
	}
	return buf[:n]
}

func makeProxyServer(t *testing.T, dialer netproxy.Dialer) *netproxy.Server {
	t.Helper()
	filter := netproxy.NewFilter(netproxy.FilterConfig{
		AllowDomains:        []string{"example.com"},
		AllowLoopbackOrigin: true,
		Resolve: func(_ context.Context, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	})
	srv, err := netproxy.NewServer(filter, dialer, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	// The hermetic upstream listens on a random port.
	for port := 1; port <= 65535; port++ {
		srv.AllowTunnelPorts(port)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	return srv
}

func clearProxyEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "NO_PROXY", "no_proxy"} {
		t.Setenv(k, "")
	}
}

// TestResolveUpstreamProxySchemed verifies that a proxy URL with an
// explicit http:// or https:// scheme is parsed correctly.
// http:// dials the listener in plain TCP; https:// wraps with TLS and
// must NOT send credentials to a plaintext listener.
func TestResolveUpstreamProxySchemed(t *testing.T) {
	t.Run("http_scheme", func(t *testing.T) {
		ln, connCount := startCountingListener(t)
		defer ln.Close()
		clearProxyEnv(t)
		t.Setenv("HTTPS_PROXY", "http://"+ln.Addr().String())

		p := &sandboxprofile.Profile{}
		d := resolveUpstreamProxy(p, &bytes.Buffer{}, t.Logf)
		_, isUpstream := d.(netproxy.ProxyAuthenticator)
		if !isUpstream {
			t.Fatalf("got %T, want upstream proxy dialer", d)
		}

		srv := makeProxyServer(t, d)
		resp := dialThroughOmacProxy(t, srv, "example.com", 443)
		time.Sleep(50 * time.Millisecond)
		if connCount() == 0 {
			t.Errorf("http:// upstream proxy was not contacted (response: %q)", resp)
		}
	})

	t.Run("https_scheme", func(t *testing.T) {
		ln, _ := startCountingListener(t)
		defer ln.Close()
		clearProxyEnv(t)
		t.Setenv("HTTPS_PROXY", "https://"+ln.Addr().String())

		p := &sandboxprofile.Profile{}
		d := resolveUpstreamProxy(p, &bytes.Buffer{}, t.Logf)
		_, isUpstream := d.(netproxy.ProxyAuthenticator)
		if !isUpstream {
			t.Fatalf("got %T, want upstream proxy dialer for https:// URL", d)
		}

		srv := makeProxyServer(t, d)
		// TLS handshake against a plain listener fails — the CONNECT never
		// reaches the origin, so we get a 502. That is correct: the dialer
		// attempted TLS rather than sending credentials in the clear.
		resp := dialThroughOmacProxy(t, srv, "example.com", 443)
		if bytes.Contains(resp, []byte("200")) {
			t.Errorf("https:// upstream proxy returned 200 against a plain listener: credentials were sent in plaintext\n%s", resp)
		}
	})
}

// TestResolveUpstreamProxySchemeLess verifies that a proxy URL without
// a scheme (e.g. "proxy.corp:8080" or "127.0.0.1:8080") is handled
// correctly: http:// is prepended and the dialer contacts the right host.
func TestResolveUpstreamProxySchemeLess(t *testing.T) {
	ln, connCount := startCountingListener(t)
	addr := ln.Addr().String()
	defer ln.Close()

	clearProxyEnv(t)
	t.Setenv("HTTPS_PROXY", addr)

	p := &sandboxprofile.Profile{}
	d := resolveUpstreamProxy(p, &bytes.Buffer{}, t.Logf)

	_, isUpstream := d.(netproxy.ProxyAuthenticator)
	if !isUpstream {
		t.Fatalf("got %T, want upstream proxy dialer for scheme-less %q", d, addr)
	}

	srv := makeProxyServer(t, d)
	resp := dialThroughOmacProxy(t, srv, "example.com", 443)

	time.Sleep(50 * time.Millisecond)
	if connCount() == 0 {
		t.Errorf("upstream proxy at %q was not contacted (response: %q)", addr, resp)
	}
}

// TestResolveUpstreamProxyEmpty verifies that an empty proxy value
// produces a direct dialer — not an upstream proxy dialer that would
// try to connect to "http:" (the double-prefix bug's failure mode).
func TestResolveUpstreamProxyEmpty(t *testing.T) {
	clearProxyEnv(t)

	p := &sandboxprofile.Profile{}
	d := resolveUpstreamProxy(p, &bytes.Buffer{}, t.Logf)

	_, isUpstream := d.(netproxy.ProxyAuthenticator)
	if isUpstream {
		t.Fatalf("got upstream proxy dialer for empty proxy env — should be direct dialer")
	}
}

// TestResolveUpstreamProxyEmptyDoesNotDialHttpColon is the regression
// guard for the original bug: HTTPS_PROXY="" must not produce a dialer
// that dials "http:" as a host. It launches the full omac proxy server
// with empty proxy env, sends a CONNECT, and verifies the response is
// NOT a 502 mentioning "http:" as the upstream proxy host.
func TestResolveUpstreamProxyEmptyDoesNotDialHttpColon(t *testing.T) {
	clearProxyEnv(t)

	p := &sandboxprofile.Profile{}
	d := resolveUpstreamProxy(p, &bytes.Buffer{}, t.Logf)

	srv := makeProxyServer(t, d)
	resp := dialThroughOmacProxy(t, srv, "example.com", 443)
	respStr := string(resp)

	if bytes.Contains(resp, []byte("http:")) && bytes.Contains(resp, []byte("upstream-error")) {
		t.Fatalf("response mentions 'http:' as upstream proxy — empty proxy value should not produce a dialer that dials http:\n%s", respStr)
	}
}

// TestResolveUpstreamProxyNoProxyForms verifies that every supported
// NO_PROXY form is honored end to end, from the shell's NO_PROXY (split
// on commas and trimmed by resolveUpstreamProxy) and from the grants
// file's network.no_proxy: hosts under the domain must be planned for
// direct dialing (ChainsHost false), everything else still chained.
func TestResolveUpstreamProxyNoProxyForms(t *testing.T) {
	cases := []struct {
		name    string
		env     string
		profile []string
		bypass  []string
		chain   []string
	}{
		{"leading_dot", ".example.com", nil, []string{"example.com", "svc.example.com", "a.b.example.com"}, []string{"other.test", "notexample.com"}},
		{"wildcard", "*.example.com", nil, []string{"example.com", "svc.example.com"}, []string{"other.test", "notexample.com"}},
		{"match_all", "*", nil, []string{"example.com", "other.test"}, nil},
		{"list", "foo.test, .example.com", nil, []string{"foo.test", "svc.example.com"}, []string{"other.test", "notexample.com"}},
		{"grants_file", "", []string{".example.com"}, []string{"example.com", "svc.example.com"}, []string{"other.test", "notexample.com"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			clearProxyEnv(t)
			t.Setenv("HTTPS_PROXY", "http://proxy.test:8080")
			t.Setenv("NO_PROXY", c.env)

			p := &sandboxprofile.Profile{}
			p.Network.NoProxy = c.profile
			d := resolveUpstreamProxy(p, &bytes.Buffer{}, t.Logf)

			planner, ok := d.(netproxy.TunnelPlanner)
			if !ok {
				t.Fatalf("got %T, want upstream proxy dialer implementing TunnelPlanner", d)
			}
			for _, host := range c.bypass {
				if planner.ChainsHost(host) {
					t.Errorf("ChainsHost(%q) = true, want false (host matches NO_PROXY and must bypass)", host)
				}
			}
			for _, host := range c.chain {
				if !planner.ChainsHost(host) {
					t.Errorf("ChainsHost(%q) = false, want true (outside NO_PROXY, matching is on dot boundaries)", host)
				}
			}
		})
	}
}

// TestResolveUpstreamProxyDropsUnsupportedNoProxy verifies that NO_PROXY
// entries which can never match are dropped with one warning each, from
// both sources, without failing startup, while usable entries keep
// working.
func TestResolveUpstreamProxyDropsUnsupportedNoProxy(t *testing.T) {
	cases := []struct {
		name       string
		env        string
		lowerEnv   string
		profile    []string
		wantSource string
	}{
		{"env", "10.0.0.0/8, .example.com, example.org:8443, <local>", "", nil, "the NO_PROXY environment variable"},
		{"lowercase env", "", "10.0.0.0/8, .example.com, example.org:8443, <local>", nil, "the no_proxy environment variable"},
		{"profile", "", "", []string{"10.0.0.0/8", ".example.com", "example.org:8443", "<local>"}, "network.no_proxy"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			clearProxyEnv(t)
			t.Setenv("HTTPS_PROXY", "http://proxy.test:8080")
			t.Setenv("NO_PROXY", c.env)
			t.Setenv("no_proxy", c.lowerEnv)

			p := &sandboxprofile.Profile{}
			p.Network.NoProxy = c.profile
			var stderr bytes.Buffer
			d := resolveUpstreamProxy(p, &stderr, t.Logf)

			planner, ok := d.(netproxy.TunnelPlanner)
			if !ok {
				t.Fatalf("got %T, want upstream proxy dialer implementing TunnelPlanner", d)
			}
			if planner.ChainsHost("svc.example.com") {
				t.Errorf("ChainsHost(svc.example.com) = true, want false (usable entry must survive)")
			}
			if !planner.ChainsHost("example.org") {
				t.Errorf("ChainsHost(example.org) = false, want true (port entry must be dropped)")
			}

			lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
			if len(lines) != 3 {
				t.Fatalf("got %d warning lines, want 3:\n%s", len(lines), stderr.String())
			}
			for i, entry := range []string{"10.0.0.0/8", "example.org:8443", "<local>"} {
				want := fmt.Sprintf("omac sandbox: warning: ignoring %q in %s: ", entry, c.wantSource)
				if !strings.HasPrefix(lines[i], want) {
					t.Errorf("warning %d = %q, want prefix %q", i, lines[i], want)
				}
				if !strings.HasSuffix(lines[i], "still go through the upstream proxy.") {
					t.Errorf("warning %d = %q, want it to name the effect", i, lines[i])
				}
			}
		})
	}
}
