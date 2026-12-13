package guest

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/microvm/memnet"
)

// fakeProxy answers one CONNECT: it records the request, then either
// refuses or echoes the tunnel's bytes back in upper case.
func fakeProxy(t *testing.T, n *memnet.Net, refuse bool) <-chan *http.Request {
	t.Helper()
	ln, err := n.Listen("tcp", "127.0.0.1:3128")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	reqs := make(chan *http.Request, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		reqs <- req
		if refuse {
			io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 18\r\n\r\nhost not approved\n")
			return
		}
		io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		line, _ := br.ReadString('\n')
		io.WriteString(c, strings.ToUpper(line))
	}()
	return reqs
}

func TestConnectTunnelsThroughTheProxy(t *testing.T) {
	n := memnet.New()
	reqs := fakeProxy(t, n, false)
	var out strings.Builder
	err := Connect("http://omac:secret@127.0.0.1:3128", "github.com", 22, strings.NewReader("ssh-2.0 hello\n"), &out, n.Dial)
	if err != nil {
		t.Fatal(err)
	}
	if out.String() != "SSH-2.0 HELLO\n" {
		t.Fatalf("tunnel output %q", out.String())
	}
	req := <-reqs
	if req.Method != http.MethodConnect || req.Host != "github.com:22" {
		t.Fatalf("request %s %s", req.Method, req.Host)
	}
	if user, pass, ok := parseProxyAuth(req.Header.Get("Proxy-Authorization")); !ok || user != "omac" || pass != "secret" {
		t.Fatalf("proxy credentials %q %q %v", user, pass, ok)
	}
}

func parseProxyAuth(h string) (string, string, bool) {
	r := &http.Request{Header: http.Header{"Authorization": {h}}}
	return r.BasicAuth()
}

func TestConnectReportsRefusalWithoutLeakingTheToken(t *testing.T) {
	n := memnet.New()
	fakeProxy(t, n, true)
	err := Connect("http://omac:secret@127.0.0.1:3128", "example.org", 22, strings.NewReader(""), io.Discard, n.Dial)
	if err == nil || !strings.Contains(err.Error(), "host not approved") || strings.Contains(err.Error(), "secret") {
		t.Fatalf("err = %v", err)
	}
	err = Connect("::bad::", "example.org", 22, nil, io.Discard, func(string, string) (net.Conn, error) { return nil, nil })
	if err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("err = %v", err)
	}
}

func TestProxyURLFromEnvPrefersHTTPS(t *testing.T) {
	env := map[string]string{"http_proxy": "http://a", "HTTPS_PROXY": "http://b"}
	if got := ProxyURLFromEnv(func(k string) string { return env[k] }); got != "http://b" {
		t.Fatalf("got %q", got)
	}
}
