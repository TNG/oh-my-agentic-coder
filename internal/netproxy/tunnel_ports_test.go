package netproxy

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/audit"
)

// connectVia sends one CONNECT through s.handle on an in-memory
// connection and returns the status line and body.
func connectVia(t *testing.T, s *Server, target string) (int, string) {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	go s.handle(server)
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\nProxy-Authorization: " + basicAuth("omac", s.Token()) + "\r\n\r\n"
	if _, err := io.WriteString(client, req); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(client), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestTunnelToAnUnlistedPortIsRefusedWithoutAsking(t *testing.T) {
	prompter := &countingPrompter{}
	aud := &capturingAuditor{}
	filter := NewFilter(FilterConfig{PromptEnabled: true, Prompter: prompter, Auditor: aud, Logf: t.Logf})
	s, err := NewServer(filter, NewDirectDialer(), nil)
	if err != nil {
		t.Fatal(err)
	}
	code, body := connectVia(t, s, "github.com:22")
	if code != http.StatusForbidden || !strings.Contains(body, "network.tunnel_ports") || !strings.Contains(body, "80, 443") {
		t.Fatalf("got %d %q", code, body)
	}
	if prompter.n.Load() != 0 {
		t.Fatal("the user was asked about a host on a refused port")
	}
	aud.mu.Lock()
	defer aud.mu.Unlock()
	if len(aud.events) != 1 || aud.events[0].Source != "port" || aud.events[0].Port != 22 {
		t.Fatalf("audit = %+v", aud.events)
	}
}

func TestTunnelToAnAllowedPortGoesOnToTheHostCheck(t *testing.T) {
	filter := NewFilter(FilterConfig{DenyDomains: []string{"github.com"}, Auditor: audit.Nop(), Logf: t.Logf})
	s, err := NewServer(filter, NewDirectDialer(), nil)
	if err != nil {
		t.Fatal(err)
	}
	s.AllowTunnelPorts(22)
	code, body := connectVia(t, s, "github.com:22")
	if code != http.StatusForbidden || strings.Contains(body, "tunnel_ports") {
		t.Fatalf("got %d %q, want the host rule's refusal", code, body)
	}
}
