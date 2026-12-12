package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func roundTrip(t *testing.T, request string) (string, []string) {
	t.Helper()
	var logged []string
	client, server := net.Pipe()
	go proxyConn(server, func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) })
	if _, err := io.WriteString(client, request); err != nil {
		t.Fatal(err)
	}
	resp, err := io.ReadAll(bufio.NewReader(client))
	if err != nil {
		t.Fatal(err)
	}
	return string(resp), logged
}

func TestProxyRefusesConnectToOtherPorts(t *testing.T) {
	resp, logged := roundTrip(t, "CONNECT example.org:8080 HTTP/1.1\r\nHost: example.org:8080\r\n\r\n")
	if !strings.HasPrefix(resp, "HTTP/1.1 403") {
		t.Fatalf("response %q, want 403", resp)
	}
	if len(logged) != 1 || !strings.HasPrefix(logged[0], "DENY CONNECT example.org:8080") {
		t.Fatalf("log %q", logged)
	}
}

func TestProxyForwardsPlainHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "hello "+r.URL.Path)
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	if c, err := net.Dial("tcp", host); err != nil {
		t.Skipf("cannot reach a loopback test server here: %v", err)
	} else {
		c.Close()
	}
	resp, logged := roundTrip(t, "GET http://"+host+"/x HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
	if !strings.Contains(resp, "hello /x") {
		t.Fatalf("response %q, log %q", resp, logged)
	}
	if len(logged) != 1 || !strings.HasPrefix(logged[0], "HTTP GET "+host) {
		t.Fatalf("log %q", logged)
	}
}
