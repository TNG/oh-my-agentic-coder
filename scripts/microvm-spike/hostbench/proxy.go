package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// runProxy is a logging pass-through HTTP proxy on a Unix socket, which
// vfkit maps to the guest's proxy vsock port. It stands in for omac's
// filtering proxy so a spike run needs no approval dialogs. CONNECT is
// allowed to ports 443 and 22 only; every destination is logged.
func runProxy(socket, logPath string) error {
	_ = os.Remove(socket)
	ln, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	logf, err := os.Create(logPath)
	if err != nil {
		return err
	}
	var mu sync.Mutex
	logLine := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprintf(logf, format+"\n", args...)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go proxyConn(c, logLine)
	}
}

func proxyConn(c net.Conn, logLine func(string, ...any)) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Method == http.MethodConnect {
		host := req.Host
		_, port, _ := net.SplitHostPort(host)
		if port != "443" && port != "22" {
			logLine("DENY CONNECT %s", host)
			fmt.Fprint(c, "HTTP/1.1 403 Forbidden\r\n\r\n")
			return
		}
		up, err := net.DialTimeout("tcp", host, 15*time.Second)
		if err != nil {
			logLine("FAIL CONNECT %s: %v", host, err)
			fmt.Fprint(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			return
		}
		defer up.Close()
		logLine("CONNECT %s", host)
		fmt.Fprint(c, "HTTP/1.1 200 Connection established\r\n\r\n")
		splice(up, c, br)
		return
	}
	host := req.URL.Host
	if !strings.Contains(host, ":") {
		host += ":80"
	}
	up, err := net.DialTimeout("tcp", host, 15*time.Second)
	if err != nil {
		logLine("FAIL GET %s: %v", host, err)
		fmt.Fprint(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer up.Close()
	logLine("HTTP %s %s", req.Method, req.URL.Host)
	req.RequestURI = ""
	req.Header.Set("Connection", "close")
	if err := req.Write(up); err != nil {
		return
	}
	io.Copy(c, up)
}

// splice copies both ways until one side closes. br holds any bytes the
// client sent after the CONNECT request.
func splice(up, c net.Conn, br *bufio.Reader) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(up, br); done <- struct{}{} }()
	go func() { io.Copy(c, up); done <- struct{}{} }()
	<-done
}
