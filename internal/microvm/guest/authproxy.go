package guest

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// authProxy listens on guest loopback and passes each connection's first
// request to omac's proxy with the proxy's credentials added. Some
// clients do not send credentials from a proxy URL (npm answers "407
// Proxy Authentication Required"); the guest's own installs use this one
// instead. It is reachable only inside the guest, whose processes have
// the credentials anyway. Requests after the first on a connection
// carry no credentials, so it suits CONNECT tunnels (HTTPS), not plain
// HTTP keep-alive.
func (a *Agent) authProxy(proxyURL string) (localURL string, stop func(), err error) {
	u, err := url.Parse(proxyURL)
	if err != nil || u.Host == "" {
		return "", nil, fmt.Errorf("no usable proxy address")
	}
	auth := ""
	if u.User != nil {
		pass, _ := u.User.Password()
		auth = "Basic " + base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+pass))
	}
	ln, err := a.listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go a.forwardWithAuth(c, u.Host, auth)
		}
	}()
	return "http://" + ln.Addr().String(), func() { ln.Close() }, nil
}

func (a *Agent) forwardWithAuth(c net.Conn, proxyAddr, auth string) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	up, err := a.dial("tcp", proxyAddr)
	if err != nil {
		io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer up.Close()
	req.Header.Del("Proxy-Authorization")
	if auth != "" {
		req.Header.Set("Proxy-Authorization", auth)
	}
	var head strings.Builder
	fmt.Fprintf(&head, "%s %s HTTP/1.1\r\nHost: %s\r\n", req.Method, req.RequestURI, req.Host)
	req.Header.Write(&head)
	head.WriteString("\r\n")
	if _, err := io.WriteString(up, head.String()); err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		// br holds what the client sent after the request head.
		io.Copy(up, br)
		close(done)
	}()
	io.Copy(c, up)
	// The far side is done: end both connections, which also ends the
	// copy above.
	c.Close()
	up.Close()
	<-done
}
