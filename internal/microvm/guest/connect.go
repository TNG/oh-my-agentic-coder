package guest

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Connect opens a tunnel to host:port through omac's proxy and relays
// in and out over it, the way SSH's ProxyCommand expects. The guest has
// no network device; this is how SSH and git over SSH reach a host.
// dial connects to the proxy's address.
func Connect(proxyURL, host string, port int, in io.Reader, out io.Writer, dial func(network, addr string) (net.Conn, error)) error {
	u, err := url.Parse(proxyURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("no usable proxy address in %q", redactProxyURL(proxyURL))
	}
	conn, err := dial("tcp", u.Host)
	if err != nil {
		return fmt.Errorf("reach omac's proxy: %w", err)
	}
	defer conn.Close()

	target := net.JoinHostPort(host, strconv.Itoa(port))
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if u.User != nil {
		pass, _ := u.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(u.User.Username() + ":" + pass))
		req += "Proxy-Authorization: Basic " + cred + "\r\n"
	}
	if _, err := io.WriteString(conn, req+"\r\n"); err != nil {
		return err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return fmt.Errorf("read the proxy's answer: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		return fmt.Errorf("omac's proxy refused %s: %s %s", target, resp.Status, strings.TrimSpace(string(body)))
	}

	// The tunnel ends when the far side closes; a blocked stdin read
	// ends with the process.
	go func() {
		io.Copy(conn, in)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
	}()
	_, err = io.Copy(out, br)
	return err
}

// redactProxyURL drops the credentials from a proxy URL for messages.
func redactProxyURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "(unparsable)"
	}
	return u.Redacted()
}

// ProxyURLFromEnv returns the proxy the harness environment names.
func ProxyURLFromEnv(getenv func(string) string) string {
	for _, name := range []string{"HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"} {
		if v := getenv(name); v != "" {
			return v
		}
	}
	return ""
}
