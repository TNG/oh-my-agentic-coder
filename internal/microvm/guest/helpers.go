package guest

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// dockerAnswers reports whether dockerd answers its ping. dockerd opens
// its socket before it sets itself up, and exits if that fails, so a
// connection alone does not mean Docker works.
func dockerAnswers(sock string) bool {
	c, err := net.DialTimeout("unix", sock, time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(c, "GET /_ping HTTP/1.0\r\nHost: docker\r\n\r\n"); err != nil {
		return false
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// guestShell replaces a SHELL the guest does not have (the Mac's
// /bin/zsh, say) with /bin/bash: ssh runs its ProxyCommand with $SHELL.
func guestShell(env []string, root string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if shell, ok := strings.CutPrefix(kv, "SHELL="); ok {
			if _, err := os.Stat(filepath.Join(root, shell)); err != nil {
				kv = "SHELL=/bin/bash"
			}
		}
		out = append(out, kv)
	}
	return out
}
