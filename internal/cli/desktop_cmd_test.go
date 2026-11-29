package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestDesktopCommandRegistered(t *testing.T) {
	cmd, ok := commands()["desktop"]
	if !ok || cmd.Run == nil {
		t.Fatal("commands() lacks a runnable 'desktop' entry")
	}
	env, _ := captureEnv(t, t.TempDir())
	if code := cmd.Run([]string{"bogus"}, env); code != ExitMisuse {
		t.Errorf("unknown verb: exit %d, want ExitMisuse", code)
	}
}

// After a kill, the dead server's entry goes; a running omac server's
// entry and the user's own entry stay. --dry-run changes nothing.
func TestCleanupDesktopServers(t *testing.T) {
	file := desktopV1Store(t)
	entry := func(url, password, name string) map[string]any {
		conn := map[string]any{"url": url}
		if password != "" {
			conn["password"] = password
		}
		return map[string]any{"type": "http", "http": conn, "displayName": name}
	}
	rec, _ := json.Marshal(map[string]any{"list": []any{
		entry("http://127.0.0.1:4097", "alive", "omac: running"),
		entry("http://127.0.0.1:4098", "dead", "omac: killed"),
		entry("http://127.0.0.1:4099", "", "my server"),
	}})
	top, _ := json.Marshal(map[string]string{"server": string(rec)})
	store := string(top)
	if err := os.WriteFile(file, []byte(store), 0o600); err != nil {
		t.Fatal(err)
	}
	running := fakeOpenCode(t, 2, "alive", "")
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "127.0.0.1:4097" {
			return running.Client.Transport.RoundTrip(r)
		}
		return nil, errors.New("connection refused")
	})}

	var out bytes.Buffer
	if err := cleanupDesktopServers(t.Context(), client, true, &out); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(file); string(data) != store {
		t.Errorf("--dry-run changed the store: %s", data)
	}
	if !strings.Contains(out.String(), `stale    "omac: killed"`) || !strings.Contains(out.String(), `kept     "omac: running"`) {
		t.Errorf("dry-run output:\n%s", out.String())
	}

	out.Reset()
	if err := cleanupDesktopServers(t.Context(), client, false, &out); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(file)
	for _, want := range []string{"4097", "4099"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("entry at %s removed: %s", want, data)
		}
	}
	if strings.Contains(string(data), "4098") {
		t.Errorf("stale entry kept: %s", data)
	}
	if !strings.Contains(out.String(), `removed  "omac: killed"`) {
		t.Errorf("output:\n%s", out.String())
	}
}

func TestCleanupDesktopServersNothingListed(t *testing.T) {
	desktopV1Store(t)
	var out bytes.Buffer
	if err := cleanupDesktopServers(t.Context(), http.DefaultClient, false, &out); err != nil || !strings.Contains(out.String(), "No servers") {
		t.Errorf("got %q, %v", out.String(), err)
	}
}
