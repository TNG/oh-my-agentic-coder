package cli

import (
	"bytes"
	"context"
	"encoding/json"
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
// entry, one whose server is slow or fails, and the user's own entry stay.
// --dry-run changes nothing.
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
		entry("http://127.0.0.1:4100", "slow", "omac: slow"),
		entry("http://127.0.0.1:4101", "failing", "omac: failing"),
	}})
	top, _ := json.Marshal(map[string]string{"server": string(rec)})
	store := string(top)
	if err := os.WriteFile(file, []byte(store), 0o600); err != nil {
		t.Fatal(err)
	}
	running := fakeOpenCode(t, 2, "alive", "")
	failing := fakeOpenCode(t, 5, "failing", "")
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "127.0.0.1:4097":
			return running.Client.Transport.RoundTrip(r)
		case "127.0.0.1:4100":
			return nil, context.DeadlineExceeded
		case "127.0.0.1:4101":
			return failing.Client.Transport.RoundTrip(r)
		}
		return nil, errConnRefused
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
	for _, want := range []string{"4097", "4099", "4100", "4101"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("entry at %s removed: %s", want, data)
		}
	}
	if strings.Contains(string(data), "4098") {
		t.Errorf("stale entry kept: %s", data)
	}
	for _, want := range []string{`removed  "omac: killed"`, `kept     "omac: slow"`, `kept     "omac: failing"`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %s:\n%s", want, out.String())
		}
	}
}

func TestCleanupDesktopServersNothingListed(t *testing.T) {
	desktopV1Store(t)
	var out bytes.Buffer
	if err := cleanupDesktopServers(t.Context(), http.DefaultClient, false, &out); err != nil || !strings.Contains(out.String(), "No servers") {
		t.Errorf("got %q, %v", out.String(), err)
	}
}
