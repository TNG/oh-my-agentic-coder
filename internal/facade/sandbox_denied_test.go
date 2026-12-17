package facade

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TNG/oh-my-agentic-coder/internal/sandboxdeny"
)

// stubChecker is a minimal ProtectedPathChecker for testing.
type stubChecker struct {
	protected map[string]string // path -> rule
}

func (s stubChecker) IsProtected(absPath string) (rule string, ok bool) {
	r, ok := s.protected[absPath]
	return r, ok
}

func TestSandboxDeniedProtected(t *testing.T) {
	f := &Facade{
		ProtectedPathChecker: stubChecker{protected: map[string]string{
			"/home/u/.aws/credentials": sandboxdeny.RuleBuiltinPath,
		}},
	}
	req := httptest.NewRequest(http.MethodGet, "/sandbox/denied?path=/home/u/.aws/credentials", nil)
	w := httptest.NewRecorder()
	f.handleSandboxDenied(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d; want 200", w.Code)
	}
	if !strings.Contains(w.Header().Get("X-Omac-Sandbox"), "denied") {
		t.Errorf("missing X-Omac-Sandbox header")
	}
	var resp struct {
		Denied bool   `json:"denied"`
		Path   string `json:"path"`
		Rule   string `json:"rule"`
		Note   string `json:"note"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Denied {
		t.Error("denied = false; want true")
	}
	if resp.Rule != sandboxdeny.RuleBuiltinPath {
		t.Errorf("rule = %q; want %q", resp.Rule, sandboxdeny.RuleBuiltinPath)
	}
	if !strings.Contains(strings.ToLower(resp.Note), "intentionally") {
		t.Errorf("note lacks deterrent wording: %q", resp.Note)
	}
}

func TestSandboxDeniedNotProtected(t *testing.T) {
	f := &Facade{
		ProtectedPathChecker: stubChecker{protected: map[string]string{}},
	}
	req := httptest.NewRequest(http.MethodGet, "/sandbox/denied?path=/tmp/random", nil)
	w := httptest.NewRecorder()
	f.handleSandboxDenied(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d; want 404", w.Code)
	}
	var resp struct {
		Denied bool `json:"denied"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp.Denied {
		t.Error("denied = true; want false")
	}
}

// TestSandboxDeniedNotProtectedNote guards the false-"missing" bug: for a
// non-protected path the note must not claim the path is absent — it must
// point the agent at requesting access, since the path may exist on the
// host and simply be outside the (unmounted) grant.
func TestSandboxDeniedNotProtectedNote(t *testing.T) {
	f := &Facade{ProtectedPathChecker: stubChecker{protected: map[string]string{}}}
	req := httptest.NewRequest(http.MethodGet, "/sandbox/denied?path=/home/u/gitspace/other-project", nil)
	w := httptest.NewRecorder()
	f.handleSandboxDenied(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d; want 404", w.Code)
	}
	var resp struct {
		Denied bool   `json:"denied"`
		Note   string `json:"note"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp.Denied {
		t.Error("denied = true; want false")
	}
	if !strings.Contains(resp.Note, "/sandbox/intent") {
		t.Errorf("note should point at requesting access: %q", resp.Note)
	}
	if !strings.Contains(strings.ToLower(resp.Note), "not mounted") {
		t.Errorf("note should explain the not-mounted case: %q", resp.Note)
	}
}

// TestSandboxDeniedMidSession guards the honest answer for a
// protected-pattern file created after launch: the rule tag selects the
// mid-session note, which must tell the agent the file is currently
// readable — not the launch-time "intentionally restricted" wording.
func TestSandboxDeniedMidSession(t *testing.T) {
	f := &Facade{
		ProtectedPathChecker: stubChecker{protected: map[string]string{
			"/workdir/.env": sandboxdeny.RuleMidSession,
		}},
	}
	req := httptest.NewRequest(http.MethodGet, "/sandbox/denied?path=/workdir/.env", nil)
	w := httptest.NewRecorder()
	f.handleSandboxDenied(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d; want 200", w.Code)
	}
	var resp struct {
		Denied bool   `json:"denied"`
		Rule   string `json:"rule"`
		Note   string `json:"note"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Denied {
		t.Error("denied = false; want true")
	}
	if resp.Rule != sandboxdeny.RuleMidSession {
		t.Errorf("rule = %q; want %q", resp.Rule, sandboxdeny.RuleMidSession)
	}
	if !strings.Contains(strings.ToLower(resp.Note), "currently readable") {
		t.Errorf("note must state the file is readable: %q", resp.Note)
	}
	if strings.Contains(strings.ToLower(resp.Note), "intentionally") {
		t.Errorf("note must not use the launch-time denial wording: %q", resp.Note)
	}
}

func TestSandboxDeniedNoChecker(t *testing.T) {
	f := &Facade{}
	req := httptest.NewRequest(http.MethodGet, "/sandbox/denied?path=/x", nil)
	w := httptest.NewRecorder()
	f.handleSandboxDenied(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d; want 404", w.Code)
	}
}

func TestSandboxDeniedMissingPath(t *testing.T) {
	f := &Facade{
		ProtectedPathChecker: stubChecker{protected: map[string]string{}},
	}
	req := httptest.NewRequest(http.MethodGet, "/sandbox/denied", nil)
	w := httptest.NewRecorder()
	f.handleSandboxDenied(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d; want 400", w.Code)
	}
}
