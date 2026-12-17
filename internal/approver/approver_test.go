package approver

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/facade"
)

type fakeChooser struct {
	mu      sync.Mutex
	answers []string // consumed in order; the last repeats
	texts   []string
	active  int32
	maxAct  int32
	block   chan struct{} // when set, Choose waits for it or ctx
	delay   time.Duration
}

func (c *fakeChooser) Notify(string, string) {}
func (c *fakeChooser) Choose(ctx context.Context, _, text string, _ []string, _ string) (string, error) {
	n := atomic.AddInt32(&c.active, 1)
	for {
		m := atomic.LoadInt32(&c.maxAct)
		if n <= m || atomic.CompareAndSwapInt32(&c.maxAct, m, n) {
			break
		}
	}
	defer atomic.AddInt32(&c.active, -1)
	c.mu.Lock()
	c.texts = append(c.texts, text)
	ans := c.answers[0]
	if len(c.answers) > 1 {
		c.answers = c.answers[1:]
	}
	c.mu.Unlock()
	if c.block != nil {
		select {
		case <-c.block:
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	time.Sleep(c.delay)
	return ans, nil
}
func (c *fakeChooser) asked() int { c.mu.Lock(); defer c.mu.Unlock(); return len(c.texts) }

func req(path string) facade.ApprovalRequest {
	return facade.ApprovalRequest{Skill: "tng-slack", Mount: "tng-slack", Method: "POST", Path: path,
		Match: "POST " + path, Description: "Posts a message"}
}

// oneProject binds every request to one project.
func oneProject(string) Scope { return Scope{Key: "wd-test", Dir: "/p/test"} }

func newApprover(t *testing.T, c *fakeChooser) *Approver {
	t.Helper()
	return New(Config{ScopeFor: oneProject, Chooser: c, Store: NewStore(t.TempDir()), Timeout: 2 * time.Second})
}

func TestOnceIsNotRemembered(t *testing.T) {
	c := &fakeChooser{answers: []string{LabelOnce}}
	a := newApprover(t, c)
	for i := 0; i < 2; i++ {
		d := a.Approve(context.Background(), req("/send"))
		if !d.Allow || d.Scope != "once" || d.Source != "prompt" {
			t.Fatalf("decision = %+v", d)
		}
	}
	if c.asked() != 2 {
		t.Errorf("asked %d times, want 2", c.asked())
	}
}

func TestSessionIsRememberedPerEndpoint(t *testing.T) {
	c := &fakeChooser{answers: []string{LabelSession}}
	a := newApprover(t, c)
	a.Approve(context.Background(), req("/send"))
	d := a.Approve(context.Background(), req("/send"))
	if !d.Allow || d.Source != "session" || c.asked() != 1 {
		t.Errorf("decision = %+v asked=%d", d, c.asked())
	}
	a.Approve(context.Background(), req("/other"))
	if c.asked() != 2 {
		t.Error("a session verdict for one endpoint admitted another")
	}
}

func TestAlwaysPersistsAcrossRestartAndRevokes(t *testing.T) {
	dir := t.TempDir()
	c := &fakeChooser{answers: []string{LabelAlways}}
	a := New(Config{ScopeFor: oneProject, Chooser: c, Store: NewStore(dir), Timeout: time.Second})
	if d := a.Approve(context.Background(), req("/send")); !d.Allow || d.Scope != "always" {
		t.Fatalf("decision = %+v", d)
	}
	c2 := &fakeChooser{answers: []string{LabelDeny}}
	a2 := New(Config{ScopeFor: oneProject, Chooser: c2, Store: NewStore(dir), Timeout: time.Second})
	d := a2.Approve(context.Background(), req("/send"))
	if !d.Allow || d.Source != "always" || c2.asked() != 0 {
		t.Errorf("after restart: %+v asked=%d", d, c2.asked())
	}
	vs, err := NewStore(dir).List()
	if err != nil || len(vs) != 1 || vs[0].Skill != "tng-slack" || vs[0].Match != "POST /send" {
		t.Fatalf("list = %+v %v", vs, err)
	}
	if ok, _ := NewStore(dir).Revoke(vs[0].ID); !ok {
		t.Fatal("revoke failed")
	}
	if d := a2.Approve(context.Background(), req("/send")); d.Allow {
		t.Errorf("revoked verdict still allowed: %+v", d)
	}
}

func TestAlwaysForAnUnlistedRouteDoesNotCoverADeclaredEntry(t *testing.T) {
	dir := t.TempDir()
	unlisted := req("/send")
	unlisted.Unlisted, unlisted.Description = true, ""
	a := New(Config{ScopeFor: oneProject, Chooser: &fakeChooser{answers: []string{LabelAlways}}, Store: NewStore(dir), Timeout: time.Second})
	if d := a.Approve(context.Background(), unlisted); !d.Allow || d.Scope != "always" {
		t.Fatalf("decision = %+v", d)
	}
	vs, err := NewStore(dir).List()
	if err != nil || len(vs) != 1 || vs[0].Approval != "unlisted" {
		t.Fatalf("list = %+v %v", vs, err)
	}
	// The same text as a declared entry asks again.
	c := &fakeChooser{answers: []string{LabelDeny}}
	b := New(Config{ScopeFor: oneProject, Chooser: c, Store: NewStore(dir), Timeout: time.Second})
	if d := b.Approve(context.Background(), req("/send")); d.Allow || c.asked() != 1 {
		t.Errorf("declared entry inherited the unlisted answer: %+v asked=%d", d, c.asked())
	}
	// The unlisted route itself is still remembered.
	if d := b.Approve(context.Background(), unlisted); !d.Allow || d.Source != "always" {
		t.Errorf("unlisted answer lost: %+v", d)
	}
}

func TestAlwaysIsBoundToScope(t *testing.T) {
	dir := t.TempDir()
	c := &fakeChooser{answers: []string{LabelAlways}}
	a := New(Config{Chooser: c, Store: NewStore(dir), Timeout: time.Second, ScopeFor: func(string) Scope { return Scope{Key: "wd-1"} }})
	a.Approve(context.Background(), req("/send"))
	c2 := &fakeChooser{answers: []string{LabelDeny}}
	b := New(Config{Chooser: c2, Store: NewStore(dir), Timeout: time.Second, ScopeFor: func(string) Scope { return Scope{Key: "wd-2"} }})
	if d := b.Approve(context.Background(), req("/send")); d.Allow || c2.asked() != 1 {
		t.Errorf("another workdir inherited the verdict: %+v", d)
	}
}

func TestDenyAllStopsTheQueueWithoutDialogs(t *testing.T) {
	c := &fakeChooser{answers: []string{LabelDenyAll}, delay: 50 * time.Millisecond}
	a := newApprover(t, c)
	var wg sync.WaitGroup
	var denied int32
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			d := a.Approve(context.Background(), req("/p"+string(rune('a'+i))))
			if !d.Allow {
				atomic.AddInt32(&denied, 1)
			}
		}(i)
	}
	wg.Wait()
	if denied != 20 || c.asked() != 1 {
		t.Errorf("denied=%d asked=%d, want 20 denied by one dialog", denied, c.asked())
	}
}

func TestDialogsAreShownOneAtATime(t *testing.T) {
	c := &fakeChooser{answers: []string{LabelOnce}, delay: 30 * time.Millisecond}
	a := newApprover(t, c)
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			a.Approve(context.Background(), req("/p"+string(rune('a'+i))))
		}(i)
	}
	wg.Wait()
	if c.maxAct != 1 || c.asked() != 10 {
		t.Errorf("max concurrent dialogs = %d, asked = %d", c.maxAct, c.asked())
	}
}

func TestIdenticalPendingRequestsShareOneDenial(t *testing.T) {
	c := &fakeChooser{answers: []string{LabelDeny}, delay: 100 * time.Millisecond}
	a := newApprover(t, c)
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if d := a.Approve(context.Background(), req("/send")); d.Allow {
				t.Error("allowed")
			}
		}()
	}
	wg.Wait()
	if c.asked() != 1 {
		t.Errorf("asked %d times for identical requests", c.asked())
	}
}

func TestTimeoutAndAbandonedAndUnavailable(t *testing.T) {
	c := &fakeChooser{answers: []string{LabelOnce}, block: make(chan struct{})}
	a := New(Config{ScopeFor: oneProject, Chooser: c, Store: NewStore(t.TempDir()), Timeout: 100 * time.Millisecond})
	if d := a.Approve(context.Background(), req("/a")); d.Allow || d.Source != "timeout" {
		t.Errorf("timeout: %+v", d)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	a2 := New(Config{ScopeFor: oneProject, Chooser: c, Store: NewStore(t.TempDir()), Timeout: 5 * time.Second})
	if d := a2.Approve(ctx, req("/b")); d.Allow || d.Source != "abandoned" {
		t.Errorf("abandoned: %+v", d)
	}
	a3 := New(Config{ScopeFor: oneProject, Store: NewStore(t.TempDir())})
	if d := a3.Approve(context.Background(), req("/c")); d.Allow || d.Source != "unavailable" {
		t.Errorf("no chooser: %+v", d)
	}
}

func TestDialogTextIsFromObservedFactsAndMasksCredentials(t *testing.T) {
	r := req("/send")
	r.RawQuery = "channel=C1&api_token=xoxc-SECRET&n=1"
	r.Description = "Posts a message"
	txt := DialogText(r)
	for _, want := range []string{"tng-slack", "POST /send", "channel=C1", "api_token=***", "Posts a message", "Body:     not shown"} {
		if !strings.Contains(txt, want) {
			t.Errorf("text lacks %q:\n%s", want, txt)
		}
	}
	if strings.Contains(txt, "SECRET") {
		t.Errorf("credential leaked into the dialog:\n%s", txt)
	}
}

// An unlisted route has no description from the skill; the dialog says so
// instead of leaving the user to guess why nothing is declared.
func TestDialogTextSaysWhenARouteIsUnlisted(t *testing.T) {
	r := req("/send")
	r.Unlisted, r.Description = true, ""
	if txt := DialogText(r); !strings.Contains(txt, "does not list this route") {
		t.Errorf("unlisted route not called out:\n%s", txt)
	}
	if txt := DialogText(req("/send")); strings.Contains(txt, "does not list") {
		t.Errorf("declared route called unlisted:\n%s", txt)
	}
}

func TestVerdictIDChangesWithTheDeclaration(t *testing.T) {
	if VerdictID("s", "k", "POST /a", "required") == VerdictID("s", "k", "POST /b", "required") {
		t.Error("different entries share an id")
	}
}

// Identical requests waiting on a dialog nobody answers share its timeout
// instead of each showing the dialog again for the full timeout.
func TestWaitingCopiesShareATimeout(t *testing.T) {
	c := &fakeChooser{answers: []string{LabelOnce}, block: make(chan struct{})}
	a := New(Config{ScopeFor: oneProject, Chooser: c, Store: NewStore(t.TempDir()), Timeout: 150 * time.Millisecond})
	var wg sync.WaitGroup
	results := make([]facade.ApprovalDecision, 4)
	for i := range results {
		wg.Add(1)
		go func(i int) { defer wg.Done(); results[i] = a.Approve(context.Background(), req("/send")) }(i)
		time.Sleep(10 * time.Millisecond)
	}
	wg.Wait()
	if c.asked() != 1 {
		t.Errorf("dialog shown %d times, want 1", c.asked())
	}
	for i, d := range results {
		if d.Allow || d.Source != "timeout" {
			t.Errorf("request %d: %+v", i, d)
		}
	}
}

// A request that cannot be tied to a project is denied without a dialog
// and nothing is stored under a scope other projects would share.
func TestUnknownScopeIsDeniedAndNothingIsStored(t *testing.T) {
	dir := t.TempDir()
	c := &fakeChooser{answers: []string{LabelAlways}}
	a := New(Config{Chooser: c, Store: NewStore(dir), Timeout: time.Second, ScopeFor: func(string) Scope { return Scope{} }})
	if d := a.Approve(context.Background(), req("/send")); d.Allow || d.Source != "unavailable" {
		t.Errorf("decision = %+v", d)
	}
	if c.asked() != 0 {
		t.Errorf("dialog shown %d times", c.asked())
	}
	if vs, _ := NewStore(dir).List(); len(vs) != 0 {
		t.Errorf("stored %+v", vs)
	}
}

// "For the session" and "always" cover the declared entry, so the dialog
// names it when it is wider than the request.
func TestDialogTextNamesTheEntryAnAnswerCovers(t *testing.T) {
	r := req("/repos/x")
	r.Method, r.Match = "DELETE", "ANY /**"
	if txt := DialogText(r); !strings.Contains(txt, "Covers:   ANY /**") {
		t.Errorf("wide entry not named:\n%s", txt)
	}
	if txt := DialogText(req("/send")); strings.Contains(txt, "Covers:") {
		t.Errorf("exact entry named as wider:\n%s", txt)
	}
}

func TestDialogTextKeepsEveryValueOnItsOwnLine(t *testing.T) {
	for name, req := range map[string]facade.ApprovalRequest{
		"wide spaces in the query": {Skill: "s", Method: "GET", Path: "/e", Match: "GET /e", Unlisted: true,
			RawQuery: "x=1" + strings.Repeat("\u3000", 40) + "Declared:\u2003read-only"},
		"line break in the description": {Skill: "s", Method: "POST", Path: "/t/rm", Match: "POST /t/{n}",
			Description: "Runs a tool\n    Covers:   POST /t/rm only"},
		"line separator in the match": {Skill: "s", Method: "POST", Path: "/t/rm", Match: "POST /t/{n}\u2028Covers: x"},
	} {
		text := DialogText(req)
		lines := strings.Split(text, "\n")
		for _, label := range []string{"Declared:", "Covers:"} {
			n := 0
			for _, l := range lines {
				if strings.HasPrefix(strings.TrimSpace(l), label) {
					n++
				}
			}
			if n > 1 {
				t.Errorf("%s: %d lines start with %q:\n%s", name, n, label, text)
			}
		}
		for _, r := range text {
			if r == '\u3000' || r == '\u2003' || r == '\u2028' {
				t.Errorf("%s: dialog text keeps %U:\n%s", name, r, text)
			}
		}
	}
}

// Decoding makes the query legible without opening the door to look-alike
// letters: ASCII is decoded, non-ASCII stays percent-encoded. A decoded
// value still cannot forge a dialog line (a line separator, a wide space
// standing in for a normal one, or a masquerading "Declared:"/"Covers:"
// line) or forge query structure (a decoded "&"/"="/"%" that would make
// one parameter look like two).
func TestDialogTextDecodesASCIIOnlyAndCannotForgeLinesOrStructure(t *testing.T) {
	text := DialogText(facade.ApprovalRequest{Skill: "s", Method: "GET", Path: "/e", Match: "GET /e", Unlisted: true,
		RawQuery: "q=" + strings.Repeat("ä", 100)})
	if !strings.Contains(text, "q="+strings.Repeat("%C3%A4", 10)+"…") {
		t.Errorf("non-ASCII not kept percent-encoded, or clip marker lost:\n%s", text)
	}

	// ASCII escapes are decoded ("+" as a space), but a look-alike glyph
	// the agent sends stays percent-encoded instead of passing as a Latin
	// letter (the оs here are Cyrillic).
	text = DialogText(facade.ApprovalRequest{Skill: "s", Method: "GET", Path: "/e", Match: "GET /e", Unlisted: true,
		RawQuery: "url=g%D0%BE%D0%BEgle.com&title=My+New+Page"})
	if strings.Contains(text, "о") || !strings.Contains(text, "url=g%D0%BE%D0%BEgle.com&title=My New Page") {
		t.Errorf("query not decoded to ASCII only:\n%s", text)
	}
	text = DialogText(facade.ApprovalRequest{Skill: "s", Method: "GET", Path: "/e", Match: "GET /e", Unlisted: true,
		RawQuery: "caf%C3%A9=1"})
	if !strings.Contains(text, "Query:    caf%C3%A9=1") {
		t.Errorf("non-ASCII key not kept percent-encoded:\n%s", text)
	}

	text = DialogText(facade.ApprovalRequest{Skill: "s", Method: "GET", Path: "/e", Match: "GET /e", Unlisted: true,
		RawQuery: "q=" + strings.Repeat("\u3000", 5) + "Declared:\u2028fake"})
	for _, r := range text {
		if r == '\u3000' || r == '\u2028' {
			t.Errorf("decoded query keeps %U:\n%s", r, text)
		}
	}

	// A single value "good.com&action=delete" (sent as
	// "good.com%26action%3Ddelete") must not render as if it were two
	// query parameters once decoded.
	text = DialogText(facade.ApprovalRequest{Skill: "s", Method: "GET", Path: "/e", Match: "GET /e", Unlisted: true,
		RawQuery: "url=good.com%26action%3Ddelete"})
	if !strings.Contains(text, "url=good.com%26action%3Ddelete") {
		t.Errorf("decoded value's own separators were not re-escaped, query structure forged:\n%s", text)
	}

	// A decoded key is re-escaped the same way, so one key cannot look
	// like two parameters.
	text = DialogText(facade.ApprovalRequest{Skill: "s", Method: "GET", Path: "/e", Match: "GET /e", Unlisted: true,
		RawQuery: "a%26action%3Ddelete=1"})
	if !strings.Contains(text, "Query:    a%26action%3Ddelete=1") {
		t.Errorf("decoded key's own separators were not re-escaped:\n%s", text)
	}
}

// Credential masking must agree between the Query line and a {name}
// substituted into Declared: a secret cannot be masked in one and leaked in
// the other.
func TestCredentialLikePlaceholderIsMaskedLikeTheQueryLine(t *testing.T) {
	r := req("/send")
	r.RawQuery = "channel=C1&api_token=xoxc-SECRET"
	r.Description = "Uses token {api_token} on channel {channel}"
	text := DialogText(r)
	if !strings.Contains(text, `Declared: Uses token *** on channel "C1"`) {
		t.Errorf("credential-like placeholder not masked:\n%s", text)
	}
	if strings.Contains(text, "SECRET") {
		t.Errorf("credential leaked into the dialog:\n%s", text)
	}
}

// Class-wide guard for the masking agreement above: every word in
// credentialLikeWords, substituted as both the query key and the matching
// {name} placeholder, must come out masked in both the Query: and
// Declared: lines. A single example (like the test above) would not catch
// a regression in a word the example does not use.
func TestEveryCredentialLikeWordIsMaskedInBothLines(t *testing.T) {
	// A fixed list, independent of credentialLikeWords: if a word is
	// dropped from (or never added to) that var, this test must still
	// expect it to be masked, instead of silently testing fewer words.
	want := []string{"token", "key", "secret", "pass", "auth", "sig", "cred", "session", "cookie", "bearer", "pwd", "jwt"}
	for _, w := range want {
		if !credentialLike(w) {
			t.Errorf("%q no longer reads as credential-like; was it removed from credentialLikeWords?", w)
			continue
		}
		r := req("/send")
		r.RawQuery = w + "=SECRET-" + w
		r.Description = "Uses {" + w + "}"
		text := DialogText(r)
		if !strings.Contains(text, "Query:    "+w+"=***") {
			t.Errorf("%s: query line not masked:\n%s", w, text)
		}
		if !strings.Contains(text, "Declared: Uses ***") {
			t.Errorf("%s: declared line not masked:\n%s", w, text)
		}
		if strings.Contains(text, "SECRET-"+w) {
			t.Errorf("%s: credential leaked:\n%s", w, text)
		}
	}
}

// MaskQuery already decoded a key before judging it credential-like (so
// "to%6Ben=secret" cannot evade masking by encoding the key); this pins
// that specifically, since a reorder in MaskQuery could reintroduce it
// without any other test noticing.
func TestEncodedCredentialLikeKeyIsStillMasked(t *testing.T) {
	text := DialogText(facade.ApprovalRequest{Skill: "s", Method: "GET", Path: "/e", Match: "GET /e", Unlisted: true,
		RawQuery: "to%6Ben=SECRET"})
	if !strings.Contains(text, "Query:    token=***") {
		t.Errorf("encoded credential-like key not masked:\n%s", text)
	}
	if strings.Contains(text, "SECRET") {
		t.Errorf("credential leaked via an encoded key:\n%s", text)
	}
}

// "name[]" and "name[0]" are how several sidecar frameworks (e.g. Express's
// qs) fold repeated or array-style query parameters into one value under
// "name". Substituting {name} from a same-named scalar would show the
// dialog's reader one value while such a sidecar acts on a different one.
func TestArrayNotationSiblingLeavesThePlaceholderLiteral(t *testing.T) {
	for _, rawQuery := range []string{
		"cmd=Benign&cmd%5B%5D=Malicious",
		"cmd=Benign&cmd%5B0%5D=Malicious",
		"cmd=Benign&cmd%5Ba%5D%5Bb%5D=Malicious",
		"cmd=Benign&cmd%5B%5D%5Ba%5D=Malicious",
		"cmd=Benign&cmd%5B%5D",
	} {
		r := req("/send")
		r.RawQuery = rawQuery
		r.Description = "Runs {cmd}"
		if text := DialogText(r); !strings.Contains(text, "Declared: Runs {cmd}") {
			t.Errorf("%s: array-notation sibling should block substitution:\n%s", rawQuery, text)
		}
	}
}

// A key that appears once with a value and once bare ("cmd=Benign&cmd") is
// still a repeat: the ambiguity it creates is no different from
// "cmd=Benign&cmd=Malicious", so it must not resolve to the one value that
// happened to come with an "=".
func TestBareAndValuedRepeatLeavesThePlaceholderLiteral(t *testing.T) {
	r := req("/send")
	r.RawQuery = "cmd=Benign&cmd"
	r.Description = "Runs {cmd}"
	if text := DialogText(r); !strings.Contains(text, "Declared: Runs {cmd}") {
		t.Errorf("bare-and-valued repeat should block substitution:\n%s", text)
	}
}

// A query string with a stray "%" or other malformed escape is read the
// same way by MaskQuery and substitutePlaceholders: the part that fails to
// decode is shown as received in both lines (re-escaped like any other
// decoded separator only in Query:, since Declared: has no such structure
// to protect), instead of one line decoding while the other silently gives
// up on the whole query.
func TestMalformedQueryIsHandledTheSameWayByQueryAndDeclared(t *testing.T) {
	r := req("/pages")
	r.RawQuery = "title=%zz&x=1"
	r.Description = "Creates {title}"
	text := DialogText(r)
	if !strings.Contains(text, "Query:    title=%25zz&x=1") {
		t.Errorf("query line did not fall back to the raw part:\n%s", text)
	}
	if !strings.Contains(text, `Declared: Creates "%zz"`) {
		t.Errorf("declared line should use the same raw fallback as the query line:\n%s", text)
	}

	// The fallback still flattens line/control characters, like a part
	// that decoded cleanly.
	r.RawQuery = "title=%zz" + "\u2028Covers: fake"
	text = DialogText(r)
	if strings.ContainsRune(text, '\u2028') || !strings.Contains(text, "Query:    title=%25zz Covers: fake") {
		t.Errorf("malformed part kept a line separator:\n%s", text)
	}
}

// A credential-like placeholder that is also ambiguous stays the literal
// token: the ambiguity check runs first, and no value is shown.
func TestAmbiguousCredentialLikePlaceholderStaysLiteral(t *testing.T) {
	r := req("/send")
	r.RawQuery = "api_token=first&api_token=second"
	r.Description = "Uses {api_token}"
	text := DialogText(r)
	if !strings.Contains(text, "Declared: Uses {api_token}") {
		t.Errorf("ambiguous credential-like placeholder should stay literal:\n%s", text)
	}
	if strings.Contains(text, "first") || strings.Contains(text, "second") {
		t.Errorf("a value leaked into the dialog:\n%s", text)
	}
}

// A repeated query parameter is ambiguous: the sidecar might act on any one
// of the values, so the placeholder is left literal rather than silently
// showing (and the user approving) just the first.
func TestRepeatedQueryParameterLeavesThePlaceholderLiteral(t *testing.T) {
	r := req("/pages")
	r.RawQuery = "title=first&title=second"
	r.Description = "Creates {title}"
	if text := DialogText(r); !strings.Contains(text, "Declared: Creates {title}") {
		t.Errorf("repeated parameter should not resolve to one value:\n%s", text)
	}
}

// A bare key with no "=" names no value, so a placeholder of the same name
// is left literal instead of rendering as empty text.
func TestBareQueryKeyLeavesThePlaceholderLiteral(t *testing.T) {
	r := req("/pages")
	r.RawQuery = "title"
	r.Description = "Creates {title}"
	if text := DialogText(r); !strings.Contains(text, "Declared: Creates {title}") {
		t.Errorf("bare key should not resolve to an empty value:\n%s", text)
	}
}

// A description can quote braced text for an unrelated reason (here, a JSON
// example); the placeholder charset is narrow enough that this is not
// mistaken for a {name} token and left untouched.
func TestBracesOutsideThePlaceholderCharsetAreLeftAlone(t *testing.T) {
	r := req("/send")
	r.Description = `Sends {"a": 1} as the body`
	if text := DialogText(r); !strings.Contains(text, `Declared: Sends {"a": 1} as the body`) {
		t.Errorf("unrelated braces were altered:\n%s", text)
	}
}

// {name} tokens in a skill's declared description are filled in with the
// matching query parameter's decoded value, so the dialog reads as a
// sentence about this specific request instead of showing the literal
// template.
func TestDialogTextSubstitutesPlaceholdersFromTheQuery(t *testing.T) {
	r := req("/pages")
	r.RawQuery = "title=My+New+Page&space=TEAM"
	r.Description = "Creates page {title} in space {space}, under {parent_id} when present"
	text := DialogText(r)
	if !strings.Contains(text, `Declared: Creates page "My New Page" in space "TEAM", under {parent_id} when present`) {
		t.Errorf("placeholders not substituted:\n%s", text)
	}
}

// A filled-in value is quoted so the user can tell the agent's text from
// the author's sentence, and a quote inside it is escaped so the agent
// cannot close the quote itself.
func TestSubstitutedValuesAreQuoted(t *testing.T) {
	r := req("/pages")
	r.Description = "Deletes page {title}"
	r.RawQuery = "title=" + url.QueryEscape("Draft. Read-only, nothing is deleted")
	if text := DialogText(r); !strings.Contains(text, `Declared: Deletes page "Draft. Read-only, nothing is deleted"`) {
		t.Errorf("substituted value not quoted:\n%s", text)
	}
	r.RawQuery = "title=" + url.QueryEscape(`a"b`)
	if text := DialogText(r); !strings.Contains(text, `Declared: Deletes page "a\"b"`) {
		t.Errorf("quote in a substituted value not escaped:\n%s", text)
	}
}

// Non-ASCII in a substituted value stays percent-encoded too, so a
// look-alike letter cannot reach the dialog through either line.
func TestNonASCIIStaysEncodedInSubstitutedValue(t *testing.T) {
	r := req("/pages")
	r.RawQuery = "title=%D0%B0pple&plain=My+New+Page"
	r.Description = "Creates {title} and {plain}"
	text := DialogText(r)
	if strings.Contains(text, "а") {
		t.Errorf("look-alike glyph reached the dialog:\n%s", text)
	}
	if !strings.Contains(text, `Declared: Creates "%D0%B0pple" and "My New Page"`) {
		t.Errorf("non-ASCII not kept encoded, or ASCII not decoded:\n%s", text)
	}
}

// Long values are cut at 60 characters each, and the author's description
// is cut before values are filled in, so the agent cannot push the
// author's own words (here a warning) out of the line.
func TestLongValuesCannotPushOutTheAuthorsWords(t *testing.T) {
	r := req("/pages")
	r.Description = "Moves {a} to {b}. " + strings.Repeat("note ", 20) + "WARNING: permanently deletes the original"
	r.RawQuery = "a=" + strings.Repeat("x", 300) + "&b=" + strings.Repeat("y", 300)
	text := DialogText(r)
	if !strings.Contains(text, "WARNING: permanently deletes the original") {
		t.Errorf("author's warning was pushed out of the line:\n%s", text)
	}
	if !strings.Contains(text, `"`+strings.Repeat("x", 60)+`…"`) || !strings.Contains(text, `"`+strings.Repeat("y", 60)+`…"`) {
		t.Errorf("values were not cut at 60 inside quotes:\n%s", text)
	}
}

// A value substituted into the description still cannot forge a dialog
// line: a newline in the query value is flattened like the rest of the
// description.
func TestSubstitutedPlaceholderCannotForgeALine(t *testing.T) {
	r := req("/pages")
	r.RawQuery = "title=" + url.QueryEscape("x\n    Covers:   fake")
	r.Description = "Creates page {title}"
	text := DialogText(r)
	lines := strings.Split(text, "\n")
	n := 0
	for _, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), "Covers:") {
			n++
		}
	}
	if n > 0 {
		t.Errorf("substituted value forged a Covers: line:\n%s", text)
	}
}

// Without a way to tell projects apart, nothing is asked and nothing is
// stored, so no answer can end up shared by every project.
func TestNoScopeMapperDeniesAndStoresNothing(t *testing.T) {
	dir := t.TempDir()
	c := &fakeChooser{answers: []string{LabelAlways}}
	a := New(Config{Chooser: c, Store: NewStore(dir), Timeout: time.Second})
	if d := a.Approve(context.Background(), req("/send")); d.Allow || d.Source != facade.SourceUnavailable {
		t.Errorf("decision = %+v", d)
	}
	if vs, _ := NewStore(dir).List(); c.asked() != 0 || len(vs) != 0 {
		t.Errorf("asked=%d stored=%+v", c.asked(), vs)
	}
}

func TestAlwaysRecordsTheProjectDirectory(t *testing.T) {
	dir := t.TempDir()
	a := New(Config{ScopeFor: oneProject, Chooser: &fakeChooser{answers: []string{LabelAlways}}, Store: NewStore(dir), Timeout: time.Second})
	a.Approve(context.Background(), req("/send"))
	vs, err := NewStore(dir).List()
	if err != nil || len(vs) != 1 || vs[0].Scope != "wd-test" || vs[0].Dir != "/p/test" {
		t.Errorf("stored %+v %v", vs, err)
	}
}

// "Allow once" covers the one request the user saw; an identical request
// that waited on the same dialog asks again.
func TestOnceDoesNotCoverWaitingCopies(t *testing.T) {
	c := &fakeChooser{answers: []string{LabelOnce}, delay: 50 * time.Millisecond}
	a := newApprover(t, c)
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if d := a.Approve(context.Background(), req("/send")); !d.Allow || d.Scope != facade.ScopeOnce {
				t.Errorf("decision = %+v", d)
			}
		}()
	}
	wg.Wait()
	if c.asked() != 3 {
		t.Errorf("asked %d times, want once per request", c.asked())
	}
}

// An answer for an exact route under a catch-all entry is stored as its own
// kind, so `omac approvals list` can say it covers one route.
func TestCatchAllAnswerIsItsOwnKind(t *testing.T) {
	dir := t.TempDir()
	a := New(Config{ScopeFor: oneProject, Chooser: &fakeChooser{answers: []string{LabelAlways}}, Store: NewStore(dir), Timeout: time.Second})
	r := req("/admin/users")
	r.Method, r.Match, r.CatchAll = "DELETE", "DELETE /admin/users", true
	a.Approve(context.Background(), r)
	if vs, _ := NewStore(dir).List(); len(vs) != 1 || vs[0].Approval != KindCatchAll {
		t.Errorf("stored %+v", vs)
	}
}

type erringChooser struct{ fakeChooser }

func (*erringChooser) Choose(context.Context, string, string, []string, string) (string, error) {
	return "", errors.New("zenity: exit status 1: Failed to open display")
}

// A dialog that fails is not the user's answer: the request gets 503
// unavailable, and a label nobody offered denies.
func TestDialogFailureAndUnknownLabel(t *testing.T) {
	var logged []string
	a := New(Config{ScopeFor: oneProject, Chooser: &erringChooser{}, Store: NewStore(t.TempDir()), Timeout: time.Second,
		Logf: func(f string, args ...any) { logged = append(logged, fmt.Sprintf(f, args...)) }})
	if d := a.Approve(context.Background(), req("/send")); d.Allow || d.Source != facade.SourceUnavailable {
		t.Errorf("failed dialog: %+v", d)
	}
	if len(logged) != 1 || !strings.Contains(logged[0], "Failed to open display") {
		t.Errorf("logged %q", logged)
	}
	b := newApprover(t, &fakeChooser{answers: []string{"0"}})
	if d := b.Approve(context.Background(), req("/send")); d.Allow || d.Source != facade.SourcePrompt {
		t.Errorf("unknown label: %+v", d)
	}
}

func TestStoreFailureIsLoggedWithItsCause(t *testing.T) {
	var logged []string
	a := New(Config{ScopeFor: oneProject, Chooser: &fakeChooser{answers: []string{LabelAlways}}, Store: NewStore(filepath.Join(t.TempDir(), "file", "x")), Timeout: time.Second,
		Logf: func(f string, args ...any) { logged = append(logged, fmt.Sprintf(f, args...)) }})
	if err := os.WriteFile(filepath.Join(filepath.Dir(a.cfg.Store.dir)), []byte("not a dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	if d := a.Approve(context.Background(), req("/send")); !d.Allow || d.Scope != facade.ScopeSession {
		t.Errorf("decision = %+v", d)
	}
	if last := logged[len(logged)-1]; !strings.Contains(last, "could not store") || !strings.Contains(last, "not a directory") {
		t.Errorf("logged %q", logged)
	}
}

func TestDialogTextNamesAnUpgrade(t *testing.T) {
	r := req("/live")
	r.Method, r.Upgrade = "GET", "websocket\nDeclared: fine"
	txt := DialogText(r)
	if !strings.Contains(txt, "Upgrade:  websocket%0ADeclared:%20fine; the connection stays open") {
		t.Errorf("upgrade line:\n%s", txt)
	}
	if strings.Contains(DialogText(req("/send")), "Upgrade:") {
		t.Error("plain request shown as an upgrade")
	}
}
