package approver

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/TNG/oh-my-agentic-coder/internal/facade"
)

// Dialog labels, in display order. Deny is the preselected default.
const (
	LabelOnce    = "Allow once"
	LabelSession = "Allow for this session"
	LabelAlways  = "Allow always (this endpoint of this skill)"
	LabelDeny    = "Deny"
	LabelDenyAll = "Deny everything from this skill for this session"
)

// DefaultTimeout is how long a dialog waits for an answer. No answer is deny.
const DefaultTimeout = 60 * time.Second

// Chooser is the native dialog (see netprompt.Chooser).
type Chooser interface {
	Choose(ctx context.Context, title, text string, labels []string, def string) (string, error)
	Notify(title, body string)
}

// Config wires an Approver.
type Config struct {
	Chooser Chooser
	Store   *Store
	// Timeout bounds one dialog; zero means DefaultTimeout.
	Timeout time.Duration
	// ScopeFor maps a route namespace to the scope answers are bound to. A
	// scope with an empty Key, or a nil ScopeFor, means the request cannot
	// be tied to a project: it is denied and nothing is stored.
	ScopeFor func(namespace string) Scope
	// Logf receives diagnostics; nil discards them.
	Logf func(format string, args ...any)
}

// Scope is what stored answers are bound to.
type Scope struct {
	// Key identifies the scope in the store, e.g. "wd-<hash of the
	// project directory>" or "global" for a skill every project shares.
	Key string
	// Dir is the project directory, for `omac approvals list`; "" for a
	// scope that is not one project.
	Dir string
}

// Approver implements facade.Approver with a native dialog, a session store
// and the persisted always-store. Dialogs are shown one at a time.
type Approver struct {
	cfg Config
	sem chan struct{} // one dialog at a time; a waiting request can still be abandoned

	mu       sync.Mutex
	session  map[string]bool     // verdict id -> allowed for this session
	denyAll  map[string]bool     // scope+skill -> everything denied for this session
	inflight map[string]*pending // identical requests share one dialog
}

type pending struct {
	done chan struct{}
	dec  facade.ApprovalDecision
}

// New returns an Approver.
func New(cfg Config) *Approver {
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	return &Approver{
		cfg:      cfg,
		sem:      make(chan struct{}, 1),
		session:  map[string]bool{},
		denyAll:  map[string]bool{},
		inflight: map[string]*pending{},
	}
}

func (a *Approver) scope(ns string) Scope {
	if a.cfg.ScopeFor == nil {
		return Scope{}
	}
	return a.cfg.ScopeFor(ns)
}

// known answers from stored state: a deny-everything for the skill, a session
// verdict or an always-verdict.
func (a *Approver) known(skillKey, id string) (facade.ApprovalDecision, bool) {
	a.mu.Lock()
	if a.denyAll[skillKey] {
		a.mu.Unlock()
		return facade.ApprovalDecision{Source: facade.SourceDenyAll}, true
	}
	if a.session[id] {
		a.mu.Unlock()
		return facade.ApprovalDecision{Allow: true, Scope: facade.ScopeSession, Source: facade.SourceSession}, true
	}
	a.mu.Unlock()
	if a.cfg.Store != nil {
		ok, err := a.cfg.Store.Has(id)
		if err != nil {
			a.cfg.Logf("omac approvals: %v (asking instead)", err)
		} else if ok {
			return facade.ApprovalDecision{Allow: true, Scope: facade.ScopeAlways, Source: facade.SourceAlways}, true
		}
	}
	return facade.ApprovalDecision{}, false
}

// Approve implements facade.Approver.
func (a *Approver) Approve(ctx context.Context, req facade.ApprovalRequest) facade.ApprovalDecision {
	scope := a.scope(req.Namespace)
	if scope.Key == "" {
		// The request cannot be tied to a project, so no answer may be
		// stored for it or read from another project's answers.
		a.cfg.Logf("omac approvals: cannot tell which project %s %s belongs to; denied", req.Method, req.Path)
		return facade.ApprovalDecision{Source: facade.SourceUnavailable}
	}
	skillKey := scope.Key + "\x00" + req.Skill
	id := VerdictID(scope.Key, req.Skill, req.Match, ruleKind(req))
	if d, ok := a.known(skillKey, id); ok {
		return d
	}

	// Identical requests that are pending right now share the leader's
	// dialog: a denial, timeout or missing dialog is returned to all of them,
	// so one unanswered dialog is not shown again for each waiting copy. A
	// session or always allow is re-read from the stored state. "Allow once"
	// covers only the leader's request, so each waiting copy asks again, as
	// it does when the leader's own client went away.
	flight := strings.Join([]string{skillKey, req.Method, req.Path, req.RawQuery}, "\x00")
	a.mu.Lock()
	if p, ok := a.inflight[flight]; ok {
		a.mu.Unlock()
		select {
		case <-p.done:
		case <-ctx.Done():
			return facade.ApprovalDecision{Source: facade.SourceAbandoned}
		}
		if !p.dec.Allow && p.dec.Source != facade.SourceAbandoned {
			return p.dec
		}
		if d, ok := a.known(skillKey, id); ok {
			return d
		}
		return a.Approve(ctx, req)
	}
	p := &pending{done: make(chan struct{})}
	a.inflight[flight] = p
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		delete(a.inflight, flight)
		a.mu.Unlock()
		close(p.done)
	}()

	select {
	case a.sem <- struct{}{}:
		defer func() { <-a.sem }()
	case <-ctx.Done():
		p.dec = facade.ApprovalDecision{Source: facade.SourceAbandoned}
		return p.dec
	}
	// Answered while this request was queued behind another dialog.
	if d, ok := a.known(skillKey, id); ok {
		p.dec = d
		return d
	}
	p.dec = a.ask(ctx, req, skillKey, id, scope)
	return p.dec
}

func (a *Approver) ask(ctx context.Context, req facade.ApprovalRequest, skillKey, id string, scope Scope) facade.ApprovalDecision {
	if a.cfg.Chooser == nil {
		return facade.ApprovalDecision{Source: facade.SourceUnavailable}
	}
	a.cfg.Chooser.Notify("omac: approval needed", fmt.Sprintf("%s wants to %s %s", req.Skill, printableASCII(req.Method), clip(printableASCII(req.Path), 160)))
	dctx, cancel := context.WithTimeout(ctx, a.cfg.Timeout)
	defer cancel()
	label, err := a.cfg.Chooser.Choose(dctx, "omac: approve sidecar request", DialogText(req),
		[]string{LabelOnce, LabelSession, LabelAlways, LabelDeny, LabelDenyAll}, LabelDeny)
	if err != nil {
		switch {
		case ctx.Err() != nil:
			return facade.ApprovalDecision{Source: facade.SourceAbandoned}
		case dctx.Err() != nil:
			return facade.ApprovalDecision{Source: facade.SourceTimeout}
		default:
			a.cfg.Logf("omac approvals: dialog failed: %v", err)
			return facade.ApprovalDecision{Source: facade.SourceUnavailable}
		}
	}
	switch label {
	case LabelOnce:
		return facade.ApprovalDecision{Allow: true, Scope: facade.ScopeOnce, Source: facade.SourcePrompt}
	case LabelSession:
		a.mu.Lock()
		a.session[id] = true
		a.mu.Unlock()
		return facade.ApprovalDecision{Allow: true, Scope: facade.ScopeSession, Source: facade.SourcePrompt}
	case LabelAlways:
		v := Verdict{ID: id, Scope: scope.Key, Dir: scope.Dir, Skill: req.Skill, Match: req.Match, Approval: ruleKind(req), CreatedAt: time.Now().UTC()}
		err := errors.New("no verdict store configured")
		if a.cfg.Store != nil {
			err = a.cfg.Store.Add(v)
		}
		if err != nil {
			a.cfg.Logf("omac approvals: could not store the always-verdict for %s %s: %v; allowing for this session", req.Skill, req.Match, err)
			a.mu.Lock()
			a.session[id] = true
			a.mu.Unlock()
			return facade.ApprovalDecision{Allow: true, Scope: facade.ScopeSession, Source: facade.SourcePrompt}
		}
		return facade.ApprovalDecision{Allow: true, Scope: facade.ScopeAlways, Source: facade.SourcePrompt}
	case LabelDenyAll:
		a.mu.Lock()
		a.denyAll[skillKey] = true
		a.mu.Unlock()
		return facade.ApprovalDecision{Scope: facade.ScopeSession, Source: facade.SourceDenyAll}
	default: // Deny, Cancel, anything unexpected
		return facade.ApprovalDecision{Scope: facade.ScopeOnce, Source: facade.SourcePrompt}
	}
}

// The kinds of rule an answer is stored under, besides the rule text. An
// answer for one kind is never read as an answer for another.
const (
	KindRequired = "required" // a declared entry
	KindUnlisted = "unlisted" // an exact route the skill does not declare
	KindCatchAll = "catchall" // an exact route under a declared ANY or ** entry
)

func ruleKind(r facade.ApprovalRequest) string {
	switch {
	case r.Unlisted:
		return KindUnlisted
	case r.CatchAll:
		return KindCatchAll
	}
	return KindRequired
}

// DialogText is built only from what omac observed and declared. The
// skill's description is mostly the author's own sentence, but a {name}
// token in it is filled in with that query parameter's decoded value (see
// substitutePlaceholders), so it is partly agent-supplied the same way the
// query already is; the filled-in value is quoted so the user can tell it
// from the author's words. Every value stays on its own line: the agent's
// method and path are shown as printable ASCII, the query is decoded to
// ASCII with its own separators re-escaped, and both the description and
// any value substituted into it have their line breaks flattened.
// Otherwise any of them could add a line that looks like omac's, such as
// a second "Declared:" or "Covers:".
func DialogText(r facade.ApprovalRequest) string {
	var b strings.Builder
	b.WriteString("The sandboxed agent wants a skill's sidecar to do this:\n\n")
	fmt.Fprintf(&b, "    Skill:    %s\n", oneLine(clip(r.Skill, 80)))
	fmt.Fprintf(&b, "    Request:  %s %s\n", clip(printableASCII(r.Method), 16), clip(printableASCII(r.Path), 160))
	if q := MaskQuery(r.RawQuery); q != "" {
		fmt.Fprintf(&b, "    Query:    %s\n", q)
	}
	if r.Upgrade != "" {
		fmt.Fprintf(&b, "    Upgrade:  %s; the connection stays open and its messages are not checked\n", clip(printableASCII(r.Upgrade), 32))
	}
	switch {
	case r.Unlisted:
		b.WriteString("    Declared: no, the skill does not list this route\n")
	case r.Description != "":
		fmt.Fprintf(&b, "    Declared: %s\n", oneLine(substitutePlaceholders(clip(r.Description, 200), r.RawQuery)))
	}
	if !r.Unlisted && r.Match != r.Method+" "+r.Path {
		// "for the session" and "always" cover the whole declared entry,
		// not just the request above.
		fmt.Fprintf(&b, "    Covers:   %s\n", oneLine(clip(r.Match, 160)))
	}
	b.WriteString("    Body:     not shown\n\n")
	b.WriteString("Allow it?")
	return b.String()
}

// placeholderPattern matches a {name} token in a skill's declared
// description, e.g. {title}, {space}, {parent_id}. This covers every
// placeholder seen in a skill so far; widen it only once a skill actually
// needs a name this charset excludes.
var placeholderPattern = regexp.MustCompile(`\{([A-Za-z0-9_]+)\}`)

// queryPair is one key/value pair as it appeared in a raw query string, not
// yet decoded. Has reports whether an "=" was present; a bare key ("?flag")
// has no value, which MaskQuery and substitutePlaceholders both treat as "no
// value for this key" rather than an empty string.
type queryPair struct {
	Key, Value string
	Has        bool
}

// splitRawQuery splits a raw query string into pairs in the order they
// appeared, without decoding. MaskQuery and substitutePlaceholders both
// build on this so a malformed or unusual query (a stray "%", a repeated
// key, a bare flag) is read the same way by both, instead of one silently
// giving up where the other does not.
func splitRawQuery(raw string) []queryPair {
	if raw == "" {
		return nil
	}
	var pairs []queryPair
	for _, kv := range strings.Split(raw, "&") {
		if kv == "" {
			continue
		}
		k, v, has := strings.Cut(kv, "=")
		pairs = append(pairs, queryPair{Key: k, Value: v, Has: has})
	}
	return pairs
}

// substitutePlaceholders fills {name} tokens in desc with the matching query
// parameter's decoded value, quoted so the user can tell it from the
// author's words, so a description template reads as a sentence about the
// actual request instead of showing the literal placeholder.
// A {name} is left as-is when: no query parameter of that name has a value
// (absent entirely, or present only as a bare key with no "="); the
// parameter has a value and also repeats or appears bare elsewhere, or a
// different key uses it under array notation ("name[]", "name[a][b]", ...),
// since a sidecar may fold any of those into one value the dialog cannot
// guess; or the name reads as credential-like (matching MaskQuery's own
// judgment on the same decoded key, so the same secret is never masked in
// one line and shown in the other), in which case it is replaced with
// "***" instead. A substituted value is cut at 60 characters, like one in
// the Query: line, so a long value cannot push the author's own words out
// of view. It is not re-escaped the way Query: re-escapes "&"/"="/"%":
// Declared: is prose with no key=value&... structure for a decoded value
// to be mistaken for.
func substitutePlaceholders(desc, rawQuery string) string {
	if !strings.Contains(desc, "{") {
		return desc
	}
	values := map[string][]string{}
	bare := map[string]bool{}
	arrayKey := map[string]bool{}
	for _, p := range splitRawQuery(rawQuery) {
		key := decodeQueryPart(p.Key)
		if i := strings.IndexByte(key, '['); i > 0 && strings.HasSuffix(key, "]") {
			arrayKey[key[:i]] = true
		}
		if !p.Has {
			bare[key] = true
			continue
		}
		values[key] = append(values[key], p.Value)
	}
	return placeholderPattern.ReplaceAllStringFunc(desc, func(m string) string {
		name := m[1 : len(m)-1]
		vs, ok := values[name]
		switch {
		case !ok:
			return m
		case len(vs) > 1 || bare[name] || arrayKey[name]:
			return m
		case credentialLike(name):
			return "***"
		default:
			return fmt.Sprintf("%q", clip(escapeNonASCII(decodeQueryPart(vs[0])), 60))
		}
	})
}

// MaskQuery renders a raw query string for the dialog: each key and value is
// URL-decoded for readability, values of credential-like keys are replaced,
// non-ASCII characters stay percent-encoded, a decoded key or value has its
// own "&", "=" and "%" re-escaped so it cannot be mistaken for another
// key=value pair once joined back together, line breaks and other
// control/format characters are flattened, and long values are cut.
func MaskQuery(raw string) string {
	pairs := splitRawQuery(raw)
	if len(pairs) == 0 {
		return ""
	}
	var parts []string
	for _, p := range pairs {
		decodedKey := decodeQueryPart(p.Key)
		k := escapeNonASCII(escapeQuerySeparators(decodedKey))
		if !p.Has {
			parts = append(parts, clip(k, 60))
			continue
		}
		v := decodeQueryPart(p.Value)
		if credentialLike(decodedKey) {
			v = "***"
		} else {
			v = escapeNonASCII(escapeQuerySeparators(v))
		}
		parts = append(parts, clip(k, 40)+"="+clip(v, 60))
	}
	return clip(strings.Join(parts, "&"), 300)
}

// querySeparatorEscaper re-escapes the characters MaskQuery's own
// "key=value&key=value" layout treats as structural, so a value decoded
// from, say, "good.com%26action%3Ddelete" stays one value instead of
// rendering as a second "&action=delete" pair that was never actually sent.
// Built once: escapeQuerySeparators runs on every key and value in a query,
// and strings.NewReplacer's setup cost is not negligible on a long one.
var querySeparatorEscaper = strings.NewReplacer("%", "%25", "&", "%26", "=", "%3D")

func escapeQuerySeparators(s string) string {
	return querySeparatorEscaper.Replace(s)
}

// decodeQueryPart URL-decodes one query key or value and flattens line
// breaks and other control/format characters, so decoding never lets the
// agent add a line that looks like omac's. Non-ASCII characters are kept
// percent-encoded by escapeNonASCII when the part is displayed. A part that
// fails to decode (bad percent-encoding) is shown as received instead of
// being dropped.
func decodeQueryPart(s string) string {
	decoded, err := url.QueryUnescape(s)
	if err != nil {
		return oneLine(s)
	}
	return oneLine(decoded)
}

// escapeNonASCII percent-escapes every byte outside printable ASCII, keeping
// spaces readable: a non-ASCII character stays as its percent-encoding ("ä"
// as "%C3%A4"), so a letter from another script that resembles a Latin one
// (Cyrillic "о" for "o") cannot pass as normal text. printableASCII does the
// same for text whose spaces should stay encoded too.
func escapeNonASCII(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= ' ' && c < 0x7f {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// credentialLikeWords are substrings of a query key that mark its value as
// a secret: MaskQuery replaces the value with "***", and
// substitutePlaceholders refuses to substitute a {name} matching one of
// them, so the same key is never masked in one line and shown in the other.
var credentialLikeWords = []string{"token", "key", "secret", "pass", "auth", "sig", "cred", "session", "cookie", "bearer", "pwd", "jwt"}

func credentialLike(key string) bool {
	k := strings.ToLower(key)
	for _, w := range credentialLikeWords {
		if strings.Contains(k, w) {
			return true
		}
	}
	return false
}

// printableASCII percent-escapes every byte outside "!" to "~", so text the
// agent chose has no spaces, line breaks or look-alike characters:
// "x=1\u3000Declared:" becomes "x=1%E3%80%80Declared:".
func printableASCII(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if c := s[i]; c > ' ' && c < 0x7f {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// oneLine replaces line breaks, other whitespace, control and format
// characters with a plain space.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
