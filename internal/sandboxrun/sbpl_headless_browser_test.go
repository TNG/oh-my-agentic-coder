package sandboxrun

import (
	"strings"
	"testing"
)

// The browser rules can grant operations the typed fields cannot express,
// but must not reopen the denies omac writes. Seatbelt is
// last-match-wins, so the invariant is positional: the rules come after
// the general mach-lookup allow and before the first deny in the profile.
func TestGenerateSBPLHeadlessBrowserRulesPrecedeEveryDeny(t *testing.T) {
	off := &Grants{Workdir: "/tmp/nonexistent-workdir"}
	if strings.Contains(GenerateSBPL(off), "(allow iokit-open)") {
		t.Errorf("flag off must emit no browser rules:\n%s", GenerateSBPL(off))
	}

	g := &Grants{Workdir: "/tmp/nonexistent-workdir", SeatbeltHeadlessBrowser: true}
	profile := GenerateSBPL(g)

	rule := `(allow mach-register (global-name-regex #"^(org\.chromium\.|com\.google\.chrome\.)"))`
	at := strings.Index(profile, rule)
	if at < 0 {
		t.Fatalf("profile missing the mach-register rule:\n%s", profile)
	}
	if general := strings.Index(profile, "(allow mach-lookup)\n"); general < 0 || general > at {
		t.Errorf("browser rules precede the general mach-lookup allow:\n%s", profile)
	}
	for _, deny := range []string{
		`(deny mach-lookup (global-name "com.apple.securityd"))`,
		`(deny mach-lookup (global-name "com.apple.security.keychaind"))`,
	} {
		if d := strings.Index(profile, deny); d < at {
			t.Errorf("deny %s comes before the browser rules:\n%s", deny, profile)
		}
	}
	for _, need := range []string{
		"(allow iokit-open)",
		`(allow file-read-metadata (regex #"^/Users/[^/]+/Library$"))`,
		`(allow file-read-metadata (regex #"^/Users/[^/]+/Library/Caches$"))`,
	} {
		if !strings.Contains(profile, need) {
			t.Errorf("profile missing %s:\n%s", need, profile)
		}
	}
}
