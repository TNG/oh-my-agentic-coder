package sandboxprofile

import (
	"testing"
)

func TestParseSeatbeltHeadlessBrowser(t *testing.T) {
	p, err := Parse([]byte(`{
		"filesystem": { "deny": [".env"] },
		"seatbelt": { "headless_browser": true }
	}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !p.Seatbelt.HeadlessBrowser {
		t.Error("headless_browser not parsed as true")
	}

	p, err = Parse([]byte(`{ "filesystem": { "deny": [".env"] } }`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if p.Seatbelt.HeadlessBrowser {
		t.Error("headless_browser must default to false")
	}
}
