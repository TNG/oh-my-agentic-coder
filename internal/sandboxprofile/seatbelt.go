package sandboxprofile

// Seatbelt configures macOS-only additions to the Seatbelt sandbox
// profile. Linux ignores the section.
type Seatbelt struct {
	// HeadlessBrowser adds the Seatbelt rules a headless Chromium-family
	// browser needs to start and render inside the sandbox. See
	// "Headless browser support" in docs/configuration.md for what the
	// flag grants.
	HeadlessBrowser bool `json:"headless_browser,omitempty"`
}
