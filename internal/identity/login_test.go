package identity

import "testing"

// macOS reports its mDNS name: a machine called `some-mac` answers `some-mac.local`.
func TestHostnameDropsTheMDNSSuffix(t *testing.T) {
	cases := map[string]string{
		"some-mac.local": "some-mac",
		"jump-box":       "jump-box",
		// Only one trailing .local is dropped.
		"local":       "local",
		"local.local": "local",
		"":            "",
	}
	for in, want := range cases {
		if got := trimHostname(in); got != want {
			t.Errorf("trimHostname(%q) = %q, want %q", in, got, want)
		}
	}
}
