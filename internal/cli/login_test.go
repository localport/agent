package cli

import (
	"strings"
	"testing"

	"github.com/localport/agent/internal/errcode"
)

// The team fingerprint comes from --fingerprint before LOCALPORT_TEAM_FINGERPRINT,
// lowercased; anything but 64 hex digits is refused before any request.
func TestTeamFingerprint(t *testing.T) {
	flagPin := strings.Repeat("ab", 32)
	envPin := strings.Repeat("cd", 32)
	for name, tc := range map[string]struct {
		flag, env, want string
		refused         bool
	}{
		"neither":         {},
		"flag":            {flag: flagPin, want: flagPin},
		"env":             {env: envPin, want: envPin},
		"flag before env": {flag: flagPin, env: envPin, want: flagPin},
		"uppercase":       {flag: strings.ToUpper(flagPin), want: flagPin},
		"short flag":      {flag: "abcd", refused: true},
		"non-hex env":     {env: strings.Repeat("zz", 32), refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(teamFingerprintEnv, tc.env)
			got, err := teamFingerprint(tc.flag)
			if tc.refused {
				text, _ := errcode.Render(err)
				if !isType[*errcode.Invalid](err) || !strings.HasSuffix(text, "["+string(errcode.InvalidArgument)+"]") {
					t.Fatalf("teamFingerprint = %q, %v; want an invalid-argument refusal", got, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("teamFingerprint = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}
