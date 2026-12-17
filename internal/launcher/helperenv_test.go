//go:build linux || darwin

package launcher

import (
	"slices"
	"testing"

	"github.com/localport/agent/internal/hostmode"
)

func TestHelperEnviron(t *testing.T) {
	base := []string{hostmode.HelperEnvVar + "=1"}
	hostEnv := func(builds string) []string {
		return append(slices.Clone(base), hostmode.HostBuildsEnvVar+"="+builds, hostmode.AgentUIDEnvVar+"=64101")
	}
	for _, tc := range []struct {
		name       string
		base       []string
		hostBuilds bool
		builds     int
		want       []string
	}{
		{name: "no host builds", base: base, want: base},
		{name: "no environment", want: []string{}},
		{name: "host builds counted", base: base, hostBuilds: true, builds: 2, want: hostEnv("2")},
		{name: "host builds none opened", base: base, hostBuilds: true, want: hostEnv("0")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := slices.Clone(tc.base)
			got := helperEnviron(tc.base, tc.hostBuilds, tc.builds, 64101)
			if got == nil || !slices.Equal(got, tc.want) {
				t.Fatalf("helperEnviron = %q, want %q", got, tc.want)
			}
			if !slices.Equal(tc.base, before) {
				t.Fatalf("helperEnviron changed its base to %q", tc.base)
			}
		})
	}
}
