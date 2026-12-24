//go:build !windows

package cli

import (
	"errors"
	"testing"

	"github.com/localport/agent/internal/elevate"
	"github.com/localport/agent/internal/selfinstall"
	"github.com/localport/agent/internal/service"
)

// The check reports work only when service upgrade would change something, since
// install.sh elevates for it.
func TestUpgradeCheck(t *testing.T) {
	self, err := runningExecutable()
	if err != nil {
		t.Fatal(err)
	}
	sum, err := selfinstall.FileSum(self)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name      string
		installed bool
		intended  bool
		recorded  string
		want      bool
	}{
		{"nothing", false, false, "", false},
		{"an intended service is missing", false, true, sum, true},
		{"a recorded copy of another build", false, false, "another build", true},
		{"a recorded copy of this build", false, false, sum, false},
		{"a service on this build", true, false, sum, false},
		{"a service on another build", true, false, "another build", true},
		{"a service with no record", true, false, "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			asRoot(t, &fakeManager{installed: c.installed})
			serviceIntended = func() (bool, error) { return c.intended, nil }
			prev := installedBuild
			t.Cleanup(func() { installedBuild = prev })
			installedBuild = func() (selfinstall.Build, bool) {
				return selfinstall.Build{Version: "v1.0.0", SHA256: c.recorded}, c.recorded != ""
			}
			err := runUpgradeCheck(nil)
			status, isStatus := errors.AsType[*elevate.ExitStatus](err)
			got := isStatus && status.Code == upgradeNeededStatus && status.Err == nil
			if got != c.want || (!c.want && err != nil) {
				t.Errorf("check = %v; want upgrade needed %v", err, c.want)
			}
		})
	}
	asRoot(t, &fakeManager{})
	newServiceManager = func() (service.Manager, error) { return nil, service.ErrUnsupported }
	if err := runUpgradeCheck(nil); err != nil {
		t.Errorf("check without a service manager = %v; want nothing to do", err)
	}
	var exit *service.ExitError
	if err := runUpgradeCheck([]string{"x"}); !errors.As(err, &exit) || exit.Code != 2 {
		t.Errorf("check with an argument = %v; want exit status 2", err)
	}
}
