package cli

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/localport/agent/internal/service"
)

// The package hook refuses a caller that is not root before it changes
// anything, and any argument but install or upgrade.
func TestPackageHookRefusesBeforeAnyChange(t *testing.T) {
	prev := installSELinuxPolicy
	t.Cleanup(func() { installSELinuxPolicy = prev })
	calls := 0
	installSELinuxPolicy = func(context.Context) error { calls++; return nil }

	for _, args := range [][]string{nil, {"remove"}, {"install", "extra"}} {
		var exit *service.ExitError
		if err := runPackageHook(args); !errors.As(err, &exit) || exit.Code != 2 {
			t.Errorf("runPackageHook(%q) = %v, want exit status 2", args, err)
		}
	}
	if os.Geteuid() != 0 {
		var exit *service.ExitError
		if err := runPackageHook([]string{"install"}); !errors.As(err, &exit) || exit.Code != 1 {
			t.Errorf("runPackageHook(install) as uid %d = %v, want exit status 1", os.Geteuid(), err)
		}
	}
	if calls != 0 {
		t.Fatalf("the policy step ran %d times on a refused hook", calls)
	}
}
