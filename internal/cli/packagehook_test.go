package cli

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/localport/agent/internal/service"
)

// The package hook refuses an unknown step and a non-root caller up front.
func TestPackageHookRefusesBeforeAnyChange(t *testing.T) {
	prev := installSELinuxPolicy
	t.Cleanup(func() { installSELinuxPolicy = prev })
	calls := 0
	installSELinuxPolicy = func(context.Context) error { calls++; return nil }

	for _, args := range [][]string{nil, {"remove"}, {"install", "extra"}} {
		var exit *service.ExitError
		if err := runPackageHook("test", args); !errors.As(err, &exit) || exit.Code != 2 {
			t.Errorf("runPackageHook(%q) = %v, want exit status 2", args, err)
		}
	}
	if os.Geteuid() != 0 {
		for _, args := range [][]string{{"install"}, {"upgrade"}, {"restore", "localport-device"}} {
			var exit *service.ExitError
			if err := runPackageHook("test", args); !errors.As(err, &exit) || exit.Code != 1 {
				t.Errorf("runPackageHook(%q) as uid %d = %v, want exit status 1", args, os.Geteuid(), err)
			}
		}
	}
	if calls != 0 {
		t.Fatalf("the policy step ran %d times on a refused hook", calls)
	}
}
