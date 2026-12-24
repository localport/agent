package cli

import (
	"context"
	"fmt"
	"os"

	"github.com/localport/agent/internal/service"
)

// packageHookCommand runs as root from an installed binary, for the package
// scripts and for another release undoing its own upgrade:
//
//	install             installs this release's SELinux policy
//	upgrade             moves the services to this release, policy included
//	restore [<job>...]  rewrites the policy and services of this release and
//	                    restarts the jobs; the caller holds the
//	                    service-definition lock
const packageHookCommand = "__package-hook"

const (
	hookInstall = "install"
	hookUpgrade = "upgrade"
	hookRestore = "restore"
)

func runPackageHook(version string, args []string) error {
	if len(args) == 0 || (args[0] != hookRestore && (len(args) != 1 || (args[0] != hookInstall && args[0] != hookUpgrade))) {
		return &service.ExitError{Code: 2, Err: fmt.Errorf("usage: localport %s %s|%s|%s [<job>...]", packageHookCommand, hookInstall, hookUpgrade, hookRestore)}
	}
	if os.Geteuid() != 0 {
		return &service.ExitError{Code: 1, Err: fmt.Errorf("%s must run as root", packageHookCommand)}
	}
	switch args[0] {
	case hookInstall:
		return installSELinuxPolicy(context.Background())
	case hookRestore:
		return restoreServices(context.Background(), args[1:])
	}
	return upgradeService(currentInvoker(false), version, true)
}

func restoreServices(ctx context.Context, running []string) error {
	if err := installSELinuxPolicy(ctx); err != nil {
		return err
	}
	m, err := newServiceManager()
	if err != nil {
		return err
	}
	installed, err := m.Installed()
	if err != nil || !installed {
		return err
	}
	exe, err := runningExecutable()
	if err != nil {
		return err
	}
	if err := checkServiceExecutable(exe); err != nil {
		return err
	}
	return m.Upgrade(ctx, exe, running)
}
