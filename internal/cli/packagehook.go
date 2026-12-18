package cli

import (
	"context"
	"fmt"
	"os"

	"github.com/localport/agent/internal/service"
)

// packageHookCommand is the hidden step the deb, rpm, apk and opkg scripts
// run as root once the package's files are in place:
//
//	localport __package-hook install   first install: the SELinux policy
//	localport __package-hook upgrade   upgrade: service upgrade, policy included
//
// It never takes a join token.
const packageHookCommand = "__package-hook"

func runPackageHook(args []string) error {
	if len(args) != 1 || (args[0] != "install" && args[0] != "upgrade") {
		return &service.ExitError{Code: 2, Err: fmt.Errorf("usage: localport %s install|upgrade", packageHookCommand)}
	}
	if os.Geteuid() != 0 {
		return &service.ExitError{Code: 1, Err: fmt.Errorf("%s must run as root", packageHookCommand)}
	}
	if args[0] == "install" {
		return installSELinuxPolicy(context.Background())
	}
	return upgradeService(currentInvoker(false))
}
