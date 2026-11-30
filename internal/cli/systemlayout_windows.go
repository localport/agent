package cli

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/service"
)

// needsSystemLayout reports whether this process is an elevated
// Administrator acting on the system config.
func needsSystemLayout(file config.LocalConfigFile) bool {
	return file.System && security.IsSystemWriter(0)
}

// prepareSystemLayout readies the machine-wide state for the device
// service, as an elevated Administrator, before the service runs: the device
// directory and run.lock with the system DACLs (config.EnsureSystemRunLock),
// the two crash directories (security.EnsureCrashDir: crash\device, which
// the device service may modify, and crash\launcher, which it cannot reach),
// the system identity directory owned by Administrators with a protected
// DACL granting SYSTEM and Administrators only, which the device service
// cannot open (security.EnsurePrivateDir refuses an existing one another
// trustee can write), the agent state directory (systemStateDir) with the
// private DACL of a device service directory (the service, SYSTEM and
// Administrators), and agent.yaml owned by Administrators and read-only to
// the service (security.AdoptSystemFile). It is idempotent.
func prepareSystemLayout(_ context.Context, file config.LocalConfigFile) error {
	if err := config.EnsureSystemRunLock(file); err != nil {
		return err
	}
	idDir := filepath.Join(filepath.Dir(file.Path), "identity")
	if err := security.EnsurePrivateDir(idDir, idDir, false); err != nil {
		return errcode.New(errcode.CredentialStoreUnusable).With(err, "create "+idDir)
	}
	stateDir := systemStateDir(filepath.Dir(file.Path))
	if err := security.EnsurePrivateDir(stateDir, stateDir, false); err != nil {
		return errcode.New(errcode.AgentStateUnusable).With(err, "create "+stateDir)
	}
	for _, name := range []string{service.WindowsName, service.LauncherName} {
		if dir, deviceService := service.CrashDir(name); dir != "" {
			if err := security.EnsureCrashDir(dir, deviceService); err != nil {
				return err
			}
		}
	}
	if _, err := os.Lstat(file.Path); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	unlock, err := config.LockLocal(file)
	if err != nil {
		return err
	}
	defer unlock()
	return security.AdoptSystemFile(file.Path)
}

// removeAgentDirs is never reached on Windows, which has no agent account.
func removeAgentDirs(config.LocalConfigFile, string) error { return nil }
