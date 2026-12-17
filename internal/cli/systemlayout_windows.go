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

// prepareSystemLayout readies the machine-wide state for the device service,
// as an elevated Administrator; it is idempotent. The identity directory is
// closed to the device service, the agent state directory and crash\device
// are open to it, crash\launcher is out of its reach, and agent.yaml is
// read-only to it. With no PAM service on Windows, it takes no lock.
func prepareSystemLayout(_ context.Context, file config.LocalConfigFile, _ bool) error {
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

// removeSetupRecords has nothing to remove: Windows keeps no setup record.
func removeSetupRecords(config.LocalConfigFile) error { return nil }
