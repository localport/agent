package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/selfinstall"
	"github.com/localport/agent/internal/service"
)

// installDir is %ProgramFiles%\Localport. The folder comes from the system, not
// from the environment, which the caller controls.
func installDir() (string, error) {
	programs, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return "", errcode.New(errcode.NoInstallDir).With(err, "")
	}
	return filepath.Join(programs, "Localport"), nil
}

// unsafeBinaryRemedy follows a security.ErrUnsafeExecutable refusal.
func unsafeBinaryRemedy() string {
	return `give the path the message names to Administrators and let nobody else write it; localport service install puts a safe copy in %ProgramFiles%\Localport and runs the devices from it`
}

// placeServiceBinary installs or upgrades localport.exe in installDir from the
// running one (installRelease). The caller holds the service-definition lock.
// Tests replace it.
var placeServiceBinary = func(ctx context.Context, version string, m service.Manager, _ bool) (selfinstall.Placement, error) {
	dir, err := installDir()
	if err != nil {
		return selfinstall.Placement{}, err
	}
	src, err := runningExecutable()
	if err != nil {
		return selfinstall.Placement{}, err
	}
	p := selfinstall.Placement{Exe: filepath.Join(dir, productExe), Version: version}
	if _, err := m.Check(p.Exe); err != nil {
		return p, err
	}
	p.Replaced, err = installRelease(ctx, windowsInstallHost{}, dir, version, src)
	return p, err
}

// removeDeviceService removes the services and the install in installDir, if
// any. Without a service it returns service.ErrNotInstalled. The caller holds
// the service-definition lock. Tests replace it.
var removeDeviceService = func(ctx context.Context, m service.Manager) error {
	dir, err := installDir()
	if err != nil {
		return err
	}
	var host windowsInstallHost
	entry, err := host.readUninstallKey()
	if err != nil {
		return errUninstallNotPrepared.With(err, "")
	}
	if entry == nil && !exists(filepath.Join(dir, productExe)) {
		return m.Uninstall(ctx)
	}
	installed, err := m.Installed()
	if err != nil {
		return err
	}
	if err := host.prepareInstallDir(dir); err != nil { // the journal needs it when only the entry is left
		return errInstallDirUnsafe.With(err, dir)
	}
	if err := uninstallRelease(ctx, host, dir); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "  removed %s; files still in use are deleted at the next restart\n", dir)
	if !installed {
		return service.ErrNotInstalled
	}
	return nil
}

// installedVersion is the release the Add/Remove Programs entry names, which
// every user can read. Tests replace it.
var installedVersion = func() string {
	v, err := windowsInstallHost{}.entryVersion()
	if err != nil {
		return ""
	}
	return v
}

// installedBuild is unused on Windows: the entry records no SHA-256.
var installedBuild = func() (selfinstall.Build, bool) { return selfinstall.Build{}, false }

// recordServiceIntent marks the install as one whose device service up or
// service install asked for; __install alone never does. Tests replace it.
var recordServiceIntent = func() error { return windowsInstallHost{}.writeServiceIntent() }

// serviceIntended reports whether the install records that its device service
// was asked for. Tests replace it.
var serviceIntended = func() (bool, error) { return windowsInstallHost{}.serviceIntent() }
