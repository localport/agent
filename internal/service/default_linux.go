//go:build linux

package service

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/localport/agent/internal/hostmode"
)

// procOneComm names PID 1's command; tests point it at a fixture.
var procOneComm = "/proc/1/comm"

// Default is the manager of the init system that booted the host: systemd,
// OpenRC or OpenWrt procd; ErrUnsupported for any other.
func Default() (Manager, error) {
	// sd_booted(3): this directory exists only when systemd booted the system.
	if ok, err := exists("/run/systemd/system"); err != nil {
		return nil, errManager.With(err, "detect systemd")
	} else if ok {
		// Merged-/usr systems have both; older Debian ships only /bin/systemctl.
		systemctl, ok := firstExisting("/usr/bin/systemctl", "/bin/systemctl")
		if !ok {
			return nil, ErrUnsupported.With(nil, "systemd runs, but neither /usr/bin/systemctl nor /bin/systemctl exists")
		}
		return detectSystemd(systemdDirs{etc: systemdEtcDir, local: systemdLocalDir, vendor: systemdVendorDir}, systemctl, managerRun)
	}
	// openrc-run tests this file to decide that OpenRC booted the system.
	if ok, err := exists("/run/openrc/softlevel"); err != nil {
		return nil, errManager.With(err, "detect OpenRC")
	} else if ok {
		rcService, ok1 := firstExisting("/sbin/rc-service", "/usr/sbin/rc-service")
		rcUpdate, ok2 := firstExisting("/sbin/rc-update", "/usr/sbin/rc-update")
		if !ok1 || !ok2 {
			return nil, ErrUnsupported.With(nil, "OpenRC runs, but rc-service or rc-update is missing")
		}
		return openrc{initDir: openrcInitDir, runlevelDir: openrcRunlevelDir, rcService: rcService, rcUpdate: rcUpdate, logDir: openrcAgentLogDir, account: LookupAccount, run: managerRun}, nil
	}
	if procdBooted() {
		ubus, ok := firstExisting("/bin/ubus", "/usr/bin/ubus", "/sbin/ubus")
		if !ok {
			return nil, ErrUnsupported.With(nil, "procd runs, but ubus is missing")
		}
		return procd{initDir: procdInitDir, ubus: ubus, run: managerRun}, nil
	}
	return nil, ErrUnsupported
}

// procdBooted reports whether OpenWrt procd is PID 1. In the agent-host image
// that is the host's init (--pid=host); the container has none of its own.
func procdBooted() bool {
	if hostmode.Enabled() {
		return false
	}
	comm, err := os.ReadFile(procOneComm)
	return err == nil && string(bytes.TrimSpace(comm)) == "procd"
}

// SystemStateDir is the agent state directory of the machine-wide device
// directory deviceDir. The path belongs to the service manager: systemd and
// OpenRC keep variable state in /var/lib; OpenWrt links /var to tmpfs, so
// under procd it is deviceDir/state on the persistent overlay.
func SystemStateDir(deviceDir string) string {
	if procdBooted() {
		return filepath.Join(deviceDir, stateDirName)
	}
	return varLibStateDir
}

// InstallRecordDir is the root-only directory of the self-installed binary's
// record, on persistent storage: under procd /var is a tmpfs.
func InstallRecordDir() string {
	if procdBooted() {
		return "/etc/localport-install"
	}
	return "/var/lib/localport-install"
}

func exists(path string) (bool, error) {
	_, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func firstExisting(paths ...string) (string, bool) {
	for _, p := range paths {
		if ok, _ := exists(p); ok {
			return p, true
		}
	}
	return "", false
}
