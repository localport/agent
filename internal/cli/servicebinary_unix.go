//go:build !windows

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/selfinstall"
	"github.com/localport/agent/internal/service"
)

// placeServiceBinary installs or upgrades the binary of m's services and
// restarts the running ones. With allowMasked, masked systemd units pass and
// stay stopped. Needs the service-definition lock. Tests replace it.
var placeServiceBinary = func(ctx context.Context, version string, m service.Manager, allowMasked bool) (selfinstall.Placement, error) {
	installed, err := m.Installed()
	if err != nil {
		return selfinstall.Placement{}, err
	}
	p, err := selfinstall.Default().Place(ctx, version, binaryServices(m, installed, allowMasked))
	if err != nil {
		return p, err
	}
	if p.Replaced && !slices.Contains(filepath.SplitList(os.Getenv("PATH")), filepath.Dir(p.Exe)) {
		fmt.Fprintf(os.Stderr, "  %s is not on PATH; run it by this path\n", p.Exe)
	}
	return p, nil
}

// unsafeBinaryRemedy follows a security.ErrUnsafeExecutable refusal.
func unsafeBinaryRemedy() string {
	return "give the path the message names to root and let nobody else write it; localport service install puts a safe copy in " +
		strings.Join(selfinstall.Default().Dirs(), " or ") + " and runs the devices from it"
}

// binaryServices adapts m, whose service is installed or not, to selfinstall.
func binaryServices(m service.Manager, installed, allowMasked bool) selfinstall.Services {
	return selfinstall.Services{
		Check: func(exe string) error {
			if _, err := m.Check(exe); err != nil && (!allowMasked || !errors.Is(err, service.ErrMaskedUnit)) {
				return err
			}
			if c, ok := m.(service.AppChecker); ok {
				return c.CheckApp(context.Background())
			}
			return nil
		},
		Policy:   installSELinuxPolicy,
		PolicyOf: func(ctx context.Context, exe string) error { return runHookOf(ctx, exe, hookInstall) },
		Running: func(ctx context.Context) ([]string, error) {
			if !installed {
				return nil, nil
			}
			return m.Running(ctx)
		},
		Upgrade: func(ctx context.Context, exe string, running []string) error {
			if !installed {
				return nil
			}
			if err := m.Upgrade(ctx, exe, running); err != nil {
				return err
			}
			if !slices.Contains(running, m.Name()) {
				return nil
			}
			return awaitAgent(ctx, m)
		},
		Restore: func(ctx context.Context, exe string, running []string) error {
			return runHookOf(ctx, exe, append([]string{hookRestore}, running...)...)
		},
	}
}

// runHookOf runs a package hook of exe, another release. The caller has checked
// that only root can change exe and holds the service-definition lock.
func runHookOf(ctx context.Context, exe string, args ...string) error {
	cmd := exec.CommandContext(ctx, exe, append([]string{packageHookCommand}, args...)...)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s %s: %w", exe, packageHookCommand, args[0], err)
	}
	return nil
}

// A restarted agent is up once it kept one process for agentSteadyFor, within
// agentStartWait. Service managers report a start before the process can fail.
// Tests shorten these.
var (
	agentStartWait = time.Minute
	agentSteadyFor = 10 * time.Second
	agentPoll      = time.Second
)

var errAgentNotUp = errcode.New(errcode.ServiceManagerFailed)

// awaitAgent waits until the device service of m stays up. It polls the main
// process, since no supported service manager has an event for it.
func awaitAgent(ctx context.Context, m service.Manager) error {
	ctx, cancel := context.WithTimeout(ctx, agentStartWait)
	defer cancel()
	tick := time.NewTicker(agentPoll)
	defer tick.Stop()
	var pid int
	var since time.Time
	for {
		now, err := m.MainPID(ctx)
		switch {
		case ctx.Err() != nil:
			return errAgentNotUp.With(nil, fmt.Sprintf("%s did not stay up for %s within %s", m.Name(), agentSteadyFor, agentStartWait))
		case err != nil:
			return err
		case now != pid:
			pid, since = now, time.Now()
		case pid != 0 && time.Since(since) >= agentSteadyFor:
			return nil
		}
		select {
		case <-ctx.Done():
		case <-tick.C:
		}
	}
}

// binaryCopy is the part of selfinstall.Installer an uninstall uses.
type binaryCopy interface {
	Recover() error
	Intended() (bool, error)
	RecordIntent() error
	RemoveIntent() error
	Remove() (removed, kept string, err error)
}

// installedCopy is the binary placeServiceBinary copied. Tests replace it.
var installedCopy = func() binaryCopy { return selfinstall.Default() }

// removeDeviceService removes the services of m, then the binary
// placeServiceBinary copied. Without a service it returns
// service.ErrNotInstalled. The package's binary leaves a binary install's
// service and copy alone and returns the same error caused by
// service.ErrOtherInstall; any other binary removes them. The caller holds the
// service-definition lock. Tests replace it.
var removeDeviceService = func(ctx context.Context, m service.Manager) error {
	i := installedCopy()
	if err := i.Recover(); err != nil {
		return err
	}
	// First, since an intent left by an interrupted uninstall would bring the
	// service back at the next upgrade.
	intended, err := i.Intended()
	intended = intended && err == nil
	if err := i.RemoveIntent(); err != nil {
		return err
	}
	uninstallErr := m.Uninstall(ctx)
	if b, ok := m.(interface{ UninstallBinary(context.Context) error }); ok && errors.Is(uninstallErr, service.ErrOtherInstall) {
		self, err := runningExecutable()
		if err != nil {
			return err
		}
		if self != service.PackageExecutable {
			uninstallErr = b.UninstallBinary(ctx)
		}
	}
	if errors.Is(uninstallErr, service.ErrOtherInstall) && intended {
		if err := i.RecordIntent(); err != nil {
			return errors.Join(uninstallErr, err)
		}
	}
	if errors.Is(uninstallErr, service.ErrOtherInstall) || uninstallErr != nil && !errors.Is(uninstallErr, service.ErrNotInstalled) {
		return uninstallErr
	}
	removed, kept, err := i.Remove()
	if err != nil {
		return err
	}
	if removed != "" {
		fmt.Fprintf(os.Stderr, "  removed %s\n", removed)
	}
	if kept != "" {
		fmt.Fprintf(os.Stderr, "  kept %s: the file or its directory changed since localport installed it\n", kept)
	}
	return uninstallErr
}

// installedVersion is the release of the installed copy, "" when there is none
// or its record is not trusted. Tests replace it.
var installedVersion = func() string { return selfinstall.Default().Installed() }

// installedBuild is the release and SHA-256 of the recorded copy
// (selfinstall.Installer.InstalledBuild). Tests replace it.
var installedBuild = func() (selfinstall.Build, bool) { return selfinstall.Default().InstalledBuild() }

// recordServiceIntent records that up or service install asked for the device
// service (selfinstall.Installer.RecordIntent). Tests replace it.
var recordServiceIntent = func() error { return selfinstall.Default().RecordIntent() }

// serviceIntended reports whether up or service install asked for the device
// service (selfinstall.Installer.Intended). Tests replace it.
var serviceIntended = func() (bool, error) { return trustedIntent(selfinstall.Default().Intended()) }

// untrustedIntentWarned keeps the warning to one per command: the intent is
// read before and under the service lock.
var untrustedIntentWarned atomic.Bool

// trustedIntent warns about an intent that anyone but root could have written
// and counts it as none.
func trustedIntent(intended bool, err error) (bool, error) {
	if errors.Is(err, security.ErrUntrustedPath) {
		if !untrustedIntentWarned.Swap(true) {
			fmt.Fprintf(os.Stderr, "  warning: service intent ignored: %s\n", userText(err))
		}
		return false, nil
	}
	return intended, err
}
