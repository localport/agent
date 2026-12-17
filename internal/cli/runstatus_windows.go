//go:build windows

package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/windows"

	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/service"
	"github.com/localport/agent/internal/sessionhelper"
)

// systemConfigReaders names who may read the system config, for status
// (the DACL of internal/security/systemfile_windows.go systemSDDL).
const systemConfigReaders = "SYSTEM, Administrators and the device service"

// Test seams: whether the device service is installed, and the pipe listener.
var (
	statusServiceInstalled = func() (bool, error) {
		m, err := service.Default()
		if err != nil {
			return false, err
		}
		return m.Installed()
	}
	listenRunStatusPipe = launcher.ListenRunStatusPipe
)

// serveRunStatus serves the status pipe for an Administrator's foreground run
// when the device service is not installed, reporting this process's S4U
// state; the run publishes to it through openStatus as it would to an
// installed launcher. It does nothing for the service itself (asService) or
// when the service is installed, since its launcher owns the pipe. stop
// closes the pipe and waits for its goroutines to return.
func serveRunStatus(asService bool) (stop func()) {
	if asService {
		return func() {}
	}
	installed, err := statusServiceInstalled()
	if err != nil {
		slog.Warn("status pipe unavailable: cannot query the service manager", slog.String("pipe", launcher.StatusPipePath), slog.Any("error", err))
		return func() {}
	}
	if installed {
		return func() {}
	}
	sid, err := windows.StringToSid(security.ServiceSID(security.WindowsServiceName))
	if err != nil {
		slog.Warn("status pipe unavailable", slog.Any("error", err))
		return func() {}
	}
	ln, err := listenRunStatusPipe(sid)
	if errors.Is(err, launcher.ErrStatusPipeTaken) {
		slog.Warn("status pipe held by another server; the run publishes its status there", slog.String("pipe", launcher.StatusPipePath))
		return func() {}
	}
	if err != nil {
		slog.Warn("status pipe unavailable", slog.String("pipe", launcher.StatusPipePath), slog.Any("error", err))
		return func() {}
	}
	var s4u atomic.Value
	s4u.Store(launcher.S4UUnknown)
	s := &launcher.Server{
		AgentSID: sid,
		Probe: func() launcher.Probe {
			return launcher.Probe{PAM: false, FullDiskAccess: launcher.FullDiskAccessUnknown, S4U: s4u.Load().(string)}
		},
		Log: func(format string, args ...any) { slog.Warn(fmt.Sprintf(format, args...)) },
	}
	ctx, cancel := context.WithCancel(context.Background())
	var served sync.WaitGroup
	served.Go(func() { s.RefreshProbe(ctx, func() { s4u.Store(sessionhelper.S4UAvailability()) }) })
	served.Go(func() {
		if err := s.ServeStatus(ctx, ln); err != nil {
			slog.Warn("status pipe", slog.Any("error", err))
		}
	})
	return func() {
		cancel()
		served.Wait()
	}
}
