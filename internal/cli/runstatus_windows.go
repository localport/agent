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
	"github.com/localport/agent/internal/sessionhelper"
)

// serveRunStatus serves the status pipe for an Administrator's foreground
// run (in-process custody) when no installed launcher holds it: the run
// creates the pipe's first instance and serves its own facts (this process's
// S4U state) to readers and the run's publisher, which reaches it through
// openStatus as it would the installed launcher. With the name already held,
// or for the service (asService), it does nothing and the run publishes to
// that pipe's server. stop closes the pipe and returns once it is served no
// more.
func serveRunStatus(asService bool) (stop func()) {
	if asService {
		return func() {}
	}
	service, err := windows.StringToSid(security.ServiceSID(security.WindowsServiceName))
	if err != nil {
		slog.Warn("status pipe unavailable", slog.Any("error", err))
		return func() {}
	}
	ln, err := launcher.ListenRunStatusPipe(service)
	if errors.Is(err, launcher.ErrStatusPipeTaken) {
		return func() {}
	}
	if err != nil {
		slog.Warn("status pipe unavailable", slog.String("pipe", launcher.StatusPipePath), slog.Any("error", err))
		return func() {}
	}
	var s4u atomic.Value
	s4u.Store(launcher.S4UUnknown)
	s := &launcher.Server{
		AgentSID: service,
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
