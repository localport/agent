// Package sessionmain runs the session modes of the localport binary:
//
//	__launcher                                      the localport-session service, as SYSTEM
//	__helper                                        one session, as SYSTEM
//	__files-server <access> <root> <home> <handle>  one files session, as the login
//	__forward-server                                one connection's port forwards, as the login
//
// The launcher starts each helper, which starts the modes that run as the login.
//
// Protocol: internal/launcher. Session setup: internal/sessionhelper.
package sessionmain

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/service"
	"github.com/localport/agent/internal/sessionhelper"
)

// IsMode reports whether name is a mode Run serves.
func IsMode(name string) bool {
	switch name {
	case launcher.LauncherMode, launcher.HelperMode, sessionhelper.FilesServerMode, sessionhelper.ForwardServerMode:
		return true
	}
	return false
}

// Run runs mode and returns the exit status. Crash reports name version.
func Run(version, mode string, args []string) int {
	logger := newLogger()
	switch mode {
	// The file server runs as the login: the helper passes the event pipe's
	// inherited handle as the last argument.
	case sessionhelper.FilesServerMode:
		if len(args) != 4 {
			return 2
		}
		access, ok := sessionhelper.ParseFilesAccess(args[0])
		if !ok {
			return 2
		}
		h, err := strconv.ParseUint(args[3], 10, 64)
		if err != nil {
			return 2
		}
		if err := sessionhelper.ServeFiles(stdio{}, args[1], args[2], false, access, os.NewFile(uintptr(h), "file-events")); err != nil {
			logger.Printf("localport: files: %v", err)
			return 1
		}
		return 0
	// The forward server runs as the login on the helper's pipes, with the
	// permit_open entries in sessionhelper.PermitOpenEnvVar.
	case sessionhelper.ForwardServerMode:
		if err := sessionhelper.RunForwardServer(args, logger.Printf); err != nil {
			logger.Printf("localport: forward: %v", err)
			return 1
		}
		return 0
	case launcher.HelperMode, launcher.LauncherMode:
	default:
		logger.Printf("localport: unknown mode %q", mode)
		return 2
	}
	if len(args) != 0 {
		return 2
	}
	if !isLocalSystem() {
		logger.Printf("localport: %s must run as LocalSystem", mode)
		return 1
	}
	if mode == launcher.HelperMode {
		return sessionhelper.Run(logger.Printf)
	}
	underSCM, err := service.RunLauncherUnderSCM(version, func(ctx context.Context, running func()) error {
		return runLauncher(ctx, running, logger)
	})
	if err == nil && !underSCM {
		err = errors.New("the launcher runs only as the localport-session service")
	}
	if err != nil {
		logger.Printf("localport: %v", err)
		return 1
	}
	return 0
}

// newLogger returns the log package's standard logger without a prefix or
// timestamps. It writes wherever log.SetOutput last pointed, so under the
// service manager its lines reach the Event Log; a logger bound to os.Stderr
// here would keep the handle the service manager discards.
func newLogger() *log.Logger {
	log.SetFlags(0)
	return log.Default()
}

// stdio is the file server's connection: standard input and output.
type stdio struct{}

func (stdio) Read(p []byte) (int, error)  { return os.Stdin.Read(p) }
func (stdio) Write(p []byte) (int, error) { return os.Stdout.Write(p) }
func (stdio) Close() error                { return os.Stdout.Close() }

func isLocalSystem() bool {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	return err == nil && u.User.Sid.IsWellKnown(windows.WinLocalSystemSid)
}

func runLauncher(ctx context.Context, running func(), logger *log.Logger) error {
	agent, err := windows.StringToSid(security.ServiceSID(security.WindowsServiceName))
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	file, err := config.SystemLocalConfig()
	if err != nil {
		return err
	}
	store, err := identity.SystemStore(file.Base)
	if err != nil {
		return err
	}
	ln, err := launcher.ListenPipe(agent)
	if err != nil {
		return err
	}
	// Domain controller discovery can block for seconds, and the agent
	// probes before every session, so the probe answers from a value kept
	// fresh in the background (RefreshProbe).
	var s4u atomic.Value
	s4u.Store(launcher.S4UUnknown)
	s := &launcher.Server{
		AgentSID:   agent,
		LoadConfig: func() (*config.LocalConfig, error) { return config.LoadLocal(file) },
		HelperPath: exe,
		Probe: func() launcher.Probe {
			return launcher.Probe{PAM: false, FullDiskAccess: launcher.FullDiskAccessUnknown, S4U: s4u.Load().(string)}
		},
		Holder: launcher.NewStoreHolder(store, logger.Printf),
		Logon:  sessionhelper.PasswordLogon,
		Log:    logger.Printf,
	}
	go s.RefreshProbe(ctx, func() { s4u.Store(sessionhelper.S4UAvailability()) })
	// The status endpoint never stops the launcher: while another process
	// (an Administrator's foreground run) holds the pipe name, the listen is
	// retried, and session requests keep being served.
	go func() {
		statusLn, err := launcher.ListenRetrying(ctx, time.Second, time.Minute,
			func() (*launcher.PipeListener, error) { return launcher.ListenStatusPipe(agent) },
			func(err error, retryIn time.Duration) {
				logger.Printf("localport: status endpoint %s: %v; retrying in %v", launcher.StatusPipePath, err, retryIn)
			})
		if err != nil {
			return
		}
		if err := s.ServeStatus(ctx, statusLn); err != nil {
			logger.Printf("localport: status endpoint: %v", err)
		}
	}()
	running()
	logger.Printf("localport: launcher serving %s for %s", launcher.PipePath, agent)
	if err := s.Serve(ctx, ln); err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	return nil
}
