//go:build cgo && (linux || darwin)

// Command localport-session is the root session launcher and its per-session helper.
//
//	localport-session launcher                  the daemon the service manager starts
//	localport-session helper                    one session; started only by the launcher
//	localport-session files-server <access> <root> <home> <privacy>  one file session as the login; started only by a helper
//	localport-session forward-server            one connection's port forwards as the login; started only by a helper
//	localport-session shell-exec <path> <argv0> [args...]  replaces itself with a session's shell, its own responsible process (macOS); started only by a helper
//
// Protocol: internal/launcher. Session setup: internal/sessionhelper.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/localport/agent/internal/childproc"
	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/hostmode"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/logfile"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/service"
	"github.com/localport/agent/internal/sessionhelper"
)

const agentAccount = launcher.AgentAccount

func init() {
	// The helper's PAM modules and the shell's fork act on the calling OS
	// thread; main keeps the thread init ran on.
	runtime.LockOSThread()
}

func main() {
	// A host loader's load check (sessionhelper.LoadCheckMode) ends here.
	sessionhelper.RunLoadCheck()
	sessionhelper.AdoptHostProgram()
	logger := log.New(os.Stderr, "", 0)
	if len(os.Args) < 2 {
		logger.Print("usage: localport-session launcher [--log-file <path>] | helper")
		os.Exit(2)
	}
	// The file server runs as the login, not as root: the helper starts it
	// with the event pipe on descriptor 3.
	if os.Args[1] == sessionhelper.FilesServerMode {
		os.Exit(sessionhelper.FilesServerMain(os.Args[2:], func(format string, args ...any) {
			logger.Printf("localport-session: "+format, args...)
		}))
	}
	// The shell-exec mode runs as the login: the helper starts it in place of
	// the shell, and it replaces itself with the shell (macOS).
	if os.Args[1] == sessionhelper.ShellExecMode {
		os.Exit(sessionhelper.ShellExecMain(os.Args[2:]))
	}
	// The forward server runs as the login; the forward channel is descriptor
	// 3 and the permit_open entries are in sessionhelper.PermitOpenEnvVar.
	if os.Args[1] == sessionhelper.ForwardServerMode {
		if err := sessionhelper.RunForwardServer(os.Args[2:], logger.Printf); err != nil {
			logger.Printf("localport-session: forward: %v", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if os.Geteuid() != 0 {
		logger.Print("localport-session: must run as root")
		os.Exit(1)
	}
	catchHangupAndPipe()
	switch os.Args[1] {
	case "helper":
		if len(os.Args) != 2 {
			os.Exit(2)
		}
		os.Exit(sessionhelper.Run(logger.Printf))
	case "launcher":
		fs := flag.NewFlagSet("launcher", flag.ContinueOnError)
		logFile := fs.String("log-file", "", "write the log to this file and rotate it (launchd, OpenRC)")
		broker := fs.Bool("broker", false, "serve the broker on descriptor 3 for one root foreground run, logging to stderr")
		if err := fs.Parse(os.Args[2:]); err != nil || fs.NArg() != 0 || (*broker && *logFile != "") {
			os.Exit(2)
		}
		// The CLI ran the same preflight before it started this launcher; the
		// launcher checks again, as it is what starts sessions on the host.
		if hostmode.Enabled() {
			if err := hostmode.Check(); err != nil {
				logger.Printf("localport-session: %v", err)
				os.Exit(1)
			}
		}
		if *broker {
			if err := runBrokerLauncher(logger); err != nil {
				logger.Printf("localport-session: %v", err)
				os.Exit(1)
			}
			os.Exit(0)
		}
		if *logFile != "" {
			l, err := logfile.Open(*logFile)
			if err != nil {
				logger.Printf("localport-session: %v", err)
				os.Exit(1)
			}
			go l.Run(context.Background())
		}
		if err := runLauncher(logger); err != nil {
			logger.Printf("localport-session: %v", err)
			os.Exit(1)
		}
	default:
		logger.Printf("localport-session: unknown mode %q", os.Args[1])
		os.Exit(2)
	}
}

// catchHangupAndPipe keeps SIGHUP and SIGPIPE from ending the launcher and
// the helper. It catches them instead of ignoring them: a caught signal
// resets to the default in an exec'd child, an ignored one stays ignored, and
// a session must get the login's default dispositions. Notify also replaces
// a SIG_IGN inherited from whoever started this process.
func catchHangupAndPipe() {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGHUP, syscall.SIGPIPE)
	go func() {
		for range c {
		}
	}()
}

// brokerFD is the descriptor a per-run launcher serves: the parent end of
// the broker a root foreground run's CLI parent passes (launcher.NewBrokerPair).
const brokerFD = 3

// newServer is the launcher over the system store and the system device
// config, for both modes; runLauncher adds the socket peers it serves.
func newServer(logger *log.Logger) (*launcher.Server, error) {
	exe, err := childproc.Self()
	if err != nil {
		return nil, err
	}
	file, err := config.SystemLocalConfig()
	if err != nil {
		return nil, err
	}
	store, err := identity.SystemStore(file.Base)
	if err != nil {
		return nil, err
	}
	s := &launcher.Server{
		SessionAccount: launcher.SessionAccount,
		LoadConfig:     func() (*config.LocalConfig, error) { return config.LoadLocal(file) },
		HelperPath:     exe,
		Probe: func() launcher.Probe {
			return launcher.Probe{PAM: sessionhelper.PAMAvailable(), FullDiskAccess: launcher.ReadFullDiskAccess()}
		},
		FullDiskAccess: sessionFullDiskAccess,
		Holder:         launcher.NewStoreHolder(store, logger.Printf),
		Log:            logger.Printf,
	}
	if err := sessionhelper.PAMLoadError(); err != nil && !hostmode.Enabled() {
		logger.Printf("launcher: sessions run without PAM: %v", err)
	}
	if hostmode.Enabled() {
		// Sessions run as host accounts, so no request may name the
		// container's session account. Each helper enters the host's
		// namespaces and runs a build the host can load; the probe reports the
		// host's PAM, and PAM sessions open the host's localport service.
		service, err := hostmode.PAMService()
		if err != nil {
			return nil, err
		}
		// The agent account is the image's own, and helpers in the host's
		// namespaces get its uid from the launcher. Host mode serves only
		// through the per-run launcher, which takes no socket peers, so the
		// uid is set here.
		agentUID, _, err := sessionhelper.LookupIDs(agentAccount)
		if err != nil {
			return nil, fmt.Errorf("the agent account %s: %w", agentAccount, err)
		}
		s.AgentUID = agentUID
		s.SessionAccount = ""
		s.HelperEnv = []string{hostmode.HelperEnvVar + "=1"}
		if service != "" {
			s.HelperEnv = append(s.HelperEnv, hostmode.PAMServiceEnvVar+"="+service)
		}
		s.HostBuilds = hostmode.HostBuilds
		s.Probe = func() launcher.Probe {
			return launcher.Probe{PAM: sessionhelper.HostPAM(hostmode.HostRoot, hostmode.HostBuilds, logger.Printf)}
		}
	}
	return s, nil
}

// runBrokerLauncher is a per-run launcher: it serves the broker on brokerFD
// until the agent child closes the other end or SIGTERM arrives, and serves
// the status endpoint while no installed launcher owns it.
func runBrokerLauncher(logger *log.Logger) error {
	syscall.CloseOnExec(brokerFD)
	sock := os.NewFile(brokerFD, "broker")
	s, err := newServer(logger)
	if err != nil {
		_ = sock.Close()
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if statusLn := openRunStatus(s, logger); statusLn != nil {
		statusCtx, endStatus := context.WithCancel(ctx)
		served := make(chan struct{})
		go func() {
			defer close(served)
			if err := s.ServeStatus(statusCtx, statusLn.UnixListener); err != nil {
				logger.Printf("localport-session: status endpoint: %v", err)
			}
		}()
		defer func() {
			// Removed while the listener is open, so its inode is not reused.
			if err := statusLn.remove(); err != nil {
				logger.Printf("localport-session: remove %s: %v", launcher.StatusSocketPath, err)
			}
			endStatus()
			<-served
			_ = statusLn.Close()
		}()
	}
	if err := s.ServeBroker(ctx, sock); err != nil {
		return err
	}
	// Only the broker's close is the run's end; the CLI parent reports any
	// other exit as the run's failure.
	if ctx.Err() != nil {
		return errors.New("stopped by a signal while the run was serving")
	}
	return nil
}

// openRunStatus readies s, a per-run launcher, to serve the status endpoint
// when no installed launcher owns launcher.StatusSocketPath
// (statusPathInstalled): it sets the agent account, the status group and
// its membership check as runLauncher does, and BrokerStatus, so the run's
// agent child publishes here. It returns nil when a launcher is installed,
// so the child publishes there, or when the endpoint cannot be served,
// which is logged; sessions are served either way.
func openRunStatus(s *launcher.Server, logger *log.Logger) *runStatusSocket {
	statusGID, err := security.StatusGroupID()
	if err != nil {
		logger.Printf("localport-session: status endpoint unavailable: the status group %s: %v", security.StatusGroup, err)
		return nil
	}
	uid, _, err := sessionhelper.LookupIDs(agentAccount)
	if err != nil {
		logger.Printf("localport-session: status endpoint unavailable: the agent account %s: %v", agentAccount, err)
		return nil
	}
	installed, err := statusPathInstalled(service.Default())
	if err != nil {
		logger.Printf("localport-session: status endpoint unavailable: the service manager: %v", err)
		return nil
	}
	if installed {
		logger.Printf("localport-session: the installed launcher owns %s; the run publishes its status there", launcher.StatusSocketPath)
		return nil
	}
	ln, err := bindRunStatus(launcher.StatusSocketPath, uint32(statusGID))
	if err != nil {
		logger.Printf("localport-session: status endpoint unavailable: %v", err)
		return nil
	}
	s.AgentUID, s.StatusGID, s.GroupMember, s.BrokerStatus = uid, uint32(statusGID), groupMember, true
	return ln
}

func runLauncher(logger *log.Logger) error {
	uid, gid, err := sessionhelper.LookupIDs(agentAccount)
	if err != nil {
		return fmt.Errorf("the agent account %s: %w", agentAccount, err)
	}
	statusGID, err := security.StatusGroupID()
	if err != nil {
		return fmt.Errorf("the status group %s: %w", security.StatusGroup, err)
	}
	s, err := newServer(logger)
	if err != nil {
		return err
	}
	s.AgentUID, s.StatusGID, s.GroupMember = uid, uint32(statusGID), groupMember
	ln, statusLn, statusErr, err := listeners(gid, uint32(statusGID))
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	// The status endpoint never stops the launcher: a missing endpoint or a
	// failed accept loop is logged and session requests keep being served.
	if statusErr != nil {
		logger.Printf("localport-session: launcher serving %s for uid %d; status endpoint unavailable: %v; reinstall the service: sudo localport service install",
			launcher.SocketPath, uid, statusErr)
	} else {
		logger.Printf("localport-session: launcher serving %s for uid %d and %s", launcher.SocketPath, uid, launcher.StatusSocketPath)
		go func() {
			if err := s.ServeStatus(ctx, statusLn); err != nil {
				logger.Printf("localport-session: status endpoint: %v", err)
			}
		}()
	}
	return s.Serve(ctx, ln)
}
