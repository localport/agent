//go:build cgo && (linux || darwin)

// Command localport-session is the root session launcher and its per-session helper.
//
//	localport-session launcher                  the daemon the service manager starts
//	localport-session launcher --broker         one root foreground run's launcher, serving the broker on descriptor 3; started only by the CLI
//	localport-session helper                    one session; started only by the launcher
//	localport-session files-server <access> <privacy>  one file session as the login, root and home in its environment; started only by a helper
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
	"sync"
	"syscall"
	"time"

	"github.com/localport/agent/internal/childproc"
	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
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
	prepareRoot()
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

// prepareRoot readies the launcher and helper modes: the process is made
// non-dumpable, since the launcher holds the device keys and the helper a
// session's PAM state, and SIGHUP and SIGPIPE are caught. A session the
// helper execs is dumpable again by the kernel's rules.
func prepareRoot() {
	security.HardenProcess()
	catchHangupAndPipe()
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

// checkSessionAccount is service.CheckSessionAccount's verdict.
func checkSessionAccount(ctx context.Context) error {
	_, err := service.CheckSessionAccount(ctx)
	return err
}

const probeAccountTimeout = 10 * time.Second

// probeRefusals lists what refuses sessions on a goos host install when the
// probe runs, each with the sessions it covers: every session when unavailable
// is set (pamRefusalCode), the sessions of a PAM service checkPAM finds missing
// (CodePAMServiceMissing), and session-account sessions when checkAccount
// fails (CodeSessionAccountUnsafe).
func probeRefusals(goos string, pam bool, unavailable error, checkPAM func(string) error, checkAccount func(context.Context) error) []launcher.ProbeRefusal {
	var out []launcher.ProbeRefusal
	if unavailable != nil {
		out = append(out, launcher.ProbeRefusal{Code: pamRefusalCode(unavailable), Scope: launcher.RefusalScopeAll, Detail: unavailable.Error()})
	}
	if pam {
		login, account := launcher.PAMServiceFor(goos, false), launcher.PAMServiceFor(goos, true)
		services := []struct{ name, scope string }{{login, launcher.RefusalScopeAll}}
		if account != login {
			services = []struct{ name, scope string }{{login, launcher.RefusalScopeLogin}, {account, launcher.RefusalScopeSessionAccount}}
		}
		for _, s := range services {
			if err := checkPAM(s.name); err != nil {
				out = append(out, launcher.ProbeRefusal{Code: launcher.CodePAMServiceMissing, Scope: s.scope, Detail: err.Error()})
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), probeAccountTimeout)
	defer cancel()
	if err := checkAccount(ctx); err != nil {
		out = append(out, launcher.ProbeRefusal{Code: launcher.CodeSessionAccountUnsafe, Scope: launcher.RefusalScopeSessionAccount, Detail: err.Error()})
	}
	return out
}

// pamServiceCheck is the launcher's CheckPAMService: with unavailable it
// refuses every session with pamRefusalCode; it is nil when sessions open no
// PAM or, in host mode, the host's own service.
func pamServiceCheck(pam, hostMode bool, unavailable error) func(string) error {
	switch {
	case unavailable != nil:
		return func(string) error {
			return fmt.Errorf("%w: %w", launcher.Refusal(pamRefusalCode(unavailable)), unavailable)
		}
	case !pam || hostMode:
		return nil
	}
	return sessionhelper.CheckPAMService
}

// pamUnavailable returns the AG191 cause that refuses every session when the
// host has a PAM configuration but libpam does not load (cause says why; nil
// for a build without PAM). A host without a PAM configuration gets nil and
// keeps the no-PAM checks.
func pamUnavailable(pam, hostPAM bool, cause error) error {
	if pam || !hostPAM {
		return nil
	}
	if cause == nil {
		cause = errors.New("this localport-session build does not load libpam")
	}
	return errcode.New(errcode.PAMUnavailable).With(cause, "")
}

// pamRefusalCode is the refusal of every session for unavailable:
// pam_config_unreadable when the host's PAM configuration could not be read
// (AG195), else pam_unavailable (AG191).
func pamRefusalCode(unavailable error) string {
	if c, ok := errors.AsType[*errcode.Error](unavailable); ok && c.Code == errcode.PAMConfigUnreadable {
		return launcher.CodePAMConfigUnreadable
	}
	return launcher.CodePAMUnavailable
}

// hostPAMUnavailable is pamUnavailable for the host at root, or the error
// that its PAM configuration cannot be read (AG195).
func hostPAMUnavailable(root string, pam bool, cause error) error {
	hostPAM, err := hostmode.HostHasPAM(root)
	if err != nil {
		return err
	}
	return pamUnavailable(pam, hostPAM, cause)
}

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
		SessionAccount:      launcher.SessionAccount,
		CheckSessionAccount: checkSessionAccount,
		LoadConfig:          func() (*config.LocalConfig, error) { return config.LoadLocal(file) },
		HelperPath:          exe,
		FullDiskAccess:      sessionFullDiskAccess,
		Holder:              launcher.NewStoreHolder(store, logger.Printf),
		Log:                 logger.Printf,
	}
	// A host install decides once: libpam loads at start or never.
	var unavailable error
	if !hostmode.Enabled() {
		unavailable = hostPAMUnavailable("/", sessionhelper.PAMAvailable(), sessionhelper.PAMLoadError())
		switch err := sessionhelper.PAMLoadError(); {
		case unavailable != nil:
			logger.Printf("launcher: refusing every session: %s", errcode.Line(unavailable))
		case err != nil:
			logger.Printf("launcher: sessions run without PAM (the host has no PAM configuration): %v", err)
		}
	}
	s.Probe = func() launcher.Probe {
		p := launcher.Probe{PAM: sessionhelper.PAMAvailable(), FullDiskAccess: launcher.ReadFullDiskAccess()}
		p.Refusals = probeRefusals(runtime.GOOS, p.PAM, unavailable, sessionhelper.CheckPAMService, checkSessionAccount)
		return p
	}
	s.CheckPAMService = pamServiceCheck(sessionhelper.PAMAvailable(), hostmode.Enabled(), unavailable)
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
		// A PAM host that no host build loads with libpam refuses every
		// session in its helper (pickHostBuild); the probe reports it.
		s.Probe = func() launcher.Probe {
			pam, err := sessionhelper.HostPAM(hostmode.HostRoot, hostmode.HostBuilds, logger.Printf)
			p := launcher.Probe{PAM: pam}
			if err == nil {
				err = hostPAMUnavailable(hostmode.HostRoot, pam, errors.New("no localport-session build loads on the host with its libpam"))
			}
			if err != nil {
				p.Refusals = []launcher.ProbeRefusal{{Code: pamRefusalCode(err), Scope: launcher.RefusalScopeAll, Detail: err.Error()}}
			}
			return p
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
	e := &runStatusEndpoint{s: s, logger: logger, path: launcher.StatusSocketPath, bind: bindRunStatus}
	choose := func() launcher.RunStatus {
		return chooseRunStatus(func() (bool, error) { return statusPathOwned(service.Default()) }, logger)
	}
	if err := serveRun(ctx, sock, e, choose); err != nil {
		return err
	}
	// Only the broker's close is the run's end; the CLI parent reports any
	// other exit as the run's failure.
	if ctx.Err() != nil {
		return errors.New("stopped by a signal while the run was serving")
	}
	return nil
}

// serveRun serves e's launcher's broker on sock until the broker closes or
// ctx ends, while choose decides the status endpoint in the background (it
// may wait on the service manager). The run's end cancels the context the
// broker's requests wait on and then ends e; the decision is not joined.
func serveRun(ctx context.Context, sock *os.File, e *runStatusEndpoint, choose func() launcher.RunStatus) error {
	ctx, cancel := context.WithCancel(ctx)
	e.s.RunStatus = launcher.NewRunStatusDecision()
	go func() { e.decide(choose()) }()
	err := e.s.ServeBroker(ctx, sock)
	cancel()
	e.end()
	return err
}

// chooseRunStatus decides a per-run launcher's status endpoint without
// binding it: Elsewhere when an installed launcher owns the path (installed,
// statusPathOwned), Serve with the agent account, the status group and
// its membership check as runLauncher sets them, or the Cause it logged.
func chooseRunStatus(installed func() (bool, error), logger *log.Logger) launcher.RunStatus {
	unavailable := func(cause string) launcher.RunStatus {
		logger.Printf("localport-session: status endpoint unavailable: %s", cause)
		return launcher.RunStatus{Cause: cause}
	}
	statusGID, err := security.StatusGroupID()
	if err != nil {
		return unavailable(fmt.Sprintf("the status group %s: %v", security.StatusGroup, err))
	}
	uid, _, err := sessionhelper.LookupIDs(agentAccount)
	if err != nil {
		return unavailable(fmt.Sprintf("the agent account %s: %v", agentAccount, err))
	}
	in, err := installed()
	if err != nil {
		return unavailable(fmt.Sprintf("the service manager: %v", err))
	}
	if in {
		logger.Printf("localport-session: the installed launcher owns %s; the run publishes its status there", launcher.StatusSocketPath)
		return launcher.RunStatus{Elsewhere: true}
	}
	return launcher.RunStatus{Serve: true, AgentUID: uid, StatusGID: uint32(statusGID), GroupMember: groupMember}
}

// runStatusEndpoint is the status endpoint of a per-run launcher s. decide
// and end take mu, so a decision that comes after the run's end binds
// nothing, and an end after a bind removes and closes it.
type runStatusEndpoint struct {
	s      *launcher.Server
	logger *log.Logger
	path   string
	bind   func(path string, gid uint32) (*runStatusSocket, error)

	mu        sync.Mutex
	ended     bool
	ln        *runStatusSocket
	stopServe context.CancelFunc
	served    chan struct{}
}

// decide binds the endpoint when st is Serve and the run has not ended,
// publishes the outcome to s.RunStatus, and only then serves the listener,
// so no reader is checked before the status fields are published.
func (e *runStatusEndpoint) decide(st launcher.RunStatus) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ended {
		e.s.RunStatus.Publish(launcher.RunStatus{Cause: "the run ended"})
		return
	}
	if st.Serve {
		ln, err := e.bind(e.path, st.StatusGID)
		if err != nil {
			cause := fmt.Sprintf("bind %s: %v", e.path, err)
			e.logger.Printf("localport-session: status endpoint unavailable: %s", cause)
			st = launcher.RunStatus{Cause: cause}
		} else {
			e.ln = ln
		}
	}
	e.s.RunStatus.Publish(st)
	if e.ln == nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.stopServe, e.served = cancel, make(chan struct{})
	go func() {
		defer close(e.served)
		if err := e.s.ServeStatus(ctx, e.ln.UnixListener); err != nil {
			e.logger.Printf("localport-session: status endpoint: %v", err)
		}
	}()
}

// end marks the run ended and, when decide bound the endpoint, removes the
// socket file while the listener is still open (so its inode is not reused),
// then stops serving and closes it. decide never sets the fields end reads
// after ended is set.
func (e *runStatusEndpoint) end() {
	e.mu.Lock()
	e.ended = true
	ln := e.ln
	e.mu.Unlock()
	if ln == nil {
		return
	}
	if err := ln.remove(); err != nil {
		e.logger.Printf("localport-session: remove %s: %v", e.path, err)
	}
	e.stopServe()
	<-e.served
	_ = ln.Close()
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
