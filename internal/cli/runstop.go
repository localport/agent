package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/launcher"
)

// upgradeExitStatus (EX_TEMPFAIL) tells root that its agent child stopped for
// an upgrade, so root re-executes itself. No other child exit uses it.
const upgradeExitStatus = 75

// runExecutable is this process's resolved executable path, recorded on the
// first call. A foreground run records it at start, before an upgrade can
// replace the file.
var runExecutable = sync.OnceValues(func() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
})

// runStop decides how a foreground run that is not the device service ends:
// by SIGINT or SIGTERM, or by an upgrade trigger, which re-executes the
// binary. A trigger after a signal is ignored; a signal after a trigger keeps
// the stop but drops the re-exec. While the run serves, the first signal
// cancels it and a second exits. decide stops signal delivery and drains the
// channel before reading the record, so no earlier signal is missed; later
// ones take their default action.
type runStop struct {
	ctx    context.Context
	cancel context.CancelFunc
	// exe and argv are what a restart re-executes; nil argv is os.Args.
	exe    string
	exeErr error
	argv   []string

	signals chan os.Signal
	// endWatch ends watchSignals, which closes watchDone after its last read.
	endWatch  chan struct{}
	watchDone chan struct{}

	mu        sync.Mutex
	served    bool
	upgrading bool
	signalled bool
	decided   bool
}

// newRunStop returns the stop record of a run under parent. argv is the
// command line an upgrade re-executes, nil for os.Args. The caller runs the
// devices through serve, or calls close when it ends before serving.
func newRunStop(parent context.Context, argv []string) *runStop {
	ctx, cancel := context.WithCancel(parent)
	s := &runStop{ctx: ctx, cancel: cancel, argv: argv, signals: make(chan os.Signal, 2),
		endWatch: make(chan struct{}), watchDone: make(chan struct{})}
	s.exe, s.exeErr = runExecutable()
	return s
}

// serve runs run and returns how the run ended: run's error, or an
// *upgradeRestart that App.Run re-executes once every lock is released. The
// caller still holds run.lock and the control endpoint.
func (s *runStop) serve(run func(context.Context) error) error {
	s.mu.Lock()
	s.served = true
	s.mu.Unlock()
	signal.Notify(s.signals, syscall.SIGINT, syscall.SIGTERM)
	go s.watchSignals()
	return s.decide(run(s.ctx))
}

func (s *runStop) watchSignals() {
	defer close(s.watchDone)
	for {
		select {
		case <-s.signals:
			s.signal()
		case <-s.endWatch:
			// Delivery has stopped; record what is left.
			for {
				select {
				case <-s.signals:
					s.signal()
				default:
					return
				}
			}
		}
	}
}

// signal records a signal: the first stops the run, a second exits.
func (s *runStop) signal() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.signalled {
		os.Exit(forcedExitStatus)
	}
	s.signalled = true
	s.cancel()
}

// upgrade is the upgrade trigger: it stops the run as a signal would, unless
// a signal or an earlier trigger came first or the run has decided.
func (s *runStop) upgrade() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.decided || s.signalled || s.upgrading {
		return
	}
	s.upgrading = true
	logEventf("upgrade: stopping to restart on the installed binary")
	s.cancel()
}

// runsFrom reports whether the file now at the run's executable path is
// installed, the file an upgrade request names.
func (s *runStop) runsFrom(installed launcher.FileID) bool {
	if s.exeErr != nil {
		logEventf("upgrade: request ignored: %v", s.exeErr)
		return false
	}
	now, err := launcher.StatFileID(s.exe)
	if err != nil {
		logEventf("upgrade: request ignored: %v", err)
		return false
	}
	return now == installed
}

// decide ends signal recording and returns runErr unless an upgrade trigger
// stopped the run and no signal arrived.
func (s *runStop) decide(runErr error) error {
	s.mu.Lock()
	served := s.served && !s.decided
	s.mu.Unlock()
	if served {
		signal.Stop(s.signals)
		close(s.endWatch)
		<-s.watchDone
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.decided {
		return runErr
	}
	s.decided = true
	s.cancel()
	if !s.upgrading || s.signalled {
		return runErr
	}
	if runErr != nil {
		logEventf("upgrade: the run stopped with an error before the restart: %v", runErr)
	}
	if s.exeErr != nil {
		return errBinaryReplaced(s.exeErr, "")
	}
	return &upgradeRestart{exe: s.exe, argv: s.argv}
}

// close ends a record whose run never served.
func (s *runStop) close() {
	_ = s.decide(nil)
}

// upgradeRestart is a foreground run that stopped for an upgrade: App.Run
// re-executes exe with argv (nil: os.Args) and this environment, or, in a
// root run's agent child, exits with upgradeExitStatus.
type upgradeRestart struct {
	exe  string
	argv []string
}

func (r *upgradeRestart) Error() string {
	return "the run stopped to restart on the upgraded binary"
}

// finish ends the process for the restart; it returns only on failure.
func (r *upgradeRestart) finish() error {
	if asAgentChild {
		os.Exit(upgradeExitStatus)
	}
	argv := r.argv
	if argv == nil {
		argv = os.Args
	}
	fmt.Fprintf(os.Stderr, "  restarting on the upgraded binary %s\n", r.exe)
	return errBinaryReplaced(execUpgrade(r.exe, argv), r.exe)
}

// selfArgv is the command line that runs args with this binary and this
// process's global flags.
func selfArgv(args []string) []string {
	argv := []string{os.Args[0]}
	if verbose {
		argv = append(argv, "--verbose")
	}
	return append(argv, args...)
}

// upRunArgs are the `run` arguments that serve what up serves in the
// foreground: the system devices when privileged, with up's serving flags.
func upRunArgs(system, noUI, noMux bool) []string {
	args := []string{"run"}
	if system {
		args = append(args, "--system")
	}
	if noUI {
		args = append(args, "--noui")
	}
	if noMux {
		args = append(args, "--no-mux")
	}
	return args
}

// errBinaryReplaced is the run's end when its binary cannot be re-executed
// after an upgrade (AG180).
func errBinaryReplaced(err error, path string) error {
	return errcode.WithRemedy(errcode.New(errcode.BinaryReplaced).With(err, path),
		"reinstall localport, then start the run again")
}
