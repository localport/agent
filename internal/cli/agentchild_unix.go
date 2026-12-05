//go:build !windows

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/localport/agent/internal/childproc"
	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/hostmode"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/service"
)

// runAsAgentAccount runs agentChildCommand args from this binary as the agent
// account, behind a PTY relay when a stream is a terminal (runRelayed). A
// failed child has printed its own error; the result is a *service.ExitError
// with its status.
func runAsAgentAccount(args []string, stdin io.Reader, stdout io.Writer) error {
	return runAsAgentAccountWith(args, stdin, stdout, nil, nil)
}

// runAsAgentAccountWith is runAsAgentAccount with extra as the child's
// descriptors 3 and up, closed here in every case. Closing stop sends SIGTERM.
func runAsAgentAccountWith(args []string, stdin io.Reader, stdout io.Writer, extra []*os.File, stop <-chan struct{}) error {
	defer func() {
		for _, f := range extra {
			_ = f.Close()
		}
	}()
	acct, err := service.LookupAccount()
	if err != nil {
		return err
	}
	cmd, err := selfAgentChildCmd(acct, args)
	if err != nil {
		return err
	}
	cmd.ExtraFiles = extra
	err = runRelayed(cmd, stdin, stdout, os.Stderr, signal.Ignored(syscall.SIGHUP), stop)
	var exitErr *exec.ExitError
	switch {
	case errors.As(err, &exitErr):
		code := exitErr.ExitCode()
		if code <= 0 {
			code = 1
		}
		return &service.ExitError{Code: code, Err: errcode.New(errcode.AgentChildFailed).With(nil, fmt.Sprintf("localport %s", args[0]))}
	case err != nil && cmd.Process == nil:
		return errcode.New(errcode.AgentChildStart).With(err, "")
	}
	return err
}

// selfAgentChildCmd builds the child from this process's own image, so it runs
// root's release even after an upgrade replaced the binary on disk.
func selfAgentChildCmd(acct service.Account, args []string) (*exec.Cmd, error) {
	exe, err := childproc.Self()
	if err != nil {
		return nil, errcode.New(errcode.ExecutableUnknown).With(err, "")
	}
	return agentChildCmd(exe, acct, args), nil
}

// agentChildCmd runs exe as the agent account (its uid, gid and only group)
// in /, with hostmode.Environ as its whole environment. --verbose goes first
// so the child prints its error the same way.
func agentChildCmd(exe string, acct service.Account, args []string) *exec.Cmd {
	argv := []string{agentChildCommand}
	if verbose {
		argv = []string{"--verbose", agentChildCommand}
	}
	cmd := exec.Command(exe, append(argv, args...)...)
	cmd.Env = hostmode.Environ()
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{
		Uid:    uint32(acct.UID),
		Gid:    uint32(acct.GID),
		Groups: []uint32{uint32(acct.GID)},
	}}
	return cmd
}

// runRunAsAgent runs `run` args as the agent account. A foreground run takes
// run.lock here and starts the child under it (runHeldAsAgent). `run
// --service` and a run that stops at its flags are relayed as is; the service
// takes run.lock in the child.
func runRunAsAgent(args []string, stdin io.Reader, stdout io.Writer) (retErr error) {
	if !runServesInForeground(args[1:]) {
		return runAgentWith(args, stdin, stdout, nil, nil)
	}
	launcherPath, err := runLauncherExecutable()
	if err != nil {
		return err
	}
	file, err := systemLocalConfig()
	if err != nil {
		return err
	}
	// Refuse a never-enrolled machine before the setup step changes the host.
	// A config without devices is served (the run idles until up adds one);
	// other load errors are left to the child, since setup may repair them.
	if _, err := config.LoadLocal(file); errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// Before run.lock, whose check needs the account's group.
	if err := prepareSystemLayout(context.Background(), file, false); err != nil {
		return err
	}
	lock, release, err := holdRunLock(context.Background(), file, "localport run", false)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, release()) }()
	ctl, err := openStartingControl()
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, ctl.Close()) }()
	return runHeldAsAgent(args, stdin, stdout, lock, ctl, launcherPath)
}

// runAgentWith is runAsAgentAccountWith; tests replace it.
var runAgentWith = runAsAgentAccountWith

// runLauncherExecutable returns the checked session launcher beside this
// executable; tests replace it.
var runLauncherExecutable = func() (string, error) {
	exe, err := service.Executable()
	if err != nil {
		return "", err
	}
	return service.CheckedRunLauncher(context.Background(), exe)
}

// runLauncherGrace bounds the wait for a run's launcher after its agent
// child exits; the child's exit closes the broker, which ends the launcher.
const runLauncherGrace = 5 * time.Second

// runLauncher is a root foreground run's own session launcher process.
type runLauncher struct {
	// kill ends the process at once.
	kill func()
	// ended is closed once the process is reaped; err is its wait result.
	ended chan struct{}
	err   error
}

// startRunLauncher is execRunLauncher; tests serve the broker in process.
var startRunLauncher = execRunLauncher

// execRunLauncher starts path as root (`localport-session launcher --broker`)
// with sock, the parent end of the broker, as descriptor 3, and closes sock
// here. It runs in its own session with only hostmode.Environ, so terminal
// signals reach this process, which ends the launcher through the child.
func execRunLauncher(path string, sock *os.File) (*runLauncher, error) {
	defer sock.Close()
	cmd := &exec.Cmd{
		Path:        path,
		Args:        []string{"localport-session", "launcher", "--broker"},
		Env:         hostmode.Environ(),
		Dir:         "/",
		Stderr:      os.Stderr,
		ExtraFiles:  []*os.File{sock},
		SysProcAttr: &syscall.SysProcAttr{Setsid: true},
	}
	if err := cmd.Start(); err != nil {
		return nil, errcode.New(errcode.RunLauncherStopped).With(err, "start "+path)
	}
	l := &runLauncher{kill: func() { _ = cmd.Process.Kill() }, ended: make(chan struct{})}
	go func() {
		l.err = cmd.Wait()
		close(l.ended)
	}()
	return l, nil
}

// wait waits for the launcher once the agent child has exited, killing it
// past runLauncherGrace. A launcher that failed on its own is
// RunLauncherStopped; one killed here is only logged.
func (l *runLauncher) wait() error {
	select {
	case <-l.ended:
	case <-time.After(runLauncherGrace):
		l.kill()
		<-l.ended
		logEventf("the run's session launcher did not exit %v after the run; killed", runLauncherGrace)
		return nil
	}
	if l.err != nil {
		return errcode.New(errcode.RunLauncherStopped).With(l.err, "")
	}
	return nil
}

// controlEndpoint is the listening control socket root opens and passes to
// the child (launcher.ControlSocket).
type controlEndpoint interface {
	File() *os.File
	ServeStarting(logf func(format string, args ...any)) (stop func(), err error)
	Close() error
}

// startingControl answers on the control socket that the run is starting,
// from run.lock until runHeldAsAgent hands the socket to the child.
type startingControl struct {
	sock controlEndpoint
	stop func()
}

// openStartingControl opens the control socket (openControl) and answers that
// the run is starting on it, so up, down and set reach the run while root
// enrols. The caller holds run.lock and closes the result before releasing it.
func openStartingControl() (*startingControl, error) {
	sock, err := openControl()
	if err != nil {
		return nil, controlEndpointFailed(err)
	}
	stop, err := sock.ServeStarting(logEventf)
	if err != nil {
		return nil, errors.Join(controlEndpointFailed(err), sock.Close())
	}
	return &startingControl{sock: sock, stop: stop}, nil
}

// Close stops answering and removes the socket.
func (c *startingControl) Close() error {
	c.stop()
	return c.sock.Close()
}

// openControl is launcher.OpenControl; tests replace it.
var openControl = func() (controlEndpoint, error) {
	sock, err := launcher.OpenControl()
	if err != nil {
		return nil, err
	}
	return sock, nil
}

// runHeldAsAgent runs the foreground run args as the agent account while this
// process holds run.lock (lock). It first starts launcherPath as the run's
// own session launcher, so no installed launcher is needed. The child gets the
// listening control socket, a duplicate of lock and the launcher broker's
// child end as controlSocketFD, runLockFD and monitorBrokerFD; clients that
// connect before it accepts wait in the backlog.
//
// The child's exit ends the launcher; a launcher that exits first stops the
// child (RunLauncherStopped). The caller closes ctl and then releases
// run.lock, so the socket is never removed under another run. A child that
// stopped for an upgrade yields an *upgradeRestart once the launcher exited
// cleanly; App.Run re-executes it after the release.
func runHeldAsAgent(args []string, stdin io.Reader, stdout io.Writer, lock *os.File, ctl *startingControl, launcherPath string) error {
	exe, exeErr := runExecutable()
	fd, err := unix.FcntlInt(lock.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return errcode.New(errcode.AgentChildStart).With(err, "pass run.lock")
	}
	lockFile := os.NewFile(uintptr(fd), lock.Name())
	parent, child, err := launcher.NewBrokerPair()
	if err != nil {
		_ = lockFile.Close()
		return errcode.New(errcode.AgentChildStart).With(err, "open the monitor broker")
	}
	l, err := startRunLauncher(launcherPath, parent)
	if err != nil {
		_ = lockFile.Close()
		_ = child.Close()
		return err
	}
	ctl.stop()
	err = runAgentWith(args, stdin, stdout, []*os.File{ctl.sock.File(), lockFile, child}, l.ended)
	launcherErr := l.wait()
	var exit *service.ExitError
	if launcherErr != nil || !errors.As(err, &exit) || exit.Code != upgradeExitStatus {
		return errors.Join(err, launcherErr)
	}
	if exeErr != nil {
		return errBinaryReplaced(exeErr, "")
	}
	return &upgradeRestart{exe: exe, argv: selfArgv(args)}
}
