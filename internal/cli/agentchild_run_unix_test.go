//go:build !windows

package cli

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/service"
	"github.com/localport/agent/internal/testroot"
)

// fakeEndpoint is a listening socket standing in for the control endpoint. It
// records whether run.lock was held when root began answering `starting` and
// when root closed it.
type fakeEndpoint struct {
	ln          *net.UnixListener
	file        *os.File
	path        string
	lockFile    config.LocalConfigFile
	closed      bool
	heldAtClose bool
	starting    bool
	heldAtStart bool
}

func (e *fakeEndpoint) File() *os.File { return e.file }

func (e *fakeEndpoint) ServeStarting(func(string, ...any)) (func(), error) {
	_, err := config.LockRun(e.lockFile, 0)
	e.starting, e.heldAtStart = true, errors.Is(err, config.ErrRunLocked)
	return func() { e.starting = false }, nil
}

func (e *fakeEndpoint) Close() error {
	release, err := config.LockRun(e.lockFile, 0)
	if err == nil {
		_ = release()
	}
	e.closed, e.heldAtClose = true, errors.Is(err, config.ErrRunLocked)
	_ = e.file.Close()
	_ = e.ln.Close()
	return os.Remove(e.path)
}

// inProcessRunLauncher stands in for execRunLauncher: it serves the broker
// with a launcher.Server over the test's system store in this process, as
// `localport __launcher --broker` does, until the child's end closes.
func inProcessRunLauncher(t *testing.T, file config.LocalConfigFile) func(string, *os.File) (*runLauncher, error) {
	return func(_ string, sock *os.File) (*runLauncher, error) {
		store, err := identity.SystemStore(file.Base)
		if err != nil {
			_ = sock.Close()
			return nil, err
		}
		s := &launcher.Server{
			SessionAccount: launcher.SessionAccount,
			LoadConfig:     func() (*config.LocalConfig, error) { return config.LoadLocal(file) },
			HelperPath:     "/nonexistent/localport",
			Probe:          func() launcher.Probe { return launcher.Probe{PAM: true} },
			Holder:         launcher.NewStoreHolder(store, t.Logf),
			Log:            t.Logf,
		}
		ctx, cancel := context.WithCancel(context.Background())
		l := &runLauncher{kill: cancel, ended: make(chan struct{})}
		go func() {
			l.err = s.ServeBroker(ctx, sock)
			cancel()
			close(l.ended)
		}()
		return l, nil
	}
}

// relayedRunSeams replaces the control endpoint, the run's launcher and the
// agent child with in-process fakes; child runs as the agent child.
func relayedRunSeams(t *testing.T, file config.LocalConfigFile, child func(extra []*os.File) error) (opened *int, endpoint **fakeEndpoint) {
	t.Helper()
	prevOpen, prevRun, prevExe, prevStart, prevLayout := openControl, runAgentWith, prepareRunLauncher, startRunLauncher, prepareSystemLayout
	t.Cleanup(func() {
		openControl, runAgentWith, prepareRunLauncher, startRunLauncher, prepareSystemLayout = prevOpen, prevRun, prevExe, prevStart, prevLayout
	})
	prepareSystemLayout = func(context.Context, config.LocalConfigFile, bool) error { return nil }
	// An enrolled machine: a run with no config refuses before it starts.
	if _, err := os.Lstat(file.Path); errors.Is(err, fs.ErrNotExist) {
		private := file
		private.System = false
		writeDevices(t, private)
	}
	prepareRunLauncher = func() (service.RunLauncher, error) { return service.RunLauncher{Path: "/nonexistent/localport"}, nil }
	startRunLauncher = inProcessRunLauncher(t, file)
	var count int
	var ep *fakeEndpoint
	openControl = func() (controlEndpoint, error) {
		count++
		dir, err := os.MkdirTemp("", "ctl")
		if err != nil {
			return nil, err
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		path := filepath.Join(dir, "control.sock")
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			return nil, err
		}
		ln.SetUnlinkOnClose(false)
		f, err := ln.File()
		if err != nil {
			return nil, err
		}
		ep = &fakeEndpoint{ln: ln, file: f, path: path, lockFile: file}
		return ep, nil
	}
	runAgentWith = func(_ []string, _ io.Reader, _ io.Writer, extra []*os.File, _ <-chan struct{}) error {
		defer func() {
			for _, f := range extra {
				_ = f.Close()
			}
		}()
		return child(extra)
	}
	return &count, &ep
}

// A descriptor root passed is close-on-exec once the child takes it, so no
// process the child starts inherits the control socket or run.lock.
func TestInheritedDescriptorIsCloseOnExec(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	// A copy without close-on-exec, as exec leaves an inherited descriptor.
	fd, err := unix.Dup(int(r.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	f := inheritedDescriptor(uintptr(fd), "inherited")
	defer f.Close()
	flags, err := unix.FcntlInt(f.Fd(), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatalf("inherited descriptor flags %#x, %v; want close-on-exec", flags, err)
	}
}

// The agent child of a root run adopts the run.lock and serves the control
// socket root passed, instead of taking or opening its own.
func TestRelayedChildUsesTheInheritedLockAndSocket(t *testing.T) {
	file := asRoot(t, &fakeManager{})
	prevChild, prevLockFD, prevCtlFD, prevListen := asAgentChild, runLockFD, controlSocketFD, listenControl
	t.Cleanup(func() {
		asAgentChild, runLockFD, controlSocketFD, listenControl = prevChild, prevLockFD, prevCtlFD, prevListen
	})
	asAgentChild = true
	listenControl = func() (*launcher.ControlListener, error) {
		t.Error("the child opened a control endpoint of its own")
		return nil, errors.New("not the inherited socket")
	}
	// Root's run.lock, held by this test, and a duplicate for the child.
	lock, release, err := config.LockRunFile(context.Background(), file, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = release() }()
	lockDup, err := unix.Dup(int(lock.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	runLockFD = uintptr(lockDup)
	// Not a socket: the inherited endpoint is refused, which ends the run
	// after the lock was adopted.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	defer r.Close()
	// A duplicate: inheritedControl takes and closes the descriptor it gets.
	ctlDup, err := unix.Dup(int(r.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	controlSocketFD = uintptr(ctlDup)

	err = runEnrolledDevices(context.Background(), "test", currentInvoker(true), false, true, false, func() {})
	if errors.Is(err, config.ErrRunLocked) {
		t.Fatalf("child run = %v: it took run.lock instead of adopting root's", err)
	}
	if !errors.Is(err, errcode.New(errcode.ControlEndpointFailed)) {
		t.Fatalf("child run with a non-socket descriptor = %v, want AG160 from the inherited endpoint", err)
	}
}

// The relayed child reaches the run's own launcher, the holder of the system
// store, through the broker: its watch answers a stored device's material, a
// TLS signature with that device's key completes and the probe answers, with
// no installed launcher.
func TestRelayedChildWatchesSignsAndProbesThroughTheRunLauncher(t *testing.T) {
	file := asRoot(t, &fakeManager{})
	store, err := identity.SystemStore(file.Base)
	if err != nil {
		t.Fatal(err)
	}
	ref := identity.Ref{Team: "01kpq7x2abcd34", Kind: identity.KindDevice, Identity: "tun12345.gw-01"}
	storeCredential(t, store, ref, "eu")
	var watchErr, signErr, probeErr error
	var watched int
	var probed launcher.Probe
	relayedRunSeams(t, file, func(extra []*os.File) error {
		b, err := launcher.BrokerOn(extra[2])
		if err != nil {
			watchErr = err
			return nil
		}
		probed, probeErr = b.Client().Probe(context.Background())
		links := launcher.NewDeviceLinks(b.Open)
		defer links.Close()
		changes, err := links.Watch([]launcher.WatchedDevice{{Device: ref.String()}})
		if watchErr = err; err != nil {
			return nil
		}
		watched = len(changes)
		if watched != 1 {
			return nil
		}
		leaf, err := changes[0].Material.Current.Leaf()
		if signErr = err; err != nil {
			return nil
		}
		content := append(bytes.Repeat([]byte{' '}, 64), "TLS 1.3, client CertificateVerify\x00"...)
		content = append(content, make([]byte, 32)...)
		_, signErr = links.TLSSigner(leaf).(crypto.MessageSigner).SignMessage(rand.Reader, content, crypto.SHA256)
		return nil
	})
	if err := runRunAsAgent([]string{"run"}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	if watchErr != nil || watched != 1 {
		t.Fatalf("the child's watch through the broker = %d changes, %v; want the stored device", watched, watchErr)
	}
	if signErr != nil {
		t.Fatalf("a signature through the run's launcher = %v", signErr)
	}
	if probeErr != nil || !probed.PAM {
		t.Fatalf("the child's probe through the broker = %+v, %v; want the run launcher's answer", probed, probeErr)
	}
}

// The relayed child's custody starts helpers and probes through the broker,
// never through the installed launcher's socket.
func TestRelayedChildCustodyStartsThroughTheBroker(t *testing.T) {
	file := asRoot(t, &fakeManager{})
	prevChild, prevBrokerFD := asAgentChild, monitorBrokerFD
	t.Cleanup(func() { asAgentChild, monitorBrokerFD = prevChild, prevBrokerFD })
	asAgentChild = true
	parent, child, err := launcher.NewBrokerPair()
	if err != nil {
		t.Fatal(err)
	}
	l, err := inProcessRunLauncher(t, file)("", parent)
	if err != nil {
		t.Fatal(err)
	}
	dup, err := unix.Dup(int(child.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	_ = child.Close()
	monitorBrokerFD = uintptr(dup)
	home, err := currentInvoker(true).withCustody(false)
	if err != nil {
		t.Fatal(err)
	}
	starts := home.sessionLauncher()
	if starts == nil {
		t.Fatal("the child's sessions use the installed launcher's socket")
	}
	if p, err := starts.Probe(context.Background()); err != nil || !p.PAM {
		t.Fatalf("Probe through the child's custody = %+v, %v; want the run launcher's answer", p, err)
	}
	// The run launcher serves no status endpoint here, so the publication
	// falls back to the installed launcher (brokeredStatus).
	if home.custody.publishStatus == nil {
		t.Fatal("the child's status goes straight to the installed launcher, not through the broker")
	}
	home.custody.close()
	l.kill()
	<-l.ended
}

// A run's launcher that exits while the child serves stops the child, and
// the run ends RunLauncherStopped.
func TestRelayedRunEndsWhenItsLauncherExits(t *testing.T) {
	file := asRoot(t, &fakeManager{})
	relayedRunSeams(t, file, nil)
	startRunLauncher = func(_ string, sock *os.File) (*runLauncher, error) {
		_ = sock.Close()
		l := &runLauncher{kill: func() {}, ended: make(chan struct{}), err: errors.New("exit status 1")}
		close(l.ended)
		return l, nil
	}
	stopped := false
	runAgentWith = func(_ []string, _ io.Reader, _ io.Writer, extra []*os.File, stop <-chan struct{}) error {
		for _, f := range extra {
			_ = f.Close()
		}
		select {
		case <-stop:
			stopped = true
		case <-time.After(5 * time.Second):
		}
		return nil
	}
	err := runRunAsAgent([]string{"run"}, nil, io.Discard)
	if !stopped || !errors.Is(err, errcode.New(errcode.RunLauncherStopped)) {
		t.Fatalf("run whose launcher exited: child stopped %v, err %v; want stopped and AG172", stopped, err)
	}
}

// A run whose session launcher is missing or refused fails before it takes
// run.lock or opens the control endpoint.
func TestRelayedRunNeedsItsLauncher(t *testing.T) {
	file := asRoot(t, &fakeManager{})
	opened, _ := relayedRunSeams(t, file, func([]*os.File) error {
		t.Error("the child started without a session launcher")
		return nil
	})
	for _, refusal := range []error{errcode.New(errcode.SessionAppInvalid), security.ErrUnsafeExecutable} {
		prepareRunLauncher = func() (service.RunLauncher, error) { return service.RunLauncher{}, refusal }
		if err := runRunAsAgent([]string{"run"}, nil, io.Discard); !errors.Is(err, refusal) || *opened != 0 {
			t.Fatalf("run with launcher refusal %v = %v, endpoints opened %d; want that refusal and none", refusal, err, *opened)
		}
	}
}

// A root foreground up whose session launcher is missing or refused fails
// before it spends the join token.
func TestForegroundUpAsRootNeedsItsLauncherBeforeTheSpend(t *testing.T) {
	file := asRoot(t, &fakeManager{})
	file.System = true
	t.Cleanup(security.OverrideSystemOwner(os.Getuid()))
	prevRoot, prevExe, prevLayout := agentChildRoot, prepareRunLauncher, prepareSystemLayout
	t.Cleanup(func() { agentChildRoot, prepareRunLauncher, prepareSystemLayout = prevRoot, prevExe, prevLayout })
	systemLocalConfig = func() (config.LocalConfigFile, error) { return file, nil }
	agentChildRoot = func() bool { return true }
	prepareSystemLayout = func(context.Context, config.LocalConfigFile, bool) error { return nil }
	calls := fakeEnrol(t, deviceRef("factory.gw-01"))
	for _, refusal := range []error{errcode.New(errcode.SessionAppInvalid), security.ErrUnsafeExecutable} {
		prepareRunLauncher = func() (service.RunLauncher, error) { return service.RunLauncher{}, refusal }
		if err := runUp("test", []string{"lpj_x", "--foreground", "--wait", "0"}); !errors.Is(err, refusal) || *calls != 0 {
			t.Fatalf("up --foreground with launcher refusal %v = %v, enrolments %d; want that refusal and none", refusal, err, *calls)
		}
	}
}

// In the agent-host image, root's up --foreground skips a join token from the
// environment once the machine holds a device, and serves the device. A token
// given as the argument is spent.
func TestRootRelayedForegroundEnvJoinTokenIsSpentOnlyWithoutADevice(t *testing.T) {
	if os.Getuid() != 0 {
		testroot.Require(t, "needs root: the system config is secured for the agent group")
	}
	file := asRoot(t, &fakeManager{})
	file.System = true
	t.Cleanup(security.OverrideSystemOwner(os.Getuid()))
	prevRoot := agentChildRoot
	t.Cleanup(func() { agentChildRoot = prevRoot })
	systemLocalConfig = func() (config.LocalConfigFile, error) { return file, nil }
	agentChildRoot = func() bool { return true }
	served := 0
	relayedRunSeams(t, file, func([]*os.File) error { served++; return nil })
	calls := fakeEnrol(t, deviceRef("factory.gw-02"))
	args := []string{"--api", "https://127.0.0.1:1", "--wait", "0", "--foreground"}

	t.Setenv(joinTokenEnv, "lpj_x")
	if err := runUp("test", args); err != nil {
		t.Fatal(err)
	}
	if *calls != 0 || served != 1 {
		t.Fatalf("env token beside a held device: %d enrolments, child served %d times; want none and the held device", *calls, served)
	}
	if err := runUp("test", append([]string{"lpj_y"}, args...)); err != nil {
		t.Fatal(err)
	}
	if *calls != 1 || served != 2 {
		t.Fatalf("argument token: %d enrolments, child served %d times; want one enrolment, then the child", *calls, served)
	}
}

// A root foreground `run` from the command line runs the setup step, which
// takes the service-definition lock itself, before run.lock and before the
// child starts. `run --service` (its install prepared the layout) and a run
// that ends at its flags do not.
func TestRootSystemRunRunsTheSetupStep(t *testing.T) {
	file := asRoot(t, &fakeManager{})
	file.System = true
	prevRoot := agentChildRoot
	t.Cleanup(func() { agentChildRoot = prevRoot })
	systemLocalConfig = func() (config.LocalConfigFile, error) { return file, nil }
	agentChildRoot = func() bool { return true }
	t.Cleanup(security.OverrideSystemOwner(os.Getuid()))
	// The device directory, so that as root with the agent group (make
	// test-root) a run that took run.lock before the step would hold it when
	// the step runs; elsewhere such a run fails at run.lock.
	if err := os.Mkdir(filepath.Dir(file.Path), 0o700); err != nil {
		t.Fatal(err)
	}
	var relayed [][]string
	opened, _ := relayedRunSeams(t, file, func([]*os.File) error { return nil })
	runAgentWith = func(args []string, _ io.Reader, _ io.Writer, extra []*os.File, _ <-chan struct{}) error {
		for _, f := range extra {
			_ = f.Close()
		}
		relayed = append(relayed, args)
		return nil
	}
	stop := errors.New("setup step ran")
	var calls []bool
	prepareSystemLayout = func(_ context.Context, _ config.LocalConfigFile, serviceLockHeld bool) error {
		if held, err := config.RunLockHeld(file); err != nil || held {
			t.Errorf("run.lock during the setup step: held %v, %v; want it free", held, err)
		}
		calls = append(calls, serviceLockHeld)
		return stop
	}
	// A failed setup step ends the run before the control endpoint opens or
	// the child starts.
	if err := New("test", "", "").Run([]string{"run"}); !errors.Is(err, stop) || !slices.Equal(calls, []bool{false}) || *opened != 0 || len(relayed) != 0 {
		t.Fatalf("root run = %v with setup calls %v, endpoints %d, children %q; want the setup step once without the service lock held and nothing after it", err, calls, *opened, relayed)
	}
	for _, args := range [][]string{{"run", "--service"}, {"run", "--help"}} {
		calls, relayed = nil, nil
		if err := New("test", "", "").Run(args); err != nil || len(calls) != 0 || len(relayed) != 1 || !slices.Equal(relayed[0], args) {
			t.Fatalf("root %v = %v with setup calls %v, children %q; want it relayed once as it is, without the setup step", args, err, calls, relayed)
		}
	}
	// A machine never enrolled: the run refuses with the missing config
	// before the setup step changes the host.
	if err := os.Remove(file.Path); err != nil {
		t.Fatal(err)
	}
	calls, relayed = nil, nil
	if err := New("test", "", "").Run([]string{"run"}); !errors.Is(err, fs.ErrNotExist) || len(calls) != 0 || *opened != 0 || len(relayed) != 0 {
		t.Fatalf("root run without a config = %v with setup calls %v, endpoints %d, children %q; want the missing config and nothing run", err, calls, *opened, relayed)
	}
}

// The child reaches a real `localport __launcher --broker` for its probe and
// helper starts, with no launcher socket on the host. The launcher checks each
// start against its own contexts.
func TestRootRunLauncherServesTheChildThroughTheBroker(t *testing.T) {
	if os.Getuid() != 0 {
		testroot.Require(t, "needs root: the run's launcher runs as root")
	}
	if _, err := os.Stat(launcher.SocketPath); !errors.Is(err, os.ErrNotExist) {
		t.Skipf("a launcher socket exists at %s (%v): the test needs a host without one", launcher.SocketPath, err)
	}
	bin := filepath.Join(t.TempDir(), "localport")
	if out, err := exec.Command("go", "build", "-o", bin, "github.com/localport/agent/cmd/localport").CombinedOutput(); err != nil {
		t.Fatalf("build localport: %v\n%s", err, out)
	}
	file := asRoot(t, &fakeManager{})
	relayedRunSeams(t, file, nil)
	prepareRunLauncher = func() (service.RunLauncher, error) { return service.RunLauncher{Path: bin}, nil }
	startRunLauncher = execRunLauncher
	var probeErr, startErr error
	runAgentWith = func(_ []string, _ io.Reader, _ io.Writer, extra []*os.File, _ <-chan struct{}) error {
		defer func() {
			for _, f := range extra {
				_ = f.Close()
			}
		}()
		// The broker lives as long as the child's process, which here is the
		// test's: shutting the socket down on a duplicate ends it as an exit would.
		end, err := unix.Dup(int(extra[2].Fd()))
		if err != nil {
			probeErr = err
			return nil
		}
		defer func() {
			_ = unix.Shutdown(end, unix.SHUT_RDWR)
			_ = unix.Close(end)
		}()
		b, err := launcher.BrokerOn(extra[2])
		if err != nil {
			probeErr = err
			return nil
		}
		_, probeErr = b.Client().Probe(context.Background())
		ours, theirs, err := launcher.SocketPair()
		if err != nil {
			startErr = err
			return nil
		}
		defer ours.Close()
		_, startErr = b.Client().Start(context.Background(), launcher.Request{Kind: launcher.KindTerminal,
			Device: "client.device", Login: "pi", Cols: 80, Rows: 24, Term: "xterm-256color",
			Context: strings.Repeat("a", 32)}, theirs)
		_ = theirs.Close()
		return nil
	}
	if err := runRunAsAgent([]string{"run"}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	if probeErr != nil {
		t.Fatalf("probe through the run's launcher = %v, want its answer", probeErr)
	}
	if launcher.CodeOf(startErr) != launcher.CodeContextUnknown {
		t.Fatalf("start of an unknown context through the run's launcher = %v, want %s", startErr, launcher.CodeContextUnknown)
	}
	if _, err := os.Stat(launcher.SocketPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a launcher socket appeared at %s during the run (%v)", launcher.SocketPath, err)
	}
}

// A root foreground run whose own launcher is stopped by SIGTERM while the
// child serves stops the child, and the run ends RunLauncherStopped: only the
// broker's close is a clean end of the run's launcher.
func TestRootRunLauncherStoppedBySignalEndsTheRun(t *testing.T) {
	if os.Getuid() != 0 {
		testroot.Require(t, "needs root: the run's launcher runs as root")
	}
	if _, err := os.Stat(launcher.SocketPath); !errors.Is(err, os.ErrNotExist) {
		t.Skipf("a launcher socket exists at %s (%v): the test needs a host without one", launcher.SocketPath, err)
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "localport")
	if out, err := exec.Command("go", "build", "-o", bin, "github.com/localport/agent/cmd/localport").CombinedOutput(); err != nil {
		t.Fatalf("build localport: %v\n%s", err, out)
	}
	// The wrapper hands the launcher's pid to the test; exec keeps the pid and
	// descriptor 3. The paths are absolute since hostmode.Environ() gives the
	// launcher no PATH.
	pidFile := filepath.Join(dir, "launcher.pid")
	wrapper := filepath.Join(dir, "launcher.sh")
	script := fmt.Sprintf("#!/bin/sh\necho $$ > '%s'\nexec '%s' \"$@\"\n", pidFile, bin)
	if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	file := asRoot(t, &fakeManager{})
	relayedRunSeams(t, file, nil)
	prepareRunLauncher = func() (service.RunLauncher, error) { return service.RunLauncher{Path: wrapper}, nil }
	startRunLauncher = execRunLauncher
	var childErr error
	stopped := false
	runAgentWith = func(_ []string, _ io.Reader, _ io.Writer, extra []*os.File, stop <-chan struct{}) error {
		defer func() {
			for _, f := range extra {
				_ = f.Close()
			}
		}()
		b, err := launcher.BrokerOn(extra[2])
		if err != nil {
			childErr = err
			return nil
		}
		// An answered probe means ServeBroker runs, so the launcher's signal
		// handler is in place and SIGTERM is its signal end, not a default kill.
		if _, err := b.Client().Probe(context.Background()); err != nil {
			childErr = fmt.Errorf("probe through the run's launcher: %w", err)
			return nil
		}
		pid, err := readPID(pidFile)
		if err != nil {
			childErr = err
			return nil
		}
		if err := unix.Kill(pid, unix.SIGTERM); err != nil {
			childErr = fmt.Errorf("SIGTERM to the launcher %d: %w", pid, err)
			return nil
		}
		select {
		case <-stop:
			stopped = true
		case <-time.After(5 * time.Second):
		}
		return nil
	}
	err := runRunAsAgent([]string{"run"}, nil, io.Discard)
	if childErr != nil {
		t.Fatal(childErr)
	}
	if !stopped || !errors.Is(err, errcode.New(errcode.RunLauncherStopped)) {
		t.Fatalf("run whose launcher got SIGTERM: child stopped %v, err %v; want stopped and AG172", stopped, err)
	}
}

// readPID reads the pid a launcher wrapper wrote to path.
func readPID(path string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	var pid int
	if _, err := fmt.Sscanf(string(b), "%d", &pid); err != nil || pid <= 0 {
		return 0, fmt.Errorf("launcher pid file %s holds %q", path, b)
	}
	return pid, nil
}

// A root foreground run's own launcher serves the status endpoint when no
// launcher is installed: it replaces a leftover socket nobody listens on, the
// child's brokered publication reaches a reader there, the reply carries the
// launcher's facts, and the socket is gone after the run.
func TestRootRunLauncherServesTheStatusEndpoint(t *testing.T) {
	if os.Getuid() != 0 {
		testroot.Require(t, "needs root: the run's launcher runs as root")
	}
	if _, err := security.StatusGroupID(); err != nil {
		testroot.Require(t, "needs the status group "+security.StatusGroup+" (packaging/nfpm/postinstall.sh creates it): "+err.Error())
	}
	if _, err := os.Stat(launcher.StatusSocketPath); !errors.Is(err, os.ErrNotExist) {
		t.Skipf("something exists at %s (%v): the test needs a host without a status endpoint", launcher.StatusSocketPath, err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Dir(launcher.StatusSocketPath), 0o755))
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: launcher.StatusSocketPath, Net: "unix"})
	must(err)
	stale.SetUnlinkOnClose(false)
	must(stale.Close())
	t.Cleanup(func() { _ = os.Remove(launcher.StatusSocketPath) })
	runLauncherStatus(t)
}

// runLauncherStatus runs `run` as root with cmd/localport built with buildArgs
// as its launcher. It returns the status reply once it holds the child's
// document and the launcher's facts, and fails if the endpoint outlives the run.
func runLauncherStatus(t *testing.T, buildArgs ...string) launcher.StatusReply {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "localport")
	args := append(append([]string{"build"}, buildArgs...), "-o", bin, "github.com/localport/agent/cmd/localport")
	if out, err := exec.Command("go", args...).CombinedOutput(); err != nil {
		t.Fatalf("build localport: %v\n%s", err, out)
	}
	file := asRoot(t, &fakeManager{})
	relayedRunSeams(t, file, nil)
	prepareRunLauncher = func() (service.RunLauncher, error) { return service.RunLauncher{Path: bin}, nil }
	startRunLauncher = execRunLauncher
	var reply launcher.StatusReply
	var childErr error
	runAgentWith = func(_ []string, _ io.Reader, _ io.Writer, extra []*os.File, _ <-chan struct{}) error {
		defer func() {
			for _, f := range extra {
				_ = f.Close()
			}
		}()
		end, err := unix.Dup(int(extra[2].Fd()))
		if err != nil {
			childErr = err
			return nil
		}
		defer func() {
			_ = unix.Shutdown(end, unix.SHUT_RDWR)
			_ = unix.Close(end)
		}()
		b, err := launcher.BrokerOn(extra[2])
		if err != nil {
			childErr = err
			return nil
		}
		pub, err := b.Client().OpenStatus(context.Background())
		if err != nil {
			childErr = fmt.Errorf("brokered publication: %w", err)
			return nil
		}
		defer pub.Close()
		if childErr = launcher.WriteStatusFrame(pub, []byte(`{"x":1}`)); childErr != nil {
			return nil
		}
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			reply, err = launcher.ReadStatus(context.Background())
			if err == nil && string(reply.Document) == `{"x":1}` && reply.Facts != nil && !reply.Facts.CheckedAt.IsZero() {
				return nil
			}
			if time.Now().After(deadline) {
				childErr = fmt.Errorf("status endpoint = %+v, %v; want the published document with facts", reply, err)
				return nil
			}
		}
	}
	if err := runRunAsAgent([]string{"run"}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	if childErr != nil {
		t.Fatal(childErr)
	}
	if _, err := os.Lstat(launcher.StatusSocketPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the run left %s behind (%v)", launcher.StatusSocketPath, err)
	}
	return reply
}

// execRunLauncher starts the launcher with the broker mode's argv and the
// broker on descriptor 3; an exit at the broker's close is clean, any other
// exit is RunLauncherStopped.
func TestExecRunLauncher(t *testing.T) {
	dir := t.TempDir()
	stub := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
		return path
	}
	// Exits 3 on another argv, reads the broker to its close, then exits 0.
	clean := stub("clean", `[ "$1 $2 $#" = "__launcher --broker 2" ] || exit 3
cat <&3 >/dev/null
`)
	failing := stub("failing", "exit 1\n")
	for _, tc := range []struct {
		name, path string
		want       error
	}{
		{"ends at the broker's close", clean, nil},
		{"fails on its own", failing, errcode.New(errcode.RunLauncherStopped)},
	} {
		parent, child, err := launcher.NewBrokerPair()
		if err != nil {
			t.Fatal(err)
		}
		l, err := execRunLauncher(tc.path, parent)
		if err != nil {
			t.Fatal(err)
		}
		_ = child.Close()
		if err := l.wait(); !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
			t.Fatalf("%s: wait = %v, want %v", tc.name, err, tc.want)
		}
	}
}

// A relayed child whose broker descriptor is not root's monitor broker is
// refused AgentChildOnly before it serves a device.
func TestRelayedChildWithoutTheBrokerIsRefused(t *testing.T) {
	asRoot(t, &fakeManager{})
	prevChild, prevBrokerFD := asAgentChild, monitorBrokerFD
	t.Cleanup(func() { asAgentChild, monitorBrokerFD = prevChild, prevBrokerFD })
	asAgentChild = true
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	defer r.Close()
	dup, err := unix.Dup(int(r.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	monitorBrokerFD = uintptr(dup)
	if _, err := currentInvoker(true).withCustody(false); !errors.Is(err, errcode.New(errcode.AgentChildOnly)) {
		t.Fatalf("custody over a pipe as the broker = %v, want AG039", err)
	}
}

// Root takes run.lock before it opens the control endpoint, answers that the
// run is starting under the lock, stops answering before the child starts,
// passes the listening socket and a copy of the lock the child can adopt, and
// removes the socket while run.lock is still held; a run refused run.lock
// opens no endpoint.
func TestRelayedRunPassesTheEndpointUnderTheRunLock(t *testing.T) {
	file := asRoot(t, &fakeManager{})
	var adopted error
	listening, rootAnswering := false, false
	var ep **fakeEndpoint
	var opened *int
	var b *launcher.Broker
	var brokered error
	opened, ep = relayedRunSeams(t, file, func(extra []*os.File) error {
		if len(extra) != 3 {
			t.Fatalf("child got %d descriptors, want the socket, run.lock and the monitor broker", len(extra))
		}
		listening = extra[0] == (*ep).file
		rootAnswering = (*ep).starting
		adopted = config.AdoptRunLock(file, extra[1])
		// The broker answers with a monitor connection to the run's launcher.
		if b, brokered = launcher.BrokerOn(extra[2]); brokered == nil {
			var m *launcher.Monitor
			if m, brokered = b.Open(context.Background()); brokered == nil {
				brokered = m.Close()
			}
		}
		return nil
	})

	if err := runRunAsAgent([]string{"run"}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	if *opened != 1 || !listening || adopted != nil {
		t.Fatalf("opened %d, socket passed %v, adopt run.lock: %v; want one endpoint passed with an adoptable run.lock", *opened, listening, adopted)
	}
	if brokered != nil {
		t.Fatalf("a monitor connection through the broker = %v", brokered)
	}
	if _, err := b.Open(context.Background()); err == nil {
		t.Fatal("the broker opened a connection after the child exited")
	}
	if !(*ep).heldAtStart || rootAnswering {
		t.Fatalf("root answered starting under run.lock %v, still answering when the child started %v; want under the lock and stopped before the child", (*ep).heldAtStart, rootAnswering)
	}
	if !(*ep).closed || !(*ep).heldAtClose {
		t.Fatalf("endpoint closed %v, run.lock held at close %v; want it removed under run.lock", (*ep).closed, (*ep).heldAtClose)
	}
	release, err := config.LockRun(file, 0)
	if err != nil {
		t.Fatalf("run.lock after the run: %v, want it released", err)
	}

	err = runRunAsAgent([]string{"run"}, nil, io.Discard)
	if !errors.Is(err, config.ErrRunLocked) || *opened != 1 {
		t.Fatalf("run beside a holder = %v, endpoints opened %d; want ErrRunLocked and none", err, *opened)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
}
