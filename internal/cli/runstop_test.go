//go:build !windows

package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/service"
)

// An upgrade trigger stops the run and the decision is a restart of the
// recorded executable with the run's argv.
func TestUpgradeTriggerRestartsTheRun(t *testing.T) {
	run := newRunStop(context.Background(), []string{"localport", "run"})
	err := run.serve(func(ctx context.Context) error {
		run.upgrade()
		<-ctx.Done()
		return nil
	})
	var restart *upgradeRestart
	if !errors.As(err, &restart) {
		t.Fatalf("run stopped by a trigger = %v, want a restart", err)
	}
	exe, _ := runExecutable()
	if restart.exe != exe || !slices.Equal(restart.argv, []string{"localport", "run"}) {
		t.Fatalf("restart %q %q, want %q with the run's argv", restart.exe, restart.argv, exe)
	}
	// A trigger after the decision changes nothing.
	run.upgrade()
}

// A run that stops without a trigger ends with its own result.
func TestRunWithoutTriggerDoesNotRestart(t *testing.T) {
	run := newRunStop(context.Background(), nil)
	want := errors.New("device failed")
	if err := run.serve(func(context.Context) error { return want }); err != want {
		t.Fatalf("run without a trigger = %v, want its own error", err)
	}
}

// A signal first stops the run and a later trigger restarts nothing. The
// signal goes to the record's channel, where signal.Notify delivers it.
func TestSignalBeforeUpgradeTriggerKeepsTheStop(t *testing.T) {
	run := newRunStop(context.Background(), nil)
	err := run.serve(func(ctx context.Context) error {
		run.signals <- syscall.SIGTERM
		<-ctx.Done()
		run.upgrade()
		return nil
	})
	if err != nil {
		t.Fatalf("signal then trigger = %v, want the run's nil result and no restart", err)
	}
	if run.upgrading {
		t.Fatal("a trigger after the signal was recorded as the stop's cause")
	}
}

// A signal after the trigger keeps the stop and drops the restart, even when
// it is delivered right before the decision.
func TestSignalAfterUpgradeTriggerDropsTheRestart(t *testing.T) {
	run := newRunStop(context.Background(), nil)
	err := run.serve(func(ctx context.Context) error {
		run.upgrade()
		<-ctx.Done()
		run.signals <- syscall.SIGINT
		return nil
	})
	if err != nil {
		t.Fatalf("trigger then signal = %v, want no restart", err)
	}
}

// A run whose executable path is unknown cannot restart: AG180.
func TestUpgradeWithoutExecutableIsBinaryReplaced(t *testing.T) {
	run := newRunStop(context.Background(), nil)
	run.exe, run.exeErr = "", errors.New("no executable")
	err := run.serve(func(ctx context.Context) error {
		run.upgrade()
		<-ctx.Done()
		return nil
	})
	if !errors.Is(err, errcode.New(errcode.BinaryReplaced)) {
		t.Fatalf("restart without an executable = %v, want AG180", err)
	}
}

// A failed exec is AG180 naming the path.
func TestFailedUpgradeExecIsBinaryReplaced(t *testing.T) {
	prev := execUpgrade
	t.Cleanup(func() { execUpgrade = prev })
	execUpgrade = func(string, []string) error { return syscall.ENOENT }
	err := (&upgradeRestart{exe: "/missing/localport", argv: []string{"localport", "run"}}).finish()
	if !errors.Is(err, errcode.New(errcode.BinaryReplaced)) || !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("exec of a missing binary = %v, want AG180 with ENOENT", err)
	}
}

// runStopFrom is a run record whose executable is a fresh file, returned
// with that file's identity.
func runStopFrom(t *testing.T) (*runStop, launcher.FileID) {
	t.Helper()
	exe := filepath.Join(t.TempDir(), "localport")
	if err := os.WriteFile(exe, []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	id, err := launcher.StatFileID(exe)
	if err != nil {
		t.Fatal(err)
	}
	run := newRunStop(context.Background(), nil)
	run.exe, run.exeErr = exe, nil
	t.Cleanup(run.close)
	return run, id
}

// When a run cannot read its own executable path, it answers as running from
// another file and logs the reason.
func TestRunsFromLogsAnUnreadableExecutable(t *testing.T) {
	run, id := runStopFrom(t)
	if err := os.Remove(run.exe); err != nil {
		t.Fatal(err)
	}
	var got bool
	out := captureStderr(t, func() { got = run.runsFrom(id) })
	if got {
		t.Fatal("runsFrom = true for a removed executable")
	}
	if !strings.Contains(out, "upgrade: request ignored: ") || !strings.Contains(out, filepath.Base(run.exe)) {
		t.Fatalf("log = %q, want the ignored request with its cause", out)
	}
}

// The control endpoint's upgrade request naming the run's own file is
// answered `starting` until the run subscribes, then stops the run.
func TestControlUpgradeRequestTriggersTheRun(t *testing.T) {
	run, own := runStopFrom(t)
	r := newControlReloads()
	reqs := controlRequests(r, run)
	if got := reqs.Upgrade(own); got != launcher.UpgradeStarting {
		t.Fatalf("upgrade before the run subscribed = %v, want UpgradeStarting", got)
	}
	r.subscribe()
	if got := reqs.Upgrade(own); got != launcher.UpgradeQueued {
		t.Fatalf("upgrade after the run subscribed = %v, want UpgradeQueued", got)
	}
	select {
	case <-run.ctx.Done():
	default:
		t.Fatal("the upgrade request did not stop the run")
	}
}

// The control endpoint's status request reports whether the run has
// subscribed and queues nothing, before and after.
func TestControlStatusRequestQueuesNothing(t *testing.T) {
	run, _ := runStopFrom(t)
	r := newControlReloads()
	reqs := controlRequests(r, run)
	if reqs.Status == nil || reqs.Status() {
		t.Fatal("status before the run subscribed: want a handler that reports starting")
	}
	sig, _ := r.subscribe()
	if !reqs.Status() {
		t.Fatal("status after the run subscribed = starting, want serving")
	}
	select {
	case <-sig:
		t.Fatal("the status request queued a reload")
	default:
	}
	if run.ctx.Err() != nil {
		t.Fatal("the status request stopped the run")
	}
}

// An upgrade request naming another file (another copy of localport) is
// answered other, and the run keeps serving: started or not, and also when
// the other file has the same contents.
func TestControlUpgradeOfAnotherCopyLeavesTheRun(t *testing.T) {
	run, _ := runStopFrom(t)
	other := filepath.Join(t.TempDir(), "localport")
	if err := os.WriteFile(other, []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	otherID, err := launcher.StatFileID(other)
	if err != nil {
		t.Fatal(err)
	}
	r := newControlReloads()
	reqs := controlRequests(r, run)
	if got := reqs.Upgrade(otherID); got != launcher.UpgradeOtherBinary {
		t.Fatalf("upgrade of another copy before subscribing = %v, want UpgradeOtherBinary", got)
	}
	r.subscribe()
	if got := reqs.Upgrade(otherID); got != launcher.UpgradeOtherBinary {
		t.Fatalf("upgrade of another copy = %v, want UpgradeOtherBinary", got)
	}
	select {
	case <-run.ctx.Done():
		t.Fatal("an upgrade of another copy stopped the run")
	default:
	}
}

// After the run's file is replaced, an upgrade request naming the new file at
// the run's path restarts the run; the replaced file gets UpgradeOtherBinary.
func TestControlUpgradeAfterReplacementNamesTheNewFile(t *testing.T) {
	run, old := runStopFrom(t)
	next := run.exe + ".new"
	if err := os.WriteFile(next, []byte("v2"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, run.exe); err != nil {
		t.Fatal(err)
	}
	installed, err := launcher.StatFileID(run.exe)
	if err != nil {
		t.Fatal(err)
	}
	r := newControlReloads()
	r.subscribe()
	reqs := controlRequests(r, run)
	if got := reqs.Upgrade(old); got != launcher.UpgradeOtherBinary {
		t.Fatalf("upgrade naming the replaced file = %v, want UpgradeOtherBinary", got)
	}
	if got := reqs.Upgrade(installed); got != launcher.UpgradeQueued {
		t.Fatalf("upgrade naming the file at the run's path = %v, want UpgradeQueued", got)
	}
}

// The agent child's upgrade exit status makes root restart itself with the
// run's argv once its launcher has exited cleanly; a launcher that failed
// keeps the run's failure.
func TestRelayedRunRestartsOnTheChildsUpgradeExit(t *testing.T) {
	file := asRoot(t, &fakeManager{})
	relayedRunSeams(t, file, func([]*os.File) error {
		return &service.ExitError{Code: upgradeExitStatus, Err: errcode.New(errcode.AgentChildFailed)}
	})
	err := runRunAsAgent([]string{"run", "--noui"}, nil, io.Discard)
	var restart *upgradeRestart
	if !errors.As(err, &restart) || !slices.Equal(restart.argv, selfArgv([]string{"run", "--noui"})) {
		t.Fatalf("child's upgrade exit = %v, want a restart with the run's argv", err)
	}

	launcherFailed := errors.New("exit status 1")
	startRunLauncher = func(_ string, sock *os.File) (*runLauncher, error) {
		_ = sock.Close()
		l := &runLauncher{kill: func() {}, ended: make(chan struct{}), err: launcherFailed}
		close(l.ended)
		return l, nil
	}
	err = runRunAsAgent([]string{"run"}, nil, io.Discard)
	if errors.As(err, &restart) || !errors.Is(err, errcode.New(errcode.RunLauncherStopped)) {
		t.Fatalf("child's upgrade exit with a failed launcher = %v, want AG172 and no restart", err)
	}
}

// replaceFile renames a new file over path, as a package manager installs.
func replaceFile(t *testing.T, path string) {
	t.Helper()
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte("v2"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

// fakeExecutable points runExecutable at a file in a temp dir. The file stays
// open until the test ends, as a running process holds its image, so the
// file system does not reuse its inode for a file that replaces it.
func fakeExecutable(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "localport")
	if err := os.WriteFile(exe, []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	image, err := os.Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = image.Close() })
	prev := runExecutable
	t.Cleanup(func() { runExecutable = prev })
	runExecutable = func() (string, error) { return exe, nil }
	return exe
}

// The watch's check is true only when another regular file is at the path:
// not while it is missing, not for the same inode linked back.
func TestReplacedCheckComparesTheFile(t *testing.T) {
	exe := fakeExecutable(t)
	changed, err := replacedCheck(exe)
	if err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(filepath.Dir(exe), "keep")
	if err := os.Link(exe, keep); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(exe); err != nil {
		t.Fatal(err)
	}
	if changed() {
		t.Fatal("a missing executable counted as replaced")
	}
	if err := os.Link(keep, exe); err != nil {
		t.Fatal(err)
	}
	if changed() {
		t.Fatal("the same file linked back counted as replaced")
	}
	replaceFile(t, exe)
	if !changed() {
		t.Fatal("a file renamed over the executable did not count as replaced")
	}
}

// The watch fires once another file is at the path. Events for other
// entries, a delete and the same inode linked back come first; where the
// watch reads them before the replacement, none fires it.
func TestExecutableWatchFiresOnReplacementOnly(t *testing.T) {
	exe := fakeExecutable(t)
	var replacedNow atomic.Bool
	fired := make(chan bool, 1)
	stop, err := watchExecutable(exe, func() { fired <- replacedNow.Load() })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	dir := filepath.Dir(exe)
	if err := os.WriteFile(filepath.Join(dir, "other"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(dir, "keep")
	if err := os.Link(exe, keep); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(exe); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(keep, exe); err != nil {
		t.Fatal(err)
	}
	replacedNow.Store(true)
	renameReadyOver(t, exe)
	select {
	case afterReplace := <-fired:
		if !afterReplace {
			t.Fatal("the watch fired before the file was replaced")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the watch did not fire on a rename over the executable")
	}
}

// renameReadyOver renames a ready executable (readyExecutable) over path.
func renameReadyOver(t *testing.T, path string) {
	t.Helper()
	tmp := path + ".new"
	if err := os.WriteFile(tmp, readyExecutable(t), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

// waitFired fails unless fired receives within wait.
func waitFired(t *testing.T, fired <-chan struct{}, wait time.Duration, what string) {
	t.Helper()
	select {
	case <-fired:
	case <-time.After(wait):
		t.Fatalf("the watch did not fire on %s", what)
	}
}

// notFired fails if fired receives within wait: the watch does not fire for
// events that already arrived (the watch reads them well within it).
func notFired(t *testing.T, fired <-chan struct{}, wait time.Duration, what string) {
	t.Helper()
	select {
	case <-fired:
		t.Fatalf("the watch fired on %s", what)
	case <-time.After(wait):
	}
}

// A new file written in place of the executable stops the run only once it is
// complete; a half-written file leaves the run serving.
func TestExecutableWatchWaitsForACompleteFile(t *testing.T) {
	exe := fakeExecutable(t)
	fired := make(chan struct{}, 1)
	stop, err := watchExecutable(exe, func() { fired <- struct{}{} })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	whole := readyExecutable(t)
	if err := os.Remove(exe); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(exe, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(whole[:len(whole)/2]); err != nil {
		t.Fatal(err)
	}
	notFired(t, fired, time.Second, "a half-written file")
	if _, err := f.Write(whole[len(whole)/2:]); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	waitFired(t, fired, 30*time.Second, "the completed file")
}

// A complete file that is no localport executable for this system (here a
// text file) renamed over the executable keeps the run serving; the ready
// executable renamed in after it stops the run.
func TestExecutableWatchIgnoresAFileThatIsNotReady(t *testing.T) {
	exe := fakeExecutable(t)
	fired := make(chan struct{}, 1)
	stop, err := watchExecutable(exe, func() { fired <- struct{}{} })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	replaceFile(t, exe)
	notFired(t, fired, time.Second, "a text file")
	renameReadyOver(t, exe)
	waitFired(t, fired, 30*time.Second, "the ready executable")
}

// An unprivileged up restarts as `run` with its serving flags when its
// executable is replaced, never with up's argv, which holds the join token.
func TestUnprivilegedUpRestartsAsRunWithoutTheToken(t *testing.T) {
	asUnprivileged(t)
	t.Setenv(identity.HomeEnv, t.TempDir())
	exe := fakeExecutable(t)
	fakeEnrol(t, deviceRef("factory.gw-01"))
	prev := serveEnrolled
	t.Cleanup(func() { serveEnrolled = prev })
	serveEnrolled = func(ctx context.Context, _ string, _ deviceHome, _ []config.LocalDevice, _, _ bool, _ func() ([]config.LocalDevice, error)) error {
		renameReadyOver(t, exe)
		select {
		case <-ctx.Done():
		case <-time.After(30 * time.Second):
			t.Error("the run was not stopped after its executable was replaced")
		}
		return nil
	}
	err := runUp("test", append(slices.Clone(userUpArgs), "--noui"))
	var restart *upgradeRestart
	if !errors.As(err, &restart) {
		t.Fatalf("up after its executable was replaced = %v, want a restart", err)
	}
	if want := selfArgv([]string{"run", "--noui"}); restart.exe != exe || !slices.Equal(restart.argv, want) {
		t.Fatalf("restart %q %q, want %q %q", restart.exe, restart.argv, exe, want)
	}
}
