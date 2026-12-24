package elevate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/security"
)

var (
	shell32                       = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteExW           = shell32.NewProc("ShellExecuteExW")
	user32                        = windows.NewLazySystemDLL("user32.dll")
	procGetProcessWindowStation   = user32.NewProc("GetProcessWindowStation")
	procGetUserObjectInformationW = user32.NewProc("GetUserObjectInformationW")
)

// Values from shellapi.h and winuser.h.
const (
	seeMaskNoCloseProcess = 0x00000040
	seeMaskNoAsync        = 0x00000100
	swHide                = 0
	uoiFlags              = 1
	wsfVisible            = 0x0001
)

// shellExecuteInfo is SHELLEXECUTEINFOW.
type shellExecuteInfo struct {
	cbSize         uint32
	fMask          uint32
	hwnd           windows.Handle
	lpVerb         *uint16
	lpFile         *uint16
	lpParameters   *uint16
	lpDirectory    *uint16
	nShow          int32
	hInstApp       windows.Handle
	lpIDList       uintptr
	lpClass        *uint16
	hkeyClass      windows.Handle
	dwHotKey       uint32
	hIconOrMonitor windows.Handle
	hProcess       windows.Handle
}

// userObjectFlags is USEROBJECTFLAGS.
type userObjectFlags struct {
	inherit  int32
	reserved int32
	flags    uint32
}

// interactiveStation reports whether this process can show a UAC prompt. A
// service or a scheduled task without a logged-on user cannot.
func interactiveStation() bool {
	h, _, _ := procGetProcessWindowStation.Call()
	if h == 0 {
		return false
	}
	var f userObjectFlags
	var n uint32
	r, _, _ := procGetUserObjectInformationW.Call(h, uoiFlags, uintptr(unsafe.Pointer(&f)), unsafe.Sizeof(f), uintptr(unsafe.Pointer(&n)))
	return r != 0 && f.flags&wsfVisible != 0
}

// Run runs req.Command elevated through UAC in a hidden window and relays its
// output, a crash trace included. A failed command is an *ExitStatus; a command
// that never ran is AG198, AG199 or AG200.
func Run(req Request) error {
	if !interactiveStation() {
		return errUnavailable.With(nil, "no interactive desktop to show the administrator prompt on")
	}
	program, err := os.Executable()
	if err != nil {
		return errFailed.With(err, "locate the running localport")
	}
	ln, name, err := launcher.ListenElevationPipe()
	if err != nil {
		return errChannel.With(err, "create the pipe")
	}
	defer func() { _ = ln.Close() }()
	crashLn, crashName, err := launcher.ListenElevationPipe()
	if err != nil {
		return errChannel.With(err, "create the crash pipe")
	}
	defer func() { _ = crashLn.Close() }()

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt)
	defer signal.Stop(signals)

	id := strconv.Itoa(os.Getpid())
	if req.Token != "" {
		id += tokenMark
	}
	args := append([]string{Command, name, id}, req.Command...)
	process, err := shellExecuteRunAs(program, windows.ComposeCommandLine(args))
	if err != nil {
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return errFailed.With(nil, "the administrator prompt was declined")
		}
		return errFailed.With(err, "start the administrator prompt")
	}
	defer func() { _ = windows.CloseHandle(process) }()
	pid, err := windows.GetProcessId(process)
	if err != nil {
		return errFailed.With(err, "read the elevated process id")
	}
	crashed := relayCrash(crashLn, pid, os.Stderr)
	l := launched{
		accept:     func() (io.ReadWriteCloser, error) { return acceptProcess(ln, pid) },
		stopAccept: func() { _ = ln.Close() },
		wait:       func() exitResult { return waitProcess(process) },
		beforeFrames: func(w io.Writer) error {
			if err := writeFrame(w, frameLogin, []byte(req.Login)); err != nil {
				return err
			}
			return writeFrame(w, frameCrash, []byte(crashName))
		},
		output:    os.Stdout,
		errOutput: os.Stderr,
	}
	err = drive(l, req.Token, signals)
	_ = crashLn.Close() // ends relayCrash when the child never connected
	select {
	case <-crashed:
	case <-time.After(crashWait):
	}
	return err
}

// crashWait bounds the read of the crash pipe after the child's exit.
const crashWait = 5 * time.Second

// relayCrash copies the crash pipe of process pid to w. The returned channel
// closes when the pipe does.
func relayCrash(ln *launcher.PipeListener, pid uint32, w io.Writer) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := acceptProcess(ln, pid)
		if err != nil {
			return
		}
		_, _ = io.Copy(w, conn)
		_ = conn.Close()
	}()
	return done
}

// sendCrashes makes the Go runtime write crash traces to the parent's pipe
// name. relayOutput cannot carry them: the runtime stops every goroutine
// before it prints.
func sendCrashes(ctx context.Context, name string, owner *windows.SID, parent uint32) error {
	f, err := launcher.OpenElevationCrashPipe(ctx, name, owner)
	if err != nil {
		return errChannel.With(err, "open the crash pipe")
	}
	defer func() { _ = f.Close() }() // SetCrashOutput keeps a duplicate
	if err := checkPipeServer(f, parent); err != nil {
		return err
	}
	if err := debug.SetCrashOutput(f, debug.CrashOptions{}); err != nil {
		return errChannel.With(err, "use the crash pipe")
	}
	return nil
}

func checkPipeServer(f *os.File, parent uint32) error {
	server, err := pipePeerPID(f, windows.GetNamedPipeServerProcessId)
	if err != nil {
		return errChannel.With(err, "read the pipe server")
	}
	if server != parent {
		return errChannel.With(nil, fmt.Sprintf("the pipe server is process %d, not the parent %d", server, parent))
	}
	return nil
}

// acceptProcess returns the first client, which must be process pid.
func acceptProcess(ln *launcher.PipeListener, pid uint32) (io.ReadWriteCloser, error) {
	conn, err := ln.Accept()
	if err != nil {
		return nil, errChannel.With(err, "accept")
	}
	client, err := pipePeerPID(conn, windows.GetNamedPipeClientProcessId)
	if err != nil {
		_ = conn.Close()
		return nil, errChannel.With(err, "read the pipe client")
	}
	if client != pid {
		_ = conn.Close()
		return nil, errChannel.With(nil, fmt.Sprintf("the pipe client is process %d, not the elevated process %d", client, pid))
	}
	return conn, nil
}

// shellExecuteRunAs starts program elevated, in a hidden window.
func shellExecuteRunAs(program, params string) (windows.Handle, error) {
	verb, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return 0, err
	}
	file, err := windows.UTF16PtrFromString(program)
	if err != nil {
		return 0, err
	}
	p, err := windows.UTF16PtrFromString(params)
	if err != nil {
		return 0, err
	}
	info := shellExecuteInfo{
		fMask:        seeMaskNoCloseProcess | seeMaskNoAsync,
		lpVerb:       verb,
		lpFile:       file,
		lpParameters: p,
		nShow:        swHide,
	}
	info.cbSize = uint32(unsafe.Sizeof(info))
	if r, _, e := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&info))); r == 0 {
		return 0, e
	}
	if info.hProcess == 0 {
		return 0, errors.New("no process handle")
	}
	return info.hProcess, nil
}

func waitProcess(process windows.Handle) exitResult {
	if _, err := windows.WaitForSingleObject(process, windows.INFINITE); err != nil {
		return exitResult{err: err}
	}
	var code uint32
	if err := windows.GetExitCodeProcess(process, &code); err != nil {
		return exitResult{err: err}
	}
	return exitResult{status: int(code)}
}

// get is GetNamedPipeClientProcessId or GetNamedPipeServerProcessId.
func pipePeerPID(conn *os.File, get func(windows.Handle, *uint32) error) (uint32, error) {
	rc, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var pid uint32
	var getErr error
	if err := rc.Control(func(h uintptr) { getErr = get(windows.Handle(h), &pid) }); err != nil {
		return 0, err
	}
	return pid, getErr
}

// tokenMark ends the parent id when a join token follows.
const tokenMark = "/token"

const dialWait = 5 * time.Second

// Join connects the elevated child to its parent and returns the localport
// command to run. args are those of Command. It runs only elevated, and only
// on a pipe the parent process serves and the parent's account owns. From then
// on everything this process prints goes to the parent.
func Join(args []string) (*Child, []string, error) {
	addr, id, command, err := splitArgs(args)
	if err != nil {
		return nil, nil, err
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return nil, nil, errChannel.With(nil, Command+" runs only elevated")
	}
	pidText, token := strings.CutSuffix(id, tokenMark)
	parent, err := strconv.ParseUint(pidText, 10, 32)
	if err != nil || parent == 0 {
		return nil, nil, errChannel.With(nil, fmt.Sprintf("bad parent id %q", id))
	}
	owner, administrator, err := processUser(uint32(parent))
	if err != nil {
		return nil, nil, errChannel.With(err, "read the parent's account")
	}
	ctx, cancel := context.WithTimeout(context.Background(), dialWait)
	defer cancel()
	f, err := launcher.OpenElevationPipe(ctx, addr, owner)
	if err != nil {
		return nil, nil, errChannel.With(err, "open the pipe")
	}
	conn := &lockedConn{f: f}
	fail := func(err error) (*Child, []string, error) {
		// The window is hidden: only the parent can show the error.
		text, _ := errcode.Render(err)
		_ = writeFrame(conn, frameError, []byte("error: "+text+"\n"))
		_ = f.Close()
		return nil, nil, err
	}
	if err := checkPipeServer(f, uint32(parent)); err != nil {
		return fail(err)
	}
	loginFrame, err := expectFrame(conn, frameLogin)
	if err != nil {
		return fail(err)
	}
	crashName, err := expectFrame(conn, frameCrash)
	if err != nil {
		return fail(err)
	}
	if err := sendCrashes(ctx, string(crashName), owner, uint32(parent)); err != nil {
		return fail(err)
	}
	c := &Child{conn: conn, token: token}
	if login := string(loginFrame); login != "" {
		sid, _, _, err := windows.LookupSID("", login)
		if err != nil || !sid.Equals(owner) {
			return fail(errChannel.With(err, fmt.Sprintf("the login %q is not the account that started localport", login)))
		}
		c.login, c.hasLogin, c.administrator = login, true, administrator
	}
	c.closeOutput, err = relayOutput(conn)
	if err != nil {
		return fail(errChannel.With(err, "relay output"))
	}
	return c, command, nil
}

// processUser returns the account of process pid and whether it is in
// Administrators, elevated or not.
func processUser(pid uint32) (*windows.SID, bool, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return nil, false, err
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		return nil, false, err
	}
	administrator, err := security.HoldsAdministrators(tok)
	if err != nil {
		return nil, false, err
	}
	sid, err := u.User.Sid.Copy()
	return sid, administrator, err
}

// lockedConn serializes the writes of the output relays and Token.
type lockedConn struct {
	mu sync.Mutex
	f  *os.File
}

func (c *lockedConn) Read(p []byte) (int, error) { return c.f.Read(p) }

func (c *lockedConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.f.Write(p)
}

func (c *lockedConn) Close() error { return c.f.Close() }

func (c *lockedConn) SetReadDeadline(t time.Time) error { return c.f.SetReadDeadline(t) }

// relayOutput sends this process's stdout, stderr and log to conn. The returned
// func ends the relay once everything written was sent.
func relayOutput(conn io.Writer) (func(), error) {
	outR, outW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		_ = outR.Close()
		_ = outW.Close()
		return nil, err
	}
	os.Stdout, os.Stderr = outW, errW
	log.SetOutput(errW)
	outDone := relayPipe(conn, frameOutput, outR)
	errDone := relayPipe(conn, frameError, errR)
	return func() {
		_ = outW.Close()
		_ = errW.Close()
		<-outDone
		<-errDone
		_ = outR.Close()
		_ = errR.Close()
	}, nil
}
