//go:build windows

package launcher

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"regexp"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// PipePath is the launcher's named pipe. Only SYSTEM and Administrators can
// create a pipe under ProtectedPrefix\Administrators, so no other account can
// take the name before the launcher starts.
const PipePath = `\\.\pipe\ProtectedPrefix\Administrators\Localport\session`

// pipeClientAccess is what a pipe's DACL grants its one client: read and
// write data, read attributes and the security descriptor. It leaves out
// FILE_APPEND_DATA, which on a pipe is FILE_CREATE_PIPE_INSTANCE, so the
// client can never serve an instance of the name itself.
const pipeClientAccess = "0x12008b"

// pipeClientRights is pipeClientAccess as the rights a client requests:
// FILE_GENERIC_READ and FILE_WRITE_DATA. GENERIC_WRITE would ask for more
// than the DACL grants and be denied.
const pipeClientRights = 0x12008b

const pipeBufferSize = 64 << 10

var procImpersonateNamedPipeClient = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")

// createPipeInstance creates one overlapped byte-mode instance of name under
// sddl that refuses remote clients. first fails when the name already
// exists, so nobody can hold the name before the creator.
func createPipeInstance(name, sddl string, first bool, maxInstances uint32) (windows.Handle, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return 0, fmt.Errorf("pipe security descriptor: %w", err)
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	mode := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
	if first {
		mode |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}
	h, err := windows.CreateNamedPipe(p, mode,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		maxInstances, pipeBufferSize, pipeBufferSize, 0, sa)
	if err != nil {
		return 0, &fs.PathError{Op: "create pipe", Path: name, Err: err}
	}
	return h, nil
}

// PipeListener accepts clients on the launcher pipe. Accept runs on one
// goroutine; Close may run on any, any number of times.
type PipeListener struct {
	name, sddl string
	stop       windows.Handle

	closeOnce sync.Once
	closeErr  error

	// mu is held for the whole of Accept, so Close releases the handles only
	// once Accept has left them.
	mu     sync.Mutex
	closed bool
	first  bool
	// next is the instance waiting for the next client. Accept creates it
	// before returning a connection, so the name lapses between clients only
	// when that creation fails. A process that takes a lapsed name can only
	// deny service, since the agent refuses a pipe SYSTEM does not own.
	next windows.Handle
	// instances caps the pipe's instances; 0 is unlimited.
	instances uint32
}

// ListenPipe creates the launcher pipe owned by SYSTEM, granting SYSTEM full
// access and agent pipeClientAccess. The first instance fails when the name
// exists, so a process that took the name first is never served.
func ListenPipe(agent *windows.SID) (*PipeListener, error) {
	stop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, err
	}
	l := &PipeListener{
		name:  PipePath,
		sddl:  sessionPipeSDDL(agent),
		first: true,
		stop:  stop,
	}
	// The first instance now: a name already taken fails the start.
	if err := l.prepare(); err != nil {
		_ = windows.CloseHandle(stop)
		return nil, err
	}
	return l, nil
}

// sessionPipeSDDL is the session pipe's descriptor: owner SYSTEM, SYSTEM
// full access and agent, the device service, pipeClientAccess.
func sessionPipeSDDL(agent *windows.SID) string {
	return fmt.Sprintf("O:SYD:P(A;;GA;;;SY)(A;;%s;;;%s)", pipeClientAccess, agent)
}

// StatusPipePath is the status endpoint. Only Administrators and SYSTEM can
// create a pipe under ProtectedPrefix\Administrators, so no other account can
// hold the name first.
const StatusPipePath = `\\.\pipe\ProtectedPrefix\Administrators\Localport\device-status`

// The status pipe operations: the client sends one of these bytes right
// after it connects. A reader then gets one status reply; a publisher gets a
// Response (Publishing or Refused) and then sends status frames.
const (
	statusOpRead    byte = 'r'
	statusOpPublish byte = 'p'
)

// ErrStatusPipeTaken is the status pipe name already held, by the installed
// launcher or another foreground run.
var ErrStatusPipeTaken = errors.New("another process serves the status pipe")

// serviceStatusPipeSDDL is the installed launcher's status pipe descriptor:
// owner SYSTEM, a protected DACL granting SYSTEM full access (the only grant
// with FILE_CREATE_PIPE_INSTANCE; the launcher runs as SYSTEM), and
// Administrators and the device service pipeClientAccess. An unelevated
// administrator's filtered token holds Administrators deny-only and is denied.
func serviceStatusPipeSDDL(service *windows.SID) string {
	return fmt.Sprintf("O:SYD:P(A;;GA;;;SY)(A;;%s;;;BA)(A;;%s;;;%s)", pipeClientAccess, pipeClientAccess, service)
}

// runStatusPipeSDDL is the status pipe descriptor of an Administrator's
// foreground run: owner Administrators (an elevated token other than SYSTEM
// cannot name SYSTEM its owner), SYSTEM and Administrators full access so the
// run can create each further instance, as with controlPipeSDDL, and the
// device service pipeClientAccess.
func runStatusPipeSDDL(service *windows.SID) string {
	return fmt.Sprintf("O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;%s;;;%s)", pipeClientAccess, service)
}

// ListenStatusPipe creates the installed launcher's status pipe, owned by
// SYSTEM; service is the device service's SID.
func ListenStatusPipe(service *windows.SID) (*PipeListener, error) {
	return listenStatusPipe(serviceStatusPipeSDDL(service))
}

// ListenRunStatusPipe creates the status pipe for an Administrator's
// foreground run (runStatusPipeSDDL). The first instance fails when the name
// exists, returned as ErrStatusPipeTaken.
func ListenRunStatusPipe(service *windows.SID) (*PipeListener, error) {
	l, err := listenStatusPipe(runStatusPipeSDDL(service))
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_PIPE_BUSY) {
		return nil, ErrStatusPipeTaken
	}
	return l, err
}

func listenStatusPipe(sddl string) (*PipeListener, error) {
	stop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, err
	}
	l := &PipeListener{name: statusPipeName, sddl: sddl, first: true, stop: stop}
	if err := l.prepare(); err != nil {
		_ = windows.CloseHandle(stop)
		return nil, err
	}
	return l, nil
}

// statusPipeName is StatusPipePath; tests point it at their own pipe.
var statusPipeName = StatusPipePath

// prepare creates the waiting instance when there is none.
func (l *PipeListener) prepare() error {
	if l.next != 0 {
		return nil
	}
	instances := uint32(windows.PIPE_UNLIMITED_INSTANCES)
	if l.instances != 0 {
		instances = l.instances
	}
	h, err := createPipeInstance(l.name, l.sddl, l.first, instances)
	if err != nil {
		return err
	}
	l.first, l.next = false, h
	return nil
}

// Accept waits for the next client and returns its connection, pollable so
// deadlines apply. It returns net.ErrClosed after Close.
func (l *PipeListener) Accept() (*os.File, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil, net.ErrClosed
	}
	if ev, _ := windows.WaitForSingleObject(l.stop, 0); ev == windows.WAIT_OBJECT_0 {
		return nil, net.ErrClosed
	}
	if err := l.prepare(); err != nil {
		return nil, err
	}
	h := l.next
	for {
		err := connectPipe(h, l.stop)
		if err == nil {
			break
		}
		if errors.Is(err, errPipeClientGone) {
			// A client that connected and closed before the connect: the
			// instance is reset and waits for the next one. If the reset fails,
			// the instance is closed and the next Accept creates another.
			if err = windows.DisconnectNamedPipe(h); err == nil {
				continue
			}
			err = fmt.Errorf("reset pipe instance: %w", err)
		}
		_ = windows.CloseHandle(h)
		l.next = 0
		return nil, err
	}
	// The next instance exists before this one is handed out; when that
	// fails the next Accept tries again.
	l.next = 0
	_ = l.prepare()
	// The handle joins the runtime poller only now, so the completion of the
	// connect above never reaches it.
	return os.NewFile(uintptr(h), l.name), nil
}

// errPipeClientGone is a client that connected and closed its end before
// the connect completed (ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED).
var errPipeClientGone = errors.New("pipe client closed before the connect")

func pipeClientGone(err error) bool {
	return errors.Is(err, windows.ERROR_NO_DATA) || errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED)
}

// connectPipe waits for a client on h, or for stop.
func connectPipe(h, stop windows.Handle) error {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(ev) }()
	ov := windows.Overlapped{HEvent: ev}
	err = windows.ConnectNamedPipe(h, &ov)
	switch {
	case err == nil, errors.Is(err, windows.ERROR_PIPE_CONNECTED):
		return nil
	case pipeClientGone(err):
		return errPipeClientGone
	case !errors.Is(err, windows.ERROR_IO_PENDING):
		return fmt.Errorf("connect pipe: %w", err)
	}
	r, err := windows.WaitForMultipleObjects([]windows.Handle{ev, stop}, false, windows.INFINITE)
	if err != nil {
		return err
	}
	var n uint32
	if r == windows.WAIT_OBJECT_0+1 {
		_ = windows.CancelIoEx(h, &ov)
		_ = windows.GetOverlappedResult(h, &ov, &n, true)
		return net.ErrClosed
	}
	if err := windows.GetOverlappedResult(h, &ov, &n, false); err != nil {
		if pipeClientGone(err) {
			return errPipeClientGone
		}
		return fmt.Errorf("connect pipe: %w", err)
	}
	return nil
}

// Close stops Accept, waits for it to return and releases the waiting pipe
// instance and the stop event. Connections already returned stay open.
func (l *PipeListener) Close() error {
	l.closeOnce.Do(func() {
		// Without the event a blocked Accept never returns, so the handles
		// stay open rather than the wait below hanging.
		if l.closeErr = windows.SetEvent(l.stop); l.closeErr != nil {
			return
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		l.closed = true
		if l.next != 0 {
			_ = windows.CloseHandle(l.next)
			l.next = 0
		}
		l.closeErr = windows.CloseHandle(l.stop)
	})
	return l.closeErr
}

// withPipeClientToken calls read with the token of the client connected to
// conn, opened by impersonating it at the level it allowed (identification).
// The token is closed when read returns. The handle is reached through
// SyscallConn, not Fd: Fd takes it off the runtime poller, after which a
// deadline cannot interrupt a pending read.
func withPipeClientToken(conn *os.File, read func(windows.Token) error) error {
	rc, err := conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("impersonate the pipe client: %w", err)
	}
	runtime.LockOSThread()
	var impersonateErr error
	if err := rc.Control(func(h uintptr) {
		if r, _, e := procImpersonateNamedPipeClient.Call(h); r == 0 {
			impersonateErr = e
		}
	}); err != nil {
		impersonateErr = err
	}
	if impersonateErr != nil {
		runtime.UnlockOSThread()
		return fmt.Errorf("impersonate the pipe client: %w", impersonateErr)
	}
	var tok windows.Token
	openErr := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &tok)
	if err := windows.RevertToSelf(); err != nil {
		// The thread still carries the client's identity: leave it locked,
		// so it ends with this goroutine instead of serving another.
		if openErr == nil {
			_ = tok.Close()
		}
		return fmt.Errorf("revert the pipe client impersonation: %w", err)
	}
	runtime.UnlockOSThread()
	if openErr != nil {
		return fmt.Errorf("read the pipe client token: %w", openErr)
	}
	defer tok.Close()
	if err := read(tok); err != nil {
		return fmt.Errorf("read the pipe client token: %w", err)
	}
	return nil
}

// pipeClientSID returns the user SID of the client connected to conn.
func pipeClientSID(conn *os.File) (*windows.SID, error) {
	var sid *windows.SID
	err := withPipeClientToken(conn, func(tok windows.Token) error {
		u, err := tok.GetTokenUser()
		if err == nil {
			sid, err = u.User.Sid.Copy()
		}
		return err
	})
	return sid, err
}

// pipeClient is who a status pipe client is: its user SID and whether its
// token holds Administrators enabled.
type pipeClient struct {
	sid   *windows.SID
	admin bool
}

// statusPipeClient reads the user SID and the Administrators membership of
// the client connected to conn. A deny-only Administrators group, as in a
// UAC-filtered token, is not membership.
func statusPipeClient(conn *os.File) (pipeClient, error) {
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return pipeClient{}, fmt.Errorf("the Administrators SID: %w", err)
	}
	var c pipeClient
	err = withPipeClientToken(conn, func(tok windows.Token) error {
		u, err := tok.GetTokenUser()
		if err != nil {
			return err
		}
		if c.sid, err = u.User.Sid.Copy(); err != nil {
			return err
		}
		groups, err := tok.GetTokenGroups()
		if err != nil {
			return err
		}
		for _, g := range groups.AllGroups() {
			if g.Sid.Equals(admins) && g.Attributes&windows.SE_GROUP_ENABLED != 0 && g.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 {
				c.admin = true
			}
		}
		return nil
	})
	return c, err
}

// pipeOwner returns the owner SID of the pipe h is connected to. The owner
// is fixed by the creator of the first instance: only SYSTEM (or a holder of
// SeRestorePrivilege) can name SYSTEM.
func pipeOwner(h windows.Handle) (*windows.SID, error) {
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil, fmt.Errorf("read the pipe owner: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return nil, fmt.Errorf("read the pipe owner: %w", err)
	}
	return owner.Copy()
}

// errPipeOwner is a pipe whose owner is not the expected server.
var errPipeOwner = errors.New("the pipe is not owned by the expected server")

// dialPipe opens name as a client at identification level, retrying while
// every instance is busy until ctx ends, and refuses a pipe not owned by
// owner. The returned file is pollable.
func dialPipe(ctx context.Context, name string, owner *windows.SID) (*os.File, error) {
	return dialPipeMode(ctx, name, owner, windows.FILE_FLAG_OVERLAPPED)
}

// dialPipeMode is dialPipe with the file's I/O mode: FILE_FLAG_OVERLAPPED for
// a pollable file, 0 for a synchronous one.
func dialPipeMode(ctx context.Context, name string, owner *windows.SID, mode uint32) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	var h windows.Handle
	for {
		h, err = windows.CreateFile(p, pipeClientRights, 0, nil, windows.OPEN_EXISTING,
			mode|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return nil, &fs.PathError{Op: "open", Path: name, Err: err}
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("open %s: %w", name, ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	got, err := pipeOwner(h)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	if !got.Equals(owner) {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("%w: %s is owned by %s, want %s", errPipeOwner, name, got, owner)
	}
	return os.NewFile(uintptr(h), name), nil
}

// NewSessionChannel creates the agent's end of a session channel: a
// one-instance pipe under a random SessionPipePrefix name. This process's user
// owns it; only that user and SYSTEM (the helper) may open it. The helper
// connects before the launcher reports the session started.
func NewSessionChannel() (ours *os.File, pipe string, err error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, "", fmt.Errorf("read process token: %w", err)
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, "", err
	}
	name := SessionPipePrefix + hex.EncodeToString(b[:])
	me := user.User.Sid.String()
	h, err := createPipeInstance(name, fmt.Sprintf("O:%sD:P(A;;GA;;;%s)(A;;%s;;;SY)", me, me, pipeClientAccess), true, 1)
	if err != nil {
		return nil, "", err
	}
	return os.NewFile(uintptr(h), name), name, nil
}

// ElevationPipePrefix starts the name of a pipe between an unelevated
// localport and its elevated copy.
const ElevationPipePrefix = `\\.\pipe\localport-elevate-`

var elevationPipePattern = regexp.MustCompile(`^` + regexp.QuoteMeta(ElevationPipePrefix) + `[0-9a-f]{32}$`)

// ListenElevationPipe creates a pipe with a random name for the elevated copy
// of this process. This process's user owns it, only that user and
// Administrators can open it, and it takes one client.
func ListenElevationPipe() (*PipeListener, string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, "", fmt.Errorf("read process token: %w", err)
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, "", err
	}
	name := ElevationPipePrefix + hex.EncodeToString(b[:])
	me := user.User.Sid.String()
	stop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, "", err
	}
	l := &PipeListener{
		name:      name,
		sddl:      fmt.Sprintf("O:%sD:P(A;;GA;;;%s)(A;;%s;;;BA)", me, me, pipeClientAccess),
		first:     true,
		stop:      stop,
		instances: 1,
	}
	if err := l.prepare(); err != nil {
		_ = windows.CloseHandle(stop)
		return nil, "", err
	}
	return l, name, nil
}

// OpenElevationPipe opens the elevation pipe of owner, the unelevated user.
func OpenElevationPipe(ctx context.Context, pipe string, owner *windows.SID) (*os.File, error) {
	if !elevationPipePattern.MatchString(pipe) {
		return nil, errors.New("launcher: bad elevation pipe name")
	}
	return dialPipe(ctx, pipe, owner)
}

// OpenElevationCrashPipe is OpenElevationPipe with a synchronous file, the only
// kind the Go runtime can write a crash trace to.
func OpenElevationCrashPipe(ctx context.Context, pipe string, owner *windows.SID) (*os.File, error) {
	if !elevationPipePattern.MatchString(pipe) {
		return nil, errors.New("launcher: bad elevation pipe name")
	}
	return dialPipeMode(ctx, pipe, owner, 0)
}

// OpenSessionChannel opens the session channel pipe as the helper and
// refuses one not owned by agent.
func OpenSessionChannel(ctx context.Context, pipe string, agent *windows.SID) (*os.File, error) {
	if !pipePattern.MatchString(pipe) {
		return nil, errors.New("launcher: bad session pipe name")
	}
	return dialPipe(ctx, pipe, agent)
}
