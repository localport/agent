//go:build linux || darwin

package launcher

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/hostmode"
	"github.com/localport/agent/internal/netdeadline"
)

// Server is the launcher daemon's configuration.
type Server struct {
	// AgentUID is the only peer uid the launcher serves on its request
	// socket, and the only publisher of the status document.
	AgentUID uint32
	// StatusGID is the status group, whose members read the status.
	StatusGID uint32
	// SessionAccount is the session account's name, the login of every
	// session of a session_account device.
	SessionAccount string
	// CheckSessionAccount checks the session account's shape before each
	// session-account session (service.CheckSessionAccount); a failure
	// refuses it CodeSessionAccountUnsafe. Nil refuses every such session.
	CheckSessionAccount func(context.Context) error
	// CheckPAMService checks, before each session, that the PAM service the
	// session runs (PAMServiceFor) is defined; a failure refuses it with the
	// *RefusalError's code it carries (CodePAMUnavailable for a PAM host
	// where libpam does not load), else CodePAMServiceMissing. Set only on a
	// host install where sessions open PAM or must; nil checks nothing.
	CheckPAMService func(service string) error
	// LoadConfig reads the root-owned device config; called per request.
	LoadConfig func() (*config.LocalConfig, error)
	// HelperPath is the absolute path of the helper's executable:
	// localport-session, or the CLI for an unprivileged run's own-uid helper.
	HelperPath string
	// HelperArgs is the helper's argv; nil is `localport-session helper`.
	HelperArgs []string
	// HelperEnv is the helper's whole environment; nil is empty. Never
	// derived from a request.
	HelperEnv []string
	// HostBuilds are the agent-host image's host-install helper builds, which
	// the helper runs from the host's mount namespace (sessionhelper host
	// mode). Each helper gets them open on descriptors 5 onwards, in order,
	// absent ones skipped. A non-nil HostBuilds sets hostmode.HostBuildsEnvVar
	// to their count.
	HostBuilds []string
	// Probe reports what this host offers sessions.
	Probe func() Probe
	// FullDiskAccess reads the launcher's Full Disk Access for each terminal,
	// exec and sftp request (macOS): the reading picks the sftp view and how
	// a shell starts, returns on the response and, when granted, enrols the
	// session for revocation. Nil where the platform has none (Linux).
	FullDiskAccess func() string
	// GroupMember, when set, reports whether the directory service lists a
	// uid in a group. It decides a status reader whose peer credential may be
	// truncated: on macOS an xucred carries at most 16 groups.
	GroupMember func(uid, gid uint32) (bool, error)
	// Holder holds the device credentials the monitor signs with and runs
	// the store operations on; Keys, without Holder, only signs. With
	// neither, a KindMonitor request is refused CodeUnsupportedKind.
	Holder *StoreHolder
	Keys   KeyHolder
	// RunStatus is a per-run launcher's status endpoint decision, which may
	// still be pending while the broker serves (brokeredStatusServed). With
	// Serve its fields replace AgentUID, StatusGID and GroupMember for status
	// readers. Nil refuses every brokered KindStatus CodeStatusElsewhere.
	RunStatus *RunStatusDecision
	Log       func(format string, args ...any)

	slots   chan struct{}
	pending pendingSlots
	monitor *monitorService
	wg      sync.WaitGroup
	status  statusRelay
	// revoke ends granted sessions when Full Disk Access goes; made by Serve
	// when FullDiskAccess is set, unless a test set it first.
	revoke *revocation
	// peerGroups is peerCredGroups; tests replace it.
	peerGroups func(*net.UnixConn) (uid uint32, gids []uint32, err error)
	// newPair, when set, replaces NewBrokerPair for brokered connections;
	// tests inject a resource failure.
	newPair func() (*os.File, *os.File, error)
	// requestTimeout bounds reading a connection's one request and the
	// status decision wait; zero is defaultRequestTimeout. Tests shorten it.
	requestTimeout time.Duration
	// helper is HelperPath's file as begin found it; a start after an upgrade
	// replaced it is refused CodeBinaryReplaced (macOS).
	helper helperFile
}

// ServeStatus serves the status reply on ln until ctx ends: to root, the agent
// account and members of the status group, by the kernel's record of the peer;
// anyone else is closed without a byte. Only root and the agent account get the
// launcher's facts, kept current by keepFacts, with Full Disk Access read for
// each reply. The socket's mode admits the same set, and this check holds if
// the mode is ever wider.
func (s *Server) ServeStatus(ctx context.Context, ln *net.UnixListener) error {
	s.status.fullDiskAccess = s.FullDiskAccess
	ctx, cancel := context.WithCancel(ctx)
	facts := make(chan struct{})
	go func() {
		defer close(facts)
		s.status.keepFacts(ctx, s.Probe)
	}()
	defer func() {
		cancel()
		<-facts
	}()
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	var delay time.Duration
	for {
		conn, err := ln.AcceptUnix()
		if errors.Is(err, net.ErrClosed) {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("launcher: accept a status reader: %w", err)
		}
		if err != nil {
			// Any other failure (EMFILE, a timeout) is retried with a backoff,
			// so it never ends the status endpoint.
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			s.Log("launcher: accept a status reader: %v; retrying in %v", err, delay)
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return nil
			}
			continue
		}
		delay = 0
		if !s.status.enterReader() {
			_ = conn.Close()
			continue
		}
		s.wg.Go(func() {
			defer s.status.leaveReader()
			s.serveStatusReader(conn)
		})
	}
}

func (s *Server) serveStatusReader(conn *net.UnixConn) {
	defer conn.Close()
	read := s.peerGroups
	if read == nil {
		read = peerCredGroups
	}
	uid, gids, err := read(conn)
	if err != nil {
		s.Log("launcher: status reader credentials: %v", err)
		return
	}
	acc := s.statusAccess()
	if uid != 0 && uid != acc.AgentUID && !slices.Contains(gids, acc.StatusGID) && !s.listedMember(acc, uid, len(gids)) {
		s.Log("launcher: refused a status reader of uid %d: not root, the agent account or the status group", uid)
		return
	}
	if err := s.status.writeTo(conn, uid == 0 || uid == acc.AgentUID); err != nil {
		s.Log("launcher: write the status reply: %v", err)
	}
}

// statusAccess is who may read the status endpoint: a per-run launcher's
// published decision when it serves the endpoint, else the Server fields.
// ServeStatus runs on a per-run launcher only after a Serve decision.
func (s *Server) statusAccess() RunStatus {
	if s.RunStatus != nil {
		if st, ok := s.RunStatus.decided(); ok && st.Serve {
			return st
		}
	}
	return RunStatus{AgentUID: s.AgentUID, StatusGID: s.StatusGID, GroupMember: s.GroupMember}
}

// listedMember asks acc's GroupMember whether uid is in the status group,
// for a peer credential of n groups that a platform limit may have cut short
// (peerGroupsMax). False when GroupMember is unset or fails, which is logged.
func (s *Server) listedMember(acc RunStatus, uid uint32, n int) bool {
	if acc.GroupMember == nil || n < peerGroupsMax {
		return false
	}
	member, err := acc.GroupMember(uid, acc.StatusGID)
	if err != nil {
		s.Log("launcher: status reader group membership: %v", err)
		return false
	}
	return member
}

// publish takes the publisher slot for conn, the agent account's KindStatus
// connection, and relays its frames until it closes. It takes no helper slot.
func (s *Server) publish(conn *net.UnixConn) {
	if !s.status.claim() {
		s.Log("launcher: refused a second status publisher")
		s.refuse(conn, CodeBusy)
		return
	}
	defer s.status.release()
	respond(conn, Response{Publishing: true})
	if err := netdeadline.Set(conn, conn.SetDeadline, time.Time{}); err != nil {
		s.Log("launcher: status publisher: %v", err)
		return
	}
	if err := s.status.relay(conn); !errors.Is(err, io.EOF) {
		s.Log("launcher: status publisher: %v", err)
	}
}

// serveMonitor takes a monitor slot for conn, the agent account's
// KindMonitor connection, and answers its requests until it closes or ctx
// ends. It takes no helper slot.
func (s *Server) serveMonitor(ctx context.Context, conn *net.UnixConn) {
	if s.monitor == nil {
		s.refuse(conn, CodeUnsupportedKind)
		return
	}
	ok, open := s.monitor.enter(conn)
	if !open {
		// The launcher is shutting down; the caller closes conn.
		return
	}
	if !ok {
		s.Log("launcher: refused a monitor connection: %d open", maxMonitors)
		s.refuse(conn, CodeMonitorLimit)
		return
	}
	defer s.monitor.leave(conn)
	respond(conn, Response{Monitoring: true})
	if err := netdeadline.Set(conn, conn.SetDeadline, time.Time{}); err != nil {
		s.Log("launcher: monitor connection: %v", err)
		return
	}
	s.monitor.serve(ctx, conn)
}

// Serve accepts connections on ln until ctx ends or accepting fails, then
// closes every monitor connection and returns once each has finished its
// request in flight. Running helpers outlive it: each holds its own channel
// to the agent.
func (s *Server) Serve(ctx context.Context, ln *net.UnixListener) error {
	defer s.begin(ctx)()
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return fmt.Errorf("launcher: accept: %w", err)
		}
		s.wg.Go(func() { s.handle(ctx, conn) })
	}
}

// readyStarts sets up what every helper start needs, for Serve (begin) and
// the in-process ServeStarts alike: the helper slots and the identity of the
// helper's executable, which run checks before each start. Helper and pending
// slots set before serving are kept, as begin keeps a monitor.
func (s *Server) readyStarts() {
	if s.slots == nil {
		s.slots = make(chan struct{}, maxHelpers)
	}
	if s.pending == nil {
		s.pending = newPendingSlots()
	}
	s.helper = recordHelperFile(s.HelperPath)
}

// begin readies s to serve until ctx ends: the helper slots, the monitor
// over Keys or Holder unless a test set one, and the revocation watcher when
// FullDiskAccess is set. The returned end closes the watcher, then stops the
// monitor, which closes its connections and waits for requests in flight.
func (s *Server) begin(ctx context.Context) (end func()) {
	s.readyStarts()
	if s.monitor == nil {
		s.monitor = serverMonitor(s.Keys, s.Holder, s.requestTimeout, s.Log)
	}
	if s.FullDiskAccess != nil && s.revoke == nil {
		s.revoke = newRevocation(s.FullDiskAccess, s.Log)
		s.revoke.changed = s.status.markStale
	}
	if s.revoke != nil {
		s.revoke.open(ctx)
	}
	return func() {
		if s.revoke != nil {
			s.revoke.close()
		}
		if s.monitor != nil {
			s.monitor.stop()
		}
	}
}

func (s *Server) handle(ctx context.Context, conn *net.UnixConn) {
	defer conn.Close()
	uid, pid, err := peerCred(conn)
	if err != nil {
		s.Log("launcher: peer credentials: %v", err)
		return
	}
	if uid != s.AgentUID {
		s.Log("launcher: refused a connection from uid %d (pid %d): not the agent account", uid, pid)
		return
	}
	if !s.pending.enter() {
		s.Log("launcher: refused a connection: %v", pendingLimit())
		s.refuse(conn, CodePendingLimit)
		return
	}
	s.serveRequest(ctx, conn, false, s.pending.leave)
}

// serveRequest reads one request on conn, from a peer already trusted, and
// answers it. A brokered connection (ServeBroker's KindConnect) takes the
// session kinds, KindProbe and KindStatus (brokeredStatusServed decides it);
// monitors have their own broker request. read, when set, runs once the read
// ends (request read, refused or timed out): it gives back the caller's
// pending slot. The caller closes conn.
func (s *Server) serveRequest(ctx context.Context, conn *net.UnixConn, brokered bool, read func()) {
	var (
		req     Request
		channel *os.File
	)
	err := readWithin(conn, orDefaultRequestTimeout(s.requestTimeout), func() (err error) {
		req, channel, err = recvRequest(conn)
		return err
	})
	if read != nil {
		read()
	}
	if err != nil {
		if r, ok := errors.AsType[*RefusalError](err); ok {
			s.refuse(conn, r.Code)
		}
		return
	}
	if channel != nil {
		defer channel.Close()
	}
	if err := req.Validate(); err != nil {
		s.refuse(conn, CodeOf(err))
		return
	}
	if brokered && req.Kind == KindMonitor {
		s.refuse(conn, CodeUnsupportedKind)
		return
	}
	if brokered && req.Kind == KindStatus && !s.brokeredStatusServed(ctx, conn) {
		return
	}
	// The channel is the passed descriptor.
	if req.Pipe != "" {
		s.refuse(conn, CodeBadRequest)
		return
	}
	if req.Kind == KindStatus {
		if channel != nil {
			s.refuse(conn, CodeBadRequest)
			return
		}
		s.publish(conn)
		return
	}
	if req.Kind == KindMonitor {
		if channel != nil {
			s.refuse(conn, CodeBadRequest)
			return
		}
		s.serveMonitor(ctx, conn)
		return
	}
	if req.Kind == KindProbe {
		if channel != nil {
			s.refuse(conn, CodeBadRequest)
			return
		}
		p := s.Probe()
		respond(conn, Response{Probe: &p})
		return
	}
	if channel == nil {
		s.refuse(conn, CodeBadRequest)
		return
	}
	// No Unix monitor serves logons, so no admission holds a token.
	if _, err := s.monitor.checkStart(req); err != nil {
		s.Log("launcher: refused %s for device %q login %q: %s", req.Kind, req.Device, req.Login, errcode.Line(err))
		s.refuse(conn, CodeOf(err))
		return
	}
	fda := s.readFullDiskAccess(req.Kind)
	hreq, err := s.authorize(req, fda)
	if err != nil {
		s.Log("launcher: refused %s for device %q login %q: %s", req.Kind, req.Device, req.Login, errcode.Line(err))
		s.refuseWith(conn, CodeOf(err), fda)
		return
	}
	select {
	case s.slots <- struct{}{}:
	default:
		s.refuseWith(conn, CodeBusy, fda)
		return
	}
	defer func() { <-s.slots }()
	if hreq.SessionAccount {
		// Checked at each start, since the account can change while the
		// launcher runs, and inside the helper slot to bound the checks.
		if err := s.checkSessionAccount(ctx); err != nil {
			s.Log("launcher: refused %s for device %q as the session account: %s", req.Kind, req.Device, errcode.Line(err))
			s.refuseWith(conn, CodeSessionAccountUnsafe, fda)
			return
		}
	}
	if s.CheckPAMService != nil {
		// Every helper session opens PAM where libpam loads; a missing
		// service would run on libpam's `other` stack.
		if err := s.CheckPAMService(PAMServiceFor(runtime.GOOS, hreq.SessionAccount)); err != nil {
			s.Log("launcher: refused %s for device %q login %q: %s", req.Kind, req.Device, req.Login, errcode.Line(err))
			code := CodePAMServiceMissing
			if r, ok := errors.AsType[*RefusalError](err); ok {
				code = r.Code
			}
			s.refuseWith(conn, code, fda)
			return
		}
	}
	s.run(ctx, conn, hreq, channel)
}

// brokeredStatusServed reports whether this launcher takes a brokered
// KindStatus on conn; when not, it has answered conn: CodeStatusElsewhere
// without a per-run decision or for an installed launcher,
// CodeStatusUnavailable with the decided cause, CodeStatusPending while the
// decision is pending past requestTimeout, and nothing once ctx ended (the
// run is shutting down).
func (s *Server) brokeredStatusServed(ctx context.Context, conn *net.UnixConn) bool {
	if s.RunStatus == nil {
		s.refuse(conn, CodeStatusElsewhere)
		return false
	}
	st, ok := s.RunStatus.wait(ctx, orDefaultRequestTimeout(s.requestTimeout))
	switch {
	case !ok && ctx.Err() != nil:
		return false
	case !ok:
		s.refuse(conn, CodeStatusPending)
		return false
	case st.Serve:
		return true
	case st.Elsewhere:
		s.refuse(conn, CodeStatusElsewhere)
		return false
	}
	respond(conn, Response{Refused: &Refused{Code: CodeStatusUnavailable}, Messages: []string{st.Cause}})
	return false
}

// errNoSessionAccountCheck refuses session-account sessions without a check.
var errNoSessionAccountCheck = errors.New("launcher: no session account check configured")

func (s *Server) checkSessionAccount(ctx context.Context) error {
	if s.CheckSessionAccount == nil {
		return errNoSessionAccountCheck
	}
	return s.CheckSessionAccount(ctx)
}

// readFullDiskAccess takes the reading for a request of a sessionKind where
// the platform has the state; it is empty otherwise.
func (s *Server) readFullDiskAccess(kind string) string {
	if s.FullDiskAccess == nil || !sessionKind(kind) {
		return ""
	}
	return s.FullDiskAccess()
}

// helperEnviron is one helper's whole environment: base, and with host
// builds (host mode) the count of build descriptors it gets
// (hostmode.HostBuildsEnvVar) and the agent account's uid
// (hostmode.AgentUIDEnvVar). It never aliases base.
func helperEnviron(base []string, hostBuilds bool, builds int, agentUID uint32) []string {
	env := slices.Clone(base)
	if env == nil {
		env = []string{}
	}
	if hostBuilds {
		env = append(env,
			fmt.Sprintf("%s=%d", hostmode.HostBuildsEnvVar, builds),
			fmt.Sprintf("%s=%d", hostmode.AgentUIDEnvVar, agentUID))
	}
	return env
}

// openHostBuilds opens each path for one helper to inherit. A path that
// cannot be opened is left out and logged; the helper then has fewer builds
// to choose from and refuses when none fits the host.
func openHostBuilds(paths []string, log func(string, ...any)) []*os.File {
	var files []*os.File
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			log("launcher: host helper build %s: %v", p, err)
			continue
		}
		files = append(files, f)
	}
	return files
}

// authorize checks req against the device config it re-reads now.
func (s *Server) authorize(req Request, fullDiskAccess string) (HelperRequest, error) {
	return authorize(s.LoadConfig, s.SessionAccount, req, fullDiskAccess)
}

// run starts one helper with channel on fd 3 and its control socket on fd 4,
// relays its start answer, then reports its exit. A shell or files session
// started with Full Disk Access granted stays enrolled for revocation while
// its helper runs.
func (s *Server) run(ctx context.Context, conn *net.UnixConn, req HelperRequest, channel *os.File) {
	fda := req.FullDiskAccess
	if s.helper.replaced(s.HelperPath) {
		s.Log("launcher: %s was replaced since this launcher started; refusing the helper start until it restarts", s.HelperPath)
		_ = channel.Close()
		s.refuseWith(conn, CodeBinaryReplaced, fda)
		return
	}
	ours, theirs, err := SocketPair()
	if err != nil {
		s.Log("launcher: control socketpair: %v", err)
		s.refuseWith(conn, CodeInternal, fda)
		return
	}
	defer ours.Close()
	args := s.HelperArgs
	if args == nil {
		args = []string{"localport-session", "helper"}
	}
	builds := openHostBuilds(s.HostBuilds, s.Log)
	cmd := &exec.Cmd{
		Path:       s.HelperPath,
		Args:       args,
		Env:        helperEnviron(s.HelperEnv, s.HostBuilds != nil, len(builds), s.AgentUID),
		Dir:        "/",
		Stderr:     os.Stderr,
		ExtraFiles: append([]*os.File{channel, theirs}, builds...),
	}
	err = cmd.Start()
	_ = theirs.Close()
	_ = channel.Close()
	for _, f := range builds {
		_ = f.Close()
	}
	if err != nil {
		s.Log("launcher: start the helper: %v", err)
		s.refuseWith(conn, CodeSpawnFailed, fda)
		return
	}
	exited := make(chan Exit, 1)
	go func() { exited <- waitExit(cmd) }()

	reply, err := s.start(ours, req)
	if err != nil {
		s.Log("launcher: helper %d: %v", cmd.Process.Pid, err)
		_ = cmd.Process.Kill()
		e := <-exited
		s.refuseWith(conn, startFailureCode(err), fda)
		s.logExit(cmd.Process.Pid, e)
		return
	}
	if reply.Refused != "" {
		respond(conn, Response{Refused: &Refused{Code: reply.Refused}, Messages: reply.Messages, FullDiskAccess: fda})
		s.logExit(cmd.Process.Pid, <-exited)
		return
	}
	// start bounded the control channel for the reply; End writes set their own.
	if err := netdeadline.Set(ours, ours.SetDeadline, time.Time{}); err != nil {
		// The closed channel carries no revocation end; the helper's own
		// Full Disk Access check still ends the session.
		s.Log("launcher: helper %d control channel: %v", cmd.Process.Pid, err)
	} else if fda == FullDiskAccessGranted && s.revoke != nil && req.Kind != KindForward {
		// A revoked grant does not end a forward session; forward helpers
		// started after it get the new reading.
		g := &grantedSession{control: ours}
		s.revoke.add(ctx, g)
		// Both run before the deferred close of ours: shut first, so an end
		// still in progress finishes before the close.
		defer s.revoke.remove(g)
		defer g.shut()
	}
	id := newSessionID()
	s.Log("launcher: session %s: %s for %q, helper %d", id, req.Kind, req.Login, cmd.Process.Pid)
	respond(conn, Response{Started: &Started{SessionID: id, Confined: reply.Confined, Home: reply.Home, WholeDisk: reply.WholeDisk}, Messages: reply.Messages, FullDiskAccess: fda})
	e := <-exited
	s.logExit(cmd.Process.Pid, e)
	respond(conn, Response{Exit: &e})
}

// respond writes one response under its own write deadline.
func respond(conn *net.UnixConn, r Response) {
	if netdeadline.Set(conn, conn.SetWriteDeadline, time.Now().Add(replyTimeout)) == nil {
		_ = sendMessage(conn, r, nil)
	}
}

// start sends req on the control socket and reads the helper's one reply.
func (s *Server) start(control *os.File, req HelperRequest) (HelperReply, error) {
	if err := netdeadline.Set(control, control.SetDeadline, time.Now().Add(helperStartTimeout)); err != nil {
		return HelperReply{}, err
	}
	if err := WriteHelperRequest(control, req); err != nil {
		return HelperReply{}, err
	}
	reply, err := ReadHelperReply(control, req.Kind, nil)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return HelperReply{}, errHelperTimeout
	}
	return reply, err
}

func (s *Server) refuse(conn *net.UnixConn, code string) {
	s.refuseWith(conn, code, "")
}

// refuseWith refuses with the Full Disk Access reading taken for the request.
func (s *Server) refuseWith(conn *net.UnixConn, code, fullDiskAccess string) {
	respond(conn, Response{Refused: &Refused{Code: code}, FullDiskAccess: fullDiskAccess})
}

// logExit logs a helper's exit; a helper ended by a signal could not clear
// its utmp entry.
func (s *Server) logExit(pid int, e Exit) {
	if e.Signal != 0 {
		s.Log("launcher: helper %d ended by signal %d; its utmp entry, if any, is stale", pid, e.Signal)
	}
}

// waitExit reaps cmd and returns its exit status or signal.
func waitExit(cmd *exec.Cmd) Exit {
	_ = cmd.Wait()
	ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if !ok {
		return Exit{Status: cmd.ProcessState.ExitCode()}
	}
	if ws.Signaled() {
		return Exit{Status: -1, Signal: int(ws.Signal())}
	}
	return Exit{Status: ws.ExitStatus()}
}

// SocketPair returns a connected pair of close-on-exec Unix stream sockets:
// ours non-blocking and pollable (deadlines, Close interrupts a Read),
// theirs blocking, to hand to another process. The agent makes the session
// channel with it; the launcher makes each helper's control socket.
func SocketPair() (ours, theirs *os.File, err error) {
	syscall.ForkLock.RLock()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err == nil {
		unix.CloseOnExec(fds[0])
		unix.CloseOnExec(fds[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, nil, err
	}
	// Non-blocking so os.NewFile makes it pollable and deadlines work. The
	// flag is per open file description, so theirs keeps its own; the helper
	// sets its end non-blocking itself (sessionhelper pollableFile).
	if err := unix.SetNonblock(fds[0], true); err != nil {
		_ = unix.Close(fds[0])
		_ = unix.Close(fds[1])
		return nil, nil, err
	}
	return os.NewFile(uintptr(fds[0]), "launcher-control"), os.NewFile(uintptr(fds[1]), "helper-control"), nil
}
