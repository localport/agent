//go:build windows

package launcher

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/netdeadline"
)

// Server is the launcher service's configuration on Windows.
type Server struct {
	// AgentSID is the device service's virtual account: the session pipe's
	// only client, and a status pipe client beside SYSTEM and Administrators.
	AgentSID *windows.SID
	// LoadConfig reads the Administrators-owned device config on each request.
	LoadConfig func() (*config.LocalConfig, error)
	// HelperPath is the absolute path of localport-session.exe.
	HelperPath string
	// Probe reports what this host offers sessions.
	Probe func() Probe
	// Holder holds the device credentials the monitor signs with and runs
	// the store operations on; Keys, without Holder, only signs. With
	// neither, a KindMonitor request is refused CodeUnsupportedKind.
	Holder *StoreHolder
	Keys   KeyHolder
	// Logon logs a password login on for a monitor logon request; nil
	// refuses those requests CodeUnsupportedKind.
	Logon LogonFunc
	Log   func(format string, args ...any)

	slots   chan struct{}
	pending pendingSlots
	status  statusRelay
	monitor *monitorService
	// clientSID and statusClient, when set, replace pipeClientSID and statusPipeClient.
	clientSID    func(*os.File) (*windows.SID, error)
	statusClient func(*os.File) (pipeClient, error)
	// requestTimeout bounds reading a connection's one request; zero is
	// defaultRequestTimeout. Tests shorten it.
	requestTimeout time.Duration
}

// ServeStatus serves the status pipe ln until ctx ends, then closes the
// publisher's connection and returns once every connection has finished.
// A client whose pipe token is SYSTEM, an enabled Administrators member or the
// device service (AgentSID) may read the reply with the facts, or publish;
// anyone else is closed without a byte. The pipe's DACL admits the same set,
// and this check holds if it is ever wider. Facts are taken at start and after
// each RefreshProbe run, never by a read.
func (s *Server) ServeStatus(ctx context.Context, ln *PipeListener) error {
	ctx, cancel := context.WithCancel(ctx)
	var conns sync.WaitGroup
	facts := make(chan struct{})
	if s.status.ticker == nil {
		// Probe reports what RefreshProbe last checked; a tick of keepFacts's
		// own would stamp that state with a later time than its check.
		s.status.ticker = noTicks
	}
	go func() {
		defer close(facts)
		s.status.keepFacts(ctx, s.Probe)
	}()
	defer func() {
		cancel()
		conns.Wait()
		<-facts
	}()
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	var delay time.Duration
	for {
		conn, err := ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("launcher: accept a status client: %w", err)
		}
		if err != nil {
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			s.Log("launcher: accept a status client: %v; retrying in %v", err, delay)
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
		conns.Go(func() { s.serveStatusConn(ctx, conn) })
	}
}

func noTicks(time.Duration) (<-chan time.Time, func()) { return nil, func() {} }

// RefreshProbe runs refresh, which rechecks the state Probe reports (the S4U
// check, which can block for seconds), at once and every FactsRefresh until
// ctx ends. After each run ServeStatus takes its facts, so they carry the time
// of that check; Probe stays a cheap read for the session pipe.
func (s *Server) RefreshProbe(ctx context.Context, refresh func()) {
	t := time.NewTicker(FactsRefresh)
	defer t.Stop()
	for {
		refresh()
		s.status.markStale()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// serveStatusConn identifies one status pipe client, reads its operation
// within requestTimeout and serves it. conn holds a reader slot until it is
// known to be the publisher, which then holds the publisher slot instead.
func (s *Server) serveStatusConn(ctx context.Context, conn *os.File) {
	defer conn.Close()
	reader := true
	defer func() {
		if reader {
			s.status.leaveReader()
		}
	}()
	identify := s.statusClient
	if identify == nil {
		identify = statusPipeClient
	}
	client, err := identify(conn)
	if err != nil {
		s.Log("launcher: status pipe client: %v", err)
		return
	}
	if !s.statusPrivileged(client) {
		s.Log("launcher: refused a status client %s: not SYSTEM, an Administrator or the device service", client.sid)
		return
	}
	var op [1]byte
	err = readWithin(conn, orDefaultRequestTimeout(s.requestTimeout), func() error {
		_, err := io.ReadFull(conn, op[:])
		return err
	})
	if err != nil {
		return
	}
	switch op[0] {
	case statusOpRead:
		if err := s.status.writeTo(conn, true); err != nil {
			s.Log("launcher: write the status reply: %v", err)
		}
	case statusOpPublish:
		reader = false
		s.status.leaveReader()
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer stop()
		s.publish(conn)
	default:
		s.Log("launcher: refused status operation %#x from %s", op[0], client.sid)
	}
}

// statusPrivileged reports whether c may read the facts and publish: SYSTEM,
// a member of Administrators or the device service.
func (s *Server) statusPrivileged(c pipeClient) bool {
	return c.admin || c.sid.IsWellKnown(windows.WinLocalSystemSid) || c.sid.Equals(s.AgentSID)
}

// publish takes the publisher slot for conn, a status pipe publish
// connection, and relays its frames until it closes. It takes no helper slot.
func (s *Server) publish(conn *os.File) {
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

// serveMonitor takes a monitor slot for conn, the device service's
// KindMonitor connection, and answers its requests until it closes or ctx
// ends. It takes no helper slot.
func (s *Server) serveMonitor(ctx context.Context, conn *os.File) {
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
// request in flight. Running helpers outlive it: each is its own process
// holding its own channel to the agent.
func (s *Server) Serve(ctx context.Context, ln *PipeListener) error {
	s.slots = make(chan struct{}, maxHelpers)
	s.pending = newPendingSlots()
	if s.monitor == nil {
		s.monitor = serverMonitor(s.Keys, s.Holder, s.requestTimeout, s.Log)
	}
	if s.monitor != nil {
		s.monitor.logon = s.Logon
		defer s.monitor.stop()
	}
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	var delay time.Duration
	for {
		conn, err := ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("launcher: accept: %w", err)
		}
		if err != nil {
			// Any other failure is retried with a backoff, as net/http's
			// Server does, so one bad instance never stops the launcher.
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			s.Log("launcher: accept: %v; retrying in %v", err, delay)
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return nil
			}
			continue
		}
		delay = 0
		go s.handle(ctx, conn)
	}
}

func (s *Server) handle(ctx context.Context, conn *os.File) {
	defer conn.Close()
	clientSID := s.clientSID
	if clientSID == nil {
		clientSID = pipeClientSID
	}
	sid, err := clientSID(conn)
	if err != nil {
		s.Log("launcher: pipe client: %v", err)
		return
	}
	if !sid.Equals(s.AgentSID) {
		s.Log("launcher: refused a connection from %s: not the device service", sid)
		return
	}
	if !s.pending.enter() {
		s.Log("launcher: refused a connection: %v", pendingLimit())
		s.refuse(conn, CodePendingLimit)
		return
	}
	var body []byte
	err = readWithin(conn, orDefaultRequestTimeout(s.requestTimeout), func() (err error) {
		body, err = readBody(conn)
		return err
	})
	s.pending.leave()
	if err != nil {
		return
	}
	req, err := decodeRequest(body)
	if err != nil {
		s.refuse(conn, CodeOf(err))
		return
	}
	if err := req.Validate(); err != nil {
		s.refuse(conn, CodeOf(err))
		return
	}
	if req.Kind == KindStatus {
		// Status is published on the status pipe (statusOpPublish).
		s.refuse(conn, CodeUnsupportedKind)
		return
	}
	if req.Kind == KindMonitor {
		s.serveMonitor(ctx, conn)
		return
	}
	if req.Kind == KindProbe {
		p := s.Probe()
		respond(conn, Response{Probe: &p})
		return
	}
	if req.Pipe == "" {
		s.refuse(conn, CodeBadRequest)
		return
	}
	token, err := s.monitor.checkStart(req)
	if err != nil {
		s.Log("launcher: refused %s for device %q login %q: %s", req.Kind, req.Device, req.Login, errcode.Line(err))
		s.refuse(conn, CodeOf(err))
		return
	}
	// The launcher's copy of the token closes once the helper started, or
	// here on any path that starts none.
	closeToken := func() {
		if token != 0 {
			_ = windows.CloseHandle(windows.Handle(token))
			token = 0
		}
	}
	defer closeToken()
	hreq, err := authorize(s.LoadConfig, "", req, "")
	if err != nil {
		s.Log("launcher: refused %s for device %q login %q: %s", req.Kind, req.Device, req.Login, errcode.Line(err))
		s.refuse(conn, CodeOf(err))
		return
	}
	hreq.Token = uint64(token)
	select {
	case s.slots <- struct{}{}:
	default:
		s.refuse(conn, CodeBusy)
		return
	}
	defer func() { <-s.slots }()
	s.run(conn, hreq, closeToken)
}

// run starts one helper with its control channel on standard input and
// output, relays its start answer, then reports its exit. The helper opens
// the session channel pipe itself. A logon token (req.Token) reaches the
// helper through the explicit inheritance list, which Go's StartProcess
// always uses, so no other process the launcher starts inherits it;
// closeToken closes the launcher's copy once the helper started or failed to.
func (s *Server) run(conn *os.File, req HelperRequest, closeToken func()) {
	cmd := exec.Command(s.HelperPath, "helper")
	cmd.Env = []string{}
	cmd.Stderr = os.Stderr
	if req.Token != 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(req.Token)}}
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		s.refuse(conn, CodeInternal)
		return
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		s.refuse(conn, CodeInternal)
		return
	}
	err = cmd.Start()
	closeToken()
	if err != nil {
		s.Log("launcher: start the helper: %v", err)
		s.refuse(conn, CodeSpawnFailed)
		return
	}
	// startWatch carries the bound's logic and its fake-clock tests
	// (messages_test.go); here it runs on the real clock.
	watch := newStartWatch(func(d time.Duration, f func()) startTimer { return time.AfterFunc(d, f) }, func() { _ = cmd.Process.Kill() })
	err = WriteHelperRequest(in, req)
	_ = in.Close()
	var reply HelperReply
	if err == nil {
		reply, err = ReadHelperReply(out, req.Kind, func(string) { watch.progress() })
	}
	if watch.stop() {
		err = errHelperTimeout
	}
	if err != nil {
		s.Log("launcher: helper %d: %v", cmd.Process.Pid, err)
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		s.refuse(conn, startFailureCode(err))
		return
	}
	if reply.Refused != "" {
		_ = cmd.Wait()
		respond(conn, Response{Refused: &Refused{Code: reply.Refused}, Messages: reply.Messages})
		return
	}
	id := newSessionID()
	s.Log("launcher: session %s: %s for %q, helper %d", id, req.Kind, req.Login, cmd.Process.Pid)
	respond(conn, Response{Started: &Started{SessionID: id, Confined: reply.Confined, Home: reply.Home, WholeDisk: reply.WholeDisk}, Messages: reply.Messages})
	e := waitExit(cmd)
	if e.Status != 0 {
		s.Log("launcher: session %s: helper %d exited with status %d; a profile it loaded stays loaded until Windows unloads it", id, cmd.Process.Pid, e.Status)
	}
	respond(conn, Response{Exit: &e})
}

func waitExit(cmd *exec.Cmd) Exit {
	err := cmd.Wait()
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		return Exit{Status: -1}
	}
	return Exit{Status: cmd.ProcessState.ExitCode()}
}

// respond writes one response under its own write deadline.
func respond(conn *os.File, r Response) {
	if netdeadline.Set(conn, conn.SetWriteDeadline, time.Now().Add(replyTimeout)) == nil {
		_ = writeMessage(conn, r)
	}
}

func (s *Server) refuse(conn *os.File, code string) {
	respond(conn, Response{Refused: &Refused{Code: code}})
}
