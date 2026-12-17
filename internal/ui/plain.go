package ui

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/ports"
	"github.com/localport/agent/internal/proto"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/tunnel"
)

const usageReportInterval = 60 * time.Second

// Plain renders events for output that is not a terminal (CI logs, journald,
// redirected files): one line per event, no escape sequences.
type Plain struct {
	out io.Writer

	mu    sync.Mutex
	stats map[string]*plainStats

	// allowed holds each device's --allow-ports and names its display name,
	// both keyed by EventKey and set once by Banner.
	allowed map[string]ports.Ceiling
	names   map[string]string

	// The usage ticker starts on the first data event, so a run that moves
	// no data never spawns it.
	tickerOnce sync.Once
	stopOnce   sync.Once
	stop       chan struct{}

	// Request-log drain, started lazily on the first request.
	reqLogOnce sync.Once
	reqLog     chan reqLogLine
}

type plainStats struct {
	bytesIn, bytesOut int64
	active            int
	totalConns        int64
	requests          int64 // http requests served (only when inspection is on)
	warns             int64 // 4xx responses
	errors            int64 // 5xx responses
	droppedLogs       int64 // http.req lines dropped under log backpressure
	dirtySinceTick    bool
}

// reqLogLine is queued off the forwarding path, so a slow log cannot stall it.
type reqLogLine struct {
	label  string
	detail string
}

var _ tunnel.EventHandler = (*Plain)(nil)

func NewPlain() *Plain {
	return &Plain{
		out:     os.Stderr,
		stats:   make(map[string]*plainStats),
		allowed: make(map[string]ports.Ceiling),
		names:   make(map[string]string),
		stop:    make(chan struct{}),
		reqLog:  make(chan reqLogLine, 1024),
	}
}

// Warn logs a startup warning.
func (p *Plain) Warn(msg string) { p.line("warning", "", msg) }

func (p *Plain) Banner(version string, cfg *config.Config) {
	p.line("startup", "", "localport "+version)
	for _, t := range cfg.Tunnels {
		p.line("startup", t.Name, fmt.Sprintf("proto=%s local=%s", t.Protocol, t.Local))
	}
	for _, d := range cfg.Devices {
		msg := "device host=" + d.Host
		key := d.Identity
		if key == "" {
			key = d.Name
		}
		p.mu.Lock()
		p.names[key] = d.Name
		if d.AllowPorts != nil {
			msg += " allow_ports=" + d.AllowPorts.String()
			p.allowed[key] = d.AllowPorts
		}
		p.mu.Unlock()
		p.line("startup", key, msg)
	}
}

// OnStart records the display name of key, for a tunnel Banner did not name
// (one added by a reload).
func (p *Plain) OnStart(key, label string) {
	if key == label || label == "" {
		return
	}
	p.mu.Lock()
	p.names[key] = label
	p.mu.Unlock()
}

// Shutdown is idempotent. Callers invoke it from the signal handler, after Run
// and in a defer.
func (p *Plain) Shutdown() {
	p.stopOnce.Do(func() {
		close(p.stop)
		p.line("shutdown", "", "stopping")
	})
}

func (p *Plain) OnStateChange(label string, _ tunnel.State, to tunnel.State) {
	switch to {
	case tunnel.StateConnecting:
		p.line("state", label, "connecting")
	case tunnel.StateRegistering:
		p.line("state", label, "registering")
	case tunnel.StateReconnecting:
		p.line("state", label, "reconnecting")
	case tunnel.StateStopped:
		p.line("state", label, "stopped")
	}
}

// OnWaiting writes one line per wait with the refusal code and the next try.
func (p *Plain) OnWaiting(label, code string, nextRetry time.Time) {
	p.line("state", label, waitingText(code, nextRetry))
}

func (p *Plain) OnConnected(label string, info tunnel.Info) {
	endpoint := FirstEndpoint(info.URLs, info.PublicURL, info.EdgeAddr, info.Port)
	p.line("connected", label, endpoint)
	if info.Subdomain != "" || info.Port > 0 {
		sub := info.Subdomain
		if sub == "" {
			sub = "-"
		}
		port := "-"
		if info.Port > 0 {
			port = strconv.Itoa(int(info.Port))
		}
		p.line("connected", label, fmt.Sprintf(
			"subdomain=%s port=%s mode=%s proto=%s",
			sub, port, info.Mode, info.Protocol,
		))
	}
	if info.Device {
		// OnPortsUpdate fires only on a change, so log the initial ports here.
		p.line("ports", label, formatPorts(info.Ports, p.allowedFor(label)))
	}
}

func (p *Plain) OnDisconnected(label string, err error) {
	if err != nil {
		p.line("disconnected", label, errorText(err))
		return
	}
	p.line("disconnected", label, "")
}

func (p *Plain) OnError(label string, err error) {
	p.line("error", label, errorText(err))
}

// OnPortsUpdate logs the device's new port list.
func (p *Plain) OnPortsUpdate(label string, open []proto.DevicePort) {
	p.line("ports", label, formatPorts(open, p.allowedFor(label)))
}

func (p *Plain) allowedFor(label string) ports.Ceiling {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.allowed[label]
}

// OnHTTPRequest runs on the forwarding goroutine and must not block. The log
// line is queued and dropped when the queue is full.
func (p *Plain) OnHTTPRequest(label string, r tunnel.RequestInfo) {
	path := r.Path
	if path == "" {
		path = "-"
	}
	detail := fmt.Sprintf("%s %s %d %s", r.Method, path, r.Status, r.Duration.Round(time.Millisecond))

	p.ensureReqLogDrain()
	dropped := false
	select {
	case p.reqLog <- reqLogLine{label: label, detail: detail}:
	default:
		dropped = true
	}

	p.mu.Lock()
	s := p.statsFor(label)
	s.requests++
	switch {
	case r.Status >= 500:
		s.errors++
	case r.Status >= 400:
		s.warns++
	}
	if dropped {
		s.droppedLogs++
	}
	s.dirtySinceTick = true
	p.mu.Unlock()

	p.ensureUsageTicker()
}

func (p *Plain) ensureReqLogDrain() {
	p.reqLogOnce.Do(func() {
		go func() {
			for {
				select {
				case <-p.stop:
					return
				case ll := <-p.reqLog:
					p.line("http.req", ll.label, ll.detail)
				}
			}
		}()
	})
}

func (p *Plain) OnDataConn(label string, info tunnel.DataConnInfo) {
	from := info.Remote
	if from == "" {
		from = "-"
	}
	line := fmt.Sprintf("id=%s ip=%s -> %s", shortID(info.ConnID), from, info.Target)
	if info.Port != 0 {
		line += fmt.Sprintf(" port=%d", info.Port)
	}
	if info.Consumer != "" {
		line += " identity=" + info.Consumer
	}
	p.line("conn.open", label, line)

	p.mu.Lock()
	s := p.statsFor(label)
	s.active++
	s.totalConns++
	s.dirtySinceTick = true
	p.mu.Unlock()

	p.ensureUsageTicker()
}

func (p *Plain) OnDataClose(label, connID, local, remote string, bytesIn, bytesOut int64, dur time.Duration, err error) {
	short := shortID(connID)
	from := remote
	if from == "" {
		from = "-"
	}
	if err != nil {
		p.line("conn.error", label, fmt.Sprintf("id=%s from=%s -> %s: %s", short, from, local, errcode.Line(err)))
	} else {
		p.line("conn.close", label, fmt.Sprintf(
			"id=%s from=%s -> %s in=%s out=%s dur=%s",
			short, from, local, HumanBytes(bytesIn), HumanBytes(bytesOut), dur.Round(time.Millisecond),
		))
	}

	p.mu.Lock()
	s := p.statsFor(label)
	if s.active > 0 {
		s.active--
	}
	s.bytesIn += bytesIn
	s.bytesOut += bytesOut
	s.dirtySinceTick = true
	p.mu.Unlock()
}

// statsFor returns the per-label stats record, creating it if missing.
// Caller holds p.mu.
func (p *Plain) statsFor(label string) *plainStats {
	if s, ok := p.stats[label]; ok {
		return s
	}
	s := &plainStats{}
	p.stats[label] = s
	return s
}

// ensureUsageTicker spawns the per-minute usage reporter the first time
// any tunnel sees activity. The goroutine exits on Shutdown.
func (p *Plain) ensureUsageTicker() {
	p.tickerOnce.Do(func() { go p.usageLoop() })
}

func (p *Plain) usageLoop() {
	t := time.NewTicker(usageReportInterval)
	defer t.Stop()
	for {
		select {
		case <-p.stop:
			return
		case <-t.C:
			p.emitUsage()
		}
	}
}

// emitUsage writes one line per tunnel that has either an active
// connection or new traffic since the last tick. Idle tunnels stay silent.
func (p *Plain) emitUsage() {
	type row struct {
		label string
		stats plainStats
	}
	var rows []row

	p.mu.Lock()
	for label, s := range p.stats {
		if s.active == 0 && !s.dirtySinceTick {
			continue
		}
		rows = append(rows, row{label: label, stats: *s})
		s.dirtySinceTick = false
	}
	p.mu.Unlock()

	for _, r := range rows {
		msg := fmt.Sprintf(
			"in=%s out=%s active=%d total-conns=%d",
			HumanBytes(r.stats.bytesIn),
			HumanBytes(r.stats.bytesOut),
			r.stats.active,
			r.stats.totalConns,
		)
		// Only inspected http tunnels count requests.
		if r.stats.requests > 0 {
			msg += fmt.Sprintf(" requests=%d warns=%d errors=%d",
				r.stats.requests, r.stats.warns, r.stats.errors)
			if r.stats.droppedLogs > 0 {
				msg += fmt.Sprintf(" dropped-logs=%d", r.stats.droppedLogs)
			}
		}
		p.line("usage", r.label, msg)
	}
}

func (p *Plain) OnRedirect(label, from, to string) {
	p.line("redirect", label, from+" -> "+to)
}

func (p *Plain) OnShutdownPolicy(label string, reason, code string, lt proto.LimitType, _ bool) {
	// The edge's reason is the public-safe message; its code goes in
	// [brackets] for support lookups.
	msg := reason
	if msg == "" {
		msg = PolicyHint(lt)
	}
	if msg == "" {
		msg = "tunnel closed by the server"
	}
	p.line("policy", label, withCode(msg, code))
}

// errorText is err with the edge's code, then the remedies on the same line.
func errorText(err error) string {
	return strings.Join(append([]string{withCode(err.Error(), errorCode(err))}, errcode.Remedies(err)...), "; ")
}

// withCode appends the edge's error code as a [CODE] suffix, stripped of
// terminal control bytes.
func withCode(msg, code string) string {
	code = security.SanitizeDisplay(code)
	if code == "" {
		return msg
	}
	if msg == "" {
		return "[" + code + "]"
	}
	return msg + " [" + code + "]"
}

// line prints one event; label is an EventKey, shown as its device name when
// Banner named one.
func (p *Plain) line(event, label, msg string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if name, ok := p.names[label]; ok {
		label = name
	}
	ts := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	if label != "" {
		fmt.Fprintf(p.out, "%s %s [%s] %s\n", ts, event, label, msg)
		return
	}
	fmt.Fprintf(p.out, "%s %s %s\n", ts, event, msg)
}

// shortID trims and sanitizes a connection ID for display. The parsers keep it
// verbatim because it is echoed to the edge.
func shortID(id string) string {
	id = security.SanitizeDisplay(id)
	if len(id) > 8 {
		return id[:8]
	}
	return id
}
