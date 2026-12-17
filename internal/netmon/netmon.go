// Package netmon signals host network changes (Wi-Fi switch, cellular
// failover, VPN up or down, cable pull) so the agent re-probes its edge links
// instead of waiting out the control link's idle timeout.
//
// OS network events wake the monitor (netlink on Linux, PF_ROUTE on macOS and
// BSD, NotifyIpInterfaceChange on Windows); other platforms poll. It signals
// when the host's global unicast addresses change or the host wakes up.
package netmon

import (
	"context"
	"log/slog"
	"net"
	"sort"
	"strings"
	"time"
)

const (
	// debounceWindow merges the events of one network change (link down,
	// address removed, link up, address added) into one signal.
	debounceWindow = 1500 * time.Millisecond

	// pollInterval paces the address poll on platforms without an event source.
	pollInterval = 10 * time.Second

	// pollSafetyInterval paces a slower poll kept beside an event source, in
	// case the source stops delivering.
	pollSafetyInterval = 60 * time.Second

	// clockCheckInterval paces the sleep detector. After a sleep the peer or
	// a NAT has likely dropped every connection, so waking signals even when
	// the addresses are unchanged.
	clockCheckInterval = 10 * time.Second

	// wakeJumpThreshold is the wall-clock gap between clock checks that counts
	// as a sleep, well above scheduler jitter and NTP slew.
	wakeJumpThreshold = 30 * time.Second
)

// source wakes the monitor on OS network events. watch blocks until ctx ends
// or Close is called. newSource returns nil where no event source exists.
type source interface {
	watch(ctx context.Context, wake chan<- struct{})
	Close() error
}

// Monitor signals on Events when the host's global unicast addresses change
// or the host wakes from sleep.
type Monitor struct {
	events chan struct{}
	logger *slog.Logger
}

// New builds a Monitor. A nil logger uses slog.Default().
func New(logger *slog.Logger) *Monitor {
	if logger == nil {
		logger = slog.Default()
	}
	return &Monitor{
		events: make(chan struct{}, 1),
		logger: logger.With(slog.String("component", "netmon")),
	}
}

// Events delivers one signal per change; changes that arrive before the
// receiver reads merge into one.
func (m *Monitor) Events() <-chan struct{} { return m.events }

// Run watches until ctx ends. Call it once.
func (m *Monitor) Run(ctx context.Context) {
	wake := make(chan struct{}, 1)

	src := newSource(m.logger)
	interval := pollInterval
	if src != nil {
		defer src.Close()
		go src.watch(ctx, wake)
		interval = pollSafetyInterval
		m.logger.Debug("network monitor using event source", slog.Duration("safety_poll", interval))
	} else {
		m.logger.Debug("network monitor using address poll", slog.Duration("interval", interval))
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	clockTick := time.NewTicker(clockCheckInterval)
	defer clockTick.Stop()

	addrs := addrWatch{logger: m.logger}
	addrs.refresh()
	signal := func() {
		select {
		case m.events <- struct{}{}:
		default: // one is pending already
		}
	}
	emit := func() {
		if addrs.refresh() {
			signal()
		}
	}

	// Round(0) drops the monotonic reading so Sub measures wall time: the
	// monotonic clock may stop while the host sleeps.
	wallLast := time.Now().Round(0)

	for {
		select {
		case <-ctx.Done():
			return
		case <-wake:
			m.debounce(ctx, wake)
			emit()
		case <-ticker.C:
			emit()
		case <-clockTick.C:
			now := time.Now().Round(0)
			if now.Sub(wallLast) > wakeJumpThreshold {
				m.logger.Debug("wake from sleep detected", slog.Duration("gap", now.Sub(wallLast)))
				addrs.refresh() // this signal covers an address change too
				signal()
			}
			wallLast = now
		}
	}
}

// debounce returns once no wake has arrived for debounceWindow.
func (m *Monitor) debounce(ctx context.Context, wake <-chan struct{}) {
	timer := time.NewTimer(debounceWindow)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-wake:
			timer.Reset(debounceWindow)
		case <-timer.C:
			return
		}
	}
}

// interfaceAddrs lists the host's addresses; tests replace it.
var interfaceAddrs = net.InterfaceAddrs

// addrWatch holds the addrKey of the last address listing that succeeded. A
// failed listing keeps it, so a transient error and its recovery to the same
// addresses signal nothing. Run's goroutine owns it.
type addrWatch struct {
	logger  *slog.Logger
	last    string
	failing bool
}

// refresh lists the addresses and reports whether their key differs from the
// last one. A failure is logged at Warn when the listing starts failing, then
// at Debug until it succeeds again.
func (w *addrWatch) refresh() bool {
	addrs, err := interfaceAddrs()
	if err != nil {
		level := slog.LevelDebug
		if !w.failing {
			level = slog.LevelWarn
		}
		w.failing = true
		w.logger.Log(context.Background(), level, "cannot list network addresses; keeping the last ones", slog.Any("err", err))
		return false
	}
	w.failing = false
	cur := addrKey(addrs)
	if cur == w.last {
		return false
	}
	w.last = cur
	return true
}

// addrKey joins the sorted global unicast addresses into one comparable key.
// Loopback, link-local and multicast addresses say nothing about reachability.
func addrKey(addrs []net.Addr) string {
	ips := make([]string, 0, len(addrs))
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || !ip.IsGlobalUnicast() {
			continue
		}
		ips = append(ips, ip.String())
	}
	sort.Strings(ips)
	return strings.Join(ips, ",")
}
