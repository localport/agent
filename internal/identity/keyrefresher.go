package identity

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/localport/agent/internal/errcode"
)

const (
	// keyRefreshInterval is the scheduled refetch, so a long-connected agent
	// learns a rotated or revoked kid without re-registering or renewing.
	keyRefreshInterval = 6 * time.Hour

	// keyRefreshFloor is the least time between fetch starts RefreshNow
	// allows, so a stream of session certificates signed by an unknown CA key
	// costs the control plane one fetch per floor.
	keyRefreshFloor = 5 * time.Minute

	// A failed fetch retries after minKeyRetry, doubling to maxKeyRetry.
	minKeyRetry = time.Minute
	maxKeyRetry = 30 * time.Minute
)

// ErrKeyRefresherStopped means RefreshNow or Start ran after Run returned.
var ErrKeyRefresherStopped = errors.New("session CA key refresher is not running")

// KeyRefresher keeps one device identity's session CA key set current from
// POST /v1/devices/keys. Run fetches at once when the held set is empty, then
// every keyRefreshInterval; RefreshNow fetches on demand, and Hint brings the
// next fetch forward to the earliest time keyRefreshFloor allows. Each fetch
// signs with the identity's current credential and has the holder verify and
// store the answer. A failed fetch keeps the stored set and backs off from
// minKeyRetry to maxKeyRetry until a fetch succeeds.
//
// Fetches run one at a time, on a goroutine Run owns and joins, with their
// request bound to Run's context. OnEvent is never called with mu held.
type KeyRefresher struct {
	Device *CustodyDevice
	// OnFetching, optional, receives true and the fetch's number when a fetch
	// starts, and false and the same number when it ends, before its waiters
	// are released. It runs with mu held and must not call the KeyRefresher.
	OnFetching func(fetching bool, fetch uint64)
	// NextFetch, optional, numbers each fetch, so a holder keeps one sequence
	// across a device's KeyRefreshers; without it fetches count from 1.
	// It runs with mu held and must not call the KeyRefresher.
	NextFetch func() uint64
	// OnEvent receives one line per notable transition. Optional.
	OnEvent func(string)
	// OnRemoved, optional, receives a refusal that says the device was
	// deleted. Called without mu held.
	OnRemoved func(*RemovedError)

	// Client, when set, replaces NewClient(APIURL); tests set it.
	Client *Client
	// clock replaces the wall clock and its timers. Tests set it.
	clock keyClock
	// decided, when set, runs in RefreshNow after it has chosen to share,
	// start or skip a fetch and before it waits. Tests hold callers there.
	decided func()

	// changed wakes Run when a fetch ends, so it re-arms its timer for the
	// next fetch. Buffered by one: a pending wake already covers a later one.
	changed chan struct{}
	// fetches counts fetch goroutines; Run waits for them before returning.
	fetches sync.WaitGroup

	// mu guards the fields below and every decision on them.
	mu      sync.Mutex
	running bool
	// ran is set when Run starts and never cleared: a fetch asked for before
	// Run is reserved for it; one asked for after Run returned is refused.
	ran         bool
	runCtx      context.Context
	inflight    *keyFetch
	lastAttempt time.Time // start of the latest fetch
	lastFetch   uint64    // number of the latest fetch, 0 before the first
	lastErr     error     // result of the latest finished fetch
	backoff     time.Duration
	nextDue     time.Time
	// hinted is set by Hint and cleared when a fetch starts: a fetch in flight
	// started before the hint, so its end keeps the next fetch at the floor.
	hinted bool
}

// keyFetch is one fetch that RefreshNow callers share, numbered when it
// starts or, before Run, when it is reserved; launched is set when its
// goroutine starts. err is written before done closes and read only after.
type keyFetch struct {
	number   uint64
	launched bool
	done     chan struct{}
	err      error
}

// keyClock is the time source of a KeyRefresher. NewTimer returns the timer's
// channel and a stop function.
type keyClock interface {
	Now() time.Time
	NewTimer(d time.Duration) (<-chan time.Time, func() bool)
}

type wallClock struct{}

func (wallClock) Now() time.Time { return time.Now() }

func (wallClock) NewTimer(d time.Duration) (<-chan time.Time, func() bool) {
	t := time.NewTimer(d)
	return t.C, t.Stop
}

func (r *KeyRefresher) now() time.Time {
	if r.clock == nil {
		return wallClock{}.Now()
	}
	return r.clock.Now()
}

func (r *KeyRefresher) newTimer(d time.Duration) (<-chan time.Time, func() bool) {
	if r.clock == nil {
		return wallClock{}.NewTimer(d)
	}
	return r.clock.NewTimer(d)
}

func (r *KeyRefresher) log(format string, args ...any) {
	if r.OnEvent != nil {
		r.OnEvent(fmt.Sprintf(format, args...))
	}
}

// Run schedules fetches until ctx ends, then waits for an in-flight fetch to
// return and returns. Call it once per KeyRefresher, after the device's first
// Material: Run fetches at once when the cached set is empty. A set the
// holder could not read counts as empty; the fetch's store reports it, and
// the backoff paces the retries until it is fixed.
func (r *KeyRefresher) Run(ctx context.Context) {
	keys := r.Device.Keys()
	r.mu.Lock()
	r.changed = make(chan struct{}, 1)
	r.running, r.ran = true, true
	r.runCtx = ctx
	r.nextDue = r.now()
	// A hint given before Run started asks for the first fetch at once.
	if !keys.Empty() && !r.hinted {
		r.nextDue = r.nextDue.Add(refreshWait())
	}
	// A fetch Start or RefreshNow reserved before Run is its first.
	if f := r.inflight; f != nil && !f.launched {
		r.launchLocked(ctx, f)
	}
	r.mu.Unlock()
	defer r.stop()

	for {
		// Drain before reading the state: a wake sent earlier describes a
		// change this read already sees.
		select {
		case <-r.changed:
		default:
		}
		r.mu.Lock()
		busy := r.inflight != nil
		wait := r.nextDue.Sub(r.now())
		if !busy && wait <= 0 {
			r.startLocked()
			busy = true
		}
		r.mu.Unlock()

		// While a fetch runs, its end decides the next due time.
		var fire <-chan time.Time
		stopTimer := func() bool { return false }
		if !busy {
			fire, stopTimer = r.newTimer(wait)
		}
		select {
		case <-ctx.Done():
			stopTimer()
			return
		case <-fire:
		case <-r.changed:
			stopTimer()
		}
	}
}

// stop refuses further fetches and joins the one in flight, whose request
// ends with Run's context.
func (r *KeyRefresher) stop() {
	r.mu.Lock()
	r.running = false
	r.mu.Unlock()
	r.fetches.Wait()
}

// RefreshNow fetches the key set and returns the fetch's result. Concurrent
// callers share one fetch. Within keyRefreshFloor of the latest fetch start it
// does not fetch and returns the latest finished fetch's result: nil if it
// stored a set, else its error. ctx bounds only this caller's wait; the fetch
// continues under Run's context and its result is stored either way. Before
// Run starts it reserves Run's first fetch and waits for it; after Run
// returned it returns ErrKeyRefresherStopped.
func (r *KeyRefresher) RefreshNow(ctx context.Context) error {
	r.mu.Lock()
	if r.stoppedLocked() {
		r.mu.Unlock()
		return ErrKeyRefresherStopped
	}
	f := r.inflight
	if f == nil && !r.lastAttempt.IsZero() && r.now().Sub(r.lastAttempt) < keyRefreshFloor {
		err := r.lastErr
		r.mu.Unlock()
		r.notifyDecided()
		return err
	}
	if f == nil {
		f = r.startLocked()
	}
	r.mu.Unlock()
	r.notifyDecided()

	select {
	case <-f.done:
		return f.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Hint asks for a fetch soon, after TicketKeys.Hint put a held kid under a
// hint: the next fetch is due at the earliest time keyRefreshFloor allows,
// and a fetch already in flight is followed by one at that time. A hint given
// before Run starts makes Run fetch at once. It does not block.
func (r *KeyRefresher) Hint() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hinted = true
	if !r.running || r.inflight != nil {
		return
	}
	if due := r.floorDueLocked(); due.Before(r.nextDue) {
		r.nextDue = due
		select {
		case r.changed <- struct{}{}:
		default:
		}
	}
}

// floorDueLocked is the earliest time keyRefreshFloor allows the next fetch
// to start. The caller holds mu.
func (r *KeyRefresher) floorDueLocked() time.Time {
	now := r.now()
	if r.lastAttempt.IsZero() {
		return now
	}
	if floor := r.lastAttempt.Add(keyRefreshFloor); floor.After(now) {
		return floor
	}
	return now
}

func (r *KeyRefresher) notifyFetchingLocked(fetching bool, fetch uint64) {
	if r.OnFetching != nil {
		r.OnFetching(fetching, fetch)
	}
}

// Fetching reports whether a fetch is in flight.
func (r *KeyRefresher) Fetching() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.inflight != nil
}

// Start starts or joins a fetch, as RefreshNow does, without waiting for it,
// and returns the fetch's number. When keyRefreshFloor holds the fetch back
// it returns the number of the latest fetch, which has ended, or 0 when no
// fetch ran. Before Run starts it reserves Run's first fetch and returns its
// number; after Run returned it returns ErrKeyRefresherStopped.
func (r *KeyRefresher) Start() (fetch uint64, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stoppedLocked() {
		return 0, ErrKeyRefresherStopped
	}
	if r.inflight != nil {
		return r.inflight.number, nil
	}
	if !r.lastAttempt.IsZero() && r.now().Sub(r.lastAttempt) < keyRefreshFloor {
		return r.lastFetch, nil
	}
	return r.startLocked().number, nil
}

// stoppedLocked reports whether Run returned. The caller holds mu.
func (r *KeyRefresher) stoppedLocked() bool { return r.ran && !r.running }

func (r *KeyRefresher) notifyDecided() {
	if r.decided != nil {
		r.decided()
	}
}

// startLocked numbers a fetch and starts it under Run's context, or, before
// Run starts, reserves it for Run (launchLocked). The caller holds mu, has
// seen no fetch in flight and has checked that Run has not returned.
func (r *KeyRefresher) startLocked() *keyFetch {
	if r.NextFetch != nil {
		r.lastFetch = r.NextFetch()
	} else {
		r.lastFetch++
	}
	f := &keyFetch{number: r.lastFetch, done: make(chan struct{})}
	r.inflight = f
	r.hinted = false
	r.lastAttempt = r.now()
	r.notifyFetchingLocked(true, f.number)
	if r.running {
		r.launchLocked(r.runCtx, f)
	}
	return f
}

// launchLocked runs f under ctx on a goroutine Run joins. The caller holds mu.
func (r *KeyRefresher) launchLocked(ctx context.Context, f *keyFetch) {
	f.launched = true
	r.fetches.Go(func() {
		err := r.fetch(ctx)
		r.mu.Lock()
		retryIn := r.finishLocked(err)
		r.inflight = nil
		f.err = err
		r.notifyFetchingLocked(false, f.number)
		r.mu.Unlock()
		close(f.done)
		select {
		case r.changed <- struct{}{}:
		default:
		}
		// Emitted last, without mu and after waiters are released, so OnEvent
		// may call RefreshNow or wait for another caller's RefreshNow.
		if err != nil && ctx.Err() == nil {
			if removed, ok := errors.AsType[*RemovedError](err); ok && r.OnRemoved != nil {
				r.log("identity: session CA key fetch for %s refused: %s", r.Device.Ref(), errcode.Line(err))
				r.OnRemoved(removed)
			} else {
				r.log("identity: session CA key fetch for %s failed, retrying in %s: %s", r.Device.Ref(), retryIn.Round(time.Second), errcode.Line(err))
			}
		}
	})
}

// finishLocked records a fetch's result, sets the next due time and returns
// the wait until it. The caller holds mu.
func (r *KeyRefresher) finishLocked(err error) time.Duration {
	r.lastErr = err
	wait := refreshWait()
	if err != nil {
		if r.backoff == 0 {
			r.backoff = minKeyRetry
		} else {
			r.backoff = min(2*r.backoff, maxKeyRetry)
		}
		wait = backoffWait(r.backoff)
	} else {
		r.backoff = 0
	}
	r.nextDue = r.now().Add(wait)
	if due := r.floorDueLocked(); r.hinted && due.Before(r.nextDue) {
		r.nextDue = due
		wait = due.Sub(r.now())
	}
	return wait
}

// fetch fetches the set with the identity's current credential, whose key
// signs the proof in the holder, and has the holder verify and store it.
func (r *KeyRefresher) fetch(ctx context.Context) error {
	m, err := r.Device.Material()
	if err != nil {
		return err
	}
	cur := m.Current
	leaf, err := cur.Leaf()
	if err != nil {
		return errUnreadable.With(err, r.Device.Ref().String())
	}
	client := r.Client
	if client == nil {
		if client, err = NewClient(cur.Meta.APIURL); err != nil {
			return err
		}
	}
	nonce, body, err := client.FetchDeviceKeys(ctx, leaf, func(nonce []byte) ([]byte, error) {
		return r.Device.custody.SignKeyFetch(leaf, nonce)
	})
	if err != nil {
		return removedError(err, cur.Meta.Serial)
	}
	return r.Device.StoreKeySet(nonce, body)
}

// refreshWait is keyRefreshInterval with ±10 % jitter, so devices enrolled
// together do not refetch together.
func refreshWait() time.Duration {
	return keyRefreshInterval - keyRefreshInterval/10 + jitter(keyRefreshInterval/5)
}

// backoffWait is backoff step d with ±20 % jitter. The spread grows with d,
// so devices that failed together do not retry together, even at maxKeyRetry.
func backoffWait(d time.Duration) time.Duration {
	return d - d/5 + jitter(2*d/5)
}
