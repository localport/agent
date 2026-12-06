package identity

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/security"
)

const (
	// desktopPinsFile holds the server key each desktop kind's target
	// presented and a person trusted; desktopPinsLockFile serializes its
	// writers across processes.
	desktopPinsFile     = "desktop_pins.json"
	desktopPinsLockFile = ".pins.lock"
	// pinsLockWait bounds the wait for .pins.lock, whose holders do file I/O only.
	pinsLockWait = 10 * time.Second
)

// ErrDesktopPinsUnreadable refuses a pin file that cannot be trusted or
// decoded. It is never read as an empty set, so the connection is refused.
var ErrDesktopPinsUnreadable = errcode.New(errcode.DesktopPinsUnreadable)

// ErrDesktopPinsBusy means another process held .pins.lock past pinsLockWait.
var ErrDesktopPinsBusy = errcode.New(errcode.DesktopPinsBusy)

// PinResult is how Pin left a presented desktop server key.
type PinResult int

const (
	// PinNew: the target had no pin; the key was pinned.
	PinNew PinResult = iota + 1
	// PinMatch: the presented key matches the pin.
	PinMatch
	// PinChanged: another key is pinned for the target; nothing was written.
	PinChanged
)

type desktopPin struct {
	Target    string `json:"target"`
	KeySHA256 string `json:"key_sha256"`
}

// DesktopPins holds the desktop server keys a person trusted for one device
// identity, by desktop kind: for "rdp" the SHA-256 of the certificate's SPKI,
// for "vnc" of the RA2ne key, each with the target address it was pinned for.
// Writers hold writeMu, then .pins.lock, and re-read the file under both, so
// writers in any process never lose a write.
//
// A store serves one enrolment (Meta.Enrolment); get it from
// AgentState.DesktopPins after AgentState.ClaimIdentityDir. Claiming the
// directory for another enrolment resets it and retires the store, which then
// refuses Lookup and Pin with ErrStateOfAnotherEnrolment. Lookup and Pin hold
// the directory's fence as readers, so a reset in this process never runs
// beside them; against other processes, Pin checks the enrolment stamp under
// .pins.lock.
// AgentState.ResetPins gives a store that can only Reset.
type DesktopPins struct {
	state *AgentState
	ref   Ref
	dir   string
	// enrolment is "" for a reset-only store; retired is set under fence once
	// the directory is claimed for another enrolment.
	enrolment string
	fence     *sync.RWMutex
	retired   bool
	// writeMu queues this process's writers, so they do not poll .pins.lock.
	writeMu sync.Mutex
	// Test hooks: afterLock runs once .pins.lock is held, afterRead between
	// the read and the write.
	afterLock, afterRead func()
}

// Lookup returns the key pinned for kind at target; held is false when none
// is pinned, or the pin names another target.
func (p *DesktopPins) Lookup(kind, target string) (key [32]byte, held bool, err error) {
	p.fence.RLock()
	defer p.fence.RUnlock()
	if err := p.servesEnrolment(); err != nil {
		return key, false, err
	}
	pins, _, err := p.read()
	if err != nil {
		return key, false, err
	}
	pin, ok := pins[kind]
	if !ok || pin.Target != target {
		return key, false, nil
	}
	b, _ := hex.DecodeString(pin.KeySHA256) // validated by read
	copy(key[:], b)
	return key, true, nil
}

// Pin pins key for kind at target unless a pin for that target is held, and
// reports how the key compares. A pin for another target is replaced. ctx
// bounds the wait for another writer.
func (p *DesktopPins) Pin(ctx context.Context, kind, target string, key [32]byte) (PinResult, error) {
	if kind == "" || target == "" {
		return 0, ErrDesktopPinsUnreadable.With(nil, "a pin needs a kind and a target")
	}
	p.fence.RLock()
	defer p.fence.RUnlock()
	if err := p.servesEnrolment(); err != nil {
		return 0, err
	}
	var result PinResult
	err := p.update(ctx, func(pins map[string]desktopPin) bool {
		sum := hex.EncodeToString(key[:])
		if pin, ok := pins[kind]; ok && pin.Target == target {
			result = PinChanged
			if pin.KeySHA256 == sum {
				result = PinMatch
			}
			return false
		}
		pins[kind] = desktopPin{Target: target, KeySHA256: sum}
		result = PinNew
		return true
	})
	return result, err
}

// ResetResult is what Reset did.
type ResetResult int

const (
	// ResetNone: no pin was held for the kind.
	ResetNone ResetResult = iota + 1
	// ResetForgot: the kind's pin was removed.
	ResetForgot
	// ResetDiscarded: the unreadable file was removed with every pin in it.
	ResetDiscarded
)

// Reset removes kind's pin; the next connection asks on first use again. A
// pin file that fails to read or validate is removed whole, since every pin
// in it is refused anyway; an untrusted directory is never touched.
func (p *DesktopPins) Reset(ctx context.Context, kind string) (ResetResult, error) {
	p.fence.RLock()
	defer p.fence.RUnlock()
	result := ResetNone
	discarded, err := p.updateOrDiscard(ctx, true, func(pins map[string]desktopPin) bool {
		if _, held := pins[kind]; held {
			result = ResetForgot
		}
		delete(pins, kind)
		return result == ResetForgot
	})
	if discarded {
		result = ResetDiscarded
	}
	return result, err
}

// servesEnrolment refuses a reset-only store and a retired one. The caller
// holds fence as a reader.
func (p *DesktopPins) servesEnrolment() error {
	if p.enrolment == "" || p.retired {
		return ErrStateOfAnotherEnrolment
	}
	return nil
}

// update runs change on the pins read under writeMu and .pins.lock and
// writes them when change reports a change.
func (p *DesktopPins) update(ctx context.Context, change func(map[string]desktopPin) bool) error {
	_, err := p.updateOrDiscard(ctx, false, change)
	return err
}

// updateOrDiscard is update; with discard set, a pin file in a trusted
// directory that fails to read is removed under the locks and change runs on
// an empty set, and discarded reports it.
func (p *DesktopPins) updateOrDiscard(ctx context.Context, discard bool, change func(map[string]desktopPin) bool) (discarded bool, err error) {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if err := p.state.prepareIdentityDir(p.ref); err != nil {
		return false, ErrDesktopPinsUnreadable.With(err, "")
	}
	release, err := waitLockFile(ctx, filepath.Join(p.dir, desktopPinsLockFile), false, pinsLockWait, ErrDesktopPinsBusy, nil)
	if err != nil {
		return false, err
	}
	defer release()
	if p.afterLock != nil {
		p.afterLock()
	}
	// Another process cannot hold this store's fence: the stamp, read
	// under .pins.lock, keeps a write within the enrolment it belongs to.
	if p.enrolment != "" {
		stampPath := filepath.Join(p.dir, enrolmentStampFile)
		stamp, err := security.ReadPrivateFile(stampPath)
		switch {
		case errors.Is(err, fs.ErrNotExist) && p.servesEnrolment() == nil:
			// The directory was deleted outside localport and recreated
			// above. It is still this enrolment's: only the process holding
			// the device's sessions lock serves it, and a claim for another
			// enrolment stamps before it resets.
			if err := security.WritePrivateFileAtomic(stampPath, []byte(p.enrolment)); err != nil {
				return false, ErrDesktopPinsUnreadable.With(err, "write the enrolment of "+p.dir)
			}
		case err != nil || string(stamp) != p.enrolment:
			return false, ErrStateOfAnotherEnrolment
		}
	}
	pins, dirTrusted, err := p.read()
	if p.afterRead != nil {
		p.afterRead()
	}
	if err != nil {
		if !discard || !dirTrusted {
			return false, err
		}
		if rmErr := removeSharedFile(ctx, filepath.Join(p.dir, desktopPinsFile), pinsLockWait); rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) {
			return false, fmt.Errorf("%w: remove: %w", err, rmErr)
		}
		pins, discarded = map[string]desktopPin{}, true
	}
	if !change(pins) {
		return discarded, nil
	}
	return discarded, p.write(pins)
}

// removeSharedFile removes path, retrying a Windows sharing violation (another
// process holds the file open without delete sharing) every lockPollInterval
// for up to wait. Other errors return at once.
func removeSharedFile(ctx context.Context, path string, wait time.Duration) error {
	deadline := time.Now().Add(wait)
	for {
		err := os.Remove(path)
		if !isSharingViolation(err) || time.Now().Add(lockPollInterval).After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(lockPollInterval):
		}
	}
}

// read returns the validated pins; an absent file or directory is an empty
// set. The directory passes the private directory walk from the state
// directory's base; dirTrusted reports that check, so a caller deciding on
// the file acts on the same result.
func (p *DesktopPins) read() (pins map[string]desktopPin, dirTrusted bool, err error) {
	if err := p.state.trusted(p.dir); err != nil {
		return nil, false, ErrDesktopPinsUnreadable.With(err, "")
	}
	raw, err := security.ReadPrivateFile(filepath.Join(p.dir, desktopPinsFile))
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]desktopPin{}, true, nil
	}
	if err != nil {
		return nil, true, ErrDesktopPinsUnreadable.With(err, "")
	}
	pins = map[string]desktopPin{}
	if err := json.Unmarshal(raw, &pins); err != nil {
		return nil, true, ErrDesktopPinsUnreadable.With(err, "parse")
	}
	for kind, pin := range pins {
		if b, err := hex.DecodeString(pin.KeySHA256); err != nil || len(b) != 32 || kind == "" || pin.Target == "" {
			return nil, true, ErrDesktopPinsUnreadable.With(nil, fmt.Sprintf("invalid pin for %q", security.SanitizeDisplay(kind)))
		}
	}
	return pins, true, nil
}

func (p *DesktopPins) write(pins map[string]desktopPin) error {
	raw, err := json.MarshalIndent(pins, "", "  ")
	if err != nil {
		return fmt.Errorf("encode desktop pins: %w", err)
	}
	if err := security.WritePrivateFileAtomic(filepath.Join(p.dir, desktopPinsFile), raw); err != nil {
		return fmt.Errorf("write desktop pins: %w", err)
	}
	return nil
}
