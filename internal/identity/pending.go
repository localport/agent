package identity

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/localport/agent/internal/security"
)

// A device renewal does not replace the device's credential. The control
// plane issues the renewed certificate as pending and keeps the current one
// live until the device registers with the pending one, so the store holds
// both until then:
//
//	meta.json     current credential, what Load returns
//	pending.json  renewed credential, what LoadPending returns; it records
//	              the serial it was renewed from and counts only while that
//	              serial is current
//
// The registering side presents the pending credential and calls Promote
// after the edge acknowledges it. Promote makes it current and deletes the
// previous key. Save, the renewal and Promote all write under the
// credential's renewal lock, so none of them sweeps files another is writing.

// ErrNoPending means the credential has no pending renewal.
var ErrNoPending = errors.New("no pending credential")

// ErrCredentialReplaced means the current credential changed while a renewal
// was in flight, so the renewed certificate was not stored.
var ErrCredentialReplaced = errors.New("the credential was replaced during renewal")

// ErrPendingChanged means a later renewal replaced the pending credential
// the caller registered with.
var ErrPendingChanged = errors.New("the pending credential changed")

// saveLockWait bounds how long Save waits for a renewal in flight: the
// renewal's retry budget plus two request timeouts, one for an attempt
// started just before the budget ran out and one of slack.
const saveLockWait = DefaultRetryBudget + 2*requestTimeout

// lockPollInterval is how often a waiting writer retries the lock. File locks
// have no portable wait with a deadline or cancellation.
const lockPollInterval = 200 * time.Millisecond

// LoadPending reads the pending credential, or returns ErrNoPending.
func (s *Store) LoadPending(ref Ref) (*Material, error) {
	_, pending, err := s.readPair(ref)
	if err != nil {
		return nil, err
	}
	if pending == nil {
		return nil, ErrNoPending
	}
	m, err := loadMaterial(s.dir(ref), *pending)
	if err != nil {
		return nil, errUnreadable.With(err, "the renewed credential of "+ref.String())
	}
	return m, nil
}

// readPair reads the current metadata and its pending one; pending is nil
// when pending.json is absent or renewed from a credential that is not
// current. pending.json is read first: Promote writes meta.json, then
// removes pending.json, so a promotion between the reads shows as pending
// or done, where the other order could show the superseded credential alone.
func (s *Store) readPair(ref Ref) (cur Meta, pending *Meta, err error) {
	dir := s.dir(ref)
	if err := s.trusted(dir); err != nil {
		return Meta{}, nil, err
	}
	p, pendingErr := readMeta(filepath.Join(dir, pendingFile))
	if pendingErr != nil && !errors.Is(pendingErr, fs.ErrNotExist) {
		return Meta{}, nil, pendingErr
	}
	if s.betweenPairReads != nil {
		s.betweenPairReads()
	}
	cur, err = readMeta(filepath.Join(dir, metaFile))
	if err != nil {
		return Meta{}, nil, err
	}
	if pendingErr != nil || p.RenewedFrom != cur.Serial {
		return cur, nil, nil
	}
	return cur, &p, nil
}

// savePending stores m as the pending renewal of the current credential,
// whose serial is renewedFrom, replacing any pending one: the control plane
// revokes it when it issues the next. StoreDeviceRenewal stores the key set
// after it. The caller holds the renewal lock. m.Meta is completed in place,
// so the caller's Material names the files as stored.
func (s *Store) savePending(m *Material, renewedFrom string) (_ Ref, err error) {
	ref, dir, err := s.prepare(m)
	if err != nil {
		return Ref{}, err
	}
	defer s.bumpAfter(&err)
	m.Meta.RenewedFrom = renewedFrom
	cur, err := readMeta(filepath.Join(dir, metaFile))
	if err != nil {
		return Ref{}, errUnreadable.With(err, "the current credential")
	}
	if cur.Serial != renewedFrom {
		return Ref{}, ErrCredentialReplaced
	}
	if err := writeKeyMaterial(dir, m); err != nil {
		return Ref{}, err
	}
	if err := writeMeta(dir, pendingFile, m.Meta); err != nil {
		return Ref{}, err
	}
	s.sweep(dir, cur.Cert, cur.Key.File, m.Meta.Cert, m.Meta.Key.File)
	return ref, nil
}

// Promote makes the pending credential with serial current and deletes the
// previous certificate and key; call it after the edge acknowledged a
// registration with it. Promoting the current serial succeeds and, when
// nothing is pending, finishes a cleanup a crash interrupted. It returns
// ErrRenewalInProgress while a renewal holds the lock, ErrNoPending when
// nothing is pending, and ErrPendingChanged when a later renewal replaced
// the pending credential.
func (s *Store) Promote(ref Ref, serial string) (err error) {
	release, held, err := s.tryLock(ref)
	if err != nil {
		return err
	}
	if !held {
		return ErrRenewalInProgress
	}
	defer release()
	// The generation is bumped only once a write started: each needless bump
	// makes every store holder list the devices and reload their key sets.
	wrote := false
	defer func() {
		if wrote {
			s.bumpAfter(&err)
		}
	}()

	cur, pending, err := s.readPair(ref)
	if err != nil {
		return err
	}
	dir := s.dir(ref)
	if cur.Serial == serial {
		// A later renewal of the current credential stays pending.
		if pending != nil {
			return nil
		}
		// A crash after the meta.json write leaves pending.json and the
		// superseded pair behind. Only removing pending.json changes what
		// readers see (no metadata names the swept files), so only it bumps.
		if _, statErr := os.Lstat(filepath.Join(dir, pendingFile)); statErr == nil {
			wrote = true
		}
		if err := removeIfExists(filepath.Join(dir, pendingFile)); err != nil {
			return err
		}
		s.sweep(dir, cur.Cert, cur.Key.File)
		return nil
	}
	if pending == nil {
		return ErrNoPending
	}
	if pending.Serial != serial {
		return ErrPendingChanged
	}
	// The pair must load before it replaces the only other usable one.
	m, err := loadMaterial(dir, *pending)
	if err != nil {
		return errUnreadable.With(err, "the renewed credential of "+ref.String())
	}
	if _, err := m.TLSCertificate(); err != nil {
		return errUnreadable.With(err, "the renewed credential of "+ref.String())
	}

	promoted := *pending
	promoted.RenewedFrom = ""
	wrote = true
	if err := writeMeta(dir, metaFile, promoted); err != nil {
		return err
	}
	if err := removeIfExists(filepath.Join(dir, pendingFile)); err != nil {
		return err
	}
	s.sweep(dir, promoted.Cert, promoted.Key.File)
	return nil
}

// tryLock takes the credential's renewal lock without blocking. The lock
// lives in LockDir, so it exists whether or not the credential does, and the
// OS releases it when the holder dies. It returns ErrStoreBusy while a purge
// holds the store lock.
func (s *Store) tryLock(ref Ref) (release func(), held bool, err error) {
	unshare, err := s.tryShareStore()
	if err != nil {
		return nil, false, err
	}
	path, err := s.lockFileAt(ref.Path(), lockFile)
	if err != nil {
		unshare()
		return nil, false, err
	}
	unlock, held, err := tryLockFile(path, false)
	if err != nil || !held {
		unshare()
		return nil, false, err
	}
	return func() { unlock(); unshare() }, true, nil
}

// lockCredential takes the store lock shared, then the lock file name of the
// credential at rel (relative to Root), waiting up to wait for both. It
// returns ErrStoreBusy while a purge holds the store lock, busy while another
// writer holds the credential lock, or ctx.Err(). onAttempt, when set, runs
// after each attempt on the credential lock. The returned func releases both.
func (s *Store) lockCredential(ctx context.Context, rel, name string, wait time.Duration, busy error, onAttempt func(held bool)) (func(), error) {
	start := time.Now()
	unshare, err := s.shareStore(ctx, wait)
	if err != nil {
		return nil, err
	}
	path, err := s.lockFileAt(rel, name)
	if err != nil {
		unshare()
		return nil, err
	}
	// A spent bound still makes one attempt (waitLockFile tries first).
	release, err := waitLockFile(ctx, path, false, wait-time.Since(start), busy, onAttempt)
	if err != nil {
		unshare()
		return nil, err
	}
	return func() { release(); unshare() }, nil
}

// waitLock takes the renewal lock, retrying for up to wait. It returns
// ErrRenewalInProgress when the lock is still held then, and ctx.Err() when
// ctx ends first.
func (s *Store) waitLock(ctx context.Context, ref Ref, wait time.Duration) (func(), error) {
	return s.waitLockAt(ctx, ref.Path(), wait)
}

// waitLockAt is waitLock for the credential at rel, a path relative to Root.
func (s *Store) waitLockAt(ctx context.Context, rel string, wait time.Duration) (func(), error) {
	release, err := s.lockCredential(ctx, rel, lockFile, wait, ErrRenewalInProgress, s.renewLockAttempt)
	if err != nil || s.renewLockReleasing == nil {
		return release, err
	}
	return func() { s.renewLockReleasing(); release() }, nil
}

// lockOpened, when set, runs between a lock file's open and its lock; tests
// delete the file there.
var lockOpened func(path string)

// tryLockFile takes the file lock at path without blocking, shared or
// exclusive. The lock is per open file, so two holders in one process exclude
// each other too.
func tryLockFile(path string, shared bool) (release func(), held bool, err error) {
	f, err := security.OpenLockFile(path)
	if err != nil {
		return nil, false, errStoreUnusable.With(err, "open the lock "+filepath.Base(path))
	}
	if lockOpened != nil {
		lockOpened(path)
	}
	if shared {
		held, err = security.TryLockFileShared(f)
	} else {
		held, err = security.TryLockFile(f)
	}
	if err != nil || !held {
		f.Close()
		return nil, false, err
	}
	release = func() {
		_ = security.UnlockFile(f)
		f.Close()
	}
	// PurgeDevices may have deleted the file between the open and the lock;
	// a lock on the unlinked file excludes nobody, so it counts as not held.
	current, err := lockStillLinked(f, path)
	if err != nil || !current {
		release()
		return nil, false, err
	}
	return release, true, nil
}

// lockStillLinked reports whether path still names the open file f.
func lockStillLinked(f *os.File, path string) (bool, error) {
	held, err := f.Stat()
	if err != nil {
		return false, errStoreUnusable.With(err, "stat the lock "+filepath.Base(path))
	}
	named, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, errStoreUnusable.With(err, "stat the lock "+filepath.Base(path))
	}
	return os.SameFile(held, named), nil
}

// WaitLockFile takes the file lock at path, retrying for up to wait. It
// returns busy if the lock is still held then, or ctx.Err() if ctx ends.
func WaitLockFile(ctx context.Context, path string, wait time.Duration, busy error) (func(), error) {
	return waitLockFile(ctx, path, false, wait, busy, nil)
}

// waitLockFile is WaitLockFile for a shared or exclusive lock; onAttempt,
// when set, runs after each attempt with whether it took the lock.
func waitLockFile(ctx context.Context, path string, shared bool, wait time.Duration, busy error, onAttempt func(held bool)) (func(), error) {
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	poll := time.NewTicker(lockPollInterval)
	defer poll.Stop()
	for {
		release, held, err := tryLockFile(path, shared)
		if err != nil {
			return nil, err
		}
		if onAttempt != nil {
			onAttempt(held)
		}
		if held {
			return release, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline.C:
			return nil, busy
		case <-poll.C:
		}
	}
}
