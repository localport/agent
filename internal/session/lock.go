package session

import (
	"fmt"
	"path/filepath"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/security"
)

// SessionsLockFile is the lock file LockSessions creates in its directory.
const SessionsLockFile = ".sessions.lock"

// ErrSessionsLocked means another process serves this identity's sessions.
var ErrSessionsLocked = errcode.New(errcode.SessionsLocked)

// SessionsLock lets one process serve a device identity's sessions. Two would
// each take recording slots and spool entries for the same identity.
type SessionsLock struct {
	release func()
}

// LockSessions holds the sessions lock in dir (identity.Store.LockDir) until
// Close, or returns ErrSessionsLocked when another process holds it.
func LockSessions(dir string) (*SessionsLock, error) {
	f, err := security.OpenLockFile(filepath.Join(dir, SessionsLockFile))
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", SessionsLockFile, err)
	}
	held, err := security.TryLockFile(f)
	if err != nil || !held {
		f.Close()
		if err == nil {
			err = ErrSessionsLocked
		}
		return nil, err
	}
	return &SessionsLock{release: func() {
		_ = security.UnlockFile(f)
		f.Close()
	}}, nil
}

// Close releases the lock. It is safe to call more than once.
func (l *SessionsLock) Close() error {
	if l != nil && l.release != nil {
		l.release()
		l.release = nil
	}
	return nil
}
