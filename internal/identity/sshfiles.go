package identity

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/localport/agent/internal/errcode"
)

// A consumer credential's SSH client files (client keys, certificates, edge
// URLs, known_hosts) live in SSHClientDir inside the credential directory and
// are deleted with the credential. The credential's .ssh.lock guards every
// write and the removal.
// Lock order: .renew.lock, then .ssh.lock.

const sshLockFile = ".ssh.lock"

// SSHFilesLockWait bounds a wait for .ssh.lock. A holder mints a certificate
// for at most 5 s less.
const SSHFilesLockWait = 30 * time.Second

// sshLockWait is the wait LockSSHFiles uses; tests shorten it.
var sshLockWait = SSHFilesLockWait

// ErrSSHFilesBusy: another process held .ssh.lock past SSHFilesLockWait.
var ErrSSHFilesBusy = errcode.New(errcode.SSHFilesBusy)

// errSSHFilesRemove: the SSH client files could not be removed; the credential is kept.
var errSSHFilesRemove = errcode.New(errcode.SSHClientFiles)

// SSHClientDir holds ref's SSH client files.
func (s *Store) SSHClientDir(ref Ref) string { return filepath.Join(s.dir(ref), "ssh") }

// LockSSHFiles takes ref's .ssh.lock, under a shared hold of the store lock,
// waiting up to SSHFilesLockWait. It returns ErrSSHFilesBusy when the lock is
// still held then, ErrStoreBusy while a purge runs, and ctx.Err() when ctx
// ends first. The caller checks the credential exists before writing.
func (s *Store) LockSSHFiles(ctx context.Context, ref Ref) (func(), error) {
	return s.lockCredential(ctx, ref.Path(), sshLockFile, sshLockWait, ErrSSHFilesBusy, s.sshLockAttempt)
}

// removeSSHFiles deletes ref's SSH client directory, or a link in its place,
// never a link's target. The caller holds .renew.lock and .ssh.lock.
func (s *Store) removeSSHFiles(ref Ref) error {
	dir := s.SSHClientDir(ref)
	if err := os.RemoveAll(dir); err != nil {
		return errcode.WithRemedy(errSSHFilesRemove.With(err, "remove "+dir), "close any ssh using this credential and run the command again")
	}
	return nil
}
