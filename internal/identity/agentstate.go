package identity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/security"
)

const spoolDirName = "recordings"

// errStateUnusable is a state directory that cannot be created, read or removed.
var errStateUnusable = errcode.New(errcode.AgentStateUnusable)

// AgentState is the directory of every file the device service writes: the
// recording spool and one directory per device identity, named by the SHA-256
// of the identity's store path, holding its desktop pins and sessions lock.
// It never holds a key or a certificate. The system state directory belongs
// to the agent account, outside the root-only identity store; an unprivileged
// agent keeps the same layout under its home. Removals go through an os.Root,
// so a link planted in the tree is never followed.
type AgentState struct {
	// Root is the state directory.
	Root string
	// base is where the private directory walk starts, follow whether base
	// may be a symlink.
	base   string
	follow bool

	mu sync.Mutex
	// pins holds each directory's live pin store, for the enrolment
	// ClaimIdentityDir last claimed; dirs fences each directory's reset
	// (writer) against this process's pin reads and writes (readers).
	pins map[string]*DesktopPins
	dirs map[string]*sync.RWMutex
}

// enrolmentStampFile names, in a device's state directory, the enrolment
// (Meta.Enrolment) the directory's contents belong to.
const enrolmentStampFile = "enrolment"

// ErrStateOfAnotherEnrolment refuses pin reads and writes through a store
// whose device was enrolled again, which reset its state directory.
var ErrStateOfAnotherEnrolment = errcode.New(errcode.DesktopPinsUnreadable).With(nil, "the device was enrolled again; its desktop pins were reset")

// ErrInvalidEnrolment refuses a state directory claim for a credential
// without a valid Meta.Enrolment.
var ErrInvalidEnrolment = errcode.New(errcode.EnrolmentUnknown)

// NewAgentState returns the state directory root, walked as a private
// directory from base (followed as a symlink only when follow is set).
func NewAgentState(root, base string, follow bool) (*AgentState, error) {
	if !filepath.IsAbs(root) || !filepath.IsAbs(base) {
		return nil, fmt.Errorf("agent state directory \"%s\" is not absolute", security.SanitizeDisplay(root))
	}
	return &AgentState{Root: root, base: base, follow: follow}, nil
}

// IdentityDir is the state directory of ref.
func (a *AgentState) IdentityDir(ref Ref) string {
	sum := sha256.Sum256([]byte(filepath.ToSlash(ref.Path())))
	return filepath.Join(a.Root, hex.EncodeToString(sum[:]))
}

// EnsureIdentityDir creates ref's state directory owner-only when missing,
// refuses one that fails the private directory walk, and returns its path.
func (a *AgentState) EnsureIdentityDir(ref Ref) (string, error) {
	dir := a.IdentityDir(ref)
	if err := security.EnsurePrivateDir(a.base, dir, a.follow); err != nil {
		return "", errStateUnusable.With(err, "create the state directory "+dir)
	}
	return dir, nil
}

// prepareIdentityDir creates ref's state directory when it is missing and
// otherwise only checks it: a directory that fails the walk is refused, never
// narrowed, so a writer acts on nothing an untrusted directory holds.
func (a *AgentState) prepareIdentityDir(ref Ref) error {
	dir := a.IdentityDir(ref)
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		_, err := a.EnsureIdentityDir(ref)
		return err
	}
	if err := security.CheckPrivateDir(a.base, dir, a.follow); err != nil {
		return errStateUnusable.With(err, dir)
	}
	return nil
}

// trusted runs the private directory walk over dir without creating it. A
// missing directory passes.
func (a *AgentState) trusted(dir string) error {
	err := security.CheckPrivateDir(a.base, dir, a.follow)
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// Spool returns the recording spool's walk base, its directory and whether
// the base may be a symlink, as recording.OpenSpool takes them.
func (a *AgentState) Spool() (base, dir string, follow bool) {
	return a.base, filepath.Join(a.Root, spoolDirName), a.follow
}

// DesktopPins returns the pin store of the enrolment ClaimIdentityDir last
// claimed ref's directory for, the same instance until another enrolment
// claims it. It returns ErrNotDeviceIdentity for an invalid device ref and
// ErrStateOfAnotherEnrolment for an unclaimed directory.
func (a *AgentState) DesktopPins(ref Ref) (*DesktopPins, error) {
	if ref.Kind != KindDevice || !ref.valid() {
		return nil, fmt.Errorf("%w: %s", ErrNotDeviceIdentity, security.SanitizeDisplay(ref.String()))
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if p, ok := a.pins[a.IdentityDir(ref)]; ok {
		return p, nil
	}
	return nil, ErrStateOfAnotherEnrolment
}

// ResetPins returns a reset-only store of ref for the set-pins child, which
// belongs to no enrolment. An invalid device ref gets ErrNotDeviceIdentity.
func (a *AgentState) ResetPins(ref Ref) (*DesktopPins, error) {
	if ref.Kind != KindDevice || !ref.valid() {
		return nil, fmt.Errorf("%w: %s", ErrNotDeviceIdentity, security.SanitizeDisplay(ref.String()))
	}
	dir := a.IdentityDir(ref)
	return &DesktopPins{state: a, ref: ref, dir: dir, fence: a.dirFence(dir)}, nil
}

// dirFence is dir's reset fence, created on first use.
func (a *AgentState) dirFence(dir string) *sync.RWMutex {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.dirs == nil {
		a.dirs = make(map[string]*sync.RWMutex)
	}
	f, ok := a.dirs[dir]
	if !ok {
		f = new(sync.RWMutex)
		a.dirs[dir] = f
	}
	return f
}

// ClaimIdentityDir readies ref's state directory for enrolment
// (Meta.Enrolment) and returns its path. The caller holds the device's
// sessions lock, whose file name is keep. A directory stamped for another
// enrolment, or not stamped, is emptied under its fence and .pins.lock (all
// but .pins.lock and keep) and then stamped, so a crash before the stamp
// makes the next claim reset again. Pin stores of other enrolments are
// retired. An invalid enrolment returns ErrInvalidEnrolment.
func (a *AgentState) ClaimIdentityDir(ctx context.Context, ref Ref, enrolment, keep string) (string, error) {
	if ref.Kind != KindDevice || !ref.valid() {
		return "", fmt.Errorf("%w: %s", ErrNotDeviceIdentity, security.SanitizeDisplay(ref.String()))
	}
	if !ValidEnrolment(enrolment) {
		return "", ErrInvalidEnrolment.With(nil, security.SanitizeDisplay(ref.String()))
	}
	dir, err := a.EnsureIdentityDir(ref)
	if err != nil {
		return "", err
	}
	fence := a.dirFence(dir)
	fence.Lock()
	defer fence.Unlock()
	a.mu.Lock()
	live := a.pins[dir]
	a.mu.Unlock()
	release, err := waitLockFile(ctx, filepath.Join(dir, desktopPinsLockFile), false, pinsLockWait, ErrDesktopPinsBusy, nil)
	if err != nil {
		return "", err
	}
	defer release()
	stamp, err := security.ReadPrivateFile(filepath.Join(dir, enrolmentStampFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", errStateUnusable.With(err, "read the enrolment of "+dir)
	}
	if string(stamp) != enrolment {
		if err := a.resetIdentityDir(dir, desktopPinsLockFile, keep); err != nil {
			return "", err
		}
		if err := security.WritePrivateFileAtomic(filepath.Join(dir, enrolmentStampFile), []byte(enrolment)); err != nil {
			return "", errStateUnusable.With(err, "write the enrolment of "+dir)
		}
	}
	if live != nil && live.enrolment == enrolment {
		return dir, nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if live != nil {
		live.retired = true
	}
	if a.pins == nil {
		a.pins = make(map[string]*DesktopPins)
	}
	a.pins[dir] = &DesktopPins{state: a, ref: ref, dir: dir, enrolment: enrolment, fence: fence}
	return dir, nil
}

// resetIdentityDir removes every entry of dir but the named ones, without
// following a link.
func (a *AgentState) resetIdentityDir(dir string, keep ...string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return errStateUnusable.With(err, "open "+dir)
	}
	defer root.Close()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return errStateUnusable.With(err, "read "+dir)
	}
	for _, e := range entries {
		if slices.Contains(keep, e.Name()) {
			continue
		}
		if err := root.RemoveAll(e.Name()); err != nil {
			return errStateUnusable.With(err, "remove "+filepath.Join(dir, e.Name()))
		}
	}
	return nil
}

// Remove deletes ref's state directory; a missing one is not an error. Root
// runs it before deleting the identity, so a refusal (a file another process
// holds open on Windows) leaves both in place for a retry.
func (a *AgentState) Remove(ref Ref) error {
	return a.removeEntries(filepath.Base(a.IdentityDir(ref)))
}

// RemoveExcept deletes the state directory of every identity but keep; other
// entries of Root, the recording spool among them, stay. Only the run holding
// the config's run.lock calls it, so no live writer uses what it deletes.
func (a *AgentState) RemoveExcept(keep []Ref) error {
	entries, err := os.ReadDir(a.Root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errStateUnusable.With(err, "read "+a.Root)
	}
	kept := make(map[string]bool, len(keep))
	for _, ref := range keep {
		kept[filepath.Base(a.IdentityDir(ref))] = true
	}
	var orphans []string
	for _, e := range entries {
		if name := e.Name(); identityDirName(name) && !kept[name] {
			orphans = append(orphans, name)
		}
	}
	return a.removeEntries(orphans...)
}

// identityDirName reports whether name has the shape of an IdentityDir
// base name: a SHA-256 in lowercase hex.
func identityDirName(name string) bool {
	if len(name) != 2*sha256.Size {
		return false
	}
	for _, c := range name {
		isDigit, isHexLetter := '0' <= c && c <= '9', 'a' <= c && c <= 'f'
		if !isDigit && !isHexLetter {
			return false
		}
	}
	return true
}

// Purge deletes everything in the state directory, which stays: the service
// manager may own it (systemd StateDirectory=).
func (a *AgentState) Purge() error {
	entries, err := os.ReadDir(a.Root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errStateUnusable.With(err, "read "+a.Root)
	}
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name()
	}
	return a.removeEntries(names...)
}

// removeEntries removes each named entry of Root and everything below it,
// resolving every path inside Root without following a link.
func (a *AgentState) removeEntries(names ...string) error {
	root, err := os.OpenRoot(a.Root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errStateUnusable.With(err, "open "+a.Root)
	}
	defer root.Close()
	for _, name := range names {
		if err := root.RemoveAll(name); err != nil {
			return errStateUnusable.With(err, "remove "+filepath.Join(a.Root, name))
		}
		a.mu.Lock()
		delete(a.pins, filepath.Join(a.Root, name))
		a.mu.Unlock()
	}
	return nil
}
