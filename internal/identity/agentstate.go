package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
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

	mu   sync.Mutex
	pins map[string]*DesktopPins
}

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

// DesktopPins returns the device identity's pin store, the same instance on
// every call to this AgentState. A ref that is not a valid device identity
// returns ErrNotDeviceIdentity.
func (a *AgentState) DesktopPins(ref Ref) (*DesktopPins, error) {
	if ref.Kind != KindDevice || !ref.valid() {
		return nil, fmt.Errorf("%w: %s", ErrNotDeviceIdentity, security.SanitizeDisplay(ref.String()))
	}
	dir := a.IdentityDir(ref)
	a.mu.Lock()
	defer a.mu.Unlock()
	if p, ok := a.pins[dir]; ok {
		return p, nil
	}
	if a.pins == nil {
		a.pins = make(map[string]*DesktopPins)
	}
	p := &DesktopPins{state: a, ref: ref, dir: dir}
	a.pins[dir] = p
	return p, nil
}

// Remove deletes ref's state directory; a missing one is not an error. Root
// runs it before deleting the identity, so a refusal (a file another process
// holds open on Windows) leaves both in place for a retry.
func (a *AgentState) Remove(ref Ref) error {
	return a.removeEntries(filepath.Base(a.IdentityDir(ref)))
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
