// Package identity obtains, stores and renews the machine's mTLS credentials
// (setup token, sign-in, device join token).
//
// A machine redeems each token once. The private key stays on the machine,
// and the current certificate authorizes each renewal.
package identity

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/security"
)

const (
	metaFile = "meta.json"
	// pendingFile commits a renewed device credential that has not yet been
	// registered with. meta.json keeps naming the current one until Promote.
	pendingFile = "pending.json"
	lockFile    = ".renew.lock"
	// ticketKeysFile holds a device's session CA keys and team recording
	// key; ticketKeysLockFile serializes its writers across processes.
	ticketKeysFile     = "ticket_keys.json"
	ticketKeysLockFile = ".keys.lock"
	// storeLockFile in Root is held shared by every holder of a credential
	// lock and exclusively by PurgeDevices.
	storeLockFile = ".store.lock"
	// generationFile in Root counts the store's writes in its size: each
	// write appends one byte (bumpGeneration).
	generationFile = ".generation"
)

// LocksDir under a store's Root holds every credential's lock directory. Team
// names start with an alphanumeric (validRefComponent), so it never collides
// with a team directory. Only PurgeDevices deletes it.
const LocksDir = ".locks"

// Source is how a credential was obtained. Values are persisted in meta.json
// and must not change meaning.
type Source string

const (
	SourceToken Source = "token" // setup or join token, renews itself
	SourceOIDC  Source = "oidc"  // CI workload identity, held in memory
	SourceSSO   Source = "sso"   // `localport login`, short-lived, for a person
)

// Renewable reports whether a credential from this source renews: only a
// token credential does. A person signs in again, and a workload job mints a
// fresh identity token.
func (s Source) Renewable() bool { return s == SourceToken }

// Valid reports whether s is a source this build knows how to act on.
func (s Source) Valid() bool {
	switch s {
	case SourceToken, SourceOIDC, SourceSSO:
		return true
	default:
		return false
	}
}

// Meta is the metadata stored next to the key material.
type Meta struct {
	Identity string `json:"identity"`
	Team     string `json:"team"`
	// TeamName is the display name in `localport identity list`, refreshed on
	// renewal; Team is the key.
	TeamName string `json:"team_name,omitempty"`
	Kind     Kind   `json:"kind"`
	SpiffeID string `json:"spiffe_id"`
	Key      KeyRef `json:"key"`

	// Cert is the certificate file name next to Key.File. Both files are
	// written before meta.json, which commits the pair.
	Cert string `json:"cert"`

	Source   Source    `json:"source"`
	APIURL   string    `json:"api_url"`
	Serial   string    `json:"serial"`
	NotAfter time.Time `json:"not_after"`

	// RenewAfter is nil when the credential does not renew. A zero time would
	// serialize as a real past date. Read it through NextRenewal.
	RenewAfter *time.Time `json:"renew_after,omitempty"`

	UpdatedAt time.Time `json:"updated_at"`

	// Device is set for a device credential only: what enrolment reported
	// besides the certificate.
	Device *DeviceInfo `json:"device,omitempty"`

	// Enrolment is set for a device credential only: a random value drawn
	// at enrolment and kept by every renewal, so the agent tells a
	// re-enrolment of the device (another value) from a renewal (the same
	// value) and resets the device's state directory on the first.
	Enrolment string `json:"enrolment,omitempty"`

	// RenewedFrom is set in pending.json only: the serial of the current
	// credential the renewal started from. A pending credential whose parent
	// is not current is ignored.
	RenewedFrom string `json:"renewed_from,omitempty"`

	// SigningRoot is a consumer credential's pinned team signing root
	// (unpadded base64url Ed25519 key), set by setup, sign-in and workload
	// issue. A device's pinned root is in its TicketKeys.
	SigningRoot string `json:"signing_root,omitempty"`
}

// NextRenewal returns the renewal time and whether the credential renews.
func (m Meta) NextRenewal() (time.Time, bool) {
	if !m.Source.Renewable() || m.RenewAfter == nil {
		return time.Time{}, false
	}
	return *m.RenewAfter, true
}

// Material is one stored credential, the presented certificate chain, its
// private key and its metadata.
type Material struct {
	CertPEM []byte // leaf first, then the issuing chain
	Key     Key
	Meta    Meta

	// DeviceKeys is the key set a device enrolment answer carried. Store
	// writes never persist it: the enrolling caller (cli up) passes it to
	// TicketKeys.Replace once the credential is stored.
	DeviceKeys *DeviceKeys
}

// Store is a directory of credentials, one subdirectory per Ref.
type Store struct {
	Root string
	// Base is where the security.EnsurePrivateDir walk starts, "" meaning
	// Root. BaseChosen allows Base to be a symlink: true for LOCALPORT_HOME
	// and $HOME, false for the system store.
	Base       string
	BaseChosen bool

	// ticketKeys holds one TicketKeys per credential directory, so every
	// caller of this Store shares its locks and memory. Another Store on the
	// same Root gets instances of its own.
	ticketKeysMu sync.Mutex
	ticketKeys   map[string]*TicketKeys

	// betweenPairReads, when set, runs in readPair between its two reads.
	// Tests promote there.
	betweenPairReads func()
	// afterLoadMeta, when set, runs in Load between reading meta.json and
	// the files it names. Tests commit a renewal there.
	afterLoadMeta func()
	// renewLockAttempt, when set, runs after each waitLockAt attempt with
	// whether it took the renewal lock. Tests interleave writers there.
	renewLockAttempt func(held bool)
	// renewLockReleasing, when set, runs just before a waitLockAt holder
	// releases the renewal lock. Tests check what was done under it.
	renewLockReleasing func()
	// storeLockReleasing, when set, runs just before PurgeDevices releases the
	// store lock; storeShareAttempt runs after each attempt to take it
	// shared, with whether it was taken.
	storeLockReleasing func()
	storeShareAttempt  func(held bool)
	// sshLockAttempt, when set, runs after each LockSSHFiles attempt with
	// whether it took .ssh.lock. Tests interleave Remove with a holder there.
	sshLockAttempt func(held bool)
}

// HomeEnv overrides where credentials live.
const HomeEnv = "LOCALPORT_HOME"

// DefaultStore is the store of an unprivileged process:
// $LOCALPORT_HOME/identity, or ~/.localport/identity.
func DefaultStore() (*Store, error) {
	root, chosen, err := defaultRoot()
	if err != nil {
		return nil, err
	}
	return &Store{Root: filepath.Join(root, "identity"), Base: root, BaseChosen: chosen}, nil
}

// SystemStore is the store of the device service: <dir>/identity, where dir is
// the machine-wide config directory. LOCALPORT_HOME is ignored and nothing is
// followed as a symlink. The identity directory belongs to root (on Windows
// its DACL grants SYSTEM and Administrators only) inside the system-owned
// dir, so it is its own walk base; the device service cannot open it.
func SystemStore(dir string) (*Store, error) {
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("system credential directory \"%s\" is not absolute", security.SanitizeDisplay(dir))
	}
	root := filepath.Join(dir, "identity")
	return &Store{Root: root, Base: root}, nil
}

// EnsureRoot creates the store directory owner-only when missing and refuses
// one that fails the private directory walk. up, setup and login run it
// before spending their one-time secret.
func (s *Store) EnsureRoot() error {
	base, follow := s.StateRoot()
	if err := security.EnsurePrivateDir(base, s.Root, follow); err != nil {
		return errStoreUnusable.With(err, s.Root)
	}
	return nil
}

// ErrDeviceCredential refuses a fleet device's credential where a consumer
// credential is required: access, setup and login.
var ErrDeviceCredential = errcode.New(errcode.DeviceCredential)

var (
	// errUnreadable is a stored credential that cannot be read or used.
	errUnreadable = errcode.New(errcode.CredentialUnreadable)
	// errStoreUnusable is a store directory it cannot create, read or change.
	errStoreUnusable = errcode.New(errcode.CredentialStoreUnusable)
)

// defaultRoot returns the base directory of an unprivileged process,
// LOCALPORT_HOME or ~/.localport, and true: both are chosen by the user, so
// the base may be a symlink. There is no machine-wide fallback: a privileged
// process uses SystemStore, and a machine-wide directory for an unprivileged
// one would name the privileged root on case-insensitive file systems.
func defaultRoot() (string, bool, error) {
	if v := strings.TrimSpace(os.Getenv(HomeEnv)); v != "" {
		return v, true, nil
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".localport"), true, nil
	}
	return "", false, errStoreUnusable.With(nil, "no home directory to hold it; set "+HomeEnv)
}

// StateRoot returns the state root, where the private directory walk of the
// store and of state kept beside it starts, and whether it may be a symlink.
// An empty Base means Root, which may be a symlink.
func (s *Store) StateRoot() (string, bool) {
	if s.Base == "" {
		return s.Root, true
	}
	return s.Base, s.BaseChosen
}

func (s *Store) dir(ref Ref) string { return filepath.Join(s.Root, ref.Path()) }

// Skipped is a credential directory List could not read. `identity list`
// prints these so they are not mistaken for missing credentials.
type Skipped struct {
	Path   string
	Reason error
}

// List returns every stored credential, sorted, each Ref read from its
// meta.json rather than its path.
func (s *Store) List() ([]Ref, error) {
	refs, _, err := s.ListWithSkipped()
	return refs, err
}

// ListWithSkipped is List plus what it could not read.
func (s *Store) ListWithSkipped() ([]Ref, []Skipped, error) {
	matches, err := filepath.Glob(filepath.Join(s.Root, "*", "*", metaFile))
	if err != nil {
		return nil, nil, fmt.Errorf("read identity store: %w", err)
	}
	refs := make([]Ref, 0, len(matches))
	var skipped []Skipped
	for _, path := range matches {
		// Only `<team>/<kind>-<identity>` holds a credential; the recording
		// spool's `recordings/<uuid>/meta.json` shares the glob.
		kind, _, ok := strings.Cut(filepath.Base(filepath.Dir(path)), "-")
		if !ok || !Kind(kind).Valid() {
			continue
		}
		if err := s.trusted(filepath.Dir(path)); err != nil {
			skipped = append(skipped, Skipped{Path: filepath.Dir(path), Reason: err})
			continue
		}
		meta, err := readMeta(path)
		if err != nil {
			skipped = append(skipped, Skipped{Path: filepath.Dir(path), Reason: err})
			continue
		}
		ref, err := refFromMeta(meta)
		if err != nil {
			skipped = append(skipped, Skipped{Path: filepath.Dir(path), Reason: err})
			continue
		}
		refs = append(refs, ref)
	}
	sort.Slice(refs, func(i, j int) bool { return refs[i].dir() < refs[j].dir() })
	sort.Slice(skipped, func(i, j int) bool { return skipped[i].Path < skipped[j].Path })
	return refs, skipped, nil
}

// Remove deletes a credential's SSH client files, then its directory. Local
// only: the certificate stays valid until it is revoked and a running
// ssh-proxy keeps its connection; callers must tell the user. A failure to delete the
// SSH client files keeps the credential. Typed refusals and a cancelled ctx
// are returned as they are; a filesystem failure is errStoreUnusable.
func (s *Store) Remove(ctx context.Context, ref Ref) error {
	dir := s.dir(ref)
	if _, err := os.Stat(dir); err != nil {
		return errUnreadable.With(err, ref.String())
	}
	err := s.removeCredential(ctx, ref)
	if err == nil {
		s.forgetTicketKeys(dir)
		return nil
	}
	if _, typed := errors.AsType[*errcode.Error](err); typed || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return errStoreUnusable.With(err, "remove "+ref.String())
}

// removeCredential deletes ref's SSH client files, then its credential
// directory, holding .renew.lock (up to saveLockWait for a renewal) and then
// .ssh.lock (up to SSHFilesLockWait for a mint) until both are gone. The locks
// live in the lock directory, so a Save waiting on .renew.lock creates the
// directory afresh. A symlink is removed itself, never followed.
func (s *Store) removeCredential(ctx context.Context, ref Ref) (err error) {
	release, err := s.waitLock(ctx, ref, saveLockWait)
	if err != nil {
		return err
	}
	defer release()
	releaseSSH, err := s.LockSSHFiles(ctx, ref)
	if err != nil {
		return err
	}
	defer releaseSSH()
	if err := s.removeSSHFiles(ref); err != nil {
		return err
	}
	defer s.bumpAfter(&err)
	return os.RemoveAll(s.dir(ref))
}

// PurgeDevices deletes every entry named for a device, readable or not, then
// calls also, and returns the deleted paths; other credentials stay. It first
// takes the store lock exclusively, waiting up to saveLockWait for credential
// lock holders to release their shared holds (ErrRenewalInProgress). Under it
// it deletes the lock directory and, when Root holds nothing else, the
// generation file and (except on Windows, purgeRemovesStoreLock) the store
// lock file, so an emptied Root can be removed. A holder that opened the
// store lock before its deletion finds the path missing or naming another
// file once locked, and opens it again. Only `service uninstall --purge` calls it,
// under the run and config locks, so purges never overlap. A missing Root
// only calls also. Local only, as Remove.
func (s *Store) PurgeDevices(ctx context.Context, also func() error) ([]string, error) {
	if _, err := os.Lstat(s.Root); errors.Is(err, fs.ErrNotExist) {
		if also != nil {
			return nil, also()
		}
		return nil, nil
	}
	path, err := s.storeLockPath()
	if err != nil {
		return nil, err
	}
	release, err := waitLockFile(ctx, path, false, saveLockWait, ErrRenewalInProgress, nil)
	if err != nil {
		return nil, err
	}
	defer func() {
		if s.storeLockReleasing != nil {
			s.storeLockReleasing()
		}
		release()
	}()
	paths, err := filepath.Glob(filepath.Join(s.Root, "*", string(KindDevice)+"-*"))
	if err != nil {
		return nil, fmt.Errorf("read identity store: %w", err)
	}
	for i, p := range paths {
		if err := os.RemoveAll(p); err != nil {
			// The entries before it are gone: record the write anyway.
			_ = s.bumpGeneration()
			return paths[:i], errStoreUnusable.With(err, "remove "+p)
		}
		s.forgetTicketKeys(p)
	}
	if err := s.bumpGeneration(); err != nil {
		return paths, err
	}
	if also != nil {
		if err := also(); err != nil {
			return paths, err
		}
	}
	if err := os.RemoveAll(filepath.Join(s.Root, LocksDir)); err != nil {
		return paths, errStoreUnusable.With(err, "remove the lock directory")
	}
	left, err := os.ReadDir(s.Root)
	if err != nil {
		return paths, errStoreUnusable.With(err, "read "+s.Root)
	}
	if !slices.ContainsFunc(left, func(e fs.DirEntry) bool { return e.Name() != storeLockFile && e.Name() != generationFile }) {
		// An emptied store keeps no write count: a reader sees the missing
		// file as another generation.
		if err := removeIfExists(filepath.Join(s.Root, generationFile)); err != nil {
			return paths, errStoreUnusable.With(err, "remove the store generation")
		}
		left = slices.DeleteFunc(left, func(e fs.DirEntry) bool { return e.Name() == generationFile })
	}
	if purgeRemovesStoreLock && len(left) == 1 && left[0].Name() == storeLockFile {
		if err := os.Remove(path); err != nil {
			return paths, errStoreUnusable.With(err, "remove the store lock")
		}
	}
	return paths, nil
}

// storeLockPath creates Root and returns the store lock's path.
func (s *Store) storeLockPath() (string, error) {
	if err := s.EnsureRoot(); err != nil {
		return "", err
	}
	return filepath.Join(s.Root, storeLockFile), nil
}

// GenerationEpochLen is the length of the random store epoch the generation
// file starts with.
const GenerationEpochLen = 16

// Generation identifies the store's write count: the random epoch the
// generation file was created with and the writes recorded after it. Two
// values are Same only when no write completed between their reads. The zero
// value is a store without the file (empty or purged); the next write
// creates it with a new epoch, so values across a purge are never Same. An
// unreadable or short file is unknown and never Same, so a reader reloads.
type Generation struct {
	epoch [GenerationEpochLen]byte
	count int64
	state generationState
}

type generationState uint8

const (
	generationMissing generationState = iota
	generationKnown
	generationUnknown
)

// Same reports whether g and o name the same write count.
func (g Generation) Same(o Generation) bool {
	if g.state == generationUnknown || o.state == generationUnknown {
		return false
	}
	return g == o
}

// Known reports whether g was read from a generation file, and returns its
// epoch and count.
func (g Generation) Known() (epoch [GenerationEpochLen]byte, count int64, ok bool) {
	return g.epoch, g.count, g.state == generationKnown
}

// KnownGeneration is the value Known returned, as a reply carries it.
func KnownGeneration(epoch [GenerationEpochLen]byte, count int64) Generation {
	return Generation{epoch: epoch, count: count, state: generationKnown}
}

// Generation returns the store's current generation, epoch and count read
// from one open file. A reader takes it before it reads what it caches, so a
// write landing meanwhile changes the next value. On Windows the open blocks
// the file's removal; a purge runs only while no holder or run reads the
// store, so the two never overlap.
func (s *Store) Generation() Generation {
	f, err := os.Open(filepath.Join(s.Root, generationFile)) //nolint:forbidigo // append only, never replaced
	if errors.Is(err, fs.ErrNotExist) {
		return Generation{}
	}
	if err != nil {
		return Generation{state: generationUnknown}
	}
	defer f.Close()
	g := Generation{state: generationKnown}
	if _, err := io.ReadFull(f, g.epoch[:]); err != nil {
		return Generation{state: generationUnknown}
	}
	info, err := f.Stat()
	if err != nil {
		return Generation{state: generationUnknown}
	}
	g.count = info.Size() - GenerationEpochLen
	return g
}

// bumpGeneration records a completed write by appending one byte to the
// generation file, under the lock the write holds. Concurrent writers (store
// lock shared plus each one's credential lock) each grow the file by one
// byte, as the OS orders appends. A missing file is created with a new epoch
// and this write's byte in one step; a writer that loses that race appends
// to the winner's file, so no generation file lacks its epoch. The file stays
// small: enrolment, renewal, promotion, key set changes and removal are rare.
func (s *Store) bumpGeneration() error {
	path := filepath.Join(s.Root, generationFile)
	err := security.AppendPrivateFile(path, []byte{'.'})
	if errors.Is(err, fs.ErrNotExist) {
		err = s.createGeneration(path)
	}
	if err != nil {
		return errStoreUnusable.With(err, "record the store write")
	}
	return nil
}

// createGeneration creates the generation file with a new epoch and one
// write, through a temporary file in the lock directory that a purge
// deletes with any a crash left; when the file exists it appends the write.
func (s *Store) createGeneration(path string) error {
	content := make([]byte, GenerationEpochLen+1)
	if _, err := rand.Read(content[:GenerationEpochLen]); err != nil {
		return err
	}
	content[GenerationEpochLen] = '.'
	tmpDir := filepath.Join(s.Root, LocksDir)
	base, follow := s.StateRoot()
	if err := security.EnsurePrivateDir(base, tmpDir, follow); err != nil {
		return err
	}
	err := security.CreatePrivateFileOnce(path, tmpDir, content)
	if errors.Is(err, fs.ErrExist) {
		return security.AppendPrivateFile(path, []byte{'.'})
	}
	return err
}

// bumpAfter is bumpGeneration deferred by a writer whose result is *err. It
// bumps whatever the write's outcome, since a write that failed partway may
// still have changed a file, and keeps the write's error first.
func (s *Store) bumpAfter(err *error) {
	if bumpErr := s.bumpGeneration(); *err == nil {
		*err = bumpErr
	}
}

// ErrStoreBusy means PurgeDevices holds the store lock.
var ErrStoreBusy = errcode.New(errcode.StoreBusy)

// shareStore takes the store lock shared, waiting up to wait, and returns
// ErrStoreBusy when a purge still holds it then.
func (s *Store) shareStore(ctx context.Context, wait time.Duration) (func(), error) {
	path, err := s.storeLockPath()
	if err != nil {
		return nil, err
	}
	return waitLockFile(ctx, path, true, wait, ErrStoreBusy, s.storeShareAttempt)
}

// tryShareStore is shareStore without waiting.
func (s *Store) tryShareStore() (func(), error) {
	path, err := s.storeLockPath()
	if err != nil {
		return nil, err
	}
	release, held, err := tryLockFile(path, true)
	if err == nil && !held {
		err = ErrStoreBusy
	}
	return release, err
}

// LockDir creates ref's lock directory and returns its path. Every lock file
// of the credential lives there, not in the credential directory, and is
// held only under a shared hold of the store lock. Only PurgeDevices, holding
// that lock exclusively, deletes the directory, so no lock file is deleted
// while a holder could have it open.
func (s *Store) LockDir(ref Ref) (string, error) { return s.lockDirAt(ref.Path()) }

// lockDirAt creates the lock directory of the credential at rel, a path
// relative to Root, and returns it. The directory is named by the SHA-256 of
// rel in slash form, so the lock files left behind after a credential is
// deleted name no team or device.
func (s *Store) lockDirAt(rel string) (string, error) {
	sum := sha256.Sum256([]byte(filepath.ToSlash(rel)))
	dir := filepath.Join(s.Root, LocksDir, hex.EncodeToString(sum[:]))
	base, follow := s.StateRoot()
	if err := security.EnsurePrivateDir(base, dir, follow); err != nil {
		return "", errStoreUnusable.With(err, "create the lock directory "+dir)
	}
	return dir, nil
}

// lockFileAt creates the lock directory of the credential at rel and returns
// the path of its lock file name.
func (s *Store) lockFileAt(rel, name string) (string, error) {
	dir, err := s.lockDirAt(rel)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, name), nil
}

// Resolve returns the one credential a selector names. An ambiguous selector
// is an error.
func (s *Store) Resolve(sel Selector) (Ref, error) {
	all, err := s.List()
	if err != nil {
		return Ref{}, err
	}
	return resolveIn(sel, all)
}

// ListConsumers is List without device credentials: what access may present.
func (s *Store) ListConsumers() ([]Ref, error) {
	all, err := s.List()
	if err != nil {
		return nil, err
	}
	consumers := all[:0]
	for _, ref := range all {
		if ref.Kind != KindDevice {
			consumers = append(consumers, ref)
		}
	}
	return consumers, nil
}

// ResolveConsumer is Resolve among the credentials access may present. A
// selector naming the device kind is refused with ErrDeviceCredential.
func (s *Store) ResolveConsumer(sel Selector) (Ref, error) {
	if sel.Kind == KindDevice {
		return Ref{}, ErrDeviceCredential
	}
	consumers, err := s.ListConsumers()
	if err != nil {
		return Ref{}, err
	}
	return resolveIn(sel, consumers)
}

func resolveIn(sel Selector, all []Ref) (Ref, error) {
	var found []Ref
	for _, ref := range all {
		if sel.Matches(ref) {
			found = append(found, ref)
		}
	}
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		if len(all) == 0 {
			return Ref{}, errcode.New(errcode.NoCredential).With(nil, "")
		}
		return Ref{}, errcode.New(errcode.NoMatchingCredential).With(nil, "this machine holds:\n"+indentRefs(all))
	default:
		return Ref{}, errcode.New(errcode.CredentialsAmbiguous).With(nil, "candidates:\n"+indentRefs(found))
	}
}

// Load reads one credential without a lock. A commit between its read of
// meta.json and of the files it names (commitCurrent sweeps the old serial's
// files after the new meta.json) fails the second read, so Load reads
// meta.json again and, when it names another serial, retries once.
func (s *Store) Load(ref Ref) (*Material, error) {
	dir := s.dir(ref)
	if err := s.trusted(dir); err != nil {
		return nil, errUnreadable.With(err, ref.String())
	}

	metaPath := filepath.Join(dir, metaFile)
	meta, err := readMeta(metaPath)
	if err != nil {
		return nil, errUnreadable.With(err, ref.String())
	}
	if s.afterLoadMeta != nil {
		s.afterLoadMeta()
	}
	m, err := loadMaterial(dir, meta)
	if err != nil {
		again, metaErr := readMeta(metaPath)
		if metaErr != nil || again.Serial == meta.Serial {
			return nil, errUnreadable.With(err, ref.String())
		}
		if m, err = loadMaterial(dir, again); err != nil {
			return nil, errUnreadable.With(err, ref.String())
		}
	}
	return m, nil
}

// PinnedRoot returns the pinned signing root in ref's meta.json, or "" when
// no credential is stored for ref.
func (s *Store) PinnedRoot(ref Ref) (string, error) {
	dir := s.dir(ref)
	if err := s.trusted(dir); err != nil {
		return "", errUnreadable.With(err, ref.String())
	}
	meta, err := readMeta(filepath.Join(dir, metaFile))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", errUnreadable.With(err, ref.String())
	}
	return meta.SigningRoot, nil
}

// loadMaterial reads the key and certificate files meta names.
func loadMaterial(dir string, meta Meta) (*Material, error) {
	key, err := loadKey(dir, meta.Key)
	if err != nil {
		return nil, err
	}
	certPEM, err := security.ReadPrivateFile(filepath.Join(dir, meta.Cert))
	if err != nil {
		return nil, fmt.Errorf("read certificate: %w", err)
	}
	return &Material{CertPEM: certPEM, Key: key, Meta: meta}, nil
}

// trusted runs the read-only form of the walk Save does before writing.
// fs.ErrNotExist passes so the read that follows reports it.
func (s *Store) trusted(dir string) error {
	base, follow := s.StateRoot()
	err := security.CheckPrivateDir(base, dir, follow)
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// Save writes a credential and returns its Ref; the path and Meta's identity
// fields come from the certificate. The certificate and key go to
// serial-named files first and meta.json commits them, so a crash cannot pair
// a new key with the old certificate. Save replaces the whole credential,
// dropping a pending device renewal, since a new enrolment revokes every
// earlier certificate of the device. m.DeviceKeys is the caller's to pass to
// TicketKeys.Replace. It waits up to saveLockWait for a renewal in flight,
// then returns ErrRenewalInProgress, or ctx.Err() when ctx ends first.
func (s *Store) Save(ctx context.Context, m Material) (Ref, error) {
	ref, err := completeMeta(&m, true)
	if err != nil {
		return Ref{}, err
	}
	release, err := s.waitLock(ctx, ref, saveLockWait)
	if err != nil {
		return Ref{}, err
	}
	defer release()
	// Created under the lock: a Remove holding it deletes the
	// whole directory before this Save can use it.
	dir, err := s.ensureCredentialDir(ref)
	if err != nil {
		return ref, err
	}
	if err := s.commitCurrent(dir, &m); err != nil {
		return ref, err
	}
	return ref, nil
}

// SaveIssued is Save for material a spent one-time secret (join token, setup
// token, login approval) produced. The secret is spent, so cancelling ctx (a
// signal) does not abandon the save; saveLockWait still bounds the wait.
func (s *Store) SaveIssued(ctx context.Context, m Material) (Ref, error) {
	return s.Save(context.WithoutCancel(ctx), m)
}

// saveLocked is Save for a caller that already holds the renewal lock. m.Meta
// is completed in place, so the caller's Material names the files as stored.
func (s *Store) saveLocked(m *Material) (Ref, error) {
	ref, dir, err := s.prepare(m)
	if err != nil {
		return Ref{}, err
	}
	return ref, s.commitCurrent(dir, m)
}

// commitCurrent writes m's files and commits them as the current credential.
// pending.json is removed before meta.json is written: a crash between them
// leaves the previous credential current with nothing pending, never a
// pending certificate beside a credential it was not renewed from.
func (s *Store) commitCurrent(dir string, m *Material) (err error) {
	defer s.bumpAfter(&err)
	if err := writeKeyMaterial(dir, m); err != nil {
		return err
	}
	if err := removeIfExists(filepath.Join(dir, pendingFile)); err != nil {
		return err
	}
	if err := writeMeta(dir, metaFile, m.Meta); err != nil {
		return err
	}
	s.sweep(dir, m.Meta.Cert, m.Meta.Key.File)
	return nil
}

// prepare completes m.Meta from the certificate and creates the credential
// directory. It writes no credential file. The caller holds the renewal lock.
func (s *Store) prepare(m *Material) (Ref, string, error) {
	ref, err := completeMeta(m, false)
	if err != nil {
		return Ref{}, "", err
	}
	dir, err := s.ensureCredentialDir(ref)
	return ref, dir, err
}

// completeMeta completes m.Meta from the certificate and returns its Ref.
// With enrol (Save: a device credential saved whole is an enrolment) it
// draws a device's enrolment value; a renewal keeps the one it carries.
func completeMeta(m *Material, enrol bool) (Ref, error) {
	leaf, err := leafOf(m.CertPEM)
	if err != nil {
		return Ref{}, err
	}
	ref, err := RefFromCert(leaf)
	if err != nil {
		return Ref{}, err
	}
	if !ref.valid() {
		return Ref{}, fmt.Errorf("certificate yields an unusable credential ref (%+v)", ref)
	}
	// The certificate's identity overrides the caller's values.
	m.Meta.Team, m.Meta.Kind, m.Meta.Identity = ref.Team, ref.Kind, ref.Identity
	m.Meta.SpiffeID = SpiffeURI(leaf)
	m.Meta.Serial = leaf.SerialNumber.Text(16)
	m.Meta.NotAfter = leaf.NotAfter.UTC()
	m.Meta.Key = m.Key.Ref()
	m.Meta.UpdatedAt = time.Now().UTC()
	if enrol && ref.Kind == KindDevice {
		m.Meta.Enrolment = NewEnrolment()
	}

	// The serial is a path component. Text(16) is hex and always valid.
	if !validPathComponent(m.Meta.Serial) {
		return Ref{}, fmt.Errorf("certificate serial %q is not usable as a filename", m.Meta.Serial)
	}
	m.Meta.Cert = "cert-" + m.Meta.Serial + ".pem"
	m.Meta.Key.File = "key-" + m.Meta.Serial + ".pem"

	// Validate before writing, since readMeta refuses an invalid record.
	if err := m.Meta.validate(); err != nil {
		return Ref{}, fmt.Errorf("refusing to store an unusable credential record: %w", err)
	}
	return ref, nil
}

func (s *Store) ensureCredentialDir(ref Ref) (string, error) {
	dir := s.dir(ref)
	base, follow := s.StateRoot()
	if err := security.EnsurePrivateDir(base, dir, follow); err != nil {
		return "", err
	}
	return dir, nil
}

// writeKeyMaterial writes m's certificate and key under the names prepare
// chose. They are unused until a metadata file references them.
func writeKeyMaterial(dir string, m *Material) error {
	pk, ok := m.Key.(persistentKey)
	if !ok {
		return errors.New("credential key cannot be written to disk")
	}
	keyPEM, err := pk.marshal()
	if err != nil {
		return err
	}
	if err := security.WritePrivateFileAtomic(filepath.Join(dir, m.Meta.Cert), m.CertPEM); err != nil {
		return err
	}
	return security.WritePrivateFileAtomic(filepath.Join(dir, m.Meta.Key.File), keyPEM)
}

// writeMeta commits meta as the named metadata file.
func writeMeta(dir, name string, meta Meta) error {
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return fmt.Errorf("encode identity metadata: %w", err)
	}
	return security.WritePrivateFileAtomic(filepath.Join(dir, name), append(raw, '\n'))
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", path, err)
	}
	return nil
}

// sweep removes serial-named files no metadata file references. Errors are
// ignored because leftover files are unused.
func (s *Store) sweep(dir string, keep ...string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if slices.Contains(keep, name) {
			continue
		}
		if strings.HasPrefix(name, "cert-") || strings.HasPrefix(name, "key-") {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
}

// validPathComponent reports whether s is safe as a credential file name.
func validPathComponent(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	return !strings.ContainsAny(s, `/\:`)
}

// Dir is where a Ref's files live, for messages that tell an operator what was
// written and where.
func (s *Store) Dir(ref Ref) string { return s.dir(ref) }

// TLSCertificate returns the chain to present with the key as a crypto.Signer.
func (m *Material) TLSCertificate() (*tls.Certificate, error) {
	leaf, err := leafOf(m.CertPEM)
	if err != nil {
		return nil, err
	}
	cert := &tls.Certificate{PrivateKey: m.Key, Leaf: leaf}
	for rest := m.CertPEM; len(rest) > 0; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			cert.Certificate = append(cert.Certificate, block.Bytes)
		}
	}
	if len(cert.Certificate) == 0 {
		return nil, errors.New("credential holds no certificate")
	}
	// A mismatched key would fail later as an opaque bad_certificate alert.
	signer, ok := m.Key.(interface{ Public() crypto.PublicKey })
	if !ok {
		return nil, errors.New("credential key cannot report its public half")
	}
	matches, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok {
		return nil, fmt.Errorf("certificate carries an unsupported public key type %T", leaf.PublicKey)
	}
	if !matches.Equal(signer.Public()) {
		remedy := "obtain it again with `localport setup <TOKEN>` or `localport login`"
		if m.Meta.Kind == KindDevice {
			remedy = errcode.NewJoinCommand
		}
		return nil, fmt.Errorf("the stored key does not match the stored certificate (serial %s): the credential is unusable; %s", m.Meta.Serial, remedy)
	}
	return cert, nil
}

// readMeta reads and validates a metadata file, checked as the key file is.
func readMeta(path string) (Meta, error) {
	raw, err := security.ReadPrivateFile(path)
	if err != nil {
		return Meta{}, fmt.Errorf("read identity metadata: %w", err)
	}
	var meta Meta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return Meta{}, fmt.Errorf("parse identity metadata: %w", err)
	}
	if err := meta.validate(); err != nil {
		return Meta{}, fmt.Errorf("%s: %w", path, err)
	}
	return meta, nil
}

// validate refuses incomplete or unknown metadata. encoding/json leaves
// missing fields at zero, so a truncated meta.json still parses.
func (m Meta) validate() error {
	switch {
	case m.Identity == "":
		return errors.New("identity metadata names no identity")
	case m.Team == "":
		return errors.New("identity metadata names no team")
	case !m.Kind.Valid():
		return fmt.Errorf("identity metadata has unknown kind %q", m.Kind)
	case !m.Source.Valid():
		return fmt.Errorf("identity metadata has unknown source %q", m.Source)
	case m.NotAfter.IsZero():
		return errors.New("identity metadata has no expiry")
	case m.RenewAfter != nil && !m.Source.Renewable():
		return fmt.Errorf("identity metadata for a %s credential carries a renewal deadline", m.Source)
	case !validPathComponent(m.Cert):
		return fmt.Errorf("identity metadata names an unusable certificate file %q", m.Cert)
	case !validPathComponent(m.Key.File):
		return fmt.Errorf("identity metadata names an unusable key file %q", m.Key.File)
	case m.Device != nil && m.Kind != KindDevice:
		return fmt.Errorf("identity metadata for a %s credential carries device details", m.Kind)
	case m.Kind == KindDevice && !ValidEnrolment(m.Enrolment):
		return errors.New("device identity metadata names no valid enrolment")
	case m.Kind != KindDevice && m.Enrolment != "":
		return fmt.Errorf("identity metadata for a %s credential names an enrolment", m.Kind)
	}
	return nil
}

// enrolmentBytes is the size of an enrolment value before encoding.
const enrolmentBytes = 16

// NewEnrolment returns enrolmentBytes random bytes in unpadded base64url.
func NewEnrolment() string {
	b := make([]byte, enrolmentBytes)
	// crypto/rand.Read never returns an error; it crashes the program
	// when the system's randomness fails.
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// ValidEnrolment reports whether s has the form NewEnrolment returns.
func ValidEnrolment(s string) bool {
	b, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && len(b) == enrolmentBytes
}

func refFromMeta(m Meta) (Ref, error) {
	ref := Ref{Team: m.Team, Kind: m.Kind, Identity: m.Identity}
	if !ref.valid() {
		return Ref{}, fmt.Errorf("incomplete identity metadata for team %q", m.Team)
	}
	return ref, nil
}

func indentRefs(refs []Ref) string {
	lines := make([]string, len(refs))
	for i, r := range refs {
		lines[i] = "    " + r.String()
	}
	return strings.Join(lines, "\n")
}
