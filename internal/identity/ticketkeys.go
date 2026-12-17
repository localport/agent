package identity

import (
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/security"
)

// ErrTicketKeysBusy means another process held the identity's key lock for
// longer than keysLockWait.
var ErrTicketKeysBusy = errcode.New(errcode.TicketKeysBusy)

// ErrTicketKeysUnreadable refuses a ticket_keys.json it cannot trust or decode.
var ErrTicketKeysUnreadable = errcode.New(errcode.TicketKeysUnreadable)

// ErrRecordingKeyDropped means Load found a recording key in ticket_keys.json
// that does not parse: the session CA keys loaded, the recording key was
// skipped, and the next Replace (key fetch or renewal) writes a valid one.
var ErrRecordingKeyDropped = errors.New("the stored team recording key does not parse and was skipped")

// ticketKeysRemedy is the remedy of an unreadable ticket_keys.json. The file
// holds the pinned team signing root, so a lost file needs a new enrolment.
const ticketKeysRemedy = "make ticket_keys.json owner-only; if it is malformed, owned by another user or not a regular file, " + errcode.NewJoinCommand + " and enrol the device again"

// keysLockWait bounds the wait for .keys.lock, whose holders do file I/O only.
const keysLockWait = 10 * time.Second

// ticketKIDPattern is the kid grammar of the control plane's session CA keys.
var ticketKIDPattern = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

// receiptKIDPattern is the kid grammar of a team receipt key: the key's id, a
// canonical lowercase UUID.
var receiptKIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Key set count caps, checked on every set received or read. They sit above
// what the API emits (at most 32 session CA keys, the receipt keys of the
// rotation cap, at most 1024 revoked kids) and keep one device's material
// far below the launcher's monitor message bound.
const (
	maxCAKeys      = 64
	maxReceiptKeys = 64
	maxRevokedKIDs = 1024
)

func checkKeyCounts(ca, receipt, revoked int) error {
	switch {
	case ca > maxCAKeys:
		return fmt.Errorf("%d session CA keys, more than %d", ca, maxCAKeys)
	case receipt > maxReceiptKeys:
		return fmt.Errorf("%d receipt keys, more than %d", receipt, maxReceiptKeys)
	case revoked > maxRevokedKIDs:
		return fmt.Errorf("%d revoked kids, more than %d", revoked, maxRevokedKIDs)
	}
	return nil
}

// ErrNotDeviceIdentity means a session CA key store was asked for a ref that is
// not a valid device identity; only devices hold session CA keys.
var ErrNotDeviceIdentity = errors.New("only a device identity holds session CA keys")

// ErrKeySetStale means a key set carries a lower version than the stored one.
var ErrKeySetStale = errcode.New(errcode.KeySetStale)

// TicketKeys is a device identity's team key set in ticket_keys.json beside
// meta.json: the session CA keys that sign SSH user certificates, revoked
// kids, the recording key, receipt keys, the set's version and the pinned
// team signing root. Only verified sets replace it; a kid absent from the set
// or revoked is refused. A stored set stays in use after its document
// expires: expiry applies at receipt only.
//
// Kids the edge reports revoked in a RegisterAck are hints kept in memory
// only, since the edge has no authority over the set: a hinted kid is refused
// until a control plane set requested after the hint settles it, or for at
// most suspectTTL. A caller reads HintMark before its request, and Replace
// settles only the hints given at or before it.
//
// Writers hold writeMu, then .keys.lock, and re-read the file under both, so
// writers in any process never lose a write. A holder of .renew.lock may take
// .keys.lock, never the reverse.
//
// Get it from Store.TicketKeys: one instance per identity directory and
// Store, so a process shares locks and memory only through one Store.
type TicketKeys struct {
	store *Store
	ref   Ref
	dir   string

	// writeMu queues this process's writers, so they do not poll .keys.lock.
	writeMu sync.Mutex

	// mu guards the in-memory view below. It is never held across I/O.
	mu           sync.RWMutex
	keys         map[string]ed25519.PublicKey
	receiptKeys  map[string]ed25519.PublicKey
	recordingKey heldRecordingKey
	version      uint64
	suspects     map[string]suspect
	hintSeq      uint64
	// now replaces time.Now. Tests set it.
	now func() time.Time

	// afterRead, when set, runs after Load or a writer has read the file and
	// before it writes or publishes. Tests hold one there.
	afterRead func()
}

// ticketKeysRecord is ticket_keys.json.
type ticketKeysRecord struct {
	Version      uint64      `json:"version"`
	SigningRoot  string      `json:"signing_root"`
	Keys         []TicketKey `json:"keys"`
	RevokedKIDs  []string    `json:"revoked_kids"`
	RecordingKey string      `json:"recording_key"`
	ReceiptKeys  []TicketKey `json:"receipt_keys"`
}

// A suspect is a held kid the edge named revoked: when it was last hinted and
// the hint sequence number of that hint.
type suspect struct {
	at  time.Time
	seq uint64
}

// heldKeys is the decoded record: session CA keys without the revoked kids,
// receipt keys, the recording key and the set's version.
type heldKeys struct {
	ca, receipt map[string]ed25519.PublicKey
	recording   heldRecordingKey
	version     uint64
}

const (
	// suspectTTL bounds how long a hint refuses a kid when no control plane
	// set settles it, as while the control plane is unreachable.
	suspectTTL = 15 * time.Minute
	// maxSuspects bounds the hints held; the oldest is dropped first.
	maxSuspects = 64
)

// heldRecordingKey is the decoded team recording public key and its SHA-256;
// raw is nil when no key is held.
type heldRecordingKey struct {
	raw []byte
	sum [sha256.Size]byte
}

// TicketKeys returns the device identity's key store, the same instance on
// every call to this Store. It does no I/O; call Load to read the file. A ref
// that is not a valid device identity returns ErrNotDeviceIdentity.
func (s *Store) TicketKeys(ref Ref) (*TicketKeys, error) {
	if ref.Kind != KindDevice || !ref.valid() {
		return nil, fmt.Errorf("%w: %s", ErrNotDeviceIdentity, security.SanitizeDisplay(ref.String()))
	}
	dir := s.dir(ref)
	s.ticketKeysMu.Lock()
	defer s.ticketKeysMu.Unlock()
	if tk, ok := s.ticketKeys[dir]; ok {
		return tk, nil
	}
	if s.ticketKeys == nil {
		s.ticketKeys = make(map[string]*TicketKeys)
	}
	tk := &TicketKeys{
		store:       s,
		ref:         ref,
		dir:         dir,
		keys:        map[string]ed25519.PublicKey{},
		receiptKeys: map[string]ed25519.PublicKey{},
		suspects:    map[string]suspect{},
		now:         time.Now,
	}
	s.ticketKeys[dir] = tk
	return tk, nil
}

// Path is the identity's ticket_keys.json.
func (t *TicketKeys) Path() string { return filepath.Join(t.dir, ticketKeysFile) }

// forgetTicketKeys drops a removed identity directory's instance, so a later
// enrolment into the directory starts from its files.
func (s *Store) forgetTicketKeys(dir string) {
	s.ticketKeysMu.Lock()
	defer s.ticketKeysMu.Unlock()
	delete(s.ticketKeys, dir)
}

// Load reads ticket_keys.json into memory. An absent file is an empty set; a
// file it cannot read returns ErrTicketKeysUnreadable and leaves memory
// unchanged. A recording key that does not parse is skipped: the session CA
// keys load, the recording key held before (if any) stays, and Load returns
// ErrRecordingKeyDropped for the caller to log.
func (t *TicketKeys) Load() error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	_, held, err := t.read()
	dropped := errors.Is(err, ErrRecordingKeyDropped)
	if err != nil && !dropped {
		return err
	}
	if t.afterRead != nil {
		t.afterRead()
	}
	t.mu.Lock()
	if dropped {
		held.recording = t.recordingKey
	}
	t.publishLocked(held)
	t.mu.Unlock()
	return err
}

// Pin returns the pin of the stored team signing root, read from the file;
// it is empty when no root is stored. Key fetch and renewal verify their
// answers from it.
func (t *TicketKeys) Pin() (string, error) {
	rec, _, err := t.read()
	if err != nil && !errors.Is(err, ErrRecordingKeyDropped) {
		return "", err
	}
	if rec.SigningRoot == "" {
		return "", nil
	}
	root, err := ParseRootKey(rec.SigningRoot)
	if err != nil {
		return "", err
	}
	return Pin(root), nil
}

// ReceiptKey returns the receipt public key kid names in the held set. It
// reads memory only and is safe for concurrent use.
func (t *TicketKeys) ReceiptKey(kid string) (ed25519.PublicKey, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	pub, ok := t.receiptKeys[kid]
	return pub, ok
}

// RecordingKey returns a copy of the team recording public key (the bytes of
// an X-Wing hpke.PublicKey) and its SHA-256. ok is false when no key is held.
// It reads memory only and is safe for concurrent use.
func (t *TicketKeys) RecordingKey() (key []byte, sum [sha256.Size]byte, ok bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.recordingKey.raw == nil {
		return nil, sum, false
	}
	return slices.Clone(t.recordingKey.raw), t.recordingKey.sum, true
}

// Lookup returns the verification key for kid; a kid under a live hint is
// refused. It reads memory only and is safe for concurrent use.
func (t *TicketKeys) Lookup(kid string) (ed25519.PublicKey, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if s, hinted := t.suspects[kid]; hinted && t.now().Sub(s.at) < suspectTTL {
		return nil, false
	}
	pub, ok := t.keys[kid]
	return pub, ok
}

// CAKeys returns the session CA keys that sign SSH user certificates: every
// held key whose kid is not under a live hint. It reads memory only and is
// safe for concurrent use.
func (t *TicketKeys) CAKeys() []ed25519.PublicKey {
	t.mu.RLock()
	defer t.mu.RUnlock()
	now := t.now()
	keys := make([]ed25519.PublicKey, 0, len(t.keys))
	for kid, pub := range t.keys {
		if s, hinted := t.suspects[kid]; hinted && now.Sub(s.at) < suspectTTL {
			continue
		}
		keys = append(keys, pub)
	}
	return keys
}

// HintMark returns the hint sequence number. Read it before a request whose
// key set is passed to Replace. It is not the key set's version.
func (t *TicketKeys) HintMark() uint64 {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.hintSeq
}

// Hint records kids the edge named revoked. A kid not in the held set is
// ignored. added reports whether a held kid is now under a hint, which the
// caller answers with a key fetch. A malformed kid refuses the whole list.
func (t *TicketKeys) Hint(kids []string) (added bool, err error) {
	for _, kid := range kids {
		if !ticketKIDPattern.MatchString(kid) {
			return false, fmt.Errorf("revoked ticket kid %q is not a kid", security.SanitizeDisplay(kid))
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	t.hintSeq++
	for _, kid := range kids {
		if _, held := t.keys[kid]; !held {
			continue
		}
		t.suspects[kid] = suspect{at: now, seq: t.hintSeq}
		added = true
	}
	for len(t.suspects) > maxSuspects {
		oldest := ""
		for kid, s := range t.suspects {
			if oldest == "" || s.at.Before(t.suspects[oldest].at) {
				oldest = kid
			}
		}
		delete(t.suspects, oldest)
	}
	return added, nil
}

// Replace makes set, from a verified answer (keySetAnswer.verify), the
// identity's key set and settles the hints given at or before hintMark, read
// before set was requested. It never merges: a kid absent from set leaves.
// It keeps the held set and refuses a set with an unusable key, kid or root
// (errcode.ControlPlaneAnswer), with no root or a root that is not the stored one
// and was not verified from its pin (ErrSigningRootUntrusted), or with a
// lower version (ErrKeySetStale). An equal version under the same root writes
// nothing. It waits up to keysLockWait, and ctx, for another writer.
func (t *TicketKeys) Replace(ctx context.Context, hintMark uint64, set DeviceKeys) error {
	return t.replace(ctx, keysLockWait, hintMark, set, false)
}

// ReplaceAtEnrolment is Replace for the set an enrolment returned, verified
// from the join token's pin. That pin is a new trust anchor, so the set
// replaces the held one whatever its root; otherwise a re-enrolment after a
// rotation older than the root chain window would keep a root no later set
// verifies from. Versions are per team and only increase across roots
// (rollback protection, as in TUF), so a newer held set is kept and
// ErrKeySetStale returned. Enrolment holds no hints, so it settles none.
func (t *TicketKeys) ReplaceAtEnrolment(ctx context.Context, set DeviceKeys) error {
	return t.replace(ctx, keysLockWait, 0, set, true)
}

// replace is Replace, or with anchor ReplaceAtEnrolment, waiting up to
// lockWait for the store and key locks together; past it, it returns
// ErrStoreBusy or ErrTicketKeysBusy.
func (t *TicketKeys) replace(ctx context.Context, lockWait time.Duration, hintMark uint64, set DeviceKeys, anchor bool) error {
	if err := set.validate(); err != nil {
		return errAnswer.With(err, "key set")
	}
	if set.SigningRoot == "" {
		return ErrSigningRootUntrusted.With(nil, "the key set names no signing root")
	}
	rec := recordOf(set)
	held, err := decodeRecord(rec)
	if err != nil {
		return errAnswer.With(err, "key set")
	}

	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	release, err := t.store.lockCredential(ctx, t.ref.Path(), ticketKeysLockFile, lockWait, ErrTicketKeysBusy, nil)
	if err != nil {
		return err
	}
	defer release()

	// A dropped recording key is what this write repairs.
	cur, curHeld, err := t.read()
	dropped := errors.Is(err, ErrRecordingKeyDropped)
	if err != nil && !dropped {
		return err
	}
	if t.afterRead != nil {
		t.afterRead()
	}
	if !anchor && cur.SigningRoot != "" && cur.SigningRoot != set.SigningRoot {
		root, err := ParseRootKey(cur.SigningRoot)
		if err != nil {
			return err
		}
		if set.walkedFrom != Pin(root) {
			return ErrSigningRootUntrusted.With(nil, "the key set's signing root does not chain from the stored one")
		}
	}
	if set.Version < cur.Version {
		return ErrKeySetStale.With(nil, fmt.Sprintf("version %d is older than the stored %d", set.Version, cur.Version))
	}
	// Versions count content changes, so an equal version is the held set.
	wrote := false
	if !dropped && cur.SigningRoot == set.SigningRoot && cur.Version == set.Version {
		held = curHeld
	} else if err := writeTicketKeys(t.dir, rec); err != nil {
		return err
	} else {
		wrote = true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.publishLocked(held)
	for kid, s := range t.suspects {
		if _, kept := held.ca[kid]; !kept || s.seq <= hintMark {
			delete(t.suspects, kid)
		}
	}
	if wrote {
		// Still under the key lock; the set is published here either way.
		return t.store.bumpGeneration()
	}
	return nil
}

// recordOf is the file record of set; absent lists are stored empty.
func recordOf(set DeviceKeys) ticketKeysRecord {
	return ticketKeysRecord{
		Version:      set.Version,
		SigningRoot:  set.SigningRoot,
		Keys:         nonNil(set.TicketKeys),
		RevokedKIDs:  nonNil(set.RevokedKIDs),
		RecordingKey: set.RecordingKey,
		ReceiptKeys:  nonNil(set.ReceiptKeys),
	}
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// publishLocked makes held the in-memory view. The caller holds mu.
func (t *TicketKeys) publishLocked(held heldKeys) {
	t.keys = held.ca
	t.receiptKeys = held.receipt
	t.recordingKey = held.recording
	t.version = held.version
}

// read returns the validated file and its decoded keys; an absent file is an
// empty record. The directory passes the credential's trust checks. Every
// refusal wraps ErrTicketKeysUnreadable; a recording key that does not parse
// instead returns the rest with an error wrapping ErrRecordingKeyDropped.
func (t *TicketKeys) read() (ticketKeysRecord, heldKeys, error) {
	empty := heldKeys{ca: map[string]ed25519.PublicKey{}, receipt: map[string]ed25519.PublicKey{}}
	if err := t.store.trusted(t.dir); err != nil {
		return ticketKeysRecord{}, heldKeys{}, ErrTicketKeysUnreadable.With(err, "")
	}
	raw, err := security.ReadPrivateFile(filepath.Join(t.dir, ticketKeysFile))
	if errors.Is(err, fs.ErrNotExist) {
		return ticketKeysRecord{}, empty, nil
	}
	if err != nil {
		return ticketKeysRecord{}, heldKeys{}, ErrTicketKeysUnreadable.With(err, "")
	}
	var rec ticketKeysRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return ticketKeysRecord{}, heldKeys{}, ErrTicketKeysUnreadable.With(err, "parse")
	}
	held, err := decodeRecord(rec)
	if errors.Is(err, ErrRecordingKeyDropped) {
		return rec, held, err
	}
	if err != nil {
		return ticketKeysRecord{}, heldKeys{}, ErrTicketKeysUnreadable.With(err, "")
	}
	return rec, held, nil
}

// decodeRecord decodes and checks rec. A recording key that does not parse
// returns the other keys and an error wrapping ErrRecordingKeyDropped.
func decodeRecord(rec ticketKeysRecord) (heldKeys, error) {
	if err := checkKeyCounts(len(rec.Keys), len(rec.ReceiptKeys), len(rec.RevokedKIDs)); err != nil {
		return heldKeys{}, err
	}
	ca, err := parseTicketKeys(rec.Keys, ticketKIDPattern)
	if err != nil {
		return heldKeys{}, err
	}
	receipt, err := parseTicketKeys(rec.ReceiptKeys, receiptKIDPattern)
	if err != nil {
		return heldKeys{}, fmt.Errorf("receipt keys: %w", err)
	}
	for _, kid := range rec.RevokedKIDs {
		if !ticketKIDPattern.MatchString(kid) {
			return heldKeys{}, fmt.Errorf("revoked kid %q is not a kid", security.SanitizeDisplay(kid))
		}
		delete(ca, kid)
	}
	if rec.SigningRoot != "" {
		if _, err := ParseRootKey(rec.SigningRoot); err != nil {
			return heldKeys{}, err
		}
	}
	held := heldKeys{ca: ca, receipt: receipt, version: rec.Version}
	if held.recording, err = parseRecordingKey(rec.RecordingKey); err != nil {
		return held, fmt.Errorf("%w: %w", ErrRecordingKeyDropped, err)
	}
	return held, nil
}

func writeTicketKeys(dir string, rec ticketKeysRecord) error {
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("encode session CA keys: %w", err)
	}
	return security.WritePrivateFileAtomic(filepath.Join(dir, ticketKeysFile), append(raw, '\n'))
}

// parseTicketKeys decodes keys, refusing a duplicate kid, a kid kidPattern
// does not match, or a key that is not 32 bytes of unpadded base64url.
func parseTicketKeys(keys []TicketKey, kidPattern *regexp.Regexp) (map[string]ed25519.PublicKey, error) {
	pubs := make(map[string]ed25519.PublicKey, len(keys))
	for _, k := range keys {
		if !kidPattern.MatchString(k.KID) {
			return nil, fmt.Errorf("key kid %q is not a kid", security.SanitizeDisplay(k.KID))
		}
		if _, dup := pubs[k.KID]; dup {
			return nil, fmt.Errorf("key kid %q appears twice", k.KID)
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(k.PublicKey)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("key %q is not an Ed25519 public key", k.KID)
		}
		pubs[k.KID] = ed25519.PublicKey(raw)
	}
	return pubs, nil
}

// parseRecordingKey decodes the team recording key: unpadded base64url of an
// X-Wing (MLKEM768X25519) public key. An empty string holds no key.
func parseRecordingKey(encoded string) (heldRecordingKey, error) {
	if encoded == "" {
		return heldRecordingKey{}, nil
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return heldRecordingKey{}, errors.New("recording key is not unpadded base64url")
	}
	if _, err := hpke.MLKEM768X25519().NewPublicKey(raw); err != nil {
		return heldRecordingKey{}, errors.New("recording key is not an X-Wing public key")
	}
	return heldRecordingKey{raw: raw, sum: sha256.Sum256(raw)}, nil
}
