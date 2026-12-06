package identity

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"testing"
	"time"
)

// This file bridges the package's internals and test fixtures to its
// external tests (package identity_test), which run the device lifecycle
// over the launcher's real store holder. It is compiled into the test
// binary only.

// Store internals.

const (
	MetaFile         = metaFile
	PendingFile      = pendingFile
	TicketKeysFile   = ticketKeysFile
	TicketKeysRemedy = ticketKeysRemedy
)

// TicketKeysRecord is the decoded ticket_keys.json.
type TicketKeysRecord = ticketKeysRecord

var TryLockFile = tryLockFile

func (s *Store) StoreLockPath() (string, error) { return s.storeLockPath() }

func (s *Store) MustTicketKeys(ref Ref) *TicketKeys { return s.mustTicketKeys(ref) }

// SetBetweenPairReads sets the hook DeviceCerts runs between its reads of
// the current and the pending credential.
func (s *Store) SetBetweenPairReads(f func()) { s.betweenPairReads = f }

// SetSleep replaces Run's sleeps.
func (r *Renewer) SetSleep(f func(context.Context, time.Duration) bool) { r.sleep = f }

func (k *TicketKeys) Loaded(tb testing.TB) TicketKeysRecord { return k.loaded(tb) }

// Renewer and registrar internals.

const (
	CodeCertExpired       = codeCertExpired
	CodeDeviceCertRefused = codeDeviceCertRefused
)

var RenewalDue = renewalDue

func (r *Renewer) Schedule() (cur, effective Meta, err error) { return r.schedule() }

// Key refresher internals.

const (
	KeyFetchNonceSize = keyFetchNonceSize
	KeyRefreshFloor   = keyRefreshFloor
	MinKeyRetry       = minKeyRetry
)

// KeyClock is the clock a refresher schedules its fetches by.
type KeyClock = keyClock

// SetClock replaces the refresher's clock before Run.
func (r *KeyRefresher) SetClock(c KeyClock) { r.clock = c }

// SetDecided sets the hook Run calls after each scheduling decision.
func (r *KeyRefresher) SetDecided(f func()) { r.decided = f }

// FetchInFlight reports whether the refresher holds a fetch in flight.
func (r *KeyRefresher) FetchInFlight() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.inflight != nil
}

type RoundTripFunc = roundTripFunc

type FakeKeyClock = fakeKeyClock

var NewFakeKeyClock = newFakeKeyClock

// Armed receives the duration of every timer the clock arms.
func (c *fakeKeyClock) Armed() <-chan time.Duration { return c.armed }

var (
	AssertBackoff     = assertBackoff
	AssertRefreshWait = assertRefreshWait
	KeysHandler       = keysHandler
)

// Fixtures.

const DeviceURI = deviceURI

// TestAPIURL is the API URL the fixture credentials name.
const TestAPIURL = testAPIURL

var (
	DeviceRef = deviceRef
	TestKeys  = testKeys
	Tk1       = tk1
	Tk2       = tk2
	Tk3       = tk3
)

type TestCA = testCA

// FileKeyOf is a stored key held in its file, as Store.Save writes it.
func FileKeyOf(key *ecdsa.PrivateKey) Key { return fileKey{key} }

type FileKey = fileKey

func (ca *testCA) Sign(t *testing.T, pub crypto.PublicKey, notBefore, notAfter time.Time) []byte {
	return ca.sign(t, pub, notBefore, notAfter)
}

// SetURI sets the SPIFFE ID ca issues.
func (ca *testCA) SetURI(uri string) { ca.uri = uri }

// CertifyAnotherKey makes ca certify a key other than the requested one.
func (ca *testCA) CertifyAnotherKey() { ca.wrongKey = true }

var (
	AssertKIDs                = assertKIDs
	AssertNoKeysIn            = assertNoKeysIn
	DecodeB64                 = decodeB64
	DeviceTicketKeys          = deviceTicketKeys
	EnrolWith                 = enrolWith
	LeafOf                    = leafOf
	KeySet                    = keySet
	KidsOf                    = kidsOf
	NewServer                 = newServer
	NewTestCA                 = newTestCA
	NextTestVersion           = nextTestVersion
	RefuseWith                = refuseWith
	RenewedDevice             = renewedDevice
	RenewServer               = renewServer
	RenewServerWith           = renewServerWith
	SavedDevice               = savedDevice
	SavedDeviceIn             = savedDeviceIn
	SignedDeviceCert          = signedDeviceCert
	TestKey                   = testKey
	TestRootPin               = encodeB64(testRootPub)
	UntrustDir                = untrustDir
	Verified                  = verified
	Versioned                 = versioned
	WriteUnreadableTicketKeys = writeUnreadableTicketKeys
)

func Ptr[T any](v T) *T { return ptr(v) }

func Within[T any](t *testing.T, ch <-chan T) T { return within(t, ch) }
