package identity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"path/filepath"
	"time"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/security"
)

// A device credential's private key never leaves its store. The store's holder
// (the root launcher for the system store, the agent for an unprivileged one)
// signs with the key and verifies and stores every answer. The device service
// makes the HTTP calls and sees only public material (docs/PROTOCOL.md "Launcher monitor"):
//
//	agent: RenewDevice, FetchDeviceKeys          the requests, with proofs the holder signs
//	holder: StoreDeviceRenewal, StoreDeviceKeySet the answers, verified, then stored
//	holder: DeviceCerts, TicketKeys.View          the public material the agent caches

// NewDeviceKey generates the key of a device credential the store will hold.
func NewDeviceKey() (Key, error) { return generateKey(BackingFile) }

// TryRenewalLock takes ref's renewal lock without blocking. It returns
// ErrStoreBusy while a purge holds the store lock.
func (s *Store) TryRenewalLock(ref Ref) (release func(), held bool, err error) {
	return s.tryLock(ref)
}

// KeySetLockWait is how long the holder waits for the key set locks.
const KeySetLockWait = keysLockWait

// A holder renewal that finds another renewal of the device in flight retries
// every RenewalRetryInterval and gives up after PendingRenewalWait.
const (
	RenewalRetryInterval = minInterval
	PendingRenewalWait   = saveLockWait
)

// DeviceSerials returns the serials of ref's current and pending credentials;
// pending is empty when there is none.
func (s *Store) DeviceSerials(ref Ref) (cur, pending string, err error) {
	curMeta, pendingMeta, err := s.readPair(ref)
	if err != nil {
		return "", "", errUnreadable.With(err, ref.String())
	}
	if pendingMeta != nil {
		pending = pendingMeta.Serial
	}
	return curMeta.Serial, pending, nil
}

// DeviceCert is the public half of a stored device credential: its metadata
// and its PEM certificate chain, leaf first.
type DeviceCert struct {
	Meta    Meta   `json:"meta"`
	CertPEM []byte `json:"cert_pem"`
}

// Leaf parses the chain's leaf certificate.
func (c DeviceCert) Leaf() (*x509.Certificate, error) { return leafOf(c.CertPEM) }

// DERChain returns the chain's certificates in DER, leaf first.
func (c DeviceCert) DERChain() [][]byte {
	var chain [][]byte
	for rest := c.CertPEM; len(rest) > 0; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			chain = append(chain, block.Bytes)
		}
	}
	return chain
}

// DeviceCerts returns the public half of ref's current credential and of its
// pending renewal, nil when there is none, without reading any private key.
// A commit can delete a certificate between the metadata and certificate
// reads; when the metadata then names other serials, it reads once more.
func (s *Store) DeviceCerts(ref Ref) (cur DeviceCert, pending *DeviceCert, err error) {
	if ref.Kind != KindDevice {
		return DeviceCert{}, nil, fmt.Errorf("%w: %s", ErrNotDeviceIdentity, security.SanitizeDisplay(ref.String()))
	}
	curMeta, pendingMeta, err := s.readPair(ref)
	if err != nil {
		return DeviceCert{}, nil, errUnreadable.With(err, ref.String())
	}
	if s.afterLoadMeta != nil {
		s.afterLoadMeta()
	}
	cur, pending, err = s.readDeviceCerts(ref, curMeta, pendingMeta)
	if err == nil {
		return cur, pending, nil
	}
	againCur, againPending, pairErr := s.readPair(ref)
	if pairErr != nil || sameSerials(curMeta, pendingMeta, againCur, againPending) {
		return DeviceCert{}, nil, err
	}
	return s.readDeviceCerts(ref, againCur, againPending)
}

// readDeviceCerts reads the certificates the metadata pair names.
func (s *Store) readDeviceCerts(ref Ref, curMeta Meta, pendingMeta *Meta) (DeviceCert, *DeviceCert, error) {
	dir := s.dir(ref)
	cur, err := readDeviceCert(dir, curMeta)
	if err != nil {
		return DeviceCert{}, nil, errUnreadable.With(err, ref.String())
	}
	if pendingMeta == nil {
		return cur, nil, nil
	}
	p, err := readDeviceCert(dir, *pendingMeta)
	if err != nil {
		return DeviceCert{}, nil, errUnreadable.With(err, "the renewed credential of "+ref.String())
	}
	return cur, &p, nil
}

// sameSerials reports whether two reads of a metadata pair agree on every serial.
func sameSerials(cur Meta, pending *Meta, againCur Meta, againPending *Meta) bool {
	if cur.Serial != againCur.Serial || (pending == nil) != (againPending == nil) {
		return false
	}
	return pending == nil || pending.Serial == againPending.Serial
}

func readDeviceCert(dir string, meta Meta) (DeviceCert, error) {
	certPEM, err := security.ReadPrivateFile(filepath.Join(dir, meta.Cert))
	if err != nil {
		return DeviceCert{}, fmt.Errorf("read certificate: %w", err)
	}
	return DeviceCert{Meta: meta, CertPEM: certPEM}, nil
}

// RenewDevice requests a renewal of leaf, which may have expired, with csrDER
// over the next key. proof signs csrDER on every attempt, since a retry can
// cross into the next minute. It returns the answer body for
// StoreDeviceRenewal to verify; a proof failure ends the attempts.
func (c *Client) RenewDevice(ctx context.Context, leaf *x509.Certificate, csrDER []byte, proof func() ([]byte, error)) ([]byte, error) {
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	var body json.RawMessage
	var proofErr error
	key := newIdempotencyKey()
	err := retry(ctx, DefaultRetryBudget, nil, func() error {
		sig, err := proof()
		if err != nil {
			// Not an HTTP failure: retrying would only ask the holder again.
			proofErr = err
			return nil
		}
		body = nil
		return c.post(ctx, "/v1/devices/renew", "", key, map[string]string{
			"cert_pem":  certPEM,
			"csr_pem":   csrPEM,
			"signature": base64.StdEncoding.EncodeToString(sig),
		}, &body)
	})
	if proofErr != nil {
		return nil, fmt.Errorf("sign renewal: %w", proofErr)
	}
	if err != nil {
		if apiErr, ok := errors.AsType[*APIError](err); ok && apiErr.Status == http.StatusForbidden {
			return nil, errcode.WithRemedy(err, "this device's certificate cannot be renewed; "+errcode.NewJoinCommand)
		}
		return nil, err
	}
	return body, nil
}

// FetchDeviceKeys fetches the team key set for the device leaf certifies. Each
// attempt sends a fresh nonce signed by proof, and the signed set must repeat
// it, so a replayed answer is refused. Network failures, 5xx and 429 are
// retried within DefaultRetryBudget; other refusals return an *APIError. It
// returns the last nonce and the answer body for StoreDeviceKeySet to verify;
// a proof failure ends the attempts.
func (c *Client) FetchDeviceKeys(ctx context.Context, leaf *x509.Certificate, proof func(nonce []byte) ([]byte, error)) (nonce, body []byte, err error) {
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))
	var answer json.RawMessage
	var proofErr error
	err = retry(ctx, DefaultRetryBudget, nil, func() error {
		nonce = make([]byte, keyFetchNonceSize)
		_, _ = rand.Read(nonce) // crypto/rand.Read never returns an error
		sig, err := proof(nonce)
		if err != nil {
			proofErr = err
			return nil
		}
		answer = nil
		return c.post(ctx, "/v1/devices/keys", "", "", map[string]string{
			"cert_pem":  certPEM,
			"nonce":     encodeB64(nonce),
			"signature": base64.StdEncoding.EncodeToString(sig),
		}, &answer)
	})
	if proofErr != nil {
		return nil, nil, fmt.Errorf("sign key fetch: %w", proofErr)
	}
	if err != nil {
		return nil, nil, err
	}
	return nonce, answer, nil
}

// StoreDeviceRenewal verifies a renewal answer and stores its credential as
// ref's pending one, then its key set with hintMark, waiting up to lockWait
// for the key set locks. The caller holds ref's renewal lock. from is the
// serial the request renewed; err is ErrCredentialReplaced when it is neither
// of ref's credentials. keysErr reports a key set failure after the
// credential was stored.
func (s *Store) StoreDeviceRenewal(ctx context.Context, lockWait time.Duration, ref Ref, from string, key Key, body []byte, hintMark uint64) (next *Material, keysErr, err error) {
	var resp renewResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, nil, errAnswer.With(err, "parse the renewal answer")
	}
	cur, pending, err := s.readPair(ref)
	if err != nil {
		return nil, nil, errUnreadable.With(err, ref.String())
	}
	if from != cur.Serial && (pending == nil || from != pending.Serial) {
		return nil, nil, ErrCredentialReplaced
	}
	if next, err = renewed(cur.APIURL, cur, key, resp); err != nil {
		return nil, nil, err
	}
	if err := s.checkDeviceCert(ref, resp, next); err != nil {
		return nil, nil, err
	}
	if _, err := s.savePending(next, cur.Serial); err != nil {
		return nil, nil, err
	}
	return next, s.storeKeySet(ctx, lockWait, ref, resp.keySetAnswer, nil, hintMark), nil
}

// checkDeviceCert verifies the device-cert document of resp against device
// ref's stored pin and requires it to sign next's leaf.
func (s *Store) checkDeviceCert(ref Ref, resp renewResponse, next *Material) error {
	keys, err := s.TicketKeys(ref)
	if err != nil {
		return err
	}
	pin, err := keys.Pin()
	if err != nil {
		if errors.Is(err, ErrTicketKeysUnreadable) {
			return errcode.WithRemedy(err, ticketKeysRemedy)
		}
		return err
	}
	leaf, err := leafOf(next.CertPEM)
	if err != nil {
		return errAnswer.With(err, "parse the renewed certificate")
	}
	return verifyDeviceCert(resp.RootAnswer, resp.Signed, ref, pin, leaf.Raw, time.Now())
}

// StoreDeviceKeySet verifies body, the answer to the key fetch that sent nonce,
// against ref's stored pin and stores its key set with hintMark, waiting up to
// lockWait for its locks.
func (s *Store) StoreDeviceKeySet(ctx context.Context, lockWait time.Duration, ref Ref, nonce, body []byte, hintMark uint64) error {
	var answer keySetAnswer
	if err := json.Unmarshal(body, &answer); err != nil {
		return errAnswer.With(err, "parse the key set answer")
	}
	return s.storeKeySet(ctx, lockWait, ref, answer, nonce, hintMark)
}

// storeKeySet verifies answer against ref's stored pin and nonce and stores
// its key set. An unreadable key set file gets the file remedy.
func (s *Store) storeKeySet(ctx context.Context, lockWait time.Duration, ref Ref, answer keySetAnswer, nonce []byte, hintMark uint64) error {
	keys, err := s.TicketKeys(ref)
	if err != nil {
		return err
	}
	pin, err := keys.Pin()
	var set *DeviceKeys
	if err == nil {
		set, err = answer.verify(ref, pin, nonce, time.Now())
	}
	if err == nil {
		err = keys.replace(ctx, lockWait, hintMark, *set, false)
	}
	if errors.Is(err, ErrTicketKeysUnreadable) {
		return errcode.WithRemedy(err, ticketKeysRemedy)
	}
	return err
}

// KeySetView is the public part of a held key set, cached by the device
// service. CA leaves out revoked kids; Hinted maps each kid under an edge hint
// to when it was hinted.
type KeySetView struct {
	Version   uint64                       `json:"version"`
	CA        map[string]ed25519.PublicKey `json:"ca"`
	Receipt   map[string]ed25519.PublicKey `json:"receipt"`
	Recording []byte                       `json:"recording,omitempty"`
	Hinted    map[string]time.Time         `json:"hinted,omitempty"`
}

// View returns the held set's public part.
func (t *TicketKeys) View() KeySetView {
	t.mu.RLock()
	defer t.mu.RUnlock()
	v := KeySetView{Version: t.version, CA: maps.Clone(t.keys), Receipt: maps.Clone(t.receiptKeys),
		Recording: append([]byte(nil), t.recordingKey.raw...)}
	if len(t.suspects) > 0 {
		v.Hinted = make(map[string]time.Time, len(t.suspects))
		for kid, s := range t.suspects {
			v.Hinted[kid] = s.at
		}
	}
	return v
}
