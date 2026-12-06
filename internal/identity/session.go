package identity

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"strconv"
	"time"

	"github.com/localport/agent/internal/security"
)

// sessionRequestContext is the domain separator of a session certificate
// request signature, the control plane's construction.
const sessionRequestContext = "localport-session-request-v1"

// SessionRequest is one session certificate request: the device, the session
// kind and login, and the client's `ssh-ed25519` public key in authorized_keys
// form, which the certificate is issued for. ResumeCertificate, when set, is
// the certificate of the connection to resume (authorized_keys form): the
// answer is a resume certificate for the same key.
type SessionRequest struct {
	DeviceHost        string
	Kind              string
	Login             string
	ClientSSHPubKey   string
	ResumeCertificate string
}

// SessionCertificate is the control plane's answer to a SessionRequest.
type SessionCertificate struct {
	// Certificate is the OpenSSH user certificate in authorized_keys form.
	Certificate string `json:"certificate"`
	// URL is the WebSocket endpoint on the device's edge.
	URL string `json:"url"`
	// HostKey is the device's SSH host key in authorized_keys form; clients
	// accept exactly this key.
	HostKey    string `json:"host_key"`
	DeviceHost string `json:"device_host"`
}

// mintAnswer is POST /v1/sessions: the plain fields, which the dashboard
// reads, and the signed mint document that carries the same values.
type mintAnswer struct {
	Signed *SignedDocument `json:"signed"`
	RootAnswer
}

type mintSessionBody struct {
	DeviceHost        string `json:"device_host"`
	Kind              string `json:"kind"`
	Login             string `json:"login"`
	ClientSSHPubKey   string `json:"client_ssh_pubkey"`
	CertChain         string `json:"cert_chain"`
	Timestamp         int64  `json:"timestamp"`
	ResumeCertificate string `json:"resume_certificate,omitempty"`
	Sig               string `json:"sig"`
}

// MintSession asks POST /v1/sessions for a session certificate, signing
// sessionRequestDigest with cur's key; the control plane accepts the signature
// within a minute of its clock. Transport failures, 5xx and 429 are retried
// within DefaultRetryBudget; other refusals return an *APIError, and a device
// credential ErrDeviceCredential. The answer's signing root must be cur's
// pinned root or chain from it, and its signed mint document must verify under
// that root, else ErrSigningRootUntrusted or ErrSignedDocument. The result
// holds the document's values.
func (c *Client) MintSession(ctx context.Context, cur *Material, req SessionRequest) (*SessionCertificate, error) {
	if cur.Meta.Kind == KindDevice {
		return nil, ErrDeviceCredential.With(nil, security.SanitizeDisplay(cur.Meta.Identity))
	}
	leaf, err := leafOf(cur.CertPEM)
	if err != nil {
		return nil, err
	}
	body := mintSessionBody{
		DeviceHost:      req.DeviceHost,
		Kind:            req.Kind,
		Login:           req.Login,
		ClientSSHPubKey: req.ClientSSHPubKey,
		CertChain:       string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})),

		ResumeCertificate: req.ResumeCertificate,
	}
	// Sign per attempt, since a retry can cross a minute boundary.
	var resp mintAnswer
	key := newIdempotencyKey()
	if err := retry(ctx, DefaultRetryBudget, nil, func() error {
		body.Timestamp = time.Now().Unix()
		sig, signErr := cur.Key.Sign(rand.Reader, sessionRequestDigest(body), crypto.SHA256)
		if signErr != nil {
			return fmt.Errorf("sign session request: %w", signErr)
		}
		body.Sig = base64.StdEncoding.EncodeToString(sig)
		resp = mintAnswer{}
		return c.post(ctx, "/v1/sessions", "", key, body, &resp)
	}); err != nil {
		return nil, err
	}
	sc, err := resp.verify(cur.Meta, leaf.SerialNumber.Text(16), time.Now())
	if err != nil {
		return nil, err
	}
	if sc.Certificate == "" || sc.URL == "" || sc.HostKey == "" {
		return nil, errAnswer.With(nil, "the session certificate answer has no certificate, URL or host key")
	}
	// The signed document names the device it was minted for: an answer for
	// another device is never used for this one.
	if lowerASCII(sc.DeviceHost) != lowerASCII(req.DeviceHost) {
		return nil, ErrSignedDocument.With(nil, KindMint+": document for another device")
	}
	return sc, nil
}

// verify checks the mint answer against meta's pinned root and returns the
// signed document's values; serial is the consumer certificate's.
func (a mintAnswer) verify(meta Meta, serial string, now time.Time) (*SessionCertificate, error) {
	if meta.SigningRoot == "" {
		return nil, ErrSigningRootUntrusted.With(nil, "this credential pinned no team signing root; sign in or run setup again")
	}
	pinned, err := ParseRootKey(meta.SigningRoot)
	if err != nil {
		return nil, err
	}
	root, err := a.Walk(meta.Team, Pin(pinned), now)
	if err != nil {
		return nil, err
	}
	if a.Signed == nil {
		return nil, ErrSignedDocument.With(nil, KindMint+": the answer is not signed")
	}
	payload, err := VerifySigned(root, *a.Signed, KindMint, meta.Team, serial, now)
	if err != nil {
		return nil, err
	}
	f := NewFields(payload)
	sc := &SessionCertificate{
		Certificate: string(f.Field()),
		URL:         string(f.Field()),
		HostKey:     string(f.Field()),
		DeviceHost:  string(f.Field()),
	}
	if err := f.Done(); err != nil {
		return nil, ErrSignedDocument.With(err, KindMint+": payload")
	}
	return sc, nil
}

// sessionRequestDigest is SHA-256 over sessionRequestContext; then device_host,
// kind, login, client_ssh_pubkey, cert_chain, the decimal timestamp and, when
// set, resume_certificate, each as a 4-byte big-endian length and its bytes;
// then timestamp/60 as 8 bytes big-endian.
func sessionRequestDigest(b mintSessionBody) []byte {
	h := sha256.New()
	h.Write([]byte(sessionRequestContext))
	var length [4]byte
	fields := []string{b.DeviceHost, b.Kind, b.Login, b.ClientSSHPubKey, b.CertChain, strconv.FormatInt(b.Timestamp, 10)}
	if b.ResumeCertificate != "" {
		fields = append(fields, b.ResumeCertificate)
	}
	for _, field := range fields {
		binary.BigEndian.PutUint32(length[:], uint32(len(field)))
		h.Write(length[:])
		h.Write([]byte(field))
	}
	var bucket [8]byte
	binary.BigEndian.PutUint64(bucket[:], uint64(b.Timestamp/60))
	h.Write(bucket[:])
	return h.Sum(nil)
}
