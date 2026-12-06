package identity

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/security"
)

// issueResponse is the answer to POST /v1/mtls/certs.
type issueResponse struct {
	CertPEM    string `json:"cert_pem"`
	CAChainPEM string `json:"ca_chain_pem"`
	RenewAfter string `json:"renew_after"`
	TeamName   string `json:"team_name"`
	RootAnswer
}

// renewResponse is the answer to POST /v1/mtls/certs/renew and
// /v1/devices/renew. Only a device renewal carries a key set.
type renewResponse struct {
	CertPEM    string `json:"cert_pem"`
	CAChainPEM string `json:"ca_chain_pem"`
	RenewAfter string `json:"renew_after"`
	TeamName   string `json:"team_name"`
	// Signed is the device-cert document of a device renewal answer.
	Signed *SignedDocument `json:"signed"`
	keySetAnswer
}

// issuedMaterial is an issuance answer as assemble takes it.
type issuedMaterial struct {
	CertPEM    string
	ChainPEM   string
	Source     Source
	RenewAfter string
	// TeamName is cosmetic and may be empty; see Meta.TeamName.
	TeamName string
	// Device and Enrolment are set for a device credential only. Store.Save
	// assigns Enrolment, and every renewal keeps it.
	Device    *DeviceInfo
	Enrolment string
}

// RedeemSetupToken exchanges a single-use setup token for a consumer
// credential. It waits out an unreachable control plane within budget, never
// retries a refusal, and refuses an answer that does not verify under the
// root the token pins.
func (c *Client) RedeemSetupToken(
	ctx context.Context, token string, budget time.Duration, onWait RetryNotice,
) (*Material, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, errors.New("setup token required")
	}
	pin, ok := TokenPin(token)
	if !ok || !strings.HasPrefix(token, SetupTokenPrefix) {
		return nil, errcode.InvalidArgf("the setup token does not follow the %s<secret>_<pin> form", SetupTokenPrefix)
	}
	kp, err := newKeyPair("")
	if err != nil {
		return nil, err
	}

	var resp issueResponse
	key := newIdempotencyKey()
	if err := retry(ctx, budget, onWait, func() error {
		resp = issueResponse{}
		return c.post(ctx, "/v1/mtls/certs", token, key, map[string]string{
			"csr_pem": string(kp.csrPEM),
		}, &resp)
	}); err != nil {
		return nil, err
	}
	if resp.CertPEM == "" {
		// Fail before writing an empty credential.
		return nil, errAnswer.With(nil, "no certificate for the CSR")
	}

	m, err := consumerOnly(c.assemble(kp.key, issuedMaterial{
		CertPEM:    resp.CertPEM,
		ChainPEM:   resp.CAChainPEM,
		Source:     SourceToken,
		RenewAfter: resp.RenewAfter,
		TeamName:   resp.TeamName,
	}))
	if err != nil {
		return nil, err
	}
	if err := (RootPins{Fingerprint: pin}).pin(m, resp.RootAnswer); err != nil {
		return nil, errcode.WithRemedy(err, "nothing was stored; ask for a new setup token")
	}
	return m, nil
}

// RootPins are what a consumer credential's signing root is checked against:
// a configured fingerprint and the root an earlier credential of the same Ref
// pinned in Store; either may be unset. FingerprintVar names the environment
// variable Fingerprint came from, so a refusal can say it holds the old value.
type RootPins struct {
	Fingerprint    string
	FingerprintVar string
	Store          *Store
}

// verifyRoot checks a sign-in's signing root for team's user identity before
// anything is claimed and returns its pin. A root that does not chain from
// the configured or stored pin is refused with ErrSigningRootUntrusted and a
// remedy naming its fingerprint.
func (p RootPins) verifyRoot(team, identity string, a RootAnswer) (string, error) {
	ref := Ref{Team: team, Kind: KindUser, Identity: identity}
	if !ref.valid() {
		// ref names a store directory, so it must not be a path the answer chose.
		return "", errAnswer.With(nil, "the sign-in names an invalid team or identity")
	}
	pinned := ""
	if p.Store != nil {
		var err error
		if pinned, err = p.Store.PinnedRoot(ref); err != nil {
			return "", err
		}
	}
	encoded, err := ConsumerRoot(team, p.Fingerprint, pinned, a, time.Now())
	if err == nil {
		root, perr := ParseRootKey(encoded)
		if perr != nil {
			return "", perr
		}
		return Pin(root), nil
	}
	root, perr := ParseRootKey(a.SigningRoot)
	if perr != nil {
		return "", err
	}
	newPin := Pin(root)
	remedy := fmt.Sprintf("the team signing root is now %s and does not chain from the one this machine trusts; nothing was claimed. If the dashboard team settings show %s, accept it with: localport login --fingerprint %s", newPin, newPin, newPin)
	if p.FingerprintVar != "" {
		remedy += fmt.Sprintf(" (%s holds the old value; set it to %s)", p.FingerprintVar, newPin)
	}
	return "", errcode.WithRemedy(ErrSigningRootUntrusted.With(err, "team "+team), remedy)
}

// pin verifies a against p and sets m's pinned root.
func (p RootPins) pin(m *Material, a RootAnswer) error {
	pinned := ""
	if p.Store != nil {
		var err error
		if pinned, err = p.Store.PinnedRoot(Ref{Team: m.Meta.Team, Kind: m.Meta.Kind, Identity: m.Meta.Identity}); err != nil {
			return err
		}
	}
	root, err := ConsumerRoot(m.Meta.Team, p.Fingerprint, pinned, a, time.Now())
	if err != nil {
		return err
	}
	m.Meta.SigningRoot = root
	return nil
}

// consumerOnly refuses a device credential from a consumer issuance route
// (setup token, sign-in) with ErrDeviceCredential.
func consumerOnly(m *Material, err error) (*Material, error) {
	if err == nil && m.Meta.Kind == KindDevice {
		return nil, ErrDeviceCredential
	}
	return m, err
}

// ErrNotRenewable means the credential never renews. The renewal loop stops
// on it instead of backing off.
var ErrNotRenewable = errcode.New(errcode.NotRenewable)

// Renew exchanges a stored consumer credential for a new one, proving
// possession with its current key. A device credential is refused with
// ErrDeviceCredential, since it renews through RenewDevice; an answer for
// another credential or key fails with errcode.ControlPlaneAnswer.
func (c *Client) Renew(ctx context.Context, cur *Material) (*Material, error) {
	if cur.Meta.Kind == KindDevice {
		return nil, ErrDeviceCredential.With(nil, cur.Meta.Identity)
	}
	// No renew_after means the control plane will not renew this credential.
	if !cur.Meta.Source.Renewable() || cur.Meta.RenewAfter == nil {
		return nil, ErrNotRenewable
	}
	// The answer's root is trusted only through the pinned one: a credential
	// without a pin would accept any root the answer names.
	if cur.Meta.SigningRoot == "" {
		return nil, ErrSigningRootUntrusted.With(nil, "this credential pinned no team signing root; sign in or run setup again")
	}

	leaf, err := leafOf(cur.CertPEM)
	if err != nil {
		return nil, err
	}
	kp, err := newKeyPair(cur.Meta.Identity)
	if err != nil {
		return nil, err
	}

	// The proof's minute bucket limits replay without a nonce store; the
	// serial binds it to one certificate.
	serial := leaf.SerialNumber.Text(16)
	const path = "/v1/mtls/certs/renew"

	// Sign per attempt: a retry can cross a minute boundary. The idempotency
	// key stays, as it identifies the request without its signature.
	var resp renewResponse
	key := newIdempotencyKey()
	if err := retry(ctx, DefaultRetryBudget, nil, func() error {
		digest := RenewalDigest(kp.csrDER, time.Now().Unix()/60, serial)
		sig, signErr := cur.Key.Sign(rand.Reader, digest, crypto.SHA256)
		if signErr != nil {
			return fmt.Errorf("sign renewal: %w", signErr)
		}
		resp = renewResponse{}
		return c.post(ctx, path, "", key, map[string]string{
			"cert_pem":  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})),
			"csr_pem":   string(kp.csrPEM),
			"signature": base64.StdEncoding.EncodeToString(sig),
		}, &resp)
	}); err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.Status == http.StatusForbidden {
			return nil, errcode.WithRemedy(err, "this credential can no longer be renewed; run `localport setup <TOKEN>` again")
		}
		return nil, err
	}
	next, err := renewed(c.BaseURL, cur.Meta, kp.key, resp)
	if err != nil {
		return nil, err
	}
	next.Meta.SigningRoot = cur.Meta.SigningRoot
	if resp.SigningRoot != "" {
		if next.Meta.SigningRoot, err = ConsumerRoot(next.Meta.Team, "", cur.Meta.SigningRoot, resp.RootAnswer, time.Now()); err != nil {
			return nil, err
		}
	}
	return next, nil
}

// renewed builds and checks cur's replacement from a renewal answer. It keeps
// cur's source, device details and, when the answer omits it, team name.
func renewed(apiURL string, cur Meta, key Key, resp renewResponse) (*Material, error) {
	if resp.CertPEM == "" {
		return nil, errAnswer.With(nil, "no certificate")
	}
	teamName := resp.TeamName
	if teamName == "" {
		teamName = cur.TeamName
	}
	var device *DeviceInfo
	if cur.Device != nil {
		d := *cur.Device
		device = &d
	}
	next, err := assemble(apiURL, key, issuedMaterial{
		CertPEM:    resp.CertPEM,
		ChainPEM:   resp.CAChainPEM,
		Source:     cur.Source,
		RenewAfter: resp.RenewAfter,
		TeamName:   teamName,
		Device:     device,
		Enrolment:  cur.Enrolment,
	})
	if err != nil {
		return nil, err
	}
	if err := checkIssued(next, Ref{Team: cur.Team, Kind: cur.Kind, Identity: cur.Identity}); err != nil {
		return nil, err
	}
	if err := deviceRenews(next); err != nil {
		return nil, err
	}
	return next, nil
}

// checkIssued refuses an issued credential whose certificate names another
// credential than want, or does not carry the key generated for it. Either is
// a broken control plane, and storing it would replace a working credential.
func checkIssued(m *Material, want Ref) error {
	if got := (Ref{Team: m.Meta.Team, Kind: m.Meta.Kind, Identity: m.Meta.Identity}); got != want {
		// The issued name is control-plane text: it stays in the cause.
		return errAnswer.With(fmt.Errorf("the certificate is for %s, but %s was requested",
			security.SanitizeDisplay(got.String()), security.SanitizeDisplay(want.String())), "the certificate names another credential than requested")
	}
	if _, err := m.TLSCertificate(); err != nil {
		return errAnswer.With(err, "the certificate does not certify the key generated for it")
	}
	return nil
}

// assemble builds material from an issuance answer. Identity, team and kind
// come from the certificate, not the answer body.
func (c *Client) assemble(key Key, in issuedMaterial) (*Material, error) {
	return assemble(c.BaseURL, key, in)
}

// assemble is Client.assemble for a credential renewed or issued at apiURL.
func assemble(apiURL string, key Key, in issuedMaterial) (*Material, error) {
	bundle := []byte(ensureTrailingNewline(in.CertPEM))
	if strings.TrimSpace(in.ChainPEM) != "" {
		bundle = append(bundle, []byte(ensureTrailingNewline(in.ChainPEM))...)
	}

	leaf, err := leafOf(bundle)
	if err != nil {
		return nil, err
	}
	ref, err := RefFromCert(leaf)
	if err != nil {
		return nil, err
	}

	meta := Meta{
		Identity: ref.Identity,
		Team:     ref.Team,
		TeamName: in.TeamName,
		Kind:     ref.Kind,
		SpiffeID: SpiffeURI(leaf),
		Source:   in.Source,
		APIURL:   apiURL,
		Serial:   leaf.SerialNumber.Text(16),
		NotAfter: leaf.NotAfter.UTC(),
		Device:   in.Device,

		Enrolment: in.Enrolment,
	}
	// No renew_after means the certificate does not renew. It is stored only
	// for a source that renews.
	if raw := strings.TrimSpace(in.RenewAfter); raw != "" && in.Source.Renewable() {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return nil, errAnswer.With(fmt.Errorf("renew_after %q", security.SanitizeDisplay(raw)), "invalid renewal time")
		}
		t = t.UTC()
		meta.RenewAfter = &t
	}
	return &Material{CertPEM: bundle, Key: key, Meta: meta}, nil
}

// deviceRenews refuses a device credential the control plane gave no renewal
// time: a device always renews, so the answer is broken, and storing it would
// silently stop the device's renewals.
func deviceRenews(m *Material) error {
	if m.Meta.Kind == KindDevice && m.Meta.RenewAfter == nil {
		return errAnswer.With(nil, "no renewal time for a device certificate")
	}
	return nil
}

// RenewalDigest is the renewal proof's digest: SHA-256(csrDER || bucket as 8
// bytes big-endian || serial), bucket the Unix minute and serial the renewed
// certificate's serial in lowercase hex.
func RenewalDigest(csrDER []byte, bucket int64, serial string) []byte {
	h := sha256.New()
	h.Write(csrDER)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(bucket))
	h.Write(b[:])
	h.Write([]byte(serial))
	return h.Sum(nil)
}

func leafOf(certPEM []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("no certificate in PEM data")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	return leaf, nil
}

func ensureTrailingNewline(s string) string {
	if s == "" || strings.HasSuffix(s, "\n") {
		return s
	}
	return s + "\n"
}
