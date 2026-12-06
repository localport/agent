package identity

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/security"
)

// DeviceInfo is what enrolment reports about a device besides its
// certificate. The certificate stays authoritative for team and identity.
type DeviceInfo struct {
	// Host is the device's public address, `<prefix>.<base>`.
	Host string `json:"host"`
	// Region is where the device's edge runs.
	Region string `json:"region"`
}

// DeviceKeys is a verified team key set: session CA keys and their revoked
// kids, the recording key, the receipt keys that sign recording answers, and
// the signing root it verified under. Keys are unpadded base64url. A device
// stores it in TicketKeys, never in meta.json.
type DeviceKeys struct {
	Version      uint64
	SigningRoot  string
	TicketKeys   []TicketKey
	RevokedKIDs  []string
	RecordingKey string
	ReceiptKeys  []TicketKey

	// walkedFrom is the pin verification started from. TicketKeys.Replace
	// accepts a new signing root only when walkedFrom is the stored root's pin.
	walkedFrom string
}

// validate refuses a set over a count cap or with a bad key, kid or signing root.
func (k *DeviceKeys) validate() error {
	if err := checkKeyCounts(len(k.TicketKeys), len(k.ReceiptKeys), len(k.RevokedKIDs)); err != nil {
		return err
	}
	if _, err := parseTicketKeys(k.TicketKeys, ticketKIDPattern); err != nil {
		return fmt.Errorf("session CA keys: %w", err)
	}
	if _, err := parseTicketKeys(k.ReceiptKeys, receiptKIDPattern); err != nil {
		return fmt.Errorf("receipt keys: %w", err)
	}
	if _, err := parseRecordingKey(k.RecordingKey); err != nil {
		return fmt.Errorf("recording key: %w", err)
	}
	for _, kid := range k.RevokedKIDs {
		if !ticketKIDPattern.MatchString(kid) {
			return fmt.Errorf("revoked kid %q is not a kid", security.SanitizeDisplay(kid))
		}
	}
	if k.SigningRoot != "" {
		if _, err := ParseRootKey(k.SigningRoot); err != nil {
			return err
		}
	}
	return nil
}

// TicketKey is a session CA or receipt public key with its kid.
type TicketKey struct {
	KID       string `json:"kid"`
	PublicKey string `json:"public_key"`
}

// enrolResponse is the answer to POST /v1/devices/enrol.
type enrolResponse struct {
	CertPEM          string `json:"cert_pem"`
	CAChainPEM       string `json:"ca_chain_pem"`
	TeamID           string `json:"team_id"`
	TunnelIdentifier string `json:"tunnel_identifier"`
	Prefix           string `json:"prefix"`
	DeviceHost       string `json:"device_host"`
	Region           string `json:"region"`
	RenewAfter       string `json:"renew_after"`
	keySetAnswer
}

// Token prefixes and secret lengths. A join token is
// lpj_<52 lowercase base32>_<pin>, a setup token lps_<32 base62>_<pin>.
const (
	JoinTokenPrefix   = "lpj_"
	SetupTokenPrefix  = "lps_"
	joinSecretLength  = 52
	setupSecretLength = 32
)

// TokenPin returns the team signing root pin a join or setup token carries.
// A token that does not follow its grammar returns ok false.
func TokenPin(token string) (pin string, ok bool) {
	var rest string
	var secretLen int
	var secretByte func(byte) bool
	switch {
	case strings.HasPrefix(token, JoinTokenPrefix):
		rest = token[len(JoinTokenPrefix):]
		secretLen, secretByte = joinSecretLength, func(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= '2' && c <= '7') }
	case strings.HasPrefix(token, SetupTokenPrefix):
		rest = token[len(SetupTokenPrefix):]
		secretLen, secretByte = setupSecretLength, func(c byte) bool {
			return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		}
	default:
		return "", false
	}
	if len(rest) != secretLen+1+2*sha256.Size || rest[secretLen] != '_' {
		return "", false
	}
	for i := range secretLen {
		if !secretByte(rest[i]) {
			return "", false
		}
	}
	pin = rest[secretLen+1:]
	return pin, ValidPin(pin)
}

// EnrolDevice exchanges a single-use join token for a device credential. It
// waits out an unreachable control plane within budget, never retries a
// refusal, and refuses an answer not signed under the token's pinned root.
func (c *Client) EnrolDevice(
	ctx context.Context, joinToken string, budget time.Duration, onWait RetryNotice,
) (*Material, error) {
	joinToken = strings.TrimSpace(joinToken)
	if joinToken == "" {
		return nil, errors.New("join token required")
	}
	pin, ok := TokenPin(joinToken)
	if !ok || !strings.HasPrefix(joinToken, JoinTokenPrefix) {
		return nil, errcode.New(errcode.NotJoinToken).With(nil, "the join token does not follow the lpj_<secret>_<pin> form")
	}
	kp, err := newKeyPair("")
	if err != nil {
		return nil, err
	}

	var resp enrolResponse
	key := newIdempotencyKey()
	if err := retry(ctx, budget, onWait, func() error {
		resp = enrolResponse{}
		return c.post(ctx, "/v1/devices/enrol", "", key, map[string]string{
			"join_token": joinToken,
			"csr_pem":    string(kp.csrPEM),
		}, &resp, joinToken)
	}); err != nil {
		return nil, err
	}
	if resp.CertPEM == "" {
		return nil, errAnswer.With(nil, "no certificate for the CSR")
	}
	// Hosts are stored lowercase; a fleet without a public domain has none.
	// Errors echo the raw value so redaction still matches an echoed token.
	host := resp.DeviceHost
	resp.DeviceHost = lowerASCII(host)
	if resp.DeviceHost != "" && !validDeviceHost(resp.DeviceHost) {
		return nil, errAnswer.With(fmt.Errorf("device host %q", security.RedactString(security.SanitizeDisplay(host), joinToken)), "invalid device host")
	}
	if resp.Region != "" && !ValidRegion(resp.Region) {
		return nil, errAnswer.With(fmt.Errorf("region %q", security.RedactString(security.SanitizeDisplay(resp.Region), joinToken)), "invalid region")
	}

	m, err := c.assemble(kp.key, issuedMaterial{
		CertPEM:    resp.CertPEM,
		ChainPEM:   resp.CAChainPEM,
		Source:     SourceToken,
		RenewAfter: resp.RenewAfter,
		Device:     &DeviceInfo{Host: resp.DeviceHost, Region: resp.Region},
	})
	if err != nil {
		return nil, err
	}
	// The certificate must carry our key and name the device the answer names.
	want := Ref{Team: resp.TeamID, Kind: KindDevice, Identity: resp.TunnelIdentifier + "." + resp.Prefix}
	if err := checkIssued(m, want); err != nil {
		return nil, err
	}
	if err := deviceRenews(m); err != nil {
		return nil, err
	}
	// The pinned root is stored only with a key set, so one is required.
	if m.DeviceKeys, err = resp.verify(want, pin, nil, time.Now()); err != nil {
		return nil, errcode.WithRemedy(err, "the device was not enrolled; "+errcode.NewJoinCommand)
	}
	return m, nil
}

const maxRegionLength = 48

// ValidRegion reports whether s is a region name: one DNS label of lowercase
// letters, digits and internal dashes, at most maxRegionLength bytes. The
// agent builds the edge's dial host from it.
func ValidRegion(s string) bool {
	return validLabel(s, maxRegionLength)
}

// validDeviceHost reports whether s is a lowercase multi-label DNS name.
func validDeviceHost(s string) bool {
	if len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if !validLabel(l, 63) {
			return false
		}
	}
	return true
}

// lowerASCII lowercases A to Z only, so a non-ASCII byte stays and fails
// validation instead of folding into an ASCII letter.
func lowerASCII(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, s)
}

// validLabel reports whether s is 1 to maxLen lowercase letters, digits and
// dashes, starting and ending with a letter or digit.
func validLabel(s string, maxLen int) bool {
	if s == "" || len(s) > maxLen || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}
