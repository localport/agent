// Package sessioncert holds the session certificate's form and the rules that
// admit one: the agent's session server checks a certificate with them before
// it serves a connection, and the root launcher checks the same certificate
// with them before it admits the connection's helpers.
package sessioncert

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"
)

// Critical option and extension names of a session certificate, and the one
// principal of a desktop certificate. The control plane mints them; structured
// values are compact JSON.
const (
	OptionDevice     = "device@localport.io"
	OptionResume     = "resume@localport.io"
	OptionFiles      = "files@localport.io"
	OptionClipboard  = "clipboard@localport.io"
	OptionIdle       = "idle@localport.io"
	ExtKind          = "kind@localport.io"
	ExtSubject       = "subject@localport.io"
	ExtRec           = "rec@localport.io"
	ExtForwardLocal  = "port-forwarding-local@localport.io"
	ExtForwardRemote = "port-forwarding-remote@localport.io"
	DesktopPrincipal = "localport-desktop"
)

// certSkew is the clock skew tolerated on a certificate's validity window,
// the same at the edge.
const certSkew = 30 * time.Second

// Recording policies a certificate's rec names.
const (
	RecPolicyBestEffort = "best_effort"
	RecPolicyStrict     = "strict"
)

// Device names the device a certificate must be for.
type Device struct {
	// Prefix is the device prefix the device option carries.
	Prefix string
	// SPKISHA256 is SPKIHash of the device certificate's leaf public key.
	SPKISHA256 string
}

// SPKIHash is the unpadded base64url SHA-256 of a DER SubjectPublicKeyInfo,
// the encoding a certificate's device option carries.
func SPKIHash(spkiDER []byte) string {
	sum := sha256.Sum256(spkiDER)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Rec is a recorded session's rec extension.
type Rec struct {
	Policy    string `json:"policy"`
	PubSHA256 string `json:"pub_sha256"`
}

// Admission is what a verified certificate admits: the identity channel
// handlers read and the wire form a recording open forwards.
type Admission struct {
	Kind    string
	Login   string
	Subject string
	// UserID is the subject extension's user_id: the Localport user the
	// certificate was issued to; empty when the extension names none.
	UserID string
	Rec    *Rec
	Cert   []byte
	// ForwardLocal and ForwardRemote are the certificate's forwarding
	// extensions, honoured on an ssh connection only.
	ForwardLocal  bool
	ForwardRemote bool
	// Files is the files@localport.io restriction of a files or ssh
	// certificate: the SFTP directions its channels may use. Zero for every
	// other kind, which serves no SFTP.
	Files FilesAccess
	// Clipboard is the clipboard@localport.io restriction of a vnc or rdp
	// certificate: the directions its desktop channel may move clipboard
	// text. Zero for every other kind, which has no desktop channel.
	Clipboard ClipboardAccess
	// Idle is the idle@localport.io timeout: the time without client activity
	// after which the connection ends with CloseIdle.
	Idle time.Duration
}

// maxIdleSeconds keeps the conversion to a Duration from overflowing. The
// policy range is the signer's; the agent checks only the form.
const maxIdleSeconds = math.MaxInt64 / int64(time.Second)

// ParseIdle parses an OptionIdle value: positive whole seconds in decimal
// without leading zeros.
func ParseIdle(v string) (time.Duration, bool) {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || strconv.FormatInt(n, 10) != v || n < 1 || n > maxIdleSeconds {
		return 0, false
	}
	return time.Duration(n) * time.Second, true
}

// ClipboardAccess is a clipboard@localport.io value: whether clipboard text
// may move device to browser (Copy) and browser to device (Paste).
type ClipboardAccess struct {
	Copy  bool
	Paste bool
}

// FilesAccess is a files@localport.io value: whether SFTP may read file
// contents (Download) and change the file system (Upload).
type FilesAccess struct {
	Download bool
	Upload   bool
}

// Covers reports whether a allows everything b allows.
func (a FilesAccess) Covers(b FilesAccess) bool {
	return (a.Download || !b.Download) && (a.Upload || !b.Upload)
}

// CarriesFiles reports whether certificates of kind carry OptionFiles.
func CarriesFiles(kind string) bool { return kind == "files" || kind == "ssh" }

// parseFilesAccess parses an OptionFiles value: "", "download", "upload" or
// "download,upload", nothing else.
func parseFilesAccess(v string) (FilesAccess, bool) {
	switch v {
	case "":
		return FilesAccess{}, true
	case "download":
		return FilesAccess{Download: true}, true
	case "upload":
		return FilesAccess{Upload: true}, true
	case "download,upload":
		return FilesAccess{Download: true, Upload: true}, true
	}
	return FilesAccess{}, false
}

// CarriesClipboard reports whether certificates of kind carry OptionClipboard.
func CarriesClipboard(kind string) bool { return kind == "vnc" || kind == "rdp" }

// parseClipboardAccess parses an OptionClipboard value: "", "copy", "paste" or
// "copy,paste", nothing else.
func parseClipboardAccess(v string) (ClipboardAccess, bool) {
	switch v {
	case "":
		return ClipboardAccess{}, true
	case "copy":
		return ClipboardAccess{Copy: true}, true
	case "paste":
		return ClipboardAccess{Paste: true}, true
	case "copy,paste":
		return ClipboardAccess{Copy: true, Paste: true}, true
	}
	return ClipboardAccess{}, false
}

// ErrRefused is every certificate refusal; the detail goes to the log only.
// A client learns at most the session package's code for a refusal by the
// device's own config, never the detail.
var ErrRefused = errors.New("session certificate refused")

// Refuse returns an ErrRefused with the detail for the log.
func Refuse(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrRefused, fmt.Sprintf(format, args...))
}

// Verify checks a user certificate whose key possession the caller proved:
// signed by one of cas, exactly the serial the edge admitted, valid at now
// within certSkew, for principal user, with exactly these critical options:
// the device option (naming device), OptionIdle, OptionFiles for a files or
// ssh certificate and OptionClipboard for vnc or rdp. A resume certificate is
// refused (its option is unknown here). It returns the claims; the caller
// applies the local config.
func Verify(cert *ssh.Certificate, user string, cas []ed25519.PublicKey, device Device, serial uint64, now time.Time) (*Admission, error) {
	return check(cert, user, cas, device, serial, now, []string{OptionDevice, OptionIdle})
}

// VerifyResume checks a resume prelude's certificate as Verify does for its
// one principal, plus OptionResume naming original, the serial of the
// connection it resumes.
func VerifyResume(cert *ssh.Certificate, cas []ed25519.PublicKey, device Device, serial, original uint64, now time.Time) (*Admission, error) {
	if len(cert.ValidPrincipals) != 1 {
		return nil, Refuse("want one principal")
	}
	if cert.CriticalOptions[OptionResume] != strconv.FormatUint(original, 16) {
		return nil, Refuse("resumes another connection")
	}
	return check(cert, cert.ValidPrincipals[0], cas, device, serial, now, []string{OptionDevice, OptionIdle, OptionResume})
}

func check(cert *ssh.Certificate, user string, cas []ed25519.PublicKey, device Device, serial uint64, now time.Time, options []string) (*Admission, error) {
	if cert.CertType != ssh.UserCert {
		return nil, Refuse("not a user certificate")
	}
	if cert.Serial != serial {
		return nil, Refuse("serial %x is not the admitted serial %x", cert.Serial, serial)
	}
	kind := cert.Extensions[ExtKind]
	if CarriesFiles(kind) {
		options = append(slices.Clone(options), OptionFiles)
	}
	if CarriesClipboard(kind) {
		options = append(slices.Clone(options), OptionClipboard)
	}
	// CheckCert refuses an option outside the list; the count refuses a
	// missing one, so a certificate without its restriction never admits
	// unrestricted SFTP, an unrestricted clipboard or no idle end.
	if len(cert.CriticalOptions) != len(options) {
		return nil, Refuse("want exactly the critical options %v", options)
	}
	if !SignedByCA(cert, cas) {
		return nil, Refuse("not signed by a session CA key")
	}
	// The control plane mints short-lived certificates; an open-ended or empty
	// window is malformed, and the bound keeps both ends inside int64 seconds.
	if cert.ValidBefore > 1<<62 || cert.ValidAfter >= cert.ValidBefore {
		return nil, Refuse("validity window malformed")
	}
	after, before := time.Unix(int64(cert.ValidAfter), 0), time.Unix(int64(cert.ValidBefore), 0)
	if now.Add(certSkew).Before(after) || !now.Add(-certSkew).Before(before) {
		return nil, Refuse("outside its validity window (%v to %v, now %v)", after.UTC(), before.UTC(), now.UTC())
	}
	checker := ssh.CertChecker{
		SupportedCriticalOptions: options,
		// The window was checked above with the skew; CheckCert sees a time
		// inside it, and checks the signature, the principal and the options.
		Clock: func() time.Time { return clampInto(now, after, before) },
	}
	if err := checker.CheckCert(user, cert); err != nil {
		return nil, Refuse("%v", err)
	}
	var d struct {
		Tunnel     string `json:"tunnel"`
		Prefix     string `json:"prefix"`
		SPKISHA256 string `json:"spki_sha256"`
	}
	if err := strictJSON(cert.CriticalOptions[OptionDevice], &d); err != nil || d.Tunnel == "" {
		return nil, Refuse("device option malformed")
	}
	if d.Prefix != device.Prefix || d.SPKISHA256 != device.SPKISHA256 {
		return nil, Refuse("for device %q, not this device", d.Prefix)
	}
	idle, ok := ParseIdle(cert.CriticalOptions[OptionIdle])
	if !ok {
		return nil, Refuse("idle option malformed")
	}
	a := &Admission{Kind: kind, Login: user, Cert: cert.Marshal(), Idle: idle}
	_, a.ForwardLocal = cert.Extensions[ExtForwardLocal]
	_, a.ForwardRemote = cert.Extensions[ExtForwardRemote]
	if CarriesFiles(kind) {
		files, ok := parseFilesAccess(cert.CriticalOptions[OptionFiles])
		if !ok {
			return nil, Refuse("files option malformed")
		}
		a.Files = files
	}
	if CarriesClipboard(kind) {
		clipboard, ok := parseClipboardAccess(cert.CriticalOptions[OptionClipboard])
		if !ok {
			return nil, Refuse("clipboard option malformed")
		}
		a.Clipboard = clipboard
	}
	var s struct {
		Subject string `json:"subject"`
		UserID  string `json:"user_id,omitempty"`
	}
	if err := strictJSON(cert.Extensions[ExtSubject], &s); err != nil || s.Subject == "" {
		return nil, Refuse("subject extension malformed")
	}
	a.Subject, a.UserID = s.Subject, s.UserID
	if raw, ok := cert.Extensions[ExtRec]; ok {
		var r Rec
		if err := strictJSON(raw, &r); err != nil || (r.Policy != RecPolicyBestEffort && r.Policy != RecPolicyStrict) || r.PubSHA256 == "" {
			return nil, Refuse("rec extension malformed")
		}
		a.Rec = &r
	}
	return a, nil
}

// SignedByCA reports whether cert's signature key is one of cas. CheckCert
// verifies the signature itself.
func SignedByCA(cert *ssh.Certificate, cas []ed25519.PublicKey) bool {
	ck, ok := cert.SignatureKey.(ssh.CryptoPublicKey)
	if !ok || cert.SignatureKey.Type() != ssh.KeyAlgoED25519 {
		return false
	}
	pub, ok := ck.CryptoPublicKey().(ed25519.PublicKey)
	if !ok {
		return false
	}
	for _, ca := range cas {
		if bytes.Equal(ca, pub) {
			return true
		}
	}
	return false
}

// clampInto returns t moved into [after, before).
func clampInto(t, after, before time.Time) time.Time {
	if t.Before(after) {
		return after
	}
	if !t.Before(before) {
		return before.Add(-time.Second)
	}
	return t
}

// strictJSON decodes one JSON value into v, refusing unknown fields and trailing data.
func strictJSON(s string, v any) error {
	dec := json.NewDecoder(bytes.NewReader([]byte(s)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after the JSON value")
	}
	return nil
}
