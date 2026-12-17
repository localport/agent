package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/netdeadline"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/session"
)

const (
	// sshSessionKind is the session kind the native client mints.
	sshSessionKind = "ssh"
	// sshCertRenewBelow is the validity below which ssh-cert mints a new
	// certificate. A certificate is valid for 5 minutes after its mint.
	sshCertRenewBelow = 2 * time.Minute
	// sshCertMinRemaining is the validity a certificate must still have to be
	// kept when its renewal fails.
	sshCertMinRemaining = 60 * time.Second
	// sshDialTimeout bounds the WebSocket dial and the certificate write.
	sshDialTimeout = 30 * time.Second
	// sshPQMinMajor and sshPQMinMinor are the first OpenSSH release that
	// offers mlkem768x25519-sha256, the device's post-quantum key exchange.
	sshPQMinMajor, sshPQMinMinor = 9, 9
	// sshNameFilterMajor and sshNameFilterMinor are the first OpenSSH
	// release that refuses shell characters in command-line user and host
	// names before expanding them into ProxyCommand and Match exec.
	sshNameFilterMajor, sshNameFilterMinor = 9, 6
)

// sshMintTimeout bounds one certificate mint. It is shorter than
// identity.SSHFilesLockWait, so a process waiting for .ssh.lock outlasts the
// holder's mint. Tests shorten it.
var sshMintTimeout = identity.SSHFilesLockWait - 5*time.Second

// sessionMinter asks the control plane for a session certificate.
type sessionMinter func(ctx context.Context, req identity.SessionRequest) (*identity.SessionCertificate, error)

// credentialMinter mints with a credential its caller loaded.
type credentialMinter func(ctx context.Context, cur *identity.Material, req identity.SessionRequest) (*identity.SessionCertificate, error)

// sshTarget is one device reached with one consumer credential.
type sshTarget struct {
	store *identity.Store
	ref   identity.Ref
	host  string
}

// mintWithAPI loads the target's credential and mints with it, so a long
// ssh-proxy session's later mints use a renewed credential.
func (t sshTarget) mintWithAPI(ctx context.Context, req identity.SessionRequest) (*identity.SessionCertificate, error) {
	cur, err := t.store.Load(t.ref)
	if err != nil {
		return nil, err
	}
	return t.mintAs(ctx, cur, req)
}

// mintAs signs req with cur and sends it to the control plane that issued cur.
func (t sshTarget) mintAs(ctx context.Context, cur *identity.Material, req identity.SessionRequest) (*identity.SessionCertificate, error) {
	if time.Now().After(cur.Meta.NotAfter) {
		return nil, errcode.WithRemedy(errcode.New(errcode.CredentialExpired).With(nil, fmt.Sprintf("%s expired at %s", t.ref, cur.Meta.NotAfter.Format(time.RFC3339))),
			"sign in again with localport login, or run localport setup with a new setup token")
	}
	client, err := identity.NewClient(firstNonEmpty(cur.Meta.APIURL, resolveAPIURL("")))
	if err != nil {
		return nil, err
	}
	return client.MintSession(ctx, cur, req)
}

// sshFiles are a target's client files in Store.SSHClientDir, written under
// the credential's .ssh.lock. Key, certificate and edge URL are per device and
// login. known_hosts is per device, since Win32-OpenSSH reads files without
// delete sharing; its name has no @, so no login's key file collides with it.
type sshFiles struct {
	key, cert, url, knownHosts string
}

// files are the client files of login, which checkSSHLogin has accepted.
func (t sshTarget) files(login string) sshFiles {
	dir := t.store.SSHClientDir(t.ref)
	key := filepath.Join(dir, login+"@"+t.host)
	return sshFiles{
		key:        key,
		cert:       key + "-cert.pub",
		url:        key + ".url",
		knownHosts: filepath.Join(dir, t.host+".known_hosts"),
	}
}

// sshLoginShellChars are refused in a login. ssh_config passes %r to sh -c
// inside double quotes: these are OpenSSH 9.6's refused login characters
// (valid_ruser) plus $, which double quotes still expand.
const sshLoginShellChars = "'`\";&<>|(){}$"

// checkSSHLogin refuses a login that cannot name a client file or pass
// through ssh_config's shell commands on a goos client: one outside
// config.ValidLogin, starting with '-' or holding a shell character, and a
// backslash on Windows or where it would escape a backslash or the closing
// quote. A Windows domain account uses its UPN form (alice@corp.example).
func checkSSHLogin(login, goos string) error {
	bad := !config.ValidLogin(login) || login[0] == '-' || strings.ContainsAny(login, sshLoginShellChars)
	if goos == "windows" {
		bad = bad || strings.ContainsAny(login, `\*?`)
	} else {
		bad = bad || strings.HasSuffix(login, `\`) || strings.Contains(login, `\\`)
	}
	if bad {
		return errcode.New(errcode.SSHLoginRefused).With(nil, fmt.Sprintf("%q", security.SanitizeDisplay(login)))
	}
	return nil
}

// deviceHostPattern is a lowercase DNS name of two or more labels; the host
// names files, so nothing else is accepted.
var deviceHostPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

func parseDeviceHost(raw string) (string, error) {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if len(host) > 253 || !deviceHostPattern.MatchString(host) {
		return "", errcode.InvalidArgf("%q is not a device host, such as gw-01-factory.eu.localport.dev", security.SanitizeDisplay(raw))
	}
	return host, nil
}

// resolveSSHTarget picks the consumer credential (--identity, then
// LOCALPORT_IDENTITY, then the only one or a prompt when interactive).
func resolveSSHTarget(identityArg, rawHost string, interactive bool) (sshTarget, error) {
	host, err := parseDeviceHost(rawHost)
	if err != nil {
		return sshTarget{}, err
	}
	store, err := currentInvoker(false).store()
	if err != nil {
		return sshTarget{}, err
	}
	ref, err := resolveCredential(store, firstNonEmpty(identityArg, os.Getenv(identityEnv)), interactive, true)
	if err != nil {
		return sshTarget{}, err
	}
	return sshTarget{store: store, ref: ref, host: host}, nil
}

// ensureCert makes sure the target has a client key and a certificate for
// login with at least sshCertRenewBelow left, minting one otherwise, under the
// credential's .ssh.lock. It writes only after checking under the lock that the
// credential exists, since Store.Remove deletes under the same lock. A failed
// renewal keeps a stored certificate with sshCertMinRemaining left, with a warning.
func (t sshTarget) ensureCert(ctx context.Context, login string, mint credentialMinter, now time.Time) error {
	if err := checkSSHLogin(login, runtime.GOOS); err != nil {
		return err
	}
	f := t.files(login)
	release, err := t.store.LockSSHFiles(ctx, t.ref)
	if err != nil {
		// Busy, a purge and a cancelled wait are not faults of the files.
		if _, typed := errors.AsType[*errcode.Error](err); typed || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return errcode.New(errcode.SSHClientFiles).With(err, "lock the ssh client files")
	}
	defer release()

	base, follow := t.store.StateRoot()
	cur, err := t.store.Load(t.ref)
	if err != nil {
		return err
	}
	if err := security.EnsurePrivateDir(base, filepath.Dir(f.key), follow); err != nil {
		return errcode.New(errcode.SSHClientFiles).With(err, "ssh client directory")
	}
	signer, err := loadOrCreateClientKey(f.key)
	if err != nil {
		return err
	}
	if cachedCertFresh(f, t.host, signer.PublicKey(), login, now, sshCertRenewBelow) {
		return nil
	}
	err = t.renewCert(ctx, f, login, signer, cur, mint, now)
	if err == nil || !cachedCertFresh(f, t.host, signer.PublicKey(), login, now, sshCertMinRemaining) {
		return err
	}
	text, _ := errcode.Render(err)
	fmt.Fprintf(os.Stderr, "localport: renewing the certificate for %s@%s failed, using the stored one: %s\n", login, t.host, text)
	return nil
}

// renewCert mints a certificate for login with cur and writes the device host
// key, the certificate, then the edge URL. A certificate replace that fails
// leaves the old certificate and URL together.
func (t sshTarget) renewCert(ctx context.Context, f sshFiles, login string, signer ssh.Signer, cur *identity.Material, mint credentialMinter, now time.Time) error {
	mintCtx, cancel := context.WithTimeout(ctx, sshMintTimeout)
	resp, err := mint(mintCtx, cur, identity.SessionRequest{
		DeviceHost:      t.host,
		Kind:            sshSessionKind,
		Login:           login,
		ClientSSHPubKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))),
	})
	cancel()
	if err != nil {
		return errcode.New(errcode.SessionMintFailed).With(err, login+"@"+t.host)
	}
	cert, hostKey, edgeURL, err := checkSessionCertificate(resp, signer.PublicKey(), login, now)
	if err != nil {
		return err
	}
	if err := writeKnownHost(f.knownHosts, t.host, hostKey); err != nil {
		return err
	}
	if err := security.WritePrivateFileAtomic(f.cert, ssh.MarshalAuthorizedKey(cert)); err != nil {
		return err
	}
	return security.WritePrivateFileAtomic(f.url, []byte(edgeURL+"\n"))
}

// errNoSessionCert: ssh-proxy found no certificate, edge URL or client key;
// ssh-cert writes them.
var errNoSessionCert = errcode.New(errcode.NoSessionCert)

// loadClientKey reads the target's ed25519 client key; a missing key is
// fs.ErrNotExist in the chain.
func loadClientKey(path string) (ssh.Signer, error) {
	raw, err := security.ReadPrivateFile(path)
	if err != nil {
		return nil, errcode.New(errcode.SSHClientFiles).With(err, "ssh client key "+path)
	}
	signer, err := ssh.ParsePrivateKey(raw)
	if err != nil {
		return nil, errcode.New(errcode.SSHClientFiles).With(err, "ssh client key "+path)
	}
	if signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
		return nil, errcode.New(errcode.SSHClientFiles).With(nil, fmt.Sprintf("ssh client key %s is %s, not ed25519", path, signer.PublicKey().Type()))
	}
	return signer, nil
}

// loadOrCreateClientKey reads the target's ed25519 client key, generating it
// on first use. The key never leaves this machine. Called under the lock.
func loadOrCreateClientKey(path string) (ssh.Signer, error) {
	signer, err := loadClientKey(path)
	if !errors.Is(err, fs.ErrNotExist) {
		return signer, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, errcode.New(errcode.SSHClientFiles).With(err, "generate the client key")
	}
	block, err := ssh.MarshalPrivateKey(priv, "localport")
	if err != nil {
		return nil, errcode.New(errcode.SSHClientFiles).With(err, "encode the client key")
	}
	if err := security.WritePrivateFileAtomic(path, pem.EncodeToMemory(block)); err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(priv)
}

// cachedCertFresh reports whether the stored certificate is for key and
// login, has remaining left, and its edge URL and known_hosts entry are in
// place. A file that fails the private file checks counts as missing.
func cachedCertFresh(f sshFiles, host string, key ssh.PublicKey, login string, now time.Time, remaining time.Duration) bool {
	raw, err := security.ReadPrivateFile(f.cert)
	if err != nil {
		return false
	}
	cert, err := parseUserCertificate(raw)
	if err != nil || !bytes.Equal(cert.Key.Marshal(), key.Marshal()) || !slices.Equal(cert.ValidPrincipals, []string{login}) {
		return false
	}
	if now.Add(remaining).Unix() > int64(min(cert.ValidBefore, 1<<62)) {
		return false
	}
	if _, err := os.Stat(f.url); err != nil {
		return false
	}
	known, err := security.ReadPrivateFile(f.knownHosts)
	return err == nil && knownHostsHasAlias(known, host)
}

func parseUserCertificate(line []byte) (*ssh.Certificate, error) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey(line)
	if err != nil {
		return nil, err
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok || cert.CertType != ssh.UserCert {
		return nil, errors.New("not an SSH user certificate")
	}
	return cert, nil
}

// checkSessionCertificate validates a mint response before anything is
// written: a user certificate for key and exactly login, still valid, an
// ecdsa-sha2-nistp256 host key and a wss URL.
func checkSessionCertificate(resp *identity.SessionCertificate, key ssh.PublicKey, login string, now time.Time) (*ssh.Certificate, ssh.PublicKey, string, error) {
	cert, err := parseUserCertificate([]byte(resp.Certificate))
	if err != nil {
		return nil, nil, "", errcode.New(errcode.SessionCertRefused).With(err, "")
	}
	if !bytes.Equal(cert.Key.Marshal(), key.Marshal()) {
		return nil, nil, "", errcode.New(errcode.SessionCertRefused).With(nil, "the certificate is for another key")
	}
	if !slices.Equal(cert.ValidPrincipals, []string{login}) {
		return nil, nil, "", errcode.New(errcode.SessionCertRefused).With(nil, "the certificate names another login")
	}
	if now.Unix() >= int64(min(cert.ValidBefore, 1<<62)) {
		return nil, nil, "", errcode.New(errcode.SessionCertRefused).With(nil, "the certificate has already expired; check this machine's clock")
	}
	hostKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(resp.HostKey))
	if err != nil || hostKey.Type() != ssh.KeyAlgoECDSA256 {
		return nil, nil, "", errcode.New(errcode.SessionCertRefused).With(nil, "no ecdsa-sha2-nistp256 host key")
	}
	u, err := url.Parse(resp.URL)
	if err != nil || u.Scheme != "wss" || u.Host == "" {
		return nil, nil, "", errcode.New(errcode.SessionCertRefused).With(nil, "no wss URL")
	}
	return cert, hostKey, u.String(), nil
}

// writeKnownHost makes the device's known_hosts hold exactly one line, alias
// and key, so ssh with StrictHostKeyChecking yes accepts only the host key of
// the latest mint. An unchanged file is not written, so an ssh reading the file
// never blocks the mint.
func writeKnownHost(path, alias string, key ssh.PublicKey) error {
	want := append([]byte(alias+" "), ssh.MarshalAuthorizedKey(key)...)
	old, err := security.ReadPrivateFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errcode.New(errcode.SSHClientFiles).With(err, "read "+path)
	}
	if bytes.Equal(old, want) {
		return nil
	}
	return security.WritePrivateFileAtomic(path, want)
}

func knownHostsLineAlias(line []byte) string {
	fields := strings.Fields(string(line))
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func knownHostsHasAlias(data []byte, alias string) bool {
	for line := range bytes.Lines(data) {
		if knownHostsLineAlias(line) == alias {
			return true
		}
	}
	return false
}

// sshResumableEnds are the edge close reasons after which ssh-proxy resumes
// on a new stream, as it does when a stream ends without a close frame. Any
// other reason ends the session.
var sshResumableEnds = []string{"closed", "edge_shutdown", "edge_lost", "device_offline", "agent_closed",
	"no_session_mux", "edge_full", "wrong_edge"}

const (
	// sshResumeWindow is how long a dropped connection may take to resume,
	// the agent's detach timeout.
	sshResumeWindow = 5 * time.Minute
	// sshResumeBackoffMax caps the wait between resume attempts.
	sshResumeBackoffMax = 15 * time.Second
)

// sessionStream is one session WebSocket as a byte stream. It records the
// edge's close reason when a read ends on a close frame.
type sessionStream struct {
	net.Conn
	ws *websocket.Conn

	mu     sync.Mutex
	reason string
	closed bool
}

func (s *sessionStream) Read(p []byte) (int, error) {
	n, err := s.Conn.Read(p)
	if err != nil {
		if ce, ok := errors.AsType[websocket.CloseError](err); ok {
			s.mu.Lock()
			if !s.closed {
				s.reason, s.closed = ce.Reason, true
			}
			s.mu.Unlock()
		}
	}
	return n, err
}

// closeReason is the base close reason ("reason" of "reason:code") and
// whether a close frame arrived.
func (s *sessionStream) closeReason() (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	base, _, _ := strings.Cut(s.reason, ":")
	return base, s.closed
}

// dialSession opens a session WebSocket and sends the certificate in wire
// form as its first binary message.
func dialSession(ctx context.Context, rawURL string, certWire []byte, opts *websocket.DialOptions) (*sessionStream, error) {
	dialCtx, cancel := context.WithTimeout(ctx, sshDialTimeout)
	defer cancel()
	ws, _, err := websocket.Dial(dialCtx, rawURL, opts)
	if err != nil {
		return nil, errcode.New(errcode.SessionConnectFailed).With(err, "connect to the edge")
	}
	if err := ws.Write(dialCtx, websocket.MessageBinary, certWire); err != nil {
		_ = ws.CloseNow()
		return nil, errcode.New(errcode.SessionConnectFailed).With(err, "send the session certificate")
	}
	return &sessionStream{Conn: websocket.NetConn(ctx, ws, websocket.MessageBinary), ws: ws}, nil
}

// knownHostKey reads alias's host key from known_hosts.
func knownHostKey(path, alias string) (ssh.PublicKey, error) {
	data, err := security.ReadPrivateFile(path)
	if err != nil {
		return nil, err
	}
	for line := range bytes.Lines(data) {
		if knownHostsLineAlias(line) != alias {
			continue
		}
		_, rest, _ := bytes.Cut(bytes.TrimSpace(line), []byte(" "))
		key, _, _, _, err := ssh.ParseAuthorizedKey(rest)
		if err != nil {
			return nil, errcode.New(errcode.SSHClientFiles).With(err, "known_hosts entry for "+alias)
		}
		return key, nil
	}
	return nil, errNoSessionCert.With(nil, "known_hosts holds no entry for "+alias)
}

// proxy carries one SSH connection between in/out and the device over a
// resumable connection (docs/PROTOCOL.md "Resumable connections"). It dials
// the last mint's edge URL with its certificate and runs the prelude against
// the host key known_hosts holds now, kept in memory so a later mint cannot
// change the pin. When the stream drops for a resumable reason it resumes on
// a new stream within sshResumeWindow, with a resume certificate it keeps in
// memory. The end of in is a deliberate close.
func (t sshTarget) proxy(ctx context.Context, login string, in io.Reader, out io.Writer, opts *websocket.DialOptions, mint sessionMinter) error {
	if err := checkSSHLogin(login, runtime.GOOS); err != nil {
		return err
	}
	f := t.files(login)
	// ssh-proxy only reads: ssh-cert writes these files under the lock.
	missing := func(err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return errNoSessionCert.With(nil, fmt.Sprintf("%s@%s; run: localport ssh-cert --identity %s %s %s", login, t.host, t.ref, login, t.host))
		}
		if _, ok := errors.AsType[*errcode.Error](err); ok {
			return err
		}
		return errcode.New(errcode.SSHClientFiles).With(err, "")
	}
	rawURL, err := security.ReadPrivateFile(f.url)
	if err != nil {
		return missing(err)
	}
	rawCert, err := security.ReadPrivateFile(f.cert)
	if err != nil {
		return missing(err)
	}
	cert, err := parseUserCertificate(rawCert)
	if err != nil {
		return errcode.New(errcode.SSHClientFiles).With(err, "session certificate "+f.cert)
	}
	key, err := loadClientKey(f.key)
	if err != nil {
		return missing(err)
	}
	certSigner, err := ssh.NewCertSigner(cert, key)
	if err != nil {
		return errcode.New(errcode.SSHClientFiles).With(err, "session certificate "+f.cert)
	}
	hostKey, err := knownHostKey(f.knownHosts, t.host)
	if err != nil {
		return missing(err)
	}
	stream, cr, reason, err := openSession(ctx, strings.TrimSpace(string(rawURL)), cert, certSigner, hostKey, opts)
	if err != nil && slices.Contains(sshRetryEnds, reason) {
		// One new certificate and one more try, before the connection runs.
		// Like a resume certificate it stays in memory: the file keeps the
		// one OpenSSH presents to the device.
		if cert, certSigner, rawURL, err = t.mintAgain(ctx, login, key, mint); err != nil {
			return errcode.New(errcode.SessionMintFailed).With(errors.Join(edgeEnd{security.SanitizeDisplay(reason)}, err), "after the edge ended the session")
		}
		stream, cr, _, err = openSession(ctx, string(rawURL), cert, certSigner, hostKey, opts)
	}
	if err != nil {
		return err
	}

	go func() {
		_, _ = io.Copy(cr.Conn, in)
		_ = cr.Conn.Close()
	}()
	var copyErr error
	copied := make(chan struct{})
	go func() {
		defer close(copied)
		_, copyErr = io.Copy(out, cr.Conn)
	}()
	var pos uint64
	for cr.Conn.Attach(stream, pos) == session.Detached {
		if reason, closed := stream.closeReason(); closed && !slices.Contains(sshResumableEnds, reason) {
			cr.Conn.End(errSessionEnded)
			<-copied
			return endedByEdge(reason)
		}
		if stream, pos, err = t.resume(ctx, sshResumeWindow, cr, cert, key, mint, opts); err != nil {
			cr.Conn.End(errSessionEnded)
			<-copied
			return err
		}
	}
	<-copied
	err = copyErr
	if err == nil || errors.Is(err, net.ErrClosed) {
		return nil
	}
	if errors.Is(err, session.ErrResumeLost) {
		return errcode.New(errcode.SessionEnded).With(nil, "resume_lost")
	}
	return errcode.New(errcode.SessionConnectFailed).With(err, "session stream")
}

var errSessionEnded = errors.New("ssh-proxy: session ended")

// edgeEnd is the close reason the edge gave for a session stream, shown as
// received (an errcode.Remote). The caller sanitizes reason.
type edgeEnd struct{ reason string }

func (e edgeEnd) Error() string         { return "the edge ended the session stream: " + e.reason }
func (e edgeEnd) RemoteMessage() string { return "the edge ended the session stream" }
func (e edgeEnd) RemoteCode() string    { return e.reason }

// endedByEdge is the AG error for a stream the edge closed with reason.
func endedByEdge(reason string) error {
	return errcode.New(errcode.SessionEnded).With(edgeEnd{security.SanitizeDisplay(reason)}, "")
}

// finalResumeRefusal is the AG error for an agent's resume refusal after which
// no later resume can succeed, nil for any other error. A resume of a
// connection that ended while detached reports its end reason.
func finalResumeRefusal(err error) error {
	var refused *session.ResumeError
	switch {
	case !errors.As(err, &refused) || refused.Retryable():
		return nil
	case refused.Code == session.CloseResumeEnded:
		return endedByAgent(refused.Reason)
	}
	if denied := deviceRefusal(err); denied != nil {
		return denied
	}
	return errcode.New(errcode.SessionEnded).With(nil, refused.Code)
}

// deviceRefusal is the AG error for a connect or resume the device's own
// config refused with a code (session.ResumeError's Reason), otherwise nil.
func deviceRefusal(err error) error {
	var refused *session.ResumeError
	if !errors.As(err, &refused) || refused.Code != session.CloseResumeRefused || refused.Reason == "" {
		return nil
	}
	return errcode.New(errcode.SessionRefused).With(nil, refused.Reason)
}

// endedByAgent is the AG error for a resume the agent answered with the end
// reason of a connection that ended while detached; an unknown reason ("")
// shows the generic text.
func endedByAgent(reason string) error {
	return errcode.New(errcode.SessionEnded).With(nil, security.SanitizeDisplay(reason))
}

// sshRetryEnds are the edge close reasons of a refused first stream after which
// ssh-proxy mints one new certificate and tries once more (docs/PROTOCOL.md
// "Native SSH clients").
var sshRetryEnds = []string{"edge_full", "no_session_mux", "wrong_edge", "edge_shutdown"}

// openSession dials edgeURL with cert and runs the prelude against the pinned
// hostKey. On a refusal it returns the edge's close reason, when one came,
// with the error.
func openSession(ctx context.Context, edgeURL string, cert *ssh.Certificate, signer ssh.Signer, hostKey ssh.PublicKey, opts *websocket.DialOptions) (*sessionStream, *session.ClientResumable, string, error) {
	stream, err := dialSession(ctx, edgeURL, cert.Marshal(), opts)
	if err != nil {
		return nil, nil, "", err
	}
	// A deadline that cannot be set closes the stream, so Hello fails.
	_ = netdeadline.Set(stream, stream.SetDeadline, time.Now().Add(sshDialTimeout))
	cr, err := session.Hello(stream, signer, hostKey)
	if err == nil {
		err = netdeadline.Set(stream, stream.SetDeadline, time.Time{})
	}
	if err != nil {
		_ = stream.Close()
		if reason, ok := stream.closeReason(); ok {
			return nil, nil, reason, endedByEdge(reason)
		}
		if denied := deviceRefusal(err); denied != nil {
			return nil, nil, "", denied
		}
		return nil, nil, "", errcode.New(errcode.SessionConnectFailed).With(err, "session prelude")
	}
	return stream, cr, "", nil
}

// mintAgain mints a new certificate for login and key under sshMintTimeout,
// returning it, its signer and its edge URL.
func (t sshTarget) mintAgain(ctx context.Context, login string, key ssh.Signer, mint sessionMinter) (*ssh.Certificate, ssh.Signer, []byte, error) {
	mintCtx, cancel := context.WithTimeout(ctx, sshMintTimeout)
	resp, err := mint(mintCtx, identity.SessionRequest{
		DeviceHost:      t.host,
		Kind:            sshSessionKind,
		Login:           login,
		ClientSSHPubKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key.PublicKey()))),
	})
	cancel()
	if err != nil {
		return nil, nil, nil, err
	}
	cert, _, edgeURL, err := checkSessionCertificate(resp, key.PublicKey(), login, time.Now())
	if err != nil {
		return nil, nil, nil, err
	}
	signer, err := ssh.NewCertSigner(cert, key)
	if err != nil {
		return nil, nil, nil, err
	}
	return cert, signer, []byte(edgeURL), nil
}

// resume mints a resume certificate for original and resumes cr on a new
// stream, retrying with backoff within window (sshResumeWindow in
// production). Each mint is bounded by the time left in the window. A mint
// refusal or a final agent refusal ends the session.
func (t sshTarget) resume(ctx context.Context, window time.Duration, cr *session.ClientResumable, original *ssh.Certificate, key ssh.Signer, mint sessionMinter, opts *websocket.DialOptions) (*sessionStream, uint64, error) {
	deadline := time.Now().Add(window)
	backoff := 500 * time.Millisecond
	for {
		stream, pos, retry, err := t.resumeAttempt(ctx, deadline, cr, original, key, mint, opts)
		if !retry {
			return stream, pos, err
		}
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		if time.Now().Add(backoff).After(deadline) {
			return nil, 0, errcode.New(errcode.SessionEnded).With(err, fmt.Sprintf("not resumed within %s", window))
		}
		select {
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		case <-time.After(backoff):
		}
		backoff = min(2*backoff, sshResumeBackoffMax)
	}
}

// resumeAttempt makes one mint, dial and resume. retry reports whether a
// later attempt may succeed; err is final when retry is false. The mint runs
// under deadline; the dial does not, since the stream lives on ctx.
func (t sshTarget) resumeAttempt(ctx context.Context, deadline time.Time, cr *session.ClientResumable, original *ssh.Certificate, key ssh.Signer, mint sessionMinter, opts *websocket.DialOptions) (stream *sessionStream, pos uint64, retry bool, err error) {
	login := original.ValidPrincipals[0]
	mintCtx, cancel := context.WithDeadline(ctx, deadline)
	resp, err := mint(mintCtx, identity.SessionRequest{
		DeviceHost:        t.host,
		Kind:              sshSessionKind,
		Login:             login,
		ClientSSHPubKey:   strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key.PublicKey()))),
		ResumeCertificate: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(original))),
	})
	cancel()
	if err != nil {
		if !identity.Retryable(err) {
			return nil, 0, false, errcode.New(errcode.SessionConnectFailed).With(err, "resume the session")
		}
		return nil, 0, true, err
	}
	resumeCert, _, edgeURL, err := checkSessionCertificate(resp, key.PublicKey(), login, time.Now())
	if err != nil {
		return nil, 0, false, errcode.New(errcode.SessionConnectFailed).With(err, "resume the session")
	}
	signer, err := ssh.NewCertSigner(resumeCert, key)
	if err != nil {
		return nil, 0, false, errcode.New(errcode.SessionConnectFailed).With(err, "resume the session")
	}
	stream, err = dialSession(ctx, edgeURL, resumeCert.Marshal(), opts)
	if err != nil {
		return nil, 0, true, err
	}
	// A deadline that cannot be set closes the stream, so Resume fails.
	_ = netdeadline.Set(stream, stream.SetDeadline, time.Now().Add(sshDialTimeout))
	if pos, err = cr.Resume(stream, signer); err == nil {
		if err = netdeadline.Set(stream, stream.SetDeadline, time.Time{}); err == nil {
			return stream, pos, false, nil
		}
	}
	_ = stream.Close()
	if final := finalResumeRefusal(err); final != nil {
		return nil, 0, false, final
	}
	if reason, closed := stream.closeReason(); closed && !slices.Contains(sshResumableEnds, reason) {
		return nil, 0, false, endedByEdge(reason)
	}
	return nil, 0, true, err
}

// sshConfigOptions are the client options of a target, shared by the
// ssh-config block and `localport ssh`. exe is the localport command.
func (t sshTarget) sshConfigOptions(exe string) ([][2]string, error) {
	dir := t.store.SSHClientDir(t.ref)
	knownHosts := t.files("").knownHosts
	for _, p := range []string{exe, dir, knownHosts} {
		if err := checkSSHConfigPath(p, runtime.GOOS); err != nil {
			return nil, err
		}
	}
	// ssh expands %r to the login, naming the per-login files of files().
	key := sshConfigValueWithLogin(dir, "@"+t.host)
	return [][2]string{
		{"ProxyCommand", sshCommandLine(exe, "ssh-proxy", t.ref.String())},
		{"IdentityFile", key},
		{"CertificateFile", sshConfigValueWithLogin(dir, "@"+t.host+"-cert.pub")},
		{"UserKnownHostsFile", sshConfigValue(knownHosts)},
		{"HostKeyAlias", t.host},
		{"StrictHostKeyChecking", "yes"},
		{"IdentitiesOnly", "yes"},
	}, nil
}

// checkSSHConfigPath refuses a path ssh_config cannot carry on a goos
// client: a quote or line break ends the value, $ starts an environment
// expansion in the file options and in sh, and ` and, outside Windows, \
// act inside the double quotes of a shell command.
func checkSSHConfigPath(p, goos string) error {
	bad := strings.ContainsAny(p, "\"`$\n\r") || (goos != "windows" && strings.Contains(p, `\`))
	if bad {
		return errcode.New(errcode.SSHConfigPathUnsafe).With(nil, fmt.Sprintf("%q", security.SanitizeDisplay(p)))
	}
	return nil
}

// sshCommandLine is `"<exe>" <command> --identity <ref> "%r" "%h"`, which
// ssh_config runs through the shell in ProxyCommand and Match exec. The
// double quotes leave active only the characters checkSSHConfigPath and
// checkSSHLogin refuse; every % in exe is doubled.
func sshCommandLine(exe, command, ref string) string {
	return `"` + strings.ReplaceAll(exe, "%", "%%") + `" ` + command + " --identity " + ref + ` "%r" "%h"`
}

// sshConfigValue doubles % and quotes a value holding a space or tab.
func sshConfigValue(s string) string {
	return sshConfigQuote(strings.ReplaceAll(s, "%", "%%"))
}

// sshConfigValueWithLogin is the path dir/%r<suffix>: dir and suffix with
// every % doubled, and %r, which ssh expands to the login, between them.
func sshConfigValueWithLogin(dir, suffix string) string {
	escape := func(s string) string { return strings.ReplaceAll(s, "%", "%%") }
	return sshConfigQuote(escape(dir+string(filepath.Separator)) + "%r" + escape(suffix))
}

func sshConfigQuote(s string) string {
	if strings.ContainsAny(s, " \t") {
		return `"` + s + `"`
	}
	return s
}

// sshConfigBlock is the ssh_config text for a target. The Host block always
// routes the connection through ssh-proxy, so a failed mint stops ssh at the
// proxy instead of connecting to the host name directly. The Match exec line
// that follows runs ssh-cert while ssh reads its config, before it loads the
// certificate and starts the proxy.
func (t sshTarget) sshConfigBlock(exe string) (string, error) {
	opts, err := t.sshConfigOptions(exe)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# localport: %s as %s\nHost %s\n", t.host, t.ref, t.host)
	for _, o := range opts {
		fmt.Fprintf(&b, "  %s %s\n", o[0], o[1])
	}
	certCmd := strings.ReplaceAll(sshCommandLine(exe, "ssh-cert", t.ref.String()), `"`, `\"`)
	fmt.Fprintf(&b, "Match host %s exec \"%s\"\n", t.host, certCmd)
	return b.String(), nil
}

// configCommand is the localport command an ssh_config names: `localport`
// when PATH resolves it to this binary, which survives package upgrades that
// move the binary, else this binary's absolute path.
func configCommand() (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", errcode.New(errcode.ExecutableUnknown).With(err, "")
	}
	if onPath, err := exec.LookPath("localport"); err == nil && sameFile(onPath, self) {
		return "localport", nil
	}
	return self, nil
}

func sameFile(a, b string) bool {
	ia, errA := os.Stat(a)
	ib, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(ia, ib)
}

// opensshVersionPattern matches `ssh -V` output on Unix and Windows builds.
var opensshVersionPattern = regexp.MustCompile(`OpenSSH_(?:for_Windows_)?(\d+)\.(\d+)`)

// opensshBefore reports whether `ssh -V` output names an OpenSSH release
// older than wantMajor.wantMinor, and the version it found.
func opensshBefore(versionOutput string, wantMajor, wantMinor int) (string, bool) {
	m := opensshVersionPattern.FindStringSubmatch(versionOutput)
	if m == nil {
		return "", false
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	return m[1] + "." + m[2], major < wantMajor || (major == wantMajor && minor < wantMinor)
}

// opensshVersion is the output of `<sshPath> -V`, empty when it fails.
func opensshVersion(sshPath string) string {
	out, err := exec.Command(sshPath, "-V").CombinedOutput()
	if err != nil {
		return ""
	}
	return string(out)
}

// splitLoginHost splits `[login@]host`; without a login it is the current
// user's name, without any Windows domain prefix, as ssh defaults it.
func splitLoginHost(arg string) (string, string, error) {
	// At the last @, as ssh does, so a UPN login keeps its own @.
	if i := strings.LastIndexByte(arg, '@'); i >= 0 {
		if i == 0 {
			return "", "", errcode.InvalidArgf("empty login before @")
		}
		return arg[:i], arg[i+1:], nil
	}
	u, err := user.Current()
	if err != nil {
		return "", "", errcode.New(errcode.CurrentUserUnknown).With(err, "no login given")
	}
	name := u.Username
	if i := strings.LastIndexByte(name, '\\'); i >= 0 {
		name = name[i+1:]
	}
	return name, arg, nil
}

// parseSSHHelperArgs parses `[--identity <ref>] <login> <host>`, the form
// ssh_config passes to ssh-cert and ssh-proxy.
func parseSSHHelperArgs(name string, args []string) (identityArg, login, host string, err error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	ident := fs.String("identity", "", "credential to present: `<identity>`, <team>/<identity> or <team>/<kind>/<identity>")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: localport %s [--identity <ref>] <login> <device-host>\n\nRun by ssh through the lines localport ssh-config prints.\n", name)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return "", "", "", errcode.UsageError(err)
	}
	if fs.NArg() != 2 || fs.Arg(0) == "" {
		fs.Usage()
		return "", "", "", errcode.InvalidArgf("want a login and a device host")
	}
	return *ident, fs.Arg(0), fs.Arg(1), nil
}

// runSSHCert is `localport ssh-cert`: ssh_config's Match exec.
func runSSHCert(args []string) error {
	identityArg, login, host, err := parseSSHHelperArgs("ssh-cert", args)
	if err != nil {
		return err
	}
	t, err := resolveSSHTarget(identityArg, host, false)
	if err != nil {
		return err
	}
	ctx, cancel := signalContext(nil)
	defer cancel()
	return t.ensureCert(ctx, login, t.mintAs, time.Now())
}

// runSSHProxy is `localport ssh-proxy`: ssh_config's ProxyCommand.
func runSSHProxy(args []string) error {
	identityArg, login, host, err := parseSSHHelperArgs("ssh-proxy", args)
	if err != nil {
		return err
	}
	t, err := resolveSSHTarget(identityArg, host, false)
	if err != nil {
		return err
	}
	return t.proxy(context.Background(), login, os.Stdin, os.Stdout, nil, t.mintWithAPI)
}

// runSSHConfig is `localport ssh-config`: it prints an ssh_config block per
// device host and writes nothing.
func runSSHConfig(args []string) error {
	fs := flag.NewFlagSet("ssh-config", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	ident := fs.String("identity", "", "credential to present: `<identity>`, <team>/<identity> or <team>/<kind>/<identity>")
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, `Usage: localport ssh-config [--identity <ref>] <device-host>...

Prints the ssh_config lines that let ssh, scp, sftp and rsync reach each
device through Localport. Add them to ~/.ssh/config:

  localport ssh-config gw-01-factory.eu.localport.dev >> ~/.ssh/config

`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return errcode.UsageError(err)
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return errcode.InvalidArgf("name at least one device host")
	}
	exe, err := configCommand()
	if err != nil {
		return err
	}
	var out strings.Builder
	for i, host := range fs.Args() {
		t, err := resolveSSHTarget(*ident, host, i == 0)
		if err != nil {
			return err
		}
		// Every host uses the credential chosen for the first.
		*ident = t.ref.String()
		block, err := t.sshConfigBlock(exe)
		if err != nil {
			return err
		}
		out.WriteString(block)
	}
	if sshPath, err := exec.LookPath("ssh"); err == nil {
		if version, old := opensshBefore(opensshVersion(sshPath), sshNameFilterMajor, sshNameFilterMinor); old {
			fmt.Fprint(os.Stderr, opensshNameFilterWarning(version))
		}
	}
	_, err = os.Stdout.WriteString(out.String())
	return err
}

// opensshNameFilterWarning warns that OpenSSH before 9.6 passes command-line
// user and host names to ProxyCommand and Match exec unfiltered.
func opensshNameFilterWarning(version string) string {
	return fmt.Sprintf("localport: OpenSSH %s passes command-line user and host names unfiltered to the ProxyCommand and Match exec lines, "+
		"so a program that runs ssh with an untrusted name (such as git) can run shell commands through them (CVE-2023-51385); "+
		"upgrade to OpenSSH 9.6 or later\n", version)
}

// runSSH is `localport ssh [--identity <ref>] [login@]<device-host> [ssh
// arguments]`: it mints a certificate as ssh-cert does and runs the system
// ssh with the ssh-config options.
func runSSH(args []string) error {
	fs := flag.NewFlagSet("ssh", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	ident := fs.String("identity", "", "credential to present: `<identity>`, <team>/<identity> or <team>/<kind>/<identity>")
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, "Usage: localport ssh [--identity <ref>] [login@]<device-host> [ssh arguments]\n\nOpens an SSH session on a device with the system ssh.\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return errcode.UsageError(err)
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return errcode.InvalidArgf("name a device host")
	}
	login, host, err := splitLoginHost(fs.Arg(0))
	if err != nil {
		return err
	}
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		return errcode.New(errcode.OpenSSHUnavailable).With(err, "not installed or not on PATH")
	}
	t, err := resolveSSHTarget(*ident, host, true)
	if err != nil {
		return err
	}
	ctx, cancel := signalContext(nil)
	err = t.ensureCert(ctx, login, t.mintAs, time.Now())
	cancel()
	if err != nil {
		return err
	}
	if version, old := opensshBefore(opensshVersion(sshPath), sshPQMinMajor, sshPQMinMinor); old {
		fmt.Fprintf(os.Stderr, "localport: OpenSSH %s negotiates curve25519-sha256; OpenSSH 9.9 or later adds post-quantum key exchange (mlkem768x25519-sha256)\n", version)
	}
	self, err := os.Executable()
	if err != nil {
		return errcode.New(errcode.ExecutableUnknown).With(err, "")
	}
	opts, err := t.sshConfigOptions(self)
	if err != nil {
		return err
	}
	argv := []string{"ssh"}
	for _, o := range opts {
		argv = append(argv, "-o", o[0]+"="+o[1])
	}
	argv = append(argv, "-l", login, t.host)
	argv = append(argv, fs.Args()[1:]...)
	return execSSH(sshPath, argv)
}
