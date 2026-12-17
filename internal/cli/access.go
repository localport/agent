package cli

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/localport/agent/internal/access"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/security"
)

const defaultP12PasswordEnv = "LOCALPORT_P12_PASSWORD"

const credentialFileRemedy = "or pass a credential file with --pem or --p12 instead"

func runAccess(args []string) error {
	fs := flag.NewFlagSet("access", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		pemFile     = fs.String("pem", "", "PEM file (client cert + key + fleet CA)")
		p12File     = fs.String("p12", "", "PKCS#12 archive (.p12 / .pfx)")
		p12Pass     = fs.String("p12-pass", "", "PKCS#12 password (use --p12-pass-env in production)")
		p12PassEnv  = fs.String("p12-pass-env", defaultP12PasswordEnv, "env var carrying the PKCS#12 password (required for Localport-issued .p12)")
		p12PassFile = fs.String("p12-pass-file", "", "file containing the PKCS#12 password")
		localAddr   = fs.String("local-addr", "127.0.0.1", "local bind address")
		stdio       = fs.Int("stdio", 0, "carry one connection to this device port over stdin and stdout, for ssh ProxyCommand")
		configPath  = fs.String("config", "", "path to an access YAML config")
		identityArg = fs.String("identity", "", "credential to present: `<identity>`, <team>/<identity> or <team>/<kind>/<identity>")
		audience    = fs.String("audience", "", "OIDC audience for a CI workload identity (or "+identity.AudienceEnv+")")
		apiURL      = fs.String("api", "", "control plane base URL (CI identity only; default "+identity.DefaultAPIURL+")")
		fingerprint = fs.String("fingerprint", "", "team signing root fingerprint the CI identity's answer must match, from the dashboard team settings (CI identity only; or "+teamFingerprintEnv+")")
	)
	// -L is repeatable, one listener per device port.
	var forwards stringList
	fs.Var(&forwards, "L", "forward `[local:]remote`, repeatable (5020:502, 502 for an OS-picked local port, or unix:/path.sock:502 for a socket only this account can open)")
	fs.Usage = func() { usageAccess(fs) }

	// The remote is positional, before or after the flags.
	remoteFromHead := ""
	parsed := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		remoteFromHead = args[0]
		parsed = args[1:]
	}
	if err := fs.Parse(parsed); err != nil {
		return errcode.UsageError(err)
	}

	if *configPath != "" {
		return runAccessFromConfig(*configPath)
	}

	remote := remoteFromHead
	if remote == "" {
		if fs.NArg() < 1 {
			fs.Usage()
			return errcode.InvalidArgf("remote address required")
		}
		remote = fs.Arg(0)
	}
	if (remoteFromHead == "" && fs.NArg() > 1) || (remoteFromHead != "" && fs.NArg() > 0) {
		fs.Usage()
		return errcode.InvalidArgf("unexpected extra positional arguments")
	}

	deviceHost, deviceAddr, err := access.ParseDevice(remote)
	if err != nil {
		return err
	}
	if len(forwards) == 0 && *stdio == 0 {
		fs.Usage()
		return errcode.InvalidArgf("pass -L <local>:<remote>, or --stdio <port>")
	}
	if len(forwards) > 0 && *stdio != 0 {
		return errcode.InvalidArgf("--stdio cannot be combined with -L")
	}
	parsedForwards := make([]access.Forward, 0, len(forwards))
	for _, raw := range forwards {
		f, parseErr := access.ParseForward(raw, *localAddr)
		if parseErr != nil {
			return parseErr
		}
		parsedForwards = append(parsedForwards, f)
	}

	src, err := pickCredentialSource(*pemFile, *p12File, *audience)
	if err != nil {
		return err
	}

	// Resolve before installing the signal handler. Resolving may prompt, and
	// a blocked stdin read ignores context cancellation, so Ctrl-C at the
	// prompt must use the default handler.
	var chosen identity.Ref
	if src == credentialStored {
		store, storeErr := currentInvoker(false).store()
		if storeErr != nil {
			return storeErr
		}
		chosen, err = resolveCredential(store, firstNonEmpty(*identityArg, os.Getenv(identityEnv)), true, true)
		if err != nil {
			return errcode.WithRemedy(err, credentialFileRemedy)
		}
	}

	ctx, cancel := signalContext(nil)
	defer cancel()

	var (
		tlsCfg *tls.Config
		source string
	)
	switch src {
	case credentialWorkload:
		tlsCfg, source, err = workloadTLSConfig(ctx, *audience, *apiURL, *fingerprint, deviceAddr, deviceHost)
	case credentialStored:
		tlsCfg, source, err = identityTLSConfig(ctx, chosen, deviceAddr, deviceHost)
	case credentialFile:
		// Resolve the password only for --p12, so a stray
		// LOCALPORT_P12_PASSWORD cannot fail a --pem run.
		var password string
		if *p12File != "" {
			password, err = resolveP12Password(*p12Pass, *p12PassFile, *p12PassEnv)
		}
		if err == nil {
			tlsCfg, err = access.BuildTLSConfig(*pemFile, *p12File, password, deviceAddr, deviceHost)
			source = "file"
		}
	}
	if err != nil {
		return err
	}

	session := &access.Session{Device: deviceHost, Addr: deviceAddr, TLSConfig: tlsCfg}
	defer session.Close()

	proxy := &access.Proxy{
		Session:  session,
		Forwards: parsedForwards,
		OnListen: func(f access.Forward, addr string) {
			fmt.Fprintf(os.Stderr, "  %s -> %s:%d\n", addr, deviceHost, f.RemotePort)
		},
		OnConn: func(l string, port uint16) {
			fmt.Fprintf(os.Stderr, "  [conn] %s -> port %d\n", l, port)
		},
		OnError: func(err error) { fmt.Fprintln(os.Stderr, "  [error]", userText(err)) },
	}

	if *stdio != 0 {
		if *stdio < 1 || *stdio > 65535 {
			return errcode.InvalidArgf("--stdio port must be 1-65535")
		}
		return proxy.ServeStdio(ctx, os.Stdin, os.Stdout, uint16(*stdio))
	}

	fmt.Fprintln(os.Stderr, "  localport access")
	fmt.Fprintf(os.Stderr, "  %s (mTLS, %s)\n", deviceHost, source)
	return proxy.Run(ctx)
}

// credentialSource is the credential `localport access` presents.
type credentialSource int

const (
	// credentialStored presents the stored identity from `localport setup`
	// or `localport login`.
	credentialStored credentialSource = iota
	// credentialWorkload exchanges the CI platform's OIDC token for a
	// short-lived certificate held in memory.
	credentialWorkload
	// credentialFile presents --pem or --p12.
	credentialFile
)

// pickCredentialSource resolves the credential flags to one source.
func pickCredentialSource(pemFile, p12File, audience string) (credentialSource, error) {
	fileNamed := pemFile != "" || p12File != ""
	// Each names a credential; picking one would present a principal the
	// caller did not choose.
	if audience != "" && fileNamed {
		return 0, errcode.InvalidArgf("--audience cannot be combined with --pem or --p12")
	}
	switch {
	case fileNamed:
		return credentialFile, nil
	case audience != "" || os.Getenv(identity.AudienceEnv) != "":
		return credentialWorkload, nil
	default:
		return credentialStored, nil
	}
}

// stringList collects a repeatable flag.
type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }

func (l *stringList) Set(value string) error {
	*l = append(*l, value)
	return nil
}

// identityTLSConfig presents the stored credential through a callback, so the
// next handshake uses a renewal by this process or `localport identity renew`.
func identityTLSConfig(ctx context.Context, ref identity.Ref, remote, serverName string) (*tls.Config, string, error) {
	store, err := currentInvoker(false).store()
	if err != nil {
		return nil, "", err
	}
	// Opened by exact Ref, since resolveCredential is the one place precedence
	// and ambiguity are decided.
	cred, err := identity.OpenRef(store, ref)
	if err != nil {
		return nil, "", errcode.WithRemedy(err, credentialFileRemedy)
	}
	// A refused reload means the file holds another principal while the
	// process keeps presenting the old one; show it.
	cred.OnSwap(func(line string) { fmt.Fprintf(os.Stderr, "  [identity] %s\n", line) })

	cfg := access.BaseTLSConfig(remote, serverName)
	cfg.GetClientCertificate = cred.GetClientCertificate

	meta := cred.Meta()
	if !meta.Source.Renewable() {
		// No renewal loop: say when it ends, or the far side later answers with
		// an opaque TLS refusal mid-session.
		noteSignInExpiry(cred.Ref(), meta)
		return cfg, "sign-in " + meta.Identity, nil
	}

	startIdentityRenewal(ctx, store, cred.Ref())
	return cfg, "identity " + meta.Identity, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// workloadTLSConfig exchanges the CI platform token for a certificate held in
// memory for the life of the process. Nothing is written and nothing renews.
// fingerprint (or teamFingerprintEnv) makes the answer's signing root strict.
func workloadTLSConfig(ctx context.Context, audience, apiURL, fingerprint, remote, serverName string) (*tls.Config, string, error) {
	if audience == "" {
		audience = strings.TrimSpace(os.Getenv(identity.AudienceEnv))
	}
	pin, err := teamFingerprint(fingerprint)
	if err != nil {
		return nil, "", err
	}

	token, err := identity.FetchWorkloadToken(ctx, audience)
	if err != nil {
		return nil, "", err
	}
	client, err := identity.NewClient(resolveAPIURL(apiURL))
	if err != nil {
		return nil, "", err
	}
	material, err := client.ExchangeWorkloadToken(ctx, token, pin)
	if err != nil {
		// The platform token is a bearer credential. Keep it out of CI logs.
		return nil, "", security.RedactError(err, token)
	}

	cert, err := material.TLSCertificate()
	if err != nil {
		return nil, "", errcode.New(errcode.ClientCertUnusable).With(err, "the workload certificate")
	}
	cfg := access.BaseTLSConfig(remote, serverName)
	cfg.Certificates = []tls.Certificate{*cert}
	return cfg, "ci identity " + material.Meta.Identity, nil
}

// runProxy serves one config entry's forwards until ctx ends. Tests replace it.
var runProxy = func(ctx context.Context, p *access.Proxy) error { return p.Run(ctx) }

func runAccessFromConfig(path string) error {
	cc, err := access.LoadAccessConfig(path)
	if err != nil {
		return err
	}
	store, err := currentInvoker(false).store()
	if err != nil {
		return err
	}

	ctx, cancel := signalContext(nil)
	defer cancel()

	// Every entry is built before any forward starts, so an invalid entry
	// returns before a goroutine runs.
	type named struct {
		name  string
		proxy *access.Proxy
	}
	proxies := make([]named, 0, len(cc.Access))
	for _, entry := range cc.Access {
		deviceHost, deviceAddr, parseErr := access.ParseDevice(entry.Device)
		if parseErr != nil {
			return errcode.New(errcode.AccessConfigInvalid).With(parseErr, "device "+entry.Device)
		}

		forwards := make([]access.Forward, 0, len(entry.Forward))
		for _, raw := range entry.Forward {
			f, forwardErr := access.ParseForward(raw, "127.0.0.1")
			if forwardErr != nil {
				return errcode.New(errcode.AccessConfigInvalid).With(forwardErr, "device "+entry.Device)
			}
			forwards = append(forwards, f)
		}

		var tlsCfg *tls.Config
		if entry.UsesIdentity() {
			// Never prompts: a config run may have no one watching.
			var ref identity.Ref
			if ref, err = resolveCredential(store, entry.Identity, false, true); err == nil {
				tlsCfg, _, err = identityTLSConfig(ctx, ref, deviceAddr, deviceHost)
			}
		} else {
			var password string
			if entry.P12 != "" {
				password, err = resolveP12Password(entry.P12Pass, entry.P12PassFile, entry.P12PassEnv)
			}
			if err == nil {
				tlsCfg, err = access.BuildTLSConfig(entry.PEM, entry.P12, password, deviceAddr, deviceHost)
			}
		}
		if err != nil {
			return fmt.Errorf("device %q: %w", entry.Device, err)
		}

		session := &access.Session{Device: deviceHost, Addr: deviceAddr, TLSConfig: tlsCfg}
		defer session.Close()

		name := deviceHost
		proxy := &access.Proxy{
			Session:  session,
			Forwards: forwards,
			OnListen: func(f access.Forward, addr string) {
				fmt.Fprintf(os.Stderr, "  [%s] %s -> port %d\n", name, addr, f.RemotePort)
			},
			OnConn: func(l string, port uint16) {
				fmt.Fprintf(os.Stderr, "  [%s] [conn] %s -> port %d\n", name, l, port)
			},
			OnError: func(err error) { fmt.Fprintf(os.Stderr, "  [%s] [error] %s\n", name, userText(err)) },
		}
		proxies = append(proxies, named{name, proxy})
	}

	var (
		wg       sync.WaitGroup
		firstErr error
		errMu    sync.Mutex
	)
	for _, p := range proxies {
		wg.Go(func() {
			if runErr := runProxy(ctx, p.proxy); runErr != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = runErr
				}
				errMu.Unlock()
				fmt.Fprintf(os.Stderr, "  [%s] error: %s\n", p.name, userText(runErr))
			}
		})
	}
	wg.Wait()
	return firstErr
}

func usageAccess(fs *flag.FlagSet) {
	fmt.Fprint(os.Stderr, `Usage: localport access <device-host> -L [local:]remote [flags]
       localport access <device-host> --stdio <port> [flags]
       localport access --config access.yaml

  Reach a fleet device's ports. Every forward runs over one mTLS connection to
  the device, and the ports it serves are set in the dashboard.

  -L  [local:]remote, repeatable.
        -L 5020:502      listen on 5020, reach the device's port 502
        -L 502           reach 502 on a local port the system picks
        -L unix:/run/user/1000/plc.sock:502
                         listen on a socket only this account can open

  --stdio  Carry one connection over stdin and stdout, for ssh:
        ssh -o ProxyCommand="localport access plc-01-factory.ap.localport.dev --stdio 22" user@plc-01

  Credentials. With no flag, the credential stored on this machine is used and
  renewed in the background. Pass a file only for a credential Localport did
  not issue.
    (none)              the stored credential (localport setup or login)
    --audience          CI: the pipeline's own OIDC identity, no stored secret
    --pem               PEM file with client cert + key + fleet CA
    --p12               PKCS#12 archive (password via --p12-pass-env / -file)

  Examples:
    localport setup lps_...            # once per machine
    localport access plc-01-factory.ap.localport.dev -L 5020:502 -L 8080:80

    localport access plc-01-factory.ap.localport.dev --pem client.pem -L 502
    LOCALPORT_P12_PASSWORD=... \
      localport access plc-01-factory.ap.localport.dev --p12 client.p12 -L 502
    localport access --config access.yaml   # several devices at once

  From CI nothing is stored: on GitHub Actions add
  "permissions: { id-token: write }" to the job, and the certificate comes
  from the runner's identity and stays in memory.

    localport access gw-01-factory.ap.localport.dev --audience lpa_... -L 2222:22

  Other platforms: put the token in LOCALPORT_OIDC_TOKEN and the audience in
  LOCALPORT_OIDC_AUDIENCE.

  Set --fingerprint or LOCALPORT_TEAM_FINGERPRINT to the fingerprint in the
  dashboard team settings: with nothing stored, a CI run has no other way to
  check the team signing root.

Flags:
`)
	fs.PrintDefaults()
}

// minPasswordLength is the shortest PKCS#12 password accepted without a
// warning, matching the archives Localport issues.
const minPasswordLength = 12

func resolveP12Password(inline, filePath, envName string) (string, error) {
	switch {
	case inline != "":
		return noteWeakPassword(inline), nil
	case filePath != "":
		// Owner-only and no symlink, as for the archive: this file unlocks the key.
		data, err := security.ReadPrivateFile(filePath)
		if err != nil {
			return "", errcode.New(errcode.ClientCertUnusable).With(err, "read the p12 password file")
		}
		return noteWeakPassword(strings.TrimSpace(string(data))), nil
	}
	if envName == "" {
		envName = defaultP12PasswordEnv
	}
	v, ok := os.LookupEnv(envName)
	if !ok || v == "" {
		return "", nil
	}
	return noteWeakPassword(v), nil
}

// noteWeakPassword warns about a short password but accepts it, since other
// issuers set their own policy.
func noteWeakPassword(p string) string {
	if len(p) > 0 && len(p) < minPasswordLength {
		fmt.Fprintf(os.Stderr, "  warning: PKCS#12 password is under %d characters\n", minPasswordLength)
	}
	return p
}
