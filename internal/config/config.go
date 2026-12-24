package config

import (
	"context"
	"os"
	"strconv"
	"strings"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/ports"
	"github.com/localport/agent/internal/recording"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/tunnel"

	"go.yaml.in/yaml/v4"
)

const edgePort = "443"

var regionHosts = map[string]string{
	"eu": "eu.localport.dev",
	"us": "us.localport.dev",
	"ap": "ap.localport.dev",
}

// Config is the validated runtime configuration.
type Config struct {
	// Tunnels publish a local service at a public URL.
	Tunnels []TunnelSpec
	// Devices are enrolled fleet devices from the local config. Each serves
	// the ports configured in the dashboard to `localport access` clients.
	Devices []DeviceSpec

	// NoMux gives each inbound connection its own dial-back connection. Use it
	// on lossy links, where one dropped packet stalls every multiplexed stream.
	NoMux bool

	// NoInspect turns off HTTP request inspection.
	NoInspect bool

	// AgentVersion is the build version from ldflags, sent on registration.
	// It is not part of the YAML schema.
	AgentVersion string
}

// TunnelSpec is one published endpoint.
type TunnelSpec struct {
	Name     string
	Token    string
	Protocol string
	Local    string
	Edge     string
}

// DeviceSpec is one enrolled fleet device. Host is the address traffic is sent
// to and may name another machine on the local network. Ports come from the
// dashboard. AllowPorts, when set, limits which of them the agent serves.
type DeviceSpec struct {
	// Name is the device prefix, unique only within its fleet.
	Name string
	// Identity is <tunnelIdentifier>.<prefix>, unique across fleets.
	Identity   string
	Host       string
	Edge       string
	AllowPorts ports.Ceiling
	// Credential presents the device certificate at registration.
	Credential *identity.DeviceRegistrar
	// Capabilities, Logins and Desktop are reported on Register and configure
	// the device's session server.
	Capabilities []string
	Logins       []string
	Desktop      []string
	// VNCTarget and RDPTarget are the vnc and rdp target addresses when
	// Desktop holds the kind; local to the session server, never reported.
	VNCTarget string
	RDPTarget string
	// PasswordLogins are the Logins whose sessions ask for the login's
	// password (LocalDevice.PasswordLogins); local to the session server.
	PasswordLogins []string
	// SessionAuth, SessionAccount and AllowRootLogin are reported on
	// Register for display: the launcher's probe, the session_account
	// opt-in and whether admin_logins names any login.
	SessionAuth    string
	SessionAccount bool
	AllowRootLogin bool
	// FullDiskAccess is shared by the run's devices with logins, kept current
	// by probes and session responses; nil for a device without logins.
	FullDiskAccess *tunnel.FullDiskAccessState
	// SessionHandler serves the device's sessions; nil leaves them off.
	SessionHandler tunnel.SessionHandler
	// ClipboardNotices queues the clipboard notices of the device's desktop
	// sessions; nil sends none.
	ClipboardNotices *tunnel.ClipboardNotices
	// HintRevoked receives the session CA key ids a RegisterAck names revoked.
	HintRevoked func(kids []string)
	// RecordingAnswers verifies the device's signed recording answers; nil
	// sends no recording.
	RecordingAnswers *recording.AnswerKeys
	// OnStatus receives the device tunnel's status on every change; it must not block.
	OnStatus func(tunnel.Status)
	// FlushRecordings waits for the device's recordings to reach the server
	// when an admin's Disconnect drains it.
	FlushRecordings func(ctx context.Context)
}

// DefaultDeviceHost is the device host when none is configured.
const DefaultDeviceHost = "localhost"

func (c *Config) Total() int { return len(c.Tunnels) + len(c.Devices) }

// fileConfig is the YAML schema.
type fileConfig struct {
	Version int          `yaml:"version"`
	Tunnels []tunnelFile `yaml:"tunnels,omitempty"`
}

type tunnelFile struct {
	Name     string `yaml:"name"`
	Token    string `yaml:"token"`
	Upstream string `yaml:"upstream"`
}

// Load reads the YAML at path, substitutes environment references and returns
// a validated Config. Every failure is errcode.TunnelConfigInvalid with the path.
func Load(path string) (*Config, error) {
	cfg, err := load(path)
	if err != nil {
		return nil, errcode.New(errcode.TunnelConfigInvalid).With(err, path)
	}
	return cfg, nil
}

func load(path string) (*Config, error) {
	raw, err := os.ReadFile(path) //nolint:forbidigo // the user's tunnel config; the agent never replaces it
	if err != nil {
		return nil, err
	}

	expanded, resolved, err := interpolate(string(raw))
	if err != nil {
		return nil, err
	}

	// Unknown keys are errors, so a misspelled key is reported, not ignored.
	dec := yaml.NewDecoder(strings.NewReader(expanded))
	dec.KnownFields(true)

	var fc fileConfig
	if err := dec.Decode(&fc); err != nil {
		// Parser errors can quote a substituted secret. A value longer than
		// ten characters is quoted shortened, which RedactString cannot
		// match, so every quoted value is redacted as well.
		msg := security.RedactString(err.Error(), resolved...)
		if len(resolved) > 0 {
			msg = redactQuoted(msg)
		}
		return nil, errcode.InvalidConfigf("parse yaml: %s", msg)
	}
	return build(&fc)
}

// redactQuoted replaces every backtick-quoted span in a YAML error, which is
// how the parser quotes a value, with [REDACTED].
func redactQuoted(msg string) string {
	var b strings.Builder
	for {
		start := strings.IndexByte(msg, '`')
		if start < 0 {
			break
		}
		end := strings.IndexByte(msg[start+1:], '`')
		if end < 0 {
			break
		}
		b.WriteString(msg[:start])
		b.WriteString("`[REDACTED]`")
		msg = msg[start+1+end+1:]
	}
	b.WriteString(msg)
	return b.String()
}

// TunnelFromFlags builds a one-tunnel config from CLI arguments. Validation
// happens here so a typo fails immediately instead of causing a reconnect loop.
func TunnelFromFlags(token, region, local, proto, name string) (*Config, error) {
	if err := validRegion(region); err != nil {
		return nil, err
	}
	if name == "" {
		name = "default"
	} else if err := validTunnelName(name); err != nil {
		return nil, err
	}

	resolvedProto, resolvedLocal := ParseLocal(local, proto)
	switch resolvedProto {
	case "http", "tcp", "tls":
	default:
		return nil, errcode.InvalidConfigf("protocol %q is not one of http, tcp, tls", resolvedProto)
	}
	if resolvedLocal == "" {
		return nil, errcode.InvalidConfigf("no upstream address to forward to")
	}

	return &Config{Tunnels: []TunnelSpec{{
		Name:     name,
		Token:    token,
		Protocol: resolvedProto,
		Local:    resolvedLocal,
		Edge:     ResolveEdge(region),
	}}}, nil
}

// maxTunnelNameLength bounds the tunnel name shown in agent output.
const maxTunnelNameLength = 64

// validTunnelName refuses terminal control characters. Mixed case and spaces
// are allowed because the control plane slugifies the name.
func validTunnelName(name string) error {
	if len(name) > maxTunnelNameLength {
		return errcode.InvalidArgf("--name is %d characters, over the %d character limit", len(name), maxTunnelNameLength)
	}
	if name != security.SanitizeDisplay(name) {
		return errcode.InvalidArgf("--name contains control characters")
	}
	return nil
}

// validRegion accepts a single DNS label. ResolveEdge builds the dial host from
// it. Unknown regions are allowed so new regions need no agent release.
func validRegion(region string) error {
	if region == "" || identity.ValidRegion(region) {
		return nil
	}
	return errcode.InvalidArgf("--region %q is not a valid region, expected lowercase letters, "+
		"digits and internal dashes", region)

}

// ParseLocal splits an upstream value into protocol and address. A scheme
// overrides fallbackProto. A bare port "18789" becomes "localhost:18789".
// Empty input is returned unchanged.
func ParseLocal(local, fallbackProto string) (protocol, addr string) {
	local = strings.TrimSpace(local)
	if local == "" {
		return NormProto(fallbackProto), ""
	}
	if i := strings.Index(local, "://"); i > 0 {
		scheme := strings.ToLower(local[:i])
		switch scheme {
		case "http", "https", "tcp", "tls":
			return NormProto(scheme), normalizeLocalAddr(local[i+3:])
		}
	}
	return NormProto(fallbackProto), normalizeLocalAddr(local)
}

func normalizeLocalAddr(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return addr
	}
	if _, err := strconv.Atoi(addr); err == nil {
		return "localhost:" + addr
	}
	return addr
}

// defaultRegion is only where the agent lands when no region is given. A
// tunnel's region lives on the tunnel, and an edge that does not hold it
// answers Register with a redirect.
const defaultRegion = "eu"

// ResolveEdge maps a region to its edge address. The "connect." label makes
// the dial host usable as the TLS SNI. Unknown regions are passed through.
func ResolveEdge(region string) string {
	if region == "" {
		region = defaultRegion
	}
	if host, ok := regionHosts[region]; ok {
		return "connect." + host + ":" + edgePort
	}
	return "connect." + region + ".localport.dev:" + edgePort
}

// NormProto lowercases the protocol and folds https into http.
func NormProto(p string) string {
	switch strings.ToLower(p) {
	case "", "https":
		return "http"
	default:
		return strings.ToLower(p)
	}
}

func build(fc *fileConfig) (*Config, error) {
	if fc.Version != 1 {
		return nil, errcode.InvalidConfigf("unsupported config version %d: this agent reads version 1, see https://localport.io/docs/configuration", fc.Version)
	}
	if len(fc.Tunnels) == 0 {
		return nil, errcode.InvalidConfigf("the file lists no tunnels")
	}

	out := &Config{}
	for i, t := range fc.Tunnels {
		built, err := buildTunnel(i+1, t)
		if err != nil {
			return nil, err
		}
		out.Tunnels = append(out.Tunnels, *built)
	}
	return out, nil
}

func buildTunnel(idx int, t tunnelFile) (*TunnelSpec, error) {
	if t.Name == "" {
		return nil, errcode.InvalidConfigf("tunnel %d: name is required", idx)
	}
	if t.Token == "" {
		return nil, errcode.InvalidConfigf("tunnel %q: token is required", t.Name)
	}
	if t.Upstream == "" {
		return nil, errcode.InvalidConfigf("tunnel %q: upstream is required", t.Name)
	}
	proto, local := ParseLocal(t.Upstream, "")
	switch proto {
	case "http", "tcp", "tls":
	default:
		return nil, errcode.InvalidConfigf("tunnel %q: upstream scheme %q is not one of http, tcp, tls", t.Name, proto)
	}
	return &TunnelSpec{
		Name:     t.Name,
		Token:    t.Token,
		Protocol: proto,
		Local:    local,
		Edge:     ResolveEdge(""),
	}, nil
}

// parseDeviceHost accepts an address without port or scheme. Ports and their
// protocols come from the dashboard.
func parseDeviceHost(name, host string) (string, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return DefaultDeviceHost, nil
	}
	if strings.Contains(host, "://") {
		return "", errcode.InvalidConfigf("device %q: host takes an address without a scheme", name)
	}
	if hasExplicitPort(host) {
		return "", errcode.InvalidConfigf("device %q: host takes an address without a port, ports are set in the dashboard", name)
	}
	return host, nil
}

// hasExplicitPort reports whether host has a ":port" suffix. A bare IPv6
// literal is not treated as host:port.
func hasExplicitPort(host string) bool {
	idx := strings.LastIndex(host, ":")
	if idx < 0 || strings.Contains(host[idx+1:], "]") {
		return false
	}
	if strings.Count(host, ":") > 1 && !strings.HasPrefix(host, "[") {
		return false
	}
	_, err := strconv.Atoi(host[idx+1:])
	return err == nil
}
