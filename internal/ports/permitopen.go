package ports

import (
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/localport/agent/internal/errcode"
)

// MaxPermitOpen bounds the permit_open entries of one device.
const MaxPermitOpen = 64

// maxHostName is the longest DNS name a permit_open entry may hold.
const maxHostName = 253

// metadataAddrs are the cloud metadata endpoints outside link-local space,
// where 169.254.169.254 is: AWS over IPv6 and Alibaba Cloud.
var metadataAddrs = []netip.Addr{
	netip.MustParseAddr("fd00:ec2::254"),
	netip.MustParseAddr("100.100.100.200"),
}

// Destination is one permit_open entry: a host (a name, an address or CIDR,
// or any) and a port range (or any).
type Destination struct {
	name    string
	prefix  netip.Prefix
	anyHost bool
	ports   Range
}

// PermitOpen is a device's local forwarding destination policy (permit_open,
// --permit-open). Nil permits every destination except link-local and cloud
// metadata addresses; a list permits only its entries, and a link-local or
// metadata address only through an entry naming its address or a CIDR that
// holds it, never through `*` or a host name. A NAT64 address embedding such
// an address (nat64Embedded) is treated as one.
type PermitOpen []Destination

// ParsePermitOpenFlag reads a comma-separated list, the --permit-open value.
// An empty value is no list (nil).
func ParsePermitOpenFlag(value string) (PermitOpen, error) {
	if strings.TrimSpace(value) == "" {
		return nil, nil
	}
	return ParsePermitOpen(strings.Split(value, ","))
}

// ParsePermitOpen reads entries of the forms host:port, host:lo-hi,
// CIDR:port, CIDR:lo-hi, *:port and *:*, an IPv6 address or CIDR in
// brackets. No entries is no list (nil).
func ParsePermitOpen(entries []string) (PermitOpen, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	if len(entries) > MaxPermitOpen {
		return nil, errcode.InvalidConfigf("at most %d permit_open entries are allowed, got %d", MaxPermitOpen, len(entries))
	}
	p := make(PermitOpen, 0, len(entries))
	for _, e := range entries {
		d, err := parseDestination(strings.TrimSpace(e))
		if err != nil {
			return nil, err
		}
		p = append(p, d)
	}
	return p, nil
}

func parseDestination(entry string) (Destination, error) {
	host, port, err := net.SplitHostPort(entry)
	if err != nil {
		return Destination{}, errcode.InvalidConfigf("permit_open %q: expected host:port, CIDR:port or *:port", entry)
	}
	var d Destination
	if port == "*" {
		d.ports = Range{From: 1, To: 65535}
	} else if d.ports, err = parseRange(port); err != nil {
		return Destination{}, errcode.InvalidConfigf("permit_open %q: %w", entry, err)
	}
	switch {
	case host == "*":
		d.anyHost = true
	case strings.Contains(host, "/"):
		prefix, err := netip.ParsePrefix(host)
		if err != nil || prefix.Addr().Zone() != "" {
			return Destination{}, errcode.InvalidConfigf("permit_open %q: %q is not a CIDR", entry, host)
		}
		if prefix.Addr().Is4In6() {
			return Destination{}, errcode.InvalidConfigf("permit_open %q: an IPv4-mapped CIDR never matches; write the IPv4 CIDR", entry)
		}
		d.prefix = prefix.Masked()
	default:
		if addr, err := netip.ParseAddr(host); err == nil {
			if addr.Zone() != "" {
				return Destination{}, errcode.InvalidConfigf("permit_open %q: an address with a zone is not allowed", entry)
			}
			addr = addr.Unmap()
			d.prefix = netip.PrefixFrom(addr, addr.BitLen())
			break
		}
		name := strings.ToLower(strings.TrimSuffix(host, "."))
		if !validHostName(name) {
			return Destination{}, errcode.InvalidConfigf("permit_open %q: %q is not a host name, address or CIDR", entry, host)
		}
		d.name = name
	}
	return d, nil
}

// validHostName reports whether name is a DNS name of letters, digits,
// hyphens and dots, with no empty label.
func validHostName(name string) bool {
	if name == "" || len(name) > maxHostName {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range []byte(label) {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

// Allows reports whether a local forward the client asked for host:port may
// connect to ip, one address host resolved to. An IPv6 zone (the interface of
// a link-local address) does not take part in the match.
func (p PermitOpen) Allows(host string, ip netip.Addr, port uint16) bool {
	ip = ip.Unmap().WithZone("")
	special := isSpecial(ip)
	if v4, ok := nat64Embedded(ip); ok {
		special = special || isSpecial(v4)
	}
	if p == nil {
		return !special
	}
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	for _, d := range p {
		if port < d.ports.From || port > d.ports.To {
			continue
		}
		switch {
		case d.prefix.IsValid():
			if d.prefix.Contains(ip) {
				return true
			}
		case !special && (d.anyHost || d.name == name):
			return true
		}
	}
	return false
}

// isSpecial reports whether ip is link-local or a cloud metadata address.
func isSpecial(ip netip.Addr) bool {
	return ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || slices.Contains(metadataAddrs, ip)
}

var (
	// nat64WellKnown is the RFC 6052 well-known prefix.
	nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")
	// nat64LocalUse is the RFC 8215 local-use prefix.
	nat64LocalUse = netip.MustParsePrefix("64:ff9b:1::/48")
)

// nat64Embedded returns the IPv4 address a NAT64 translator would reach for
// ip under the well-known or local-use prefix, laid out as RFC 6052 section
// 2.2 places it for a /96 and a /48 prefix (bits 64 to 71 are skipped).
// Network-specific prefixes cannot be known on the device.
func nat64Embedded(ip netip.Addr) (netip.Addr, bool) {
	b := ip.As16()
	switch {
	case nat64WellKnown.Contains(ip):
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	case nat64LocalUse.Contains(ip):
		return netip.AddrFrom4([4]byte{b[6], b[7], b[9], b[10]}), true
	}
	return netip.Addr{}, false
}

// Strings is the canonical form of each entry, as ParsePermitOpen reads it.
func (p PermitOpen) Strings() []string {
	if p == nil {
		return nil
	}
	out := make([]string, len(p))
	for i, d := range p {
		out[i] = d.String()
	}
	return out
}

// String is the comma-separated canonical form, the --permit-open value.
func (p PermitOpen) String() string { return strings.Join(p.Strings(), ",") }

// String is the entry's canonical form.
func (d Destination) String() string {
	port := "*"
	if d.ports != (Range{From: 1, To: 65535}) {
		port = Ceiling{d.ports}.String()
	}
	host := d.name
	switch {
	case d.anyHost:
		host = "*"
	case d.prefix.IsValid() && d.prefix.IsSingleIP():
		host = d.prefix.Addr().String()
	case d.prefix.IsValid():
		host = d.prefix.String()
	}
	return net.JoinHostPort(host, port)
}
