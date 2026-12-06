package ports

import (
	"net/netip"
	"slices"
	"testing"
)

func TestParsePermitOpenCanonicalForm(t *testing.T) {
	p, err := ParsePermitOpenFlag(" DB.Internal.:5432 , 10.0.0.9/8:22-23,*:443,*:*,[fd00::1]:80,[2001:db8::/32]:1-65535,[::ffff:192.0.2.1]:8080")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"db.internal:5432", "10.0.0.0/8:22-23", "*:443", "*:*", "[fd00::1]:80", "[2001:db8::/32]:*", "192.0.2.1:8080"}
	if got := p.Strings(); !slices.Equal(got, want) {
		t.Fatalf("Strings = %q, want %q", got, want)
	}
	again, err := ParsePermitOpen(p.Strings())
	if err != nil || again.String() != p.String() {
		t.Fatalf("round trip = %q, %v; want %q", again.String(), err, p.String())
	}
	if p, err := ParsePermitOpenFlag(" "); p != nil || err != nil {
		t.Fatalf("empty = %v, %v; want no list", p, err)
	}
}

func TestParsePermitOpenRefusesBadEntries(t *testing.T) {
	for _, bad := range []string{"", "db", "db:", ":22", "db:0", "db:70000", "db:23-22", "db:x", "*", "fd00::1:80",
		"[fe80::1%eth0]:22", "10.0.0.0/33:22", "-db:22", "db..x:22", "db_x:22", "a b:22", "db:22:23",
		"[::ffff:10.0.0.0/104]:22"} {
		if _, err := ParsePermitOpen([]string{bad}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	tooMany := make([]string, MaxPermitOpen+1)
	for i := range tooMany {
		tooMany[i] = "*:22"
	}
	if _, err := ParsePermitOpen(tooMany); err == nil {
		t.Error("accepted more than MaxPermitOpen entries")
	}
}

// Each row is a local forward to host:port resolved to ip. Link-local and
// metadata addresses pass only an entry naming their address or a CIDR
// holding it, so a name resolving to the metadata address is refused even
// when the name is listed.
func TestPermitOpenAllows(t *testing.T) {
	list, err := ParsePermitOpen([]string{"db.internal:5432", "10.0.0.0/8:22-23", "*:443", "169.254.169.254:80", "[fe80::/10]:8080"})
	if err != nil {
		t.Fatal(err)
	}
	anyDest, err := ParsePermitOpen([]string{"*:*"})
	if err != nil {
		t.Fatal(err)
	}
	nat64Listed, err := ParsePermitOpen([]string{"[64:ff9b::a9fe:a9fe]:80"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		policy PermitOpen
		host   string
		ip     string
		port   uint16
		want   bool
	}{
		{"default public", nil, "example.com", "93.184.215.14", 22, true},
		{"default loopback", nil, "localhost", "127.0.0.1", 5432, true},
		{"default private", nil, "10.1.2.3", "10.1.2.3", 22, true},
		{"default link-local v4", nil, "169.254.10.1", "169.254.10.1", 22, false},
		{"default AWS metadata", nil, "169.254.169.254", "169.254.169.254", 80, false},
		{"default name resolving to metadata", nil, "metadata.example", "169.254.169.254", 80, false},
		{"default AWS v6 metadata", nil, "fd00:ec2::254", "fd00:ec2::254", 80, false},
		{"default Alibaba metadata", nil, "100.100.100.200", "100.100.100.200", 80, false},
		{"default link-local v6", nil, "fe80::1", "fe80::1", 22, false},
		{"default mapped metadata", nil, "x", "::ffff:169.254.169.254", 80, false},
		{"default NAT64 metadata", nil, "x", "64:ff9b::a9fe:a9fe", 80, false},
		{"default NAT64 Alibaba metadata", nil, "x", "64:ff9b::6464:64c8", 80, false},
		{"default NAT64 local-use metadata", nil, "x", "64:ff9b:1:a9fe:a9:fe00::", 80, false},
		{"default NAT64 public", nil, "x", "64:ff9b::5db8:d70e", 22, true},
		{"default NAT64 local-use public", nil, "x", "64:ff9b:1:5db8:d7:e00::", 22, true},
		{"any destination is not NAT64 metadata", anyDest, "x", "64:ff9b::a9fe:a9fe", 80, false},
		{"explicit NAT64 metadata address", nat64Listed, "x", "64:ff9b::a9fe:a9fe", 80, true},
		{"name and port", list, "DB.internal.", "10.9.9.9", 5432, true},
		{"name other port", list, "db.internal", "10.9.9.9", 5433, false},
		{"other name", list, "db.other", "192.0.2.1", 5432, false},
		{"listed name resolving to metadata", list, "db.internal", "100.100.100.200", 5432, false},
		{"CIDR range", list, "anything", "10.200.0.1", 23, true},
		{"CIDR outside", list, "anything", "11.0.0.1", 22, false},
		{"CIDR outside range", list, "anything", "10.200.0.1", 24, false},
		{"any host port", list, "example.com", "93.184.215.14", 443, true},
		{"any host is not metadata", list, "x", "100.100.100.200", 443, false},
		{"explicit metadata address", list, "169.254.169.254", "169.254.169.254", 80, true},
		{"explicit metadata other port", list, "169.254.169.254", "169.254.169.254", 81, false},
		{"explicit link-local CIDR", list, "fe80::1", "fe80::1", 8080, true},
		{"explicit link-local CIDR, zoned", list, "fe80::1%eth0", "fe80::1%eth0", 8080, true},
		{"default zoned link-local", nil, "fe80::1%eth0", "fe80::1%eth0", 22, false},
		{"any destination is not link-local", anyDest, "x", "169.254.1.1", 22, false},
		{"any destination", anyDest, "x", "192.0.2.7", 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.policy.Allows(tc.host, netip.MustParseAddr(tc.ip), tc.port); got != tc.want {
				t.Fatalf("Allows(%q, %s, %d) = %v, want %v", tc.host, tc.ip, tc.port, got, tc.want)
			}
		})
	}
}
