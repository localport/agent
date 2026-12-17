package netmon

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"testing"
)

// A failed address listing keeps the last addresses: neither the failure nor
// the recovery to the same addresses reports a change, and a real change after
// it reports one.
func TestFailedListingKeepsTheLastAddresses(t *testing.T) {
	home := []net.Addr{&net.IPAddr{IP: net.ParseIP("192.0.2.10")}}
	moved := []net.Addr{&net.IPAddr{IP: net.ParseIP("198.51.100.7")}}
	errList := errors.New("route socket: no buffer space available")
	steps := []struct {
		addrs []net.Addr
		err   error
		want  bool
	}{
		{home, nil, true},
		{nil, errList, false},
		{nil, errList, false},
		{home, nil, false},
		{moved, nil, true},
	}
	prev := interfaceAddrs
	t.Cleanup(func() { interfaceAddrs = prev })
	w := addrWatch{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	for i, s := range steps {
		interfaceAddrs = func() ([]net.Addr, error) { return s.addrs, s.err }
		if got := w.refresh(); got != s.want {
			t.Fatalf("step %d (err %v): refresh = %v, want %v", i, s.err, got, s.want)
		}
	}
}

func TestAddrKeyFiltersNoise(t *testing.T) {
	ipnet := func(s string) net.Addr {
		ip, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatalf("bad cidr %q: %v", s, err)
		}
		n.IP = ip
		return n
	}

	addrs := []net.Addr{
		ipnet("192.168.1.50/24"), // LAN, keep
		ipnet("127.0.0.1/8"),     // loopback, drop
		ipnet("169.254.10.2/16"), // link-local v4, drop
		ipnet("fe80::1/64"),      // link-local v6, drop
		ipnet("::1/128"),         // loopback v6, drop
		ipnet("2001:db8::5/64"),  // global v6, keep
		ipnet("10.0.0.8/8"),      // private, keep (still routable)
	}

	got := addrKey(addrs)
	want := "10.0.0.8,192.168.1.50,2001:db8::5"
	if got != want {
		t.Fatalf("addrKey = %q, want %q", got, want)
	}
}

func TestAddrKeyOrderIndependent(t *testing.T) {
	a := addrKey([]net.Addr{&net.IPAddr{IP: net.ParseIP("1.1.1.1")}, &net.IPAddr{IP: net.ParseIP("2.2.2.2")}})
	b := addrKey([]net.Addr{&net.IPAddr{IP: net.ParseIP("2.2.2.2")}, &net.IPAddr{IP: net.ParseIP("1.1.1.1")}})
	if a != b {
		t.Fatalf("order changed the key: %q vs %q", a, b)
	}
}

func TestAddrKeyEmpty(t *testing.T) {
	if k := addrKey(nil); k != "" {
		t.Fatalf("empty set key = %q, want empty", k)
	}
}
