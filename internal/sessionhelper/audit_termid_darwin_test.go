//go:build cgo && darwin

package sessionhelper

import "testing"

// AU_IPv4 and AU_IPv6 from <bsm/audit.h>; a test file cannot use cgo.
const auIPv4, auIPv6 = 4, 16

// Every terminal id has a type setaudit_addr accepts: an unknown client
// address is AU_IPv4 0.0.0.0 port 0.
func TestAuditTermID(t *testing.T) {
	v6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}
	for addr, want := range map[string]struct {
		typ  uint32
		ip   [16]byte
		port uint32
	}{
		"":                 {auIPv4, [16]byte{}, 0},
		"not an address":   {auIPv4, [16]byte{}, 0},
		"203.0.113.9:4022": {auIPv4, [16]byte{203, 0, 113, 9}, 4022},
		"[2001:db8::1]:22": {auIPv6, v6, 22},
	} {
		typ, ip, port := auditTermID(addr)
		if typ != want.typ || ip != want.ip || port != want.port {
			t.Errorf("auditTermID(%q) = %d %v %d, want %d %v %d", addr, typ, ip, port, want.typ, want.ip, want.port)
		}
	}
}
