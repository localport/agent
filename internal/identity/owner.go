package identity

import (
	"crypto/x509"
	"encoding/asn1"
)

// oidUserID is the RFC 4519 `uid` attribute naming the device's owner in the
// device certificate's Subject: the user whose join token enrolled it, and the
// only user an unprivileged agent admits terminal, ssh and files sessions for.
var oidUserID = asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}

// DeviceOwner returns the owner user id leaf's Subject names. ok is false unless
// the Subject holds exactly one `uid` attribute with a non-empty string value:
// a device enrolled without an owner, or whose owner left the team by its last
// renewal, has none.
func DeviceOwner(leaf *x509.Certificate) (userID string, ok bool) {
	found := 0
	for _, atv := range leaf.Subject.Names {
		if !atv.Type.Equal(oidUserID) {
			continue
		}
		found++
		userID, _ = atv.Value.(string)
	}
	return userID, found == 1 && userID != ""
}
