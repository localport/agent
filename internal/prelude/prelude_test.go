package prelude

import (
	"bytes"
	"testing"
)

// A proof reply's MAC binds its status, position and reason to the resume
// transcript under the token: changing any of them, the transcript or the
// token changes the MAC, and the MAC field itself is not covered.
func TestProofReplyMACBindsEveryField(t *testing.T) {
	token, th := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	base := ProofReply{Status: StatusOK, Position: 9}
	want := ProofReplyMAC(token, th, base)
	withMAC := base
	withMAC.MAC = want
	if !bytes.Equal(ProofReplyMAC(token, th, withMAC), want) {
		t.Fatal("the MAC covers its own field")
	}
	for name, mac := range map[string][]byte{
		"position":   ProofReplyMAC(token, th, ProofReply{Status: StatusOK, Position: 10}),
		"status":     ProofReplyMAC(token, th, ProofReply{Status: StatusLost, Position: 9}),
		"reason":     ProofReplyMAC(token, th, ProofReply{Status: StatusOK, Position: 9, Reason: "idle"}),
		"transcript": ProofReplyMAC(token, bytes.Repeat([]byte{3}, 32), base),
		"token":      ProofReplyMAC(bytes.Repeat([]byte{4}, 32), th, base),
	} {
		if bytes.Equal(mac, want) {
			t.Errorf("a changed %s keeps the MAC", name)
		}
	}
}
