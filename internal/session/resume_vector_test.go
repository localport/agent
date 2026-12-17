package session

import (
	"bytes"
	"crypto/ecdh"
	"encoding/binary"
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/localport/agent/internal/prelude"
)

// A client accepts an end reason of at most 64 bytes of [a-z_] and treats any
// other as unknown.
func TestEndReasonIsBounded(t *testing.T) {
	long := string(bytes.Repeat([]byte{'a'}, maxEndReasonLen))
	for reason, want := range map[string]string{
		CloseIdle: CloseIdle, CloseDetachTimeout: CloseDetachTimeout, long: long,
		long + "a": "", "Idle": "", "idle\x1b[2J": "", "idle-x": "", "": "",
	} {
		if got := endReason(reason); got != want {
			t.Errorf("endReason(%q) = %q, want %q", reason, got, want)
		}
	}
}

// TestResumeWireVector pins the resume handshake bytes; the browser client
// pins the same vector.
func TestResumeWireVector(t *testing.T) {
	hello := prelude.Hello{Version: prelude.Version, ClientKey: bytes.Repeat([]byte{1}, 32), Cert: []byte("cert")}
	reply := prelude.HelloReply{Nonce: bytes.Repeat([]byte{6}, prelude.NonceLen), AgentKey: bytes.Repeat([]byte{2}, 32), Handle: bytes.Repeat([]byte{3}, prelude.HandleLen)}
	th := prelude.FirstTranscript(hello, reply)
	priv, _ := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{4}, 32))
	peer, _ := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{5}, 32))
	token, err := resumeToken(priv, peer.PublicKey().Bytes(), th)
	if err != nil {
		t.Fatal(err)
	}
	resume := prelude.Resume{Version: prelude.Version, Handle: reply.Handle, ClientKey: hello.ClientKey, Position: 7, Close: true, Cert: hello.Cert}
	resumeReply := prelude.ResumeReply{AgentKey: reply.AgentKey}
	rth := prelude.Transcript(resume.NoSig(), resumeReply.NoSig())
	ended := prelude.ProofReply{Status: prelude.StatusEnded, Reason: CloseIdle}
	ended.MAC = prelude.ProofReplyMAC(token, rth, ended)
	for name, c := range map[string][2]string{
		"transcript":        {hex.EncodeToString(th), "6aa2fcaa6b35ab14fab4aa71626567c926f0826b41ae378c8a3f315644ede5a7"},
		"close resume":      {hex.EncodeToString(ssh.Marshal(resume.NoSig())), "a2000000010000001003030303030303030303030303030303000000200101010101010101010101010101010101010101010101010101010101010101000000000000000701000000046365727400000000"},
		"resume transcript": {hex.EncodeToString(rth), "7d1d42b9ab52f563cec746f5210ba0311e86640144e31f988879ca2919cdef7f"},
		"position proof reply MAC": {hex.EncodeToString(prelude.ProofReplyMAC(token, rth, prelude.ProofReply{Status: prelude.StatusOK, Position: 9})),
			"8fe2782f80fa488f40d763a64159bed2a29f1560f5437632867fc8d806405ff5"},
		"token":             {hex.EncodeToString(token), "478f8a03836f10db161b6a0c844691c1a421b8827d0e0d0e5058bd92ea5e2045"},
		"proof":             {hex.EncodeToString(resumeProof(token, th)), "95d2159b53351d52ec5dc69124fa4c458630c4370da9320d9163d08b1eabc5eb"},
		"closeTag":          {hex.EncodeToString(binary.AppendUvarint(nil, closeTag)), "ffffffffffffffffff01"},
		"ended proof reply": {hex.EncodeToString(ssh.Marshal(ended)), "a50000000400000000000000000000000469646c6500000020a624338f14c8645b23bb479ade454a51a062c02b480b22f8b9c0c2b0b9a6ddfe"},
		"refused finish reply": {hex.EncodeToString(ssh.Marshal(prelude.FinishReply{Status: prelude.StatusRefused, Reason: CodeLoginNotAllowed})),
			"a700000001000000116c6f67696e5f6e6f745f616c6c6f776564"},
		"refused resume reply": {hex.EncodeToString(ssh.Marshal(prelude.ResumeReply{Status: prelude.StatusRefused, Reason: CodeNotOwner})),
			"a3000000010000000000000000000000096e6f745f6f776e6572"},
	} {
		if c[0] != c[1] {
			t.Errorf("%s = %s, want %s", name, c[0], c[1])
		}
	}
}
