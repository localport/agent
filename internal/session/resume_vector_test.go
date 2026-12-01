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
		"resume transcript": {hex.EncodeToString(rth), "dea10e23fb12b6ffaf512de9798739eb1a608dc956f3c22cf80a01caaf3aae80"},
		"position proof reply MAC": {hex.EncodeToString(prelude.ProofReplyMAC(token, rth, prelude.ProofReply{Status: prelude.StatusOK, Position: 9})),
			"76c3aabcd8f7fed36068b739a87fe295490d3b71522425ba9710ca90473f5243"},
		"token":             {hex.EncodeToString(token), "478f8a03836f10db161b6a0c844691c1a421b8827d0e0d0e5058bd92ea5e2045"},
		"proof":             {hex.EncodeToString(resumeProof(token, th)), "95d2159b53351d52ec5dc69124fa4c458630c4370da9320d9163d08b1eabc5eb"},
		"closeTag":          {hex.EncodeToString(binary.AppendUvarint(nil, closeTag)), "ffffffffffffffffff01"},
		"ended proof reply": {hex.EncodeToString(ssh.Marshal(ended)), "a50000000400000000000000000000000469646c6500000020c64f1be01333bb250d76bc4d820a6c74747ffb0362317e5a6bb3938853795e7f"},
	} {
		if c[0] != c[1] {
			t.Errorf("%s = %s, want %s", name, c[0], c[1])
		}
	}
}
