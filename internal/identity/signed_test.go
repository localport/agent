package identity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"
)

// The decoder reads the contract test vector, the fixture encoder yields its
// bytes, and its signature verifies under the vector's root.
func TestSignedDocumentMatchesTheTestVector(t *testing.T) {
	raw := mustHex("000000146c6f63616c706f7274206b65792d7365742076310000000e7465616d30303030303030303031000000207465616d303030303030303030312f6465766963652f666c6565742e64657631000000006955b900000000006955ba2c000000a300000020303132333435363738396162636465663031323334353637383961626364656600000000000000070000000301020300000001000000056b69642d6100000020000000000000000000000000000000000000000000000000000000000000000000000001000000076b69642d6f6c640000000100000004726b2d3100000020d4df352f003f60b294e5b9d0e81901e2d1bb227304b70ddcd4f4cc5c5042666c")
	if got := encodeB64(testRootPub); got != "1N81LwA_YLKU5bnQ6BkB4tG7InMEtw3c1PTMXFBCZmw" {
		t.Fatalf("root = %s", got)
	}
	if testRootPin != "ae85ee90a768ae265b2d5ef98a4266f9109eb796fd9c06b91052a4af7807ccdd" {
		t.Fatalf("pin = %s", testRootPin)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != "b89600c13544bbd6db4dfb28a22a889681dd1e387d6446ac8782f449666d6a7b" {
		t.Fatal("vector bytes copied wrong")
	}
	d, err := DecodeDocument(raw)
	if err != nil {
		t.Fatal(err)
	}
	ref := Ref{Team: "team0000000001", Kind: KindDevice, Identity: "fleet.dev1"}
	if d.Kind != KindKeySet || d.Team != ref.Team || d.Subject != ref.String() || d.Issued != 1767225600 || d.Expires != 1767225900 {
		t.Fatalf("document = %+v", d)
	}
	// The vector's recording key is not a real X-Wing key, so the payload is
	// read field by field rather than through parseKeySet's validation.
	f := NewFields(d.Payload)
	nonce, version, rec := f.Field(), f.U64(), f.Field()
	if string(nonce) != "0123456789abcdef0123456789abcdef" || version != 7 || !bytes.Equal(rec, []byte{1, 2, 3}) {
		t.Fatalf("payload nonce %q, version %d, recording key %x", nonce, version, rec)
	}
	ticket := readKeyList(f)
	revoked := f.Count(4)
	revokedKID := string(f.Field())
	receipt := readKeyList(f)
	if err := f.Done(); err != nil || len(ticket) != 1 || ticket[0].KID != "kid-a" || revoked != 1 || revokedKID != "kid-old" || len(receipt) != 1 || receipt[0].PublicKey != encodeB64(testRootPub) {
		t.Fatalf("payload lists: %v %+v %d %q %+v", err, ticket, revoked, revokedKID, receipt)
	}
	if !bytes.Equal(EncodeDocument(d), raw) {
		t.Fatal("the encoder does not yield the vector bytes")
	}
	sd := SignedDocument{Document: encodeB64(raw), Signature: "WwDqXh0Pg35YOwH_beTIroa_yALY08MsKMN0RRpFnT1dBp0kyVHoSGtqhptM-rNrn5QEAwacJ5aZOK6q7og6DA"}
	if _, err := VerifySigned(testRootPub, sd, KindKeySet, ref.Team, ref.String(), time.Unix(1767225700, 0)); err != nil {
		t.Fatalf("vector signature: %v", err)
	}
}

// Each case breaks one property of a valid key set answer, which verifies.
func TestKeySetVerification(t *testing.T) {
	ref := deviceRef
	nonce := []byte("nonce-0123456789abcdef0123456789")
	set := DeviceKeys{Version: 3, TicketKeys: []TicketKey{tk1}, RevokedKIDs: []string{"k9"}, ReceiptKeys: []TicketKey{testTicketKey("01a211a5-9b89-73f7-a663-49d7bfb5aba5", 7)}}
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	otherPub := other.Public().(ed25519.PublicKey)
	payload := keySetPayload(nonce, set)
	signed := func(priv ed25519.PrivateKey, d Document) keySetAnswer {
		sd := signDocument(priv, d)
		return keySetAnswer{KeySet: &sd, RootAnswer: testRootAnswer()}
	}
	fresh := freshDocument(KindKeySet, ref.Team, ref.String(), payload)
	withDoc := func(edit func(*Document)) keySetAnswer {
		d := fresh
		edit(&d)
		return signed(testRootPriv, d)
	}
	// A new root signs the set; rotations chain to it.
	newRoot := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, 32))
	newPub := newRoot.Public().(ed25519.PublicKey)
	rotated := signed(newRoot, fresh)
	rotated.RootAnswer = RootAnswer{SigningRoot: encodeB64(newPub), RootChain: []SignedDocument{rotationDocument(testRootPriv, ref.Team, testRootPub, newPub)}}
	forgedChain := signed(newRoot, fresh)
	forgedChain.RootAnswer = RootAnswer{SigningRoot: encodeB64(newPub), RootChain: []SignedDocument{rotationDocument(other, ref.Team, otherPub, newPub)}}
	claimedChain := signed(newRoot, fresh)
	claimedChain.RootAnswer = RootAnswer{SigningRoot: encodeB64(newPub), RootChain: []SignedDocument{rotationDocument(other, ref.Team, testRootPub, newPub)}}
	badSig := withDoc(func(*Document) {})
	sig := mustB64(badSig.KeySet.Signature)
	sig[0] ^= 1
	badSig.KeySet.Signature = encodeB64(sig)
	trailing := withDoc(func(*Document) {})
	trailing.KeySet.Document = encodeB64(append(mustB64(trailing.KeySet.Document), 0))
	trailingPayload := withDoc(func(d *Document) { d.Payload = append(slicesClone(payload), 0) })
	ticketStyleReceipt := set
	ticketStyleReceipt.ReceiptKeys = []TicketKey{testTicketKey("rk-1", 7)}
	ticketStyleKID := withDoc(func(d *Document) { d.Payload = keySetPayload(nonce, ticketStyleReceipt) })

	cases := []struct {
		name   string
		answer keySetAnswer
		pin    string
		nonce  []byte
		want   error
	}{
		{"valid", withDoc(func(*Document) {}), testRootPin, nonce, nil},
		{"valid chain", rotated, testRootPin, nonce, nil},
		{"bad signature", badSig, testRootPin, nonce, ErrSignedDocument},
		{"signed by another key", signed(other, fresh), testRootPin, nonce, ErrSignedDocument},
		{"other team", withDoc(func(d *Document) { d.Team = "otherteam0001" }), testRootPin, nonce, ErrSignedDocument},
		{"other subject", withDoc(func(d *Document) { d.Subject = ref.Team + "/device/other.gw-02" }), testRootPin, nonce, ErrSignedDocument},
		{"other kind", withDoc(func(d *Document) { d.Kind = KindMint }), testRootPin, nonce, ErrSignedDocument},
		{"expired", withDoc(func(d *Document) { d.Issued, d.Expires = d.Issued-600, d.Issued-61-300 }), testRootPin, nonce, ErrSignedDocument},
		{"issued after the current time", withDoc(func(d *Document) { d.Issued += 120 }), testRootPin, nonce, ErrSignedDocument},
		{"nonce mismatch", withDoc(func(*Document) {}), testRootPin, []byte("another nonce"), ErrSignedDocument},
		{"trailing document bytes", trailing, testRootPin, nonce, ErrSignedDocument},
		{"trailing payload bytes", trailingPayload, testRootPin, nonce, ErrSignedDocument},
		{"receipt kid not a UUID", ticketStyleKID, testRootPin, nonce, ErrSignedDocument},
		{"unpinned root", withDoc(func(*Document) {}), "", nonce, ErrSigningRootUntrusted},
		{"other pinned root", withDoc(func(*Document) {}), Pin(otherPub), nonce, ErrSigningRootUntrusted},
		{"chain signed by an unpinned key", forgedChain, testRootPin, nonce, ErrSigningRootUntrusted},
		{"chain from the pin signed by another key", claimedChain, testRootPin, nonce, ErrSignedDocument},
		{"root swapped without a chain", signed(newRoot, fresh), testRootPin, nonce, ErrSigningRootUntrusted},
	}
	for _, c := range cases {
		if c.name == "root swapped without a chain" {
			c.answer.SigningRoot = encodeB64(newPub)
		}
		got, err := c.answer.verify(ref, c.pin, c.nonce, time.Now())
		if c.want == nil {
			if err != nil || got.Version != 3 || got.walkedFrom != testRootPin {
				t.Errorf("%s: %+v, %v; want the set", c.name, got, err)
			}
			continue
		}
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v; want %v", c.name, err, c.want)
		}
	}
}

func slicesClone(b []byte) []byte { return append([]byte(nil), b...) }

// verifyDeviceCert accepts only the test root's device-cert document for the
// device and the exact leaf, reached from the pin.
func TestDeviceCertVerification(t *testing.T) {
	ref := deviceRef
	ca := newTestCA(t)
	certPEM := ca.sign(t, &testKey(t).PublicKey, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	leaf, err := leafOf(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	otherLeaf, err := leafOf(ca.sign(t, &testKey(t).PublicKey, time.Now().Add(-time.Minute), time.Now().Add(time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	fresh := freshDocument(KindDeviceCert, ref.Team, ref.String(), appendField(nil, leaf.Raw))
	withDoc := func(priv ed25519.PrivateKey, edit func(*Document)) *SignedDocument {
		d := fresh
		edit(&d)
		sd := signDocument(priv, d)
		return &sd
	}
	keep := func(*Document) {}
	cases := []struct {
		name   string
		signed *SignedDocument
		pin    string
		want   error
	}{
		{"valid", withDoc(testRootPriv, keep), testRootPin, nil},
		{"missing", nil, testRootPin, ErrSignedDocument},
		{"another certificate", withDoc(testRootPriv, func(d *Document) { d.Payload = appendField(nil, otherLeaf.Raw) }), testRootPin, ErrSignedDocument},
		{"another device", withDoc(testRootPriv, func(d *Document) { d.Subject = ref.Team + "/device/other.gw-02" }), testRootPin, ErrSignedDocument},
		{"another team", withDoc(testRootPriv, func(d *Document) { d.Team = "otherteam0001" }), testRootPin, ErrSignedDocument},
		{"another kind", withDoc(testRootPriv, func(d *Document) { d.Kind = KindMint }), testRootPin, ErrSignedDocument},
		{"signed by another key", withDoc(other, keep), testRootPin, ErrSignedDocument},
		{"trailing payload bytes", withDoc(testRootPriv, func(d *Document) { d.Payload = append(appendField(nil, leaf.Raw), 0) }), testRootPin, ErrSignedDocument},
		{"other pinned root", withDoc(testRootPriv, keep), Pin(other.Public().(ed25519.PublicKey)), ErrSigningRootUntrusted},
	}
	for _, c := range cases {
		err := verifyDeviceCert(testRootAnswer(), c.signed, ref, c.pin, leaf.Raw, time.Now())
		if c.want == nil {
			if err != nil {
				t.Errorf("%s: %v; want nil", c.name, err)
			}
			continue
		}
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v; want %v", c.name, err, c.want)
		}
	}
}

// Replace refuses a lower version, writes nothing for an equal one, refuses a
// root that does not chain from the stored one, and accepts a rotated root
// verified from the stored pin.
func TestReplaceChecksVersionAndRoot(t *testing.T) {
	keys := deviceTicketKeys(t).mustTicketKeys(deviceRef)
	if err := keys.Replace(context.Background(), 0, verified(DeviceKeys{Version: 1 << 40, TicketKeys: []TicketKey{tk1}})); err != nil {
		t.Fatal(err)
	}
	if err := keys.Replace(context.Background(), 0, verified(DeviceKeys{Version: 1<<40 - 1, TicketKeys: []TicketKey{tk2}})); !errors.Is(err, ErrKeySetStale) {
		t.Fatalf("lower version: %v, want ErrKeySetStale", err)
	}
	path := keys.Path()
	before, _ := os.ReadFile(path)
	if err := keys.Replace(context.Background(), 0, verified(DeviceKeys{Version: 1 << 40, TicketKeys: []TicketKey{tk2}})); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("an equal version rewrote the file")
	}
	if _, ok := keys.Lookup("k2"); ok {
		t.Fatal("an equal version replaced the held set")
	}
	newPub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, 32)).Public().(ed25519.PublicKey)
	foreign := DeviceKeys{Version: 1<<40 + 1, SigningRoot: encodeB64(newPub), walkedFrom: Pin(newPub)}
	if err := keys.Replace(context.Background(), 0, foreign); !errors.Is(err, ErrSigningRootUntrusted) {
		t.Fatalf("unchained root: %v, want ErrSigningRootUntrusted", err)
	}
	foreign.walkedFrom = testRootPin
	if err := keys.Replace(context.Background(), 0, foreign); err != nil {
		t.Fatalf("rotated root: %v", err)
	}
	if pin, err := keys.Pin(); err != nil || pin != Pin(newPub) {
		t.Fatalf("pin = %s, %v; want the rotated root's", pin, err)
	}
}

// A repeat enrolment re-anchors the pin to a root the stored one never signed
// (a rotation older than the chain window) but keeps the version order: a held
// newer set stays. Later fetches verify from the new root.
func TestReplaceAtEnrolmentReanchorsTheRoot(t *testing.T) {
	ctx := context.Background()
	keys := deviceTicketKeys(t).mustTicketKeys(deviceRef)
	v := nextTestVersion() + 10
	if err := keys.Replace(ctx, 0, verified(DeviceKeys{Version: v, TicketKeys: []TicketKey{tk1}})); err != nil {
		t.Fatal(err)
	}
	if err := keys.ReplaceAtEnrolment(ctx, verified(DeviceKeys{Version: v - 1, TicketKeys: []TicketKey{tk2}})); !errors.Is(err, ErrKeySetStale) {
		t.Fatalf("enrolment with an older set than the held one = %v, want ErrKeySetStale", err)
	}
	if _, ok := keys.Lookup("k1"); !ok {
		t.Fatal("the held newer set was replaced by the enrolment's older one")
	}
	if err := keys.ReplaceAtEnrolment(ctx, verified(DeviceKeys{Version: v + 1, TicketKeys: []TicketKey{tk2}})); err != nil {
		t.Fatalf("enrolment inside the window: %v", err)
	}
	if _, ok := keys.Lookup("k2"); !ok {
		t.Fatal("the enrolment's set was not stored")
	}
	r1 := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, 32)).Public().(ed25519.PublicKey)
	if err := keys.ReplaceAtEnrolment(ctx, DeviceKeys{Version: v + 2, SigningRoot: encodeB64(r1), walkedFrom: Pin(r1)}); err != nil {
		t.Fatalf("enrolment after a rotation outside the window: %v", err)
	}
	if pin, err := keys.Pin(); err != nil || pin != Pin(r1) {
		t.Fatalf("pin = %s, %v; want the new root's", pin, err)
	}
	if err := keys.Replace(ctx, 0, DeviceKeys{Version: v + 3, SigningRoot: encodeB64(r1), walkedFrom: Pin(r1)}); err != nil {
		t.Fatalf("a fetch verified from the new root: %v", err)
	}
	r2 := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{6}, 32)).Public().(ed25519.PublicKey)
	if err := keys.Replace(ctx, 0, DeviceKeys{Version: v + 4, SigningRoot: encodeB64(r2), walkedFrom: Pin(r2)}); !errors.Is(err, ErrSigningRootUntrusted) {
		t.Fatalf("a fetch with an unchained root: %v, want ErrSigningRootUntrusted", err)
	}
}

// An enrolment answer whose root the token's pin does not name is refused
// and nothing is returned to store.
func TestEnrolDeviceRefusesARootTheTokenDoesNotPin(t *testing.T) {
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	sd := signDocument(other, freshDocument(KindKeySet, enrolRef.Team, enrolRef.String(), keySetPayload(nil, DeviceKeys{})))
	m, err := enrolWith(t, map[string]any{"key_set": sd, "signing_root": encodeB64(other.Public().(ed25519.PublicKey))})
	if !errors.Is(err, ErrSigningRootUntrusted) || m != nil {
		t.Fatalf("EnrolDevice = %+v, %v; want ErrSigningRootUntrusted and no material", m, err)
	}
	if _, err := (&Client{BaseURL: "http://127.0.0.1:1"}).EnrolDevice(context.Background(), "lpj_short_"+testRootPin, 0, nil); err == nil {
		t.Fatal("a token outside the grammar reached the network")
	}
}

// A sign-in pins its root on first use, accepts the same root, refuses
// another one, and accepts a rotation the pinned root signed; a configured
// fingerprint makes first use strict.
func TestLoginPinsTheTeamRoot(t *testing.T) {
	store := &Store{Root: t.TempDir()}
	team := "01kpq7x2"
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	otherPub := other.Public().(ed25519.PublicKey)
	login := func(a RootAnswer, fingerprint string) (*Material, error) {
		m := &Material{Meta: Meta{Team: team, Kind: KindUser, Identity: "7k2p9xq4mn3vb", Source: SourceSSO}}
		return m, (RootPins{Fingerprint: fingerprint, Store: store}).pin(m, a)
	}
	save := func(m *Material) {
		t.Helper()
		leaf := selfSigned(t, "spiffe://01kpq7x2.mtls.localport.dev/user/7k2p9xq4mn3vb")
		m.CertPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
		m.Key = fileKey{testKey(t)}
		if _, err := store.Save(context.Background(), *m); err != nil {
			t.Fatal(err)
		}
	}
	m, err := login(testRootAnswer(), "")
	if err != nil || m.Meta.SigningRoot != encodeB64(testRootPub) {
		t.Fatalf("first use: %v", err)
	}
	save(m)
	if _, err := login(testRootAnswer(), ""); err != nil {
		t.Fatalf("same root: %v", err)
	}
	if _, err := login(RootAnswer{SigningRoot: encodeB64(otherPub)}, ""); !errors.Is(err, ErrSigningRootUntrusted) {
		t.Fatalf("another root: %v, want ErrSigningRootUntrusted", err)
	}
	rotation := RootAnswer{SigningRoot: encodeB64(otherPub), RootChain: []SignedDocument{rotationDocument(testRootPriv, team, testRootPub, otherPub)}}
	if m, err := login(rotation, ""); err != nil || m.Meta.SigningRoot != encodeB64(otherPub) {
		t.Fatalf("rotation: %v", err)
	}
	fresh := &Store{Root: t.TempDir()}
	strict := func(a RootAnswer, fingerprint string) error {
		return (RootPins{Fingerprint: fingerprint, Store: fresh}).pin(&Material{Meta: Meta{Team: team, Kind: KindUser, Identity: "x"}}, a)
	}
	if err := strict(testRootAnswer(), Pin(otherPub)); !errors.Is(err, ErrSigningRootUntrusted) {
		t.Fatalf("fingerprint mismatch: %v, want ErrSigningRootUntrusted", err)
	}
	if err := strict(testRootAnswer(), testRootPin); err != nil {
		t.Fatalf("fingerprint match: %v", err)
	}
}

// A validly signed mint answer for another device than the request named is
// refused; the same device in another letter case is accepted.
func TestMintSessionRefusesAnAnswerForAnotherDevice(t *testing.T) {
	for host, wantErr := range map[string]bool{"other-device": true, "GW": false} {
		cur := credentialFor(t, "spiffe://01kpq7x2abcd34.mtls.localport.dev/user/ana")
		answer := signedMintFor(t, &cur, SessionCertificate{Certificate: "ssh-ed25519-cert-v01@openssh.com AAAA", URL: "wss://edge/v1/session", HostKey: "ecdsa-sha2-nistp256 AAAA", DeviceHost: host})
		srv := newServer(t, func(w http.ResponseWriter, r *http.Request) { writeJSON(t, w, answer) })
		got, err := (&Client{BaseURL: srv.URL, HTTP: srv.Client()}).MintSession(context.Background(), &cur, SessionRequest{DeviceHost: "gw"})
		if wantErr != errors.Is(err, ErrSignedDocument) {
			t.Errorf("answer signed for %q: %+v, %v; want refused %v", host, got, err, wantErr)
		}
	}
}

// MintSession refuses an answer with a forged or missing signature, and any
// answer when the credential has no pinned root.
func TestMintSessionVerifiesTheSignedAnswer(t *testing.T) {
	want := SessionCertificate{Certificate: "ssh-ed25519-cert-v01@openssh.com AAAA", URL: "wss://edge/v1/session", HostKey: "ecdsa-sha2-nistp256 AAAA", DeviceHost: "gw"}
	for name, edit := range map[string]func(map[string]any){
		"forged": func(a map[string]any) {
			sd := a["signed"].(SignedDocument)
			sd.Signature = encodeB64(make([]byte, 64))
			a["signed"] = sd
		},
		"missing":  func(a map[string]any) { delete(a, "signed") },
		"plain":    func(a map[string]any) { a["host_key"] = "ssh-ed25519 attacker" },
		"unpinned": nil,
	} {
		cur := credentialFor(t, "spiffe://01kpq7x2abcd34.mtls.localport.dev/user/ana")
		answer := signedMintFor(t, &cur, want)
		if edit != nil {
			edit(answer)
		} else {
			cur.Meta.SigningRoot = ""
		}
		srv := newServer(t, func(w http.ResponseWriter, r *http.Request) { writeJSON(t, w, answer) })
		got, err := (&Client{BaseURL: srv.URL, HTTP: srv.Client()}).MintSession(context.Background(), &cur, SessionRequest{DeviceHost: "gw"})
		if name == "plain" {
			// The document's values win over the plain fields.
			if err != nil || *got != want {
				t.Errorf("%s: %+v, %v; want the signed values", name, got, err)
			}
			continue
		}
		if !errors.Is(err, ErrSignedDocument) && !errors.Is(err, ErrSigningRootUntrusted) {
			t.Errorf("%s: %+v, %v; want a verification refusal", name, got, err)
		}
	}
}

// A root_chain of maxRootChain rotations is walked; a longer one is refused
// with AG193 before any document is read.
func TestWalkBoundsTheRootChain(t *testing.T) {
	const team = "01kpq7x2abcd34"
	chainOf := func(n int) RootAnswer {
		docs := make([]SignedDocument, 0, n)
		signer, pub := testRootPriv, testRootPub
		for range n {
			nextPub, nextPriv, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			docs = append(docs, rotationDocument(signer, team, pub, nextPub))
			signer, pub = nextPriv, nextPub
		}
		return RootAnswer{SigningRoot: encodeB64(pub), RootChain: docs}
	}
	if _, err := chainOf(maxRootChain).Walk(team, testRootPin, time.Now()); err != nil {
		t.Fatalf("a chain of %d rotations: %v", maxRootChain, err)
	}
	if _, err := chainOf(maxRootChain+1).Walk(team, testRootPin, time.Now()); !errors.Is(err, ErrRootChainTooLong) {
		t.Fatalf("a chain of %d rotations = %v, want ErrRootChainTooLong", maxRootChain+1, err)
	}
}
