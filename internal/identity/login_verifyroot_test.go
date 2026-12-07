package identity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/localport/agent/internal/errcode"
)

const (
	verifyTeam     = "01kpq7x2"
	verifyIdentity = "7k2p9xq4mn3vb"
)

// signInServer answers the device flow as the control plane does: an
// approved poll without the current root's pin gets verify_root and claims
// nothing; with it the certificate. afterVerify runs after each verify_root
// answer (a rotation between polls).
type signInServer struct {
	mu          sync.Mutex
	root        RootAnswer
	afterVerify func(s *signInServer)
	pins        []string
	claims      int
}

func (s *signInServer) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/device/start"):
			writeJSON(t, w, map[string]any{
				"device_code": "dc", "user_code": "ABCD-EFGH",
				"verification_uri":          "https://127.0.0.1/device",
				"verification_uri_complete": "https://127.0.0.1/device?code=ABCD-EFGH",
				"interval":                  1, "expires_in": 30,
			})
		case strings.HasSuffix(r.URL.Path, "/device/token"):
			var body struct {
				RootPin string `json:"root_pin"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("poll body: %v", err)
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			s.pins = append(s.pins, body.RootPin)
			root, _ := ParseRootKey(s.root.SigningRoot)
			if body.RootPin != Pin(root) {
				writeJSON(t, w, map[string]any{
					"state": "verify_root", "team_id": verifyTeam, "identity": verifyIdentity,
					"signing_root": s.root.SigningRoot, "root_chain": s.root.RootChain,
				})
				if s.afterVerify != nil {
					s.afterVerify(s)
				}
				return
			}
			s.claims++
			leaf := selfSigned(t, "spiffe://"+verifyTeam+".mtls.localport.dev/user/"+verifyIdentity)
			writeJSON(t, w, map[string]any{
				"cert_pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})),
				"identity": verifyIdentity, "team_id": verifyTeam,
				"signing_root": s.root.SigningRoot, "root_chain": s.root.RootChain,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}
}

func (s *signInServer) login(t *testing.T, pins RootPins) (*Material, error) {
	t.Helper()
	srv := httptest.NewServer(s.handler(t))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return (&Client{BaseURL: srv.URL, HTTP: srv.Client()}).Login(ctx, func(LoginPrompt) {}, pins)
}

// pinnedStore is a store holding a sign-in credential for the test user
// pinned to root.
func pinnedStore(t *testing.T, root ed25519.PublicKey) *Store {
	t.Helper()
	store := &Store{Root: t.TempDir()}
	leaf := selfSigned(t, "spiffe://"+verifyTeam+".mtls.localport.dev/user/"+verifyIdentity)
	m := Material{
		Meta:    Meta{Team: verifyTeam, Kind: KindUser, Identity: verifyIdentity, Source: SourceSSO, SigningRoot: encodeB64(root)},
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}),
		Key:     fileKey{testKey(t)},
	}
	if _, err := store.Save(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	return store
}

// The agent verifies the team root before it claims: a first sign-in trusts
// it, a root that does not chain from the stored pin is refused locally with
// its fingerprint and the accept command and nothing is claimed, the
// configured fingerprint accepts it and replaces the pin, and a rotation
// between polls is verified again from the stored pin.
func TestLoginVerifiesTheRootBeforeTheClaim(t *testing.T) {
	r1 := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	r1Pub := r1.Public().(ed25519.PublicKey)
	stale := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32)).Public().(ed25519.PublicKey)

	t.Run("first sign-in", func(t *testing.T) {
		s := &signInServer{root: testRootAnswer()}
		m, err := s.login(t, RootPins{Store: &Store{Root: t.TempDir()}})
		if err != nil || m.Meta.SigningRoot != encodeB64(testRootPub) || s.claims != 1 {
			t.Fatalf("Login = %v, claims %d", err, s.claims)
		}
		if s.pins[0] != "" || s.pins[len(s.pins)-1] != testRootPin {
			t.Fatalf("poll pins %q, want none first and the verified root's last", s.pins)
		}
	})

	t.Run("stale pin refused before the claim", func(t *testing.T) {
		s := &signInServer{root: RootAnswer{SigningRoot: encodeB64(r1Pub)}}
		_, err := s.login(t, RootPins{Store: pinnedStore(t, stale), FingerprintVar: "LOCALPORT_TEAM_FINGERPRINT"})
		if !errors.Is(err, ErrSigningRootUntrusted) || s.claims != 0 {
			t.Fatalf("Login = %v, claims %d; want AG169 and no claim", err, s.claims)
		}
		for _, want := range []string{"--fingerprint " + Pin(r1Pub), "LOCALPORT_TEAM_FINGERPRINT holds the old value"} {
			if !strings.Contains(errcode.Verbose(err), want) {
				t.Fatalf("refusal %q does not say %q", err, want)
			}
		}
		for _, p := range s.pins {
			if p != "" {
				t.Fatalf("a poll named root pin %q after a refused root", p)
			}
		}
	})

	t.Run("accepted with the new fingerprint", func(t *testing.T) {
		s := &signInServer{root: RootAnswer{SigningRoot: encodeB64(r1Pub)}}
		m, err := s.login(t, RootPins{Store: pinnedStore(t, stale), Fingerprint: Pin(r1Pub)})
		if err != nil || m.Meta.SigningRoot != encodeB64(r1Pub) || s.claims != 1 {
			t.Fatalf("Login = %v, claims %d; want the new root pinned", err, s.claims)
		}
	})

	t.Run("rotation between polls", func(t *testing.T) {
		rotated := RootAnswer{SigningRoot: encodeB64(r1Pub), RootChain: []SignedDocument{rotationDocument(testRootPriv, verifyTeam, testRootPub, r1Pub)}}
		s := &signInServer{root: testRootAnswer(), afterVerify: func(s *signInServer) { s.root, s.afterVerify = rotated, nil }}
		m, err := s.login(t, RootPins{Store: pinnedStore(t, testRootPub)})
		if err != nil || m.Meta.SigningRoot != encodeB64(r1Pub) || s.claims != 1 {
			t.Fatalf("Login = %v, claims %d", err, s.claims)
		}
		if len(s.pins) != 3 || s.pins[1] != testRootPin || s.pins[2] != Pin(r1Pub) {
			t.Fatalf("poll pins %q, want none, the old root's, then the rotated root's", s.pins)
		}
	})
}
