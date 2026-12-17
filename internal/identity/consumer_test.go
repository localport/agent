package identity

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const deviceSpiffe = "spiffe://01kpq7x2.mtls.localport.dev/device/tun12345/gw-01"

func deviceCertPEM(t *testing.T) string {
	t.Helper()
	leaf := selfSigned(t, deviceSpiffe)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))
}

// A setup token that yields a device certificate is refused: setup issues
// consumer credentials only.
func TestRedeemSetupTokenRefusesADeviceCredential(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/mtls/certs" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		writeJSON(t, w, map[string]any{"cert_pem": deviceCertPEM(t)})
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	if _, err := c.RedeemSetupToken(context.Background(), testSetupToken, 0, nil); !errors.Is(err, ErrDeviceCredential) {
		t.Fatalf("RedeemSetupToken = %v, want ErrDeviceCredential", err)
	}
}

// A setup token redeems to a credential whose pinned root is the one the
// token's pin names; an answer under another root stores nothing.
func TestRedeemSetupTokenPinsTheTokenRoot(t *testing.T) {
	leaf := selfSigned(t, "spiffe://01kpq7x2abcd34.mtls.localport.dev/client/ci-runner")
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))
	other := encodeB64(make([]byte, 32))
	for name, root := range map[string]string{"token root": encodeB64(testRootPub), "other root": other} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/mtls/certs" || r.Header.Get("Authorization") != "Bearer "+testSetupToken {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeJSON(t, w, map[string]any{"cert_pem": certPEM, "signing_root": root, "root_chain": []SignedDocument{}})
			}))
			defer srv.Close()
			m, err := (&Client{BaseURL: srv.URL, HTTP: srv.Client()}).RedeemSetupToken(context.Background(), testSetupToken, 0, nil)
			if root == other {
				if !errors.Is(err, ErrSigningRootUntrusted) || m != nil {
					t.Fatalf("RedeemSetupToken = %+v, %v; want ErrSigningRootUntrusted and no material", m, err)
				}
				return
			}
			if err != nil || m.Meta.SigningRoot != root || m.Meta.Source != SourceToken {
				t.Fatalf("RedeemSetupToken = %+v, %v; want the token root pinned", m, err)
			}
		})
	}
}

// A sign-in that yields a device certificate is refused.
func TestLoginRefusesADeviceCredential(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/device/start"):
			writeJSON(t, w, map[string]any{
				"device_code": "dc", "user_code": "ABCD-EFGH",
				"verification_uri":          "https://127.0.0.1/device",
				"verification_uri_complete": "https://127.0.0.1/device?code=ABCD-EFGH",
				"interval":                  1, "expires_in": 30,
			})
		case strings.HasSuffix(r.URL.Path, "/device/token"):
			writeJSON(t, w, map[string]any{"cert_pem": deviceCertPEM(t), "team_id": "01kpq7x2"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := c.Login(ctx, func(LoginPrompt) {}, RootPins{}); !errors.Is(err, ErrDeviceCredential) {
		t.Fatalf("Login = %v, want ErrDeviceCredential", err)
	}
}

// Consumer resolution never offers or picks a device credential.
func TestConsumerResolutionSkipsDeviceCredentials(t *testing.T) {
	store, _, _ := renewedDevice(t)
	if refs, err := store.ListConsumers(); err != nil || len(refs) != 0 {
		t.Fatalf("ListConsumers = %v, %v; want none", refs, err)
	}
	if _, err := store.ResolveConsumer(Selector{Identity: deviceRef.Identity}); err == nil {
		t.Fatal("a bare selector resolved to a device credential")
	}
	if _, err := store.ResolveConsumer(Selector{Kind: KindDevice, Identity: deviceRef.Identity}); !errors.Is(err, ErrDeviceCredential) {
		t.Fatalf("a device selector = %v, want ErrDeviceCredential", err)
	}
	if ref, err := store.Resolve(Selector{Identity: deviceRef.Identity}); err != nil || ref != deviceRef {
		t.Fatalf("Resolve for identity management = %v, %v; want the device", ref, err)
	}
}
