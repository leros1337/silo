package relayapi

import (
	"bytes"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
)

func ident(t *testing.T) *proto.Identity {
	t.Helper()
	id, err := proto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestSigningString(t *testing.T) {
	got := SigningString("POST", "/v1/push", "dev", 1764800000, nil)
	want := "silo/v1/req\nPOST\n/v1/push\ndev\n1764800000\n47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"
	if got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	id := ident(t)
	now := time.Unix(1764800000, 0)
	body := []byte(`{"x":1}`)
	r := httptest.NewRequest("POST", "https://relay.example/v1/push?ignored=1", bytes.NewReader(body))
	if err := Sign(r, id, body, now); err != nil {
		t.Fatal(err)
	}
	dev, pub, err := Verify(r, body, now.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if dev != id.ID() || !bytes.Equal(pub, id.SigPublic()) {
		t.Fatal("wrong device/key")
	}
}

func TestVerifyRejects(t *testing.T) {
	id, other := ident(t), ident(t)
	now := time.Unix(1764800000, 0)
	body := []byte(`{"x":1}`)
	cases := map[string]func() (err error){
		"skew": func() error {
			r := httptest.NewRequest("POST", "/v1/push", nil)
			_ = Sign(r, id, body, now)
			_, _, err := Verify(r, body, now.Add(61*time.Second))
			return err
		},
		"tampered body": func() error {
			r := httptest.NewRequest("POST", "/v1/push", nil)
			_ = Sign(r, id, body, now)
			_, _, err := Verify(r, []byte(`{"x":2}`), now)
			return err
		},
		"tampered path": func() error {
			r := httptest.NewRequest("POST", "/v1/push", nil)
			_ = Sign(r, id, body, now)
			r2 := httptest.NewRequest("POST", "/v1/phones", nil)
			r2.Header = r.Header
			_, _, err := Verify(r2, body, now)
			return err
		},
		"key does not match device id": func() error {
			r := httptest.NewRequest("POST", "/v1/push", nil)
			_ = Sign(r, id, body, now)
			r.Header.Set(HeaderKey, proto.EncodeB64(other.SigPublic()))
			_, _, err := Verify(r, body, now)
			return err
		},
		"missing headers": func() error {
			r := httptest.NewRequest("POST", "/v1/push", nil)
			_, _, err := Verify(r, body, now)
			return err
		},
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			if err := f(); !errors.Is(err, ErrUnauthorized) {
				t.Fatalf("got %v, want ErrUnauthorized", err)
			}
		})
	}
}

func TestGrantRoundTripAndRejects(t *testing.T) {
	phone, desktop, other := ident(t), ident(t), ident(t)
	g, err := msg.SignGrant(phone, desktop.ID(), time.Unix(1764800000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := msg.VerifyGrant(g, phone.SigPublic()); err != nil {
		t.Fatal(err)
	}
	if err := msg.VerifyGrant(g, other.SigPublic()); err == nil {
		t.Fatal("grant verified with another phone's key")
	}
	bad := g
	bad.Desktop = other.ID()
	if err := msg.VerifyGrant(bad, phone.SigPublic()); err == nil {
		t.Fatal("grant for a different desktop verified")
	}
}

// TestVectors checks (and with SILO_WRITE_VECTORS=1 regenerates) proto/vectors/relay.json.
func TestVectors(t *testing.T) {
	path := filepath.Join("..", "..", "vectors", "relay.json")
	if os.Getenv("SILO_WRITE_VECTORS") == "1" {
		raw, err := GenerateVectors()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckVectors(raw); err != nil {
		t.Fatal(err)
	}
}
