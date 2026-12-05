package proto

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func mustIdentity(t *testing.T) *Identity {
	t.Helper()
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestDeviceIDIsStableAnd22Chars(t *testing.T) {
	id := mustIdentity(t)
	a := DeviceID(id.SigPublic())
	b := DeviceID(id.SigPublic())
	if a != b || len(a) != 22 {
		t.Fatalf("device id %q / %q", a, b)
	}
	if id.ID() != a {
		t.Fatalf("Identity.ID() = %q, want %q", id.ID(), a)
	}
}

func TestHeaderFormat(t *testing.T) {
	h := Header(KindSignRequest, "from", "to", "rid", 1764800000)
	want := "silo/v1\nsign_request\nfrom\nto\nrid\n1764800000"
	if h != want {
		t.Fatalf("header = %q, want %q", h, want)
	}
}

func TestSealOpenRoundTrip(t *testing.T) {
	desktop, phone := mustIdentity(t), mustIdentity(t)
	now := time.Unix(1764800000, 0)
	pt := []byte(`{"hello":"phone"}`)

	env, err := Seal(desktop, phone.Peer(), KindSignRequest, "req-1", now, pt)
	if err != nil {
		t.Fatal(err)
	}
	if env.From != desktop.ID() || env.To != phone.ID() || env.V != 1 {
		t.Fatalf("bad envelope header: %+v", env)
	}
	got, err := Open(phone, desktop.Peer(), env, now)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("plaintext = %q", got)
	}
}

func TestOpenRejectsTampering(t *testing.T) {
	desktop, phone := mustIdentity(t), mustIdentity(t)
	now := time.Unix(1764800000, 0)
	fresh := func() *Envelope {
		env, err := Seal(desktop, phone.Peer(), KindSignRequest, "req-1", now, []byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	cases := map[string]func(e *Envelope){
		"ct":   func(e *Envelope) { e.CT = flipLast(e.CT) },
		"enc":  func(e *Envelope) { e.Enc = flipLast(e.Enc) },
		"sig":  func(e *Envelope) { e.Sig = flipLast(e.Sig) },
		"id":   func(e *Envelope) { e.ID = "req-2" },
		"kind": func(e *Envelope) { e.Kind = KindSignResponse },
		"ts":   func(e *Envelope) { e.TS++ },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			env := fresh()
			mutate(env)
			if _, err := Open(phone, desktop.Peer(), env, now); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestOpenRejectsWrongRecipientAndSender(t *testing.T) {
	desktop, phone, other := mustIdentity(t), mustIdentity(t), mustIdentity(t)
	now := time.Unix(1764800000, 0)
	env, _ := Seal(desktop, phone.Peer(), KindSignRequest, "r", now, []byte("x"))

	if _, err := Open(other, desktop.Peer(), env, now); !errors.Is(err, ErrWrongRecipient) {
		t.Fatalf("wrong recipient: %v", err)
	}
	if _, err := Open(phone, other.Peer(), env, now); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("wrong sender: %v", err)
	}
}

func TestOpenEnforcesClockWindow(t *testing.T) {
	desktop, phone := mustIdentity(t), mustIdentity(t)
	now := time.Unix(1764800000, 0)
	env, _ := Seal(desktop, phone.Peer(), KindSignRequest, "r", now, []byte("x"))

	if _, err := Open(phone, desktop.Peer(), env, now.Add(121*time.Second)); !errors.Is(err, ErrExpired) {
		t.Fatalf("late: %v", err)
	}
	if _, err := Open(phone, desktop.Peer(), env, now.Add(-121*time.Second)); !errors.Is(err, ErrExpired) {
		t.Fatalf("early: %v", err)
	}
	pair, _ := Seal(phone, desktop.Peer(), KindPairConfirm, "p", now, []byte("x"))
	if _, err := Open(desktop, phone.Peer(), pair, now.Add(500*time.Second)); err != nil {
		t.Fatalf("pair_confirm window should be 600s: %v", err)
	}
}

func TestEnvelopeJSONShape(t *testing.T) {
	desktop, phone := mustIdentity(t), mustIdentity(t)
	env, _ := Seal(desktop, phone.Peer(), KindSignRequest, "r", time.Unix(1, 0), []byte("x"))
	raw, _ := json.Marshal(env)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	for _, k := range []string{"v", "kind", "from", "to", "id", "ts", "enc", "ct", "sig"} {
		if _, ok := m[k]; !ok {
			t.Fatalf("missing json field %q in %s", k, raw)
		}
	}
	if len(env.Sig) != 64 || len(env.Enc) != 65 {
		t.Fatalf("sig %d bytes, enc %d bytes", len(env.Sig), len(env.Enc))
	}
}

func TestIdentityPersistenceRoundTrip(t *testing.T) {
	id := mustIdentity(t)
	raw, err := id.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	var back Identity
	if err := back.UnmarshalJSON(raw); err != nil {
		t.Fatal(err)
	}
	if back.ID() != id.ID() || !bytes.Equal(back.KEMPublic(), id.KEMPublic()) {
		t.Fatal("identity changed after round trip")
	}
}

// TestVectors opens the committed cross-language vectors (proto/vectors/envelope.json).
// Regenerate with: SILO_WRITE_VECTORS=1 go test ./internal/proto -run TestVectors
func TestVectors(t *testing.T) {
	path := filepath.Join("..", "..", "..", "proto", "vectors", "envelope.json")
	if os.Getenv("SILO_WRITE_VECTORS") == "1" {
		raw, err := GenerateEnvelopeVectors()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read vectors: %v (generate with SILO_WRITE_VECTORS=1)", err)
	}
	if err := CheckEnvelopeVectors(raw); err != nil {
		t.Fatal(err)
	}
}

func flipLast(b []byte) []byte {
	c := append([]byte(nil), b...)
	c[len(c)-1] ^= 0x01
	return c
}

func TestPairAckKind(t *testing.T) {
	desktop, phone := mustIdentity(t), mustIdentity(t)
	now := time.Unix(1764800000, 0)
	env, err := Seal(desktop, phone.Peer(), KindPairAck, "a", now, []byte(`{"status":"paired"}`))
	if err != nil || KindPairAck != "pair_ack" {
		t.Fatalf("seal pair_ack: %v", err)
	}
	if _, err := Open(phone, desktop.Peer(), env, now.Add(120*time.Second)); err != nil {
		t.Fatalf("within 120 s: %v", err)
	}
	if _, err := Open(phone, desktop.Peer(), env, now.Add(121*time.Second)); !errors.Is(err, ErrExpired) {
		t.Fatalf("pair_ack window must be 120 s: %v", err)
	}
}

func TestPairRevokeKind(t *testing.T) {
	a, b := mustIdentity(t), mustIdentity(t)
	now := time.Unix(1764800000, 0)
	env, err := Seal(a, b.Peer(), KindPairRevoke, "r", now, []byte(`{"reason":"unpaired"}`))
	if err != nil || KindPairRevoke != "pair_revoke" {
		t.Fatalf("seal: %v", err)
	}
	if _, err := Open(b, a.Peer(), env, now.Add(121*time.Second)); !errors.Is(err, ErrExpired) {
		t.Fatalf("pair_revoke window must be 120 s: %v", err)
	}
}
