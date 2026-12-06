package msg

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leros1337/silo/proto/go/proto"
)

func vectorDesktop(t *testing.T) *proto.Identity {
	t.Helper()
	kem := sha256.Sum256([]byte("silo test vector desktop kem"))
	sig := sha256.Sum256([]byte("silo test vector desktop sig"))
	id, err := proto.IdentityFromScalars(kem[:], sig[:])
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func samplePayload(t *testing.T) PairPayload {
	d := vectorDesktop(t)
	return PairPayload{V: 1, ID: d.ID(), Name: "mac-studio", OS: "darwin", KEM: d.KEMPublic(), Sig: d.SigPublic(),
		Endpoints: []string{"http://100.64.0.10:7465"}, Relay: DefaultRelayURL,
		Secret: bytes.Repeat([]byte{0x5A}, 16), Exp: 1764800300}
}

func TestCompactRoundTrip(t *testing.T) {
	p := samplePayload(t)
	u, err := p.URL()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(u, "silo://p/") {
		t.Fatalf("url %q", u)
	}
	back, err := ParsePairURL(u)
	if err != nil {
		t.Fatal(err)
	}
	if back.ID != p.ID || back.Name != p.Name || back.OS != p.OS || back.Relay != p.Relay || back.Exp != p.Exp ||
		!bytes.Equal(back.KEM, p.KEM) || !bytes.Equal(back.Sig, p.Sig) || !bytes.Equal(back.Secret, p.Secret) ||
		len(back.Endpoints) != 1 || back.Endpoints[0] != p.Endpoints[0] {
		t.Fatalf("round trip changed it:\n%+v\n%+v", p, back)
	}
}

func TestCompactVariants(t *testing.T) {
	p := samplePayload(t)
	for name, mut := range map[string]func(*PairPayload){
		"custom relay": func(p *PairPayload) { p.Relay = "https://relay.example.com" },
		"no relay":     func(p *PairPayload) { p.Relay = "" },
		"no endpoint":  func(p *PairPayload) { p.Endpoints = []string{} },
		"windows":      func(p *PairPayload) { p.OS = "windows" },
		"unknown os":   func(p *PairPayload) { p.OS = "plan9" },
	} {
		t.Run(name, func(t *testing.T) {
			q := p
			q.Endpoints = append([]string(nil), p.Endpoints...)
			mut(&q)
			u, err := q.URL()
			if err != nil {
				t.Fatal(err)
			}
			back, err := ParsePairURL(u)
			if err != nil {
				t.Fatal(err)
			}
			wantOS := q.OS
			if wantOS == "plan9" {
				wantOS = ""
			}
			if back.Relay != q.Relay || back.OS != wantOS || len(back.Endpoints) != len(q.Endpoints) {
				t.Fatalf("got %+v", back)
			}
		})
	}
}

func TestCompactRejects(t *testing.T) {
	p := samplePayload(t)
	u, _ := p.URL()
	raw, _ := proto.DecodeB64(strings.TrimPrefix(u, "silo://p/"))
	bad := map[string][]byte{
		"truncated":     raw[:40],
		"version":       append([]byte{0x03}, raw[1:]...),
		"trailing":      append(append([]byte(nil), raw...), 0x00),
		"bad sig point": func() []byte { b := append([]byte(nil), raw...); b[22] = 0x05; return b }(),
	}
	for name, b := range bad {
		t.Run(name, func(t *testing.T) {
			if _, err := ParsePairURL("silo://p/" + proto.EncodeB64(b)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	long := p
	long.Name = strings.Repeat("x", 65)
	if _, err := long.URL(); err == nil {
		t.Fatal("name over 64 bytes accepted")
	}
	short := p
	short.Secret = []byte{1, 2, 3}
	if _, err := short.URL(); err == nil {
		t.Fatal("short secret accepted")
	}
}

// TestCompactVectors checks (and with SILO_WRITE_VECTORS=1 writes) the pinned
// compact links in proto/vectors/pairing_compact.json. The encoding is
// deterministic, so every implementation must produce exactly these strings.
func TestCompactVectors(t *testing.T) {
	path := filepath.Join("..", "..", "vectors", "pairing_compact.json")
	if os.Getenv("SILO_WRITE_VECTORS") == "1" {
		raw, err := GenerateCompactVectors()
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
	var f struct {
		Cases []struct {
			Name    string      `json:"name"`
			Payload PairPayload `json:"payload"`
			URL     string      `json:"url"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) < 3 {
		t.Fatal("too few cases")
	}
	for _, c := range f.Cases {
		got, err := c.Payload.URL()
		if err != nil || got != c.URL {
			t.Fatalf("%s: encode %q %v, want %q", c.Name, got, err, c.URL)
		}
		back, err := ParsePairURL(c.URL)
		if err != nil || back.ID != c.Payload.ID {
			t.Fatalf("%s: parse %v", c.Name, err)
		}
	}
}

func TestPairLinkIsShortAndRejectsOtherForms(t *testing.T) {
	u, _ := samplePayload(t).URL()
	if len(u) > 200 {
		t.Fatalf("pairing link is %d chars", len(u))
	}
	for _, bad := range []string{"silo://pair?p=eyJ2IjoxfQ", "https://example.com/p/AAAA", "silo://p/"} {
		if _, err := ParsePairURL(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}
