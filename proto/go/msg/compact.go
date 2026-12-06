package msg

import (
	"bytes"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"unicode/utf8"

	"github.com/leros1337/silo/proto/go/proto"
)

// DefaultRelayURL is the public relay. The compact pairing link refers to it
// with a single flag value instead of spelling it out.
const DefaultRelayURL = "https://silo-relay.neechan.pro"

// PairSecretLen is the size of the single-use pairing secret.
const PairSecretLen = 16

// Pairing link (PROTOCOL.md §5): silo://p/<b64u(bytes)>, ~175 characters, so
// the QR code has ~49×49 modules.
//
//	0      version 0x02
//	1      flags: bits 0-1 relay (0 none, 1 default, 2 custom URL follows),
//	       bit 2 endpoint follows, bits 4-5 OS (0 unknown, 1 darwin, 2 windows, 3 linux)
//	2..5   exp, uint32 big-endian unix seconds
//	6..21  secret (16 bytes)
//	22..54 signing public key, compressed P-256 (the device id is derived from it)
//	55..87 KEM public key, compressed P-256
//	then   name (1-byte length, UTF-8, ≤ 64), custom relay URL (1-byte length,
//	       if relay = 2), endpoint URL (1-byte length, if bit 2)
const (
	compactVersion   = 0x02
	compactPrefix    = "silo://p/"
	compactSecretLen = PairSecretLen
	maxCompactName   = 64
	maxCompactURL    = 200

	relayNone    = 0
	relayDefault = 1
	relayCustom  = 2
	flagEndpoint = 1 << 2
)

var osCodes = map[string]byte{"darwin": 1, "windows": 2, "linux": 3}

var errCompact = errors.New("msg: malformed compact pairing link")

// URL renders the silo://p/ pairing link. It carries at most one
// endpoint (the first) and needs a 16-byte secret.
func (p PairPayload) URL() (string, error) {
	if len(p.Secret) != compactSecretLen {
		return "", fmt.Errorf("msg: compact link needs a %d-byte secret, got %d", compactSecretLen, len(p.Secret))
	}
	if p.Exp <= 0 || p.Exp > math.MaxUint32 {
		return "", errors.New("msg: expiry out of range")
	}
	if len(p.Name) > maxCompactName || !utf8.ValidString(p.Name) {
		return "", fmt.Errorf("msg: desktop name must be valid UTF-8 of at most %d bytes", maxCompactName)
	}
	sig, err := compress(p.Sig)
	if err != nil {
		return "", fmt.Errorf("msg: signing key: %w", err)
	}
	kem, err := compress(p.KEM)
	if err != nil {
		return "", fmt.Errorf("msg: KEM key: %w", err)
	}
	var flags byte
	switch {
	case p.Relay == "":
		flags |= relayNone
	case p.Relay == DefaultRelayURL:
		flags |= relayDefault
	default:
		flags |= relayCustom
	}
	if len(p.Endpoints) > 0 {
		flags |= flagEndpoint
	}
	flags |= osCodes[p.OS] << 4

	b := []byte{compactVersion, flags}
	b = binary.BigEndian.AppendUint32(b, uint32(p.Exp))
	b = append(b, p.Secret...)
	b = append(b, sig...)
	b = append(b, kem...)
	b = append(b, byte(len(p.Name)))
	b = append(b, p.Name...)
	addURL := func(s string) error {
		if len(s) > maxCompactURL {
			return fmt.Errorf("msg: URL longer than %d bytes", maxCompactURL)
		}
		b = append(b, byte(len(s)))
		b = append(b, s...)
		return nil
	}
	if flags&3 == relayCustom {
		if err := addURL(p.Relay); err != nil {
			return "", err
		}
	}
	if flags&flagEndpoint != 0 {
		if err := addURL(p.Endpoints[0]); err != nil {
			return "", err
		}
	}
	return compactPrefix + proto.EncodeB64(b), nil
}

func parseCompact(s string) (PairPayload, error) {
	b, err := proto.DecodeB64(strings.TrimPrefix(s, compactPrefix))
	if err != nil || len(b) < 2+4+compactSecretLen+33+33+1 || b[0] != compactVersion {
		return PairPayload{}, errCompact
	}
	flags := b[1]
	relayKind := flags & 3
	if relayKind > relayCustom || flags&^(3|flagEndpoint|3<<4) != 0 {
		return PairPayload{}, errCompact
	}
	p := PairPayload{V: proto.Version, Exp: int64(binary.BigEndian.Uint32(b[2:6]))}
	p.Secret = append(proto.B64(nil), b[6:22]...)
	if p.Sig, err = decompress(b[22:55]); err != nil {
		return PairPayload{}, errCompact
	}
	if p.KEM, err = decompress(b[55:88]); err != nil {
		return PairPayload{}, errCompact
	}
	p.ID = proto.DeviceID(p.Sig)
	rest := b[88:]
	next := func() (string, bool) {
		if len(rest) < 1 || len(rest) < 1+int(rest[0]) {
			return "", false
		}
		s := string(rest[1 : 1+int(rest[0])])
		rest = rest[1+int(rest[0]):]
		return s, utf8.ValidString(s)
	}
	name, ok := next()
	if !ok || len(name) > maxCompactName {
		return PairPayload{}, errCompact
	}
	p.Name = name
	switch relayKind {
	case relayDefault:
		p.Relay = DefaultRelayURL
	case relayCustom:
		if p.Relay, ok = next(); !ok || p.Relay == "" {
			return PairPayload{}, errCompact
		}
	}
	p.Endpoints = []string{}
	if flags&flagEndpoint != 0 {
		ep, ok := next()
		if !ok || ep == "" {
			return PairPayload{}, errCompact
		}
		p.Endpoints = []string{ep}
	}
	if len(rest) != 0 {
		return PairPayload{}, errCompact
	}
	for name, code := range osCodes {
		if code == (flags>>4)&3 {
			p.OS = name
		}
	}
	return p, nil
}

// compress turns an uncompressed P-256 point into its 33-byte form.
func compress(x963 []byte) ([]byte, error) {
	x, y := elliptic.Unmarshal(elliptic.P256(), x963) //nolint:staticcheck // point validation + coordinates
	if x == nil {
		return nil, errors.New("not an uncompressed P-256 point")
	}
	return elliptic.MarshalCompressed(elliptic.P256(), x, y), nil
}

// decompress turns a 33-byte compressed P-256 point into the 65-byte form.
func decompress(c []byte) ([]byte, error) {
	x, y := elliptic.UnmarshalCompressed(elliptic.P256(), c)
	if x == nil {
		return nil, errors.New("not a compressed P-256 point")
	}
	return elliptic.Marshal(elliptic.P256(), x, y), nil //nolint:staticcheck // x963 encoding
}

// GenerateCompactVectors writes proto/vectors/pairing_compact.json: pinned
// pairing links for the vector desktop identity.
func GenerateCompactVectors() ([]byte, error) {
	kem := sha256Label("desktop kem")
	sig := sha256Label("desktop sig")
	d, err := proto.IdentityFromScalars(kem, sig)
	if err != nil {
		return nil, err
	}
	base := PairPayload{V: 1, ID: d.ID(), Name: "mac-studio", OS: "darwin", KEM: d.KEMPublic(), Sig: d.SigPublic(),
		Endpoints: []string{"http://100.64.0.10:7465"}, Relay: DefaultRelayURL,
		Secret: bytes.Repeat([]byte{0x5A}, 16), Exp: 1764800300}
	type vc struct {
		Name    string      `json:"name"`
		Payload PairPayload `json:"payload"`
		URL     string      `json:"url"`
	}
	var cases []vc
	add := func(name string, mut func(*PairPayload)) error {
		p := base
		p.Endpoints = append([]string(nil), base.Endpoints...)
		mut(&p)
		u, err := p.URL()
		if err != nil {
			return err
		}
		cases = append(cases, vc{name, p, u})
		return nil
	}
	for _, c := range []struct {
		name string
		mut  func(*PairPayload)
	}{
		{"default relay + endpoint (macOS)", func(*PairPayload) {}},
		{"custom relay, no endpoint (Windows)", func(p *PairPayload) {
			p.Relay = "https://relay.example.com"
			p.Endpoints = []string{}
			p.OS = "windows"
		}},
		{"no relay, endpoint only (Linux, UTF-8 name)", func(p *PairPayload) {
			p.Relay = ""
			p.OS = "linux"
			p.Name = "Лаборатория"
		}},
	} {
		if err := add(c.name, c.mut); err != nil {
			return nil, err
		}
	}
	return json.MarshalIndent(map[string]any{
		"description": "Silo v1 pairing links (PROTOCOL.md §5). Desktop identity as in envelope.json. Encoding is deterministic: implementations must produce exactly these URLs and parse them back to the payload (id derived from sig).",
		"cases":       cases,
	}, "", "  ")
}

func sha256Label(s string) []byte {
	h := sha256.Sum256([]byte("silo test vector " + s))
	return h[:]
}
