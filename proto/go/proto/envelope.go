// Package proto implements the Silo v1 wire protocol (see proto/PROTOCOL.md):
// device identities, the HPKE + ECDSA envelope, and base64url helpers.
package proto

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"time"
)

// Kind is the envelope message type.
type Kind string

const (
	KindSignRequest  Kind = "sign_request"
	KindSignResponse Kind = "sign_response"
	KindPairConfirm  Kind = "pair_confirm"
	KindPhoneUpdate  Kind = "phone_update"
	// KindPairAck tells the phone the pairing outcome (desktop -> phone, §5).
	KindPairAck Kind = "pair_ack"
	// KindPairRevoke ends a pairing, either direction (§4.5).
	KindPairRevoke Kind = "pair_revoke"
	// KindRelayUpdate moves the desktop to another relay or none (desktop -> phone, §4.6).
	KindRelayUpdate Kind = "relay_update"
)

func (k Kind) valid() bool {
	switch k {
	case KindSignRequest, KindSignResponse, KindPairConfirm, KindPhoneUpdate, KindPairAck, KindPairRevoke, KindRelayUpdate:
		return true
	}
	return false
}

// MaxSkew returns the accepted |now - ts| for a kind.
func (k Kind) MaxSkew() time.Duration {
	if k == KindPairConfirm {
		return 600 * time.Second
	}
	return 120 * time.Second
}

const (
	Version  = 1
	hpkeInfo = "silo/v1 envelope"
)

var (
	ErrMalformed      = errors.New("silo: malformed envelope")
	ErrWrongRecipient = errors.New("silo: envelope not addressed to this device")
	ErrBadSignature   = errors.New("silo: bad envelope signature")
	ErrExpired        = errors.New("silo: envelope timestamp outside window")
	ErrDecrypt        = errors.New("silo: envelope decryption failed")
)

// B64 is a byte slice that encodes as unpadded base64url in JSON.
type B64 []byte

var b64u = base64.RawURLEncoding

func (b B64) MarshalJSON() ([]byte, error) { return json.Marshal(b64u.EncodeToString(b)) }

func (b *B64) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	v, err := b64u.DecodeString(s)
	if err != nil {
		return fmt.Errorf("base64url: %w", err)
	}
	*b = v
	return nil
}

// EncodeB64 / DecodeB64 expose the protocol's base64url flavour.
func EncodeB64(b []byte) string          { return b64u.EncodeToString(b) }
func DecodeB64(s string) ([]byte, error) { return b64u.DecodeString(s) }
func RandomID() string                   { return EncodeB64(randomBytes(16)) }
func RandomSecret() []byte               { return randomBytes(32) }
func randomBytes(n int) []byte           { b := make([]byte, n); _, _ = rand.Read(b); return b }

// Envelope is the outer, plaintext-visible message container.
type Envelope struct {
	V    int    `json:"v"`
	Kind Kind   `json:"kind"`
	From string `json:"from"`
	To   string `json:"to"`
	ID   string `json:"id"`
	TS   int64  `json:"ts"`
	Enc  B64    `json:"enc"`
	CT   B64    `json:"ct"`
	Sig  B64    `json:"sig"`
}

// Header builds the AAD / signed header string (PROTOCOL.md §3.1).
func Header(kind Kind, from, to, id string, ts int64) string {
	return "silo/v1\n" + string(kind) + "\n" + from + "\n" + to + "\n" + id + "\n" + strconv.FormatInt(ts, 10)
}

func (e *Envelope) header() string { return Header(e.Kind, e.From, e.To, e.ID, e.TS) }

// SigInput is the exact byte string the sender signs (PROTOCOL.md §3.2).
func (e *Envelope) SigInput() string {
	return "silo/v1/sig\n" + e.header() + "\n" + EncodeB64(e.Enc) + "\n" + EncodeB64(e.CT)
}

// DeviceID = b64u(SHA-256(sig_pub_x963)[0:16]).
func DeviceID(sigPubX963 []byte) string {
	sum := sha256.Sum256(sigPubX963)
	return EncodeB64(sum[:16])
}

// Peer is the public half of a remote device.
type Peer struct {
	ID  string
	kem *ecdh.PublicKey
	sig *ecdsa.PublicKey
}

// NewPeer parses x963 public keys and derives the device id.
func NewPeer(kemX963, sigX963 []byte) (*Peer, error) {
	kem, err := ecdh.P256().NewPublicKey(kemX963)
	if err != nil {
		return nil, fmt.Errorf("kem public key: %w", err)
	}
	sig, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), sigX963)
	if err != nil {
		return nil, fmt.Errorf("sig public key: %w", err)
	}
	return &Peer{ID: DeviceID(sigX963), kem: kem, sig: sig}, nil
}

func (p *Peer) KEMPublic() []byte { return p.kem.Bytes() }
func (p *Peer) SigPublic() []byte { b, _ := p.sig.Bytes(); return b }

// VerifyRaw checks a raw r||s ECDSA P-256 SHA-256 signature.
func (p *Peer) VerifyRaw(msg, sig []byte) bool { return VerifyRaw(p.sig, msg, sig) }

// Identity is a device's private key material.
type Identity struct {
	kem *ecdh.PrivateKey
	sig *ecdsa.PrivateKey
}

func GenerateIdentity() (*Identity, error) {
	kem, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	sig, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Identity{kem: kem, sig: sig}, nil
}

// IdentityFromScalars builds an identity from raw 32-byte private scalars.
func IdentityFromScalars(kemPriv, sigPriv []byte) (*Identity, error) {
	kem, err := ecdh.P256().NewPrivateKey(kemPriv)
	if err != nil {
		return nil, fmt.Errorf("kem private key: %w", err)
	}
	sig, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), sigPriv)
	if err != nil {
		return nil, fmt.Errorf("sig private key: %w", err)
	}
	return &Identity{kem: kem, sig: sig}, nil
}

func (i *Identity) KEMPublic() []byte { return i.kem.PublicKey().Bytes() }
func (i *Identity) SigPublic() []byte { b, _ := i.sig.PublicKey.Bytes(); return b }
func (i *Identity) ID() string        { return DeviceID(i.SigPublic()) }

func (i *Identity) Peer() *Peer {
	p, _ := NewPeer(i.KEMPublic(), i.SigPublic())
	return p
}

// SignRaw signs msg with ECDSA P-256 / SHA-256 and returns raw r||s (64 bytes).
func (i *Identity) SignRaw(msg []byte) ([]byte, error) {
	h := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, i.sig, h[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out, nil
}

// VerifyRaw verifies a raw r||s signature over SHA-256(msg).
func VerifyRaw(pub *ecdsa.PublicKey, msg, sig []byte) bool {
	if len(sig) != 64 {
		return false
	}
	h := sha256.Sum256(msg)
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	return ecdsa.Verify(pub, h[:], r, s)
}

type identityJSON struct {
	KEM B64 `json:"kem"`
	Sig B64 `json:"sig"`
}

func (i *Identity) MarshalJSON() ([]byte, error) {
	sig, err := i.sig.Bytes()
	if err != nil {
		return nil, err
	}
	return json.Marshal(identityJSON{KEM: i.kem.Bytes(), Sig: sig})
}

func (i *Identity) UnmarshalJSON(data []byte) error {
	var j identityJSON
	if err := json.Unmarshal(data, &j); err != nil {
		return err
	}
	id, err := IdentityFromScalars(j.KEM, j.Sig)
	if err != nil {
		return err
	}
	*i = *id
	return nil
}

func suite() (hpke.KDF, hpke.AEAD) { return hpke.HKDFSHA256(), hpke.AES256GCM() }

// Seal encrypts plaintext to the recipient and signs the envelope.
func Seal(from *Identity, to *Peer, kind Kind, id string, now time.Time, plaintext []byte) (*Envelope, error) {
	if !kind.valid() {
		return nil, fmt.Errorf("%w: unknown kind %q", ErrMalformed, kind)
	}
	env := &Envelope{V: Version, Kind: kind, From: from.ID(), To: to.ID, ID: id, TS: now.Unix()}
	pk, err := hpke.NewDHKEMPublicKey(to.kem)
	if err != nil {
		return nil, err
	}
	kdf, aead := suite()
	enc, sender, err := hpke.NewSender(pk, kdf, aead, []byte(hpkeInfo))
	if err != nil {
		return nil, err
	}
	ct, err := sender.Seal([]byte(env.header()), plaintext)
	if err != nil {
		return nil, err
	}
	env.Enc, env.CT = enc, ct
	if env.Sig, err = from.SignRaw([]byte(env.SigInput())); err != nil {
		return nil, err
	}
	return env, nil
}

// Precheck validates the envelope shape and addressing without crypto.
func Precheck(me *Identity, env *Envelope) error {
	if env == nil || env.V != Version || !env.Kind.valid() || env.ID == "" || env.From == "" {
		return ErrMalformed
	}
	if env.To != me.ID() {
		return ErrWrongRecipient
	}
	return nil
}

// VerifySignature checks the envelope signature against a peer's signing key.
func VerifySignature(from *Peer, env *Envelope) error {
	if env.From != from.ID || !from.VerifyRaw([]byte(env.SigInput()), env.Sig) {
		return ErrBadSignature
	}
	return nil
}

// CheckClock enforces the timestamp window for the envelope kind.
func CheckClock(env *Envelope, now time.Time) error {
	skew := now.Sub(time.Unix(env.TS, 0))
	if skew < 0 {
		skew = -skew
	}
	if skew > env.Kind.MaxSkew() {
		return ErrExpired
	}
	return nil
}

// Decrypt opens the HPKE ciphertext. Callers must verify the signature first.
func Decrypt(me *Identity, env *Envelope) ([]byte, error) {
	sk, err := hpke.NewDHKEMPrivateKey(me.kem)
	if err != nil {
		return nil, err
	}
	kdf, aead := suite()
	r, err := hpke.NewRecipient(env.Enc, sk, kdf, aead, []byte(hpkeInfo))
	if err != nil {
		return nil, ErrDecrypt
	}
	pt, err := r.Open([]byte(env.header()), env.CT)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// Open runs the full receive pipeline (PROTOCOL.md §3.3) except replay
// detection, which is the caller's responsibility (see ReplayCache).
func Open(me *Identity, from *Peer, env *Envelope, now time.Time) ([]byte, error) {
	if err := Precheck(me, env); err != nil {
		return nil, err
	}
	if err := VerifySignature(from, env); err != nil {
		return nil, err
	}
	if err := CheckClock(env, now); err != nil {
		return nil, err
	}
	return Decrypt(me, env)
}

// VerifyRawX963 verifies a raw r||s ECDSA P-256 / SHA-256 signature with an
// uncompressed (x963) public key. It returns false for malformed keys.
func VerifyRawX963(sigPubX963, msg, sig []byte) bool {
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), sigPubX963)
	if err != nil {
		return false
	}
	return VerifyRaw(pub, msg, sig)
}
