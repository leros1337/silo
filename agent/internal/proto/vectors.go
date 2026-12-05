package proto

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"
)

// Cross-language test vectors (proto/vectors/envelope.json). Private scalars
// are derived from fixed labels so every implementation can rebuild the keys.

type vectorDevice struct {
	KEMPriv B64    `json:"kem_priv"`
	KEMPub  B64    `json:"kem_pub"`
	SigPriv B64    `json:"sig_priv"`
	SigPub  B64    `json:"sig_pub"`
	ID      string `json:"id"`
}

type vectorCase struct {
	Name      string    `json:"name"`
	Sender    string    `json:"sender"`
	Recipient string    `json:"recipient"`
	Now       int64     `json:"now"`
	Header    string    `json:"header"`
	SigInput  string    `json:"sig_input"`
	Plaintext string    `json:"plaintext"`
	Envelope  *Envelope `json:"envelope"`
}

type vectorFile struct {
	Description string                  `json:"description"`
	HPKEInfo    string                  `json:"hpke_info"`
	Suite       string                  `json:"suite"`
	Devices     map[string]vectorDevice `json:"devices"`
	Cases       []vectorCase            `json:"cases"`
}

func vectorScalar(label string) []byte {
	s := sha256.Sum256([]byte("silo test vector " + label))
	return s[:]
}

func vectorIdentity(name string) (*Identity, vectorDevice, error) {
	id, err := IdentityFromScalars(vectorScalar(name+" kem"), vectorScalar(name+" sig"))
	if err != nil {
		return nil, vectorDevice{}, err
	}
	return id, vectorDevice{
		KEMPriv: vectorScalar(name + " kem"), KEMPub: id.KEMPublic(),
		SigPriv: vectorScalar(name + " sig"), SigPub: id.SigPublic(), ID: id.ID(),
	}, nil
}

// GenerateEnvelopeVectors produces a fresh vector file (HPKE is randomized, so
// envelopes differ between runs; the checks are deterministic).
func GenerateEnvelopeVectors() ([]byte, error) {
	desktop, dv, err := vectorIdentity("desktop")
	if err != nil {
		return nil, err
	}
	phone, pv, err := vectorIdentity("phone")
	if err != nil {
		return nil, err
	}
	now := time.Unix(1764800000, 0)
	mk := func(name, sender, recipient string, from *Identity, to *Peer, kind Kind, id, pt string) (vectorCase, error) {
		env, err := Seal(from, to, kind, id, now, []byte(pt))
		if err != nil {
			return vectorCase{}, err
		}
		return vectorCase{Name: name, Sender: sender, Recipient: recipient, Now: now.Unix(),
			Header: env.header(), SigInput: env.SigInput(), Plaintext: pt, Envelope: env}, nil
	}
	c1, err := mk("sign_request desktop->phone", "desktop", "phone", desktop, phone.Peer(), KindSignRequest,
		"AAECAwQFBgcICQoLDA0ODw", `{"key":"AAAA","data":"AQID","flags":0,"expires":1764800060}`)
	if err != nil {
		return nil, err
	}
	c2, err := mk("sign_response phone->desktop", "phone", "desktop", phone, desktop.Peer(), KindSignResponse,
		"AAECAwQFBgcICQoLDA0ODw", `{"status":"denied"}`)
	if err != nil {
		return nil, err
	}
	f := vectorFile{
		Description: "Silo v1 envelope vectors. Private scalars = SHA-256(\"silo test vector <device> kem|sig\"). Open each envelope as <recipient> at time <now>.",
		HPKEInfo:    hpkeInfo,
		Suite:       "HPKE base DHKEM(P-256,HKDF-SHA256)/HKDF-SHA256/AES-256-GCM; ECDSA P-256 SHA-256 raw r||s",
		Devices:     map[string]vectorDevice{"desktop": dv, "phone": pv},
		Cases:       []vectorCase{c1, c2},
	}
	return json.MarshalIndent(f, "", "  ")
}

// CheckEnvelopeVectors verifies a vector file against this implementation.
func CheckEnvelopeVectors(raw []byte) error {
	var f vectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return err
	}
	ids := map[string]*Identity{}
	for name, d := range f.Devices {
		id, err := IdentityFromScalars(d.KEMPriv, d.SigPriv)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if !bytes.Equal(id.KEMPublic(), d.KEMPub) || !bytes.Equal(id.SigPublic(), d.SigPub) || id.ID() != d.ID {
			return fmt.Errorf("%s: derived keys/id mismatch", name)
		}
		ids[name] = id
	}
	for _, c := range f.Cases {
		env := c.Envelope
		if env.header() != c.Header || env.SigInput() != c.SigInput {
			return fmt.Errorf("%s: header/sig_input mismatch", c.Name)
		}
		pt, err := Open(ids[c.Recipient], ids[c.Sender].Peer(), env, time.Unix(c.Now, 0))
		if err != nil {
			return fmt.Errorf("%s: %w", c.Name, err)
		}
		if string(pt) != c.Plaintext {
			return fmt.Errorf("%s: plaintext mismatch", c.Name)
		}
	}
	return nil
}
