package relayapi

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"

	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
)

// Vectors for proto/vectors/relay.json: request signing strings and a push
// grant, using the same device identities as envelope.json.

type requestVector struct {
	Name          string            `json:"name"`
	Signer        string            `json:"signer"`
	Method        string            `json:"method"`
	Path          string            `json:"path"`
	TS            int64             `json:"ts"`
	Body          string            `json:"body"`
	SigningString string            `json:"signing_string"`
	Headers       map[string]string `json:"headers"`
}

type grantVector struct {
	SigningString string    `json:"signing_string"`
	Grant         msg.Grant `json:"grant"`
}

type relayVectorFile struct {
	Description string          `json:"description"`
	Devices     map[string]any  `json:"devices"`
	Requests    []requestVector `json:"requests"`
	Grant       grantVector     `json:"grant"`
}

func vectorIdentity(name string) (*proto.Identity, error) {
	kem := sha256.Sum256([]byte("silo test vector " + name + " kem"))
	sig := sha256.Sum256([]byte("silo test vector " + name + " sig"))
	return proto.IdentityFromScalars(kem[:], sig[:])
}

func GenerateVectors() ([]byte, error) {
	desktop, err := vectorIdentity("desktop")
	if err != nil {
		return nil, err
	}
	phone, err := vectorIdentity("phone")
	if err != nil {
		return nil, err
	}
	signers := map[string]*proto.Identity{"desktop": desktop, "phone": phone}
	reqs := []requestVector{
		{Name: "desktop push", Signer: "desktop", Method: "POST", Path: "/v1/push", TS: 1764800000, Body: `{"phone":"x"}`},
		{Name: "desktop websocket (empty body)", Signer: "desktop", Method: "GET", Path: "/v1/relay/" + desktop.ID() + "/ws", TS: 1764800000},
		{Name: "phone registration", Signer: "phone", Method: "POST", Path: "/v1/phones", TS: 1764800000,
			Body: `{"token":"abababababababababababababababababababababababababababababababab","env":"development","topic":"com.leros1337.silo"}`},
	}
	for i := range reqs {
		r := &reqs[i]
		id := signers[r.Signer]
		r.SigningString = SigningString(r.Method, r.Path, id.ID(), r.TS, []byte(r.Body))
		sig, err := id.SignRaw([]byte(r.SigningString))
		if err != nil {
			return nil, err
		}
		r.Headers = map[string]string{
			HeaderDevice: id.ID(), HeaderKey: proto.EncodeB64(id.SigPublic()),
			HeaderTimestamp: fmt.Sprint(r.TS), HeaderSignature: proto.EncodeB64(sig),
		}
	}
	g, err := msg.SignGrant(phone, desktop.ID(), unix(1764800000))
	if err != nil {
		return nil, err
	}
	f := relayVectorFile{
		Description: "Silo v1 relay vectors (PROTOCOL.md §6.2, §6.5). Identities as in envelope.json. ECDSA signatures are randomized: verify them, don't compare bytes.",
		Devices:     map[string]any{"desktop": desktop.ID(), "phone": phone.ID()},
		Requests:    reqs,
		Grant:       grantVector{SigningString: msg.GrantSigningString(g.Phone, g.Desktop, g.IAT), Grant: g},
	}
	return json.MarshalIndent(f, "", "  ")
}

func CheckVectors(raw []byte) error {
	var f relayVectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return err
	}
	desktop, _ := vectorIdentity("desktop")
	phone, _ := vectorIdentity("phone")
	signers := map[string]*proto.Identity{"desktop": desktop, "phone": phone}
	for _, r := range f.Requests {
		id := signers[r.Signer]
		if id == nil {
			return fmt.Errorf("%s: unknown signer", r.Name)
		}
		if got := SigningString(r.Method, r.Path, id.ID(), r.TS, []byte(r.Body)); got != r.SigningString {
			return fmt.Errorf("%s: signing string mismatch", r.Name)
		}
		sig, err := proto.DecodeB64(r.Headers[HeaderSignature])
		if err != nil || !proto.VerifyRawX963(id.SigPublic(), []byte(r.SigningString), sig) {
			return fmt.Errorf("%s: signature does not verify", r.Name)
		}
		if r.Headers[HeaderDevice] != id.ID() || r.Headers[HeaderKey] != proto.EncodeB64(id.SigPublic()) {
			return fmt.Errorf("%s: device/key headers mismatch", r.Name)
		}
	}
	g := f.Grant.Grant
	if msg.GrantSigningString(g.Phone, g.Desktop, g.IAT) != f.Grant.SigningString {
		return fmt.Errorf("grant signing string mismatch")
	}
	if g.Phone != phone.ID() || g.Desktop != desktop.ID() {
		return fmt.Errorf("grant ids mismatch")
	}
	return msg.VerifyGrant(g, phone.SigPublic())
}

func unix(s int64) time.Time { return time.Unix(s, 0) }
