// Package testphone is a software stand-in for the Silo iPhone app: a proto
// identity plus ECDSA P-256 SSH keys that can pair with a desktop and answer
// sign requests. It is used by tests and by cmd/silo-fakephone.
package testphone

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/leros1337/silo/agent/internal/msg"
	"github.com/leros1337/silo/agent/internal/proto"
	"github.com/leros1337/silo/agent/internal/sshwire"
)

// Decision is what the simulated user does with a sign request.
type Decision int

const (
	Approve      Decision = iota
	Deny                  // status "denied"
	Fail                  // status "error"
	Ignore                // never answer
	BadSignature          // "approved" with a signature over the wrong data
)

var (
	ErrRequestExpired = errors.New("testphone: sign request expired")
	ErrUnknownDesktop = errors.New("testphone: unknown desktop")
	ErrUnknownKey     = errors.New("testphone: unknown key")
)

// Key is one SSH key held by the phone.
type Key struct {
	Name   string
	Policy string
	priv   *ecdsa.PrivateKey // ecdsa-sha2-nistp256
	ml     *mldsa.PrivateKey // ssh-mldsa-87
}

// Blob is the SSH public key blob.
func (k *Key) Blob() []byte {
	if k.ml != nil {
		return sshwire.MLDSA87PublicKeyBlob(k.ml.PublicKey().Bytes())
	}
	x963, _ := k.priv.PublicKey.Bytes()
	return sshwire.PublicKeyBlob(x963)
}

func (k *Key) sign(data []byte) ([]byte, error) {
	if k.ml != nil {
		sig, err := k.ml.Sign(rand.Reader, data, nil) // pure ML-DSA-87, empty context, hedged
		if err != nil {
			return nil, err
		}
		return sshwire.MLDSA87SignatureBlob(sig), nil
	}
	h := sha256.Sum256(data)
	r, s, err := ecdsa.Sign(rand.Reader, k.priv, h[:])
	if err != nil {
		return nil, err
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	return sshwire.SignatureBlob(raw), nil
}

// Desktop is a paired desktop as the phone remembers it.
type Desktop struct {
	ID        string
	Name      string
	Peer      *proto.Peer
	Endpoints []string
	Relay     string
}

// Phone is a simulated phone.
type Phone struct {
	Identity *proto.Identity
	Name     string
	APNs     string
	APNsEnv  string
	Keys     []*Key
	// Decide picks the user's answer (default: Approve).
	Decide func(msg.SignRequest) Decision
	// Now is the clock (default time.Now).
	Now func() time.Time

	mu       sync.Mutex
	desktops map[string]*Desktop
}

// New creates a phone with fresh transport keys and one SSH key.
func New(name string) (*Phone, error) {
	id, err := proto.GenerateIdentity()
	if err != nil {
		return nil, err
	}
	p := &Phone{Identity: id, Name: name, APNs: "00fake00apns00token00", APNsEnv: "development", desktops: map[string]*Desktop{}}
	if _, err := p.AddKey("test key", msg.PolicyPresence); err != nil {
		return nil, err
	}
	return p, nil
}

// AddKey generates another SSH key.
func (p *Phone) AddKey(name, policy string) (*Key, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	key := &Key{Name: name, Policy: policy, priv: k}
	p.mu.Lock()
	p.Keys = append(p.Keys, key)
	p.mu.Unlock()
	return key, nil
}

// AddMLDSAKey generates an ssh-mldsa-87 key (PROTOCOL.md §8.1).
func (p *Phone) AddMLDSAKey(name, policy string) (*Key, error) {
	k, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, err
	}
	key := &Key{Name: name, Policy: policy, ml: k}
	p.mu.Lock()
	p.Keys = append(p.Keys, key)
	p.mu.Unlock()
	return key, nil
}

func (p *Phone) ID() string { return p.Identity.ID() }

// KeyBlob is the first key's SSH public key blob.
func (p *Phone) KeyBlob() []byte { return p.Keys[0].Blob() }

func (p *Phone) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// Info is the phone record sent in pair_confirm / phone_update.
func (p *Phone) Info() msg.PhoneInfo {
	return msg.PhoneInfo{ID: p.ID(), Name: p.Name, KEM: p.Identity.KEMPublic(), Sig: p.Identity.SigPublic(),
		APNs: p.APNs, APNsEnv: p.APNsEnv}
}

// KeyInfos lists the phone's keys.
func (p *Phone) KeyInfos() []msg.KeyInfo {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]msg.KeyInfo, 0, len(p.Keys))
	for _, k := range p.Keys {
		out = append(out, msg.KeyInfo{Name: k.Name, Blob: k.Blob(), Policy: k.Policy})
	}
	return out
}

// Desktop returns a paired desktop or nil.
func (p *Phone) Desktop(id string) *Desktop {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.desktops[id]
}

// Desktops lists paired desktops.
func (p *Phone) Desktops() []*Desktop {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]*Desktop, 0, len(p.desktops))
	for _, d := range p.desktops {
		out = append(out, d)
	}
	return out
}

// PairConfirm validates a QR payload (§5 step 2), remembers the desktop and
// returns the pair_confirm envelope to send.
func (p *Phone) PairConfirm(pl msg.PairPayload) (*proto.Envelope, error) {
	if pl.V != proto.Version {
		return nil, fmt.Errorf("testphone: unsupported pairing version %d", pl.V)
	}
	peer, err := proto.NewPeer(pl.KEM, pl.Sig)
	if err != nil {
		return nil, err
	}
	if peer.ID != pl.ID {
		return nil, errors.New("testphone: desktop id does not match its signing key")
	}
	if p.now().Unix() > pl.Exp {
		return nil, errors.New("testphone: pairing code expired")
	}
	pt, err := json.Marshal(msg.PairConfirm{Secret: pl.Secret, Phone: p.Info(), Keys: p.KeyInfos()})
	if err != nil {
		return nil, err
	}
	env, err := proto.Seal(p.Identity, peer, proto.KindPairConfirm, proto.RandomID(), p.now(), pt)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	if p.desktops == nil {
		p.desktops = map[string]*Desktop{}
	}
	p.desktops[peer.ID] = &Desktop{ID: peer.ID, Name: pl.Name, Peer: peer, Endpoints: pl.Endpoints, Relay: pl.Relay}
	p.mu.Unlock()
	return env, nil
}

// PhoneUpdate builds a phone_update envelope for a paired desktop.
func (p *Phone) PhoneUpdate(desktopID string) (*proto.Envelope, error) {
	d := p.Desktop(desktopID)
	if d == nil {
		return nil, ErrUnknownDesktop
	}
	pt, err := json.Marshal(msg.PhoneUpdate{Phone: p.Info(), Keys: p.KeyInfos()})
	if err != nil {
		return nil, err
	}
	return proto.Seal(p.Identity, d.Peer, proto.KindPhoneUpdate, proto.RandomID(), p.now(), pt)
}

// OpenSignRequest verifies and decrypts a sign_request from a paired desktop.
func (p *Phone) OpenSignRequest(env *proto.Envelope) (msg.SignRequest, *Desktop, error) {
	if env.Kind != proto.KindSignRequest {
		return msg.SignRequest{}, nil, fmt.Errorf("testphone: unexpected kind %q", env.Kind)
	}
	d := p.Desktop(env.From)
	if d == nil {
		return msg.SignRequest{}, nil, ErrUnknownDesktop
	}
	pt, err := proto.Open(p.Identity, d.Peer, env, p.now())
	if err != nil {
		return msg.SignRequest{}, nil, err
	}
	var req msg.SignRequest
	if err := json.Unmarshal(pt, &req); err != nil {
		return msg.SignRequest{}, nil, err
	}
	if p.now().Unix() > req.Expires {
		return msg.SignRequest{}, nil, ErrRequestExpired
	}
	return req, d, nil
}

// Answer builds the sign_response envelope for a decision (nil for Ignore).
func (p *Phone) Answer(env *proto.Envelope, req msg.SignRequest, dec Decision) (*proto.Envelope, error) {
	d := p.Desktop(env.From)
	if d == nil {
		return nil, ErrUnknownDesktop
	}
	var resp msg.SignResponse
	switch dec {
	case Ignore:
		return nil, nil
	case Deny:
		resp = msg.SignResponse{Status: msg.StatusDenied}
	case Fail:
		resp = msg.SignResponse{Status: msg.StatusError, Error: "simulated failure"}
	case Approve, BadSignature:
		key := p.findKey(req.Key)
		if key == nil {
			resp = msg.SignResponse{Status: msg.StatusError, Error: ErrUnknownKey.Error()}
			break
		}
		data := []byte(req.Data)
		if dec == BadSignature {
			data = append([]byte("tampered:"), data...)
		}
		sig, err := key.sign(data)
		if err != nil {
			return nil, err
		}
		resp = msg.SignResponse{Status: msg.StatusApproved, Signature: sig}
	}
	pt, err := json.Marshal(resp)
	if err != nil {
		return nil, err
	}
	return proto.Seal(p.Identity, d.Peer, proto.KindSignResponse, env.ID, p.now(), pt)
}

// HandleSignRequest opens a request, asks Decide and returns the response
// envelope (nil when the decision is Ignore).
func (p *Phone) HandleSignRequest(env *proto.Envelope) (*proto.Envelope, msg.SignRequest, error) {
	req, _, err := p.OpenSignRequest(env)
	if err != nil {
		return nil, req, err
	}
	dec := Approve
	if p.Decide != nil {
		dec = p.Decide(req)
	}
	resp, err := p.Answer(env, req, dec)
	return resp, req, err
}

func (p *Phone) findKey(blob []byte) *Key {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, k := range p.Keys {
		if bytes.Equal(k.Blob(), blob) {
			return k
		}
	}
	return nil
}

// ---- transport helpers ----

// Post sends one envelope to url and returns the HTTP status.
func Post(ctx context.Context, c *http.Client, url string, env *proto.Envelope) (int, error) {
	if c == nil {
		c = http.DefaultClient
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// InboxURL turns a reply endpoint ("http://ip:7465") into its inbox URL.
func InboxURL(endpoint string) string { return strings.TrimRight(endpoint, "/") + "/v1/inbox" }

// RelayURL is the relay forwarding URL for a desktop.
func RelayURL(relay, desktopID string) string {
	return strings.TrimRight(relay, "/") + "/v1/relay/" + desktopID
}

// Deliver sends env the way the iOS app does: each endpoint in order with a
// short connect timeout, then the relay if allowed. A 4xx answer is final; a
// transport error or a 5xx moves on to the next endpoint / the relay
// (PROTOCOL.md §6.2). It returns where the answer came from and its status.
func Deliver(ctx context.Context, endpoints []string, relay, desktopID string, useRelay bool, env *proto.Envelope) (string, int, error) {
	direct := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: (&dialer{timeout: 2 * time.Second}).DialContext,
	}}
	var lastErr error
	lastVia, lastCode := "", 0
	try := func(c *http.Client, via, url string) bool {
		code, err := Post(ctx, c, url, env)
		if err != nil {
			lastErr = err
			return false
		}
		lastVia, lastCode = via, code
		return code < 500
	}
	for _, ep := range endpoints {
		if try(direct, ep, InboxURL(ep)) {
			return lastVia, lastCode, nil
		}
	}
	if useRelay && relay != "" {
		u := RelayURL(relay, desktopID)
		if try(&http.Client{Timeout: 10 * time.Second}, u, u) {
			return lastVia, lastCode, nil
		}
	}
	if lastCode != 0 {
		return lastVia, lastCode, nil // every answer was a 5xx: report the last one
	}
	if lastErr == nil {
		lastErr = errors.New("testphone: no endpoint to deliver to")
	}
	return "", 0, lastErr
}
