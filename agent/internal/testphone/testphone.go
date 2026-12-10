// Package testphone is a software stand-in for the Silo iPhone app: a proto
// identity plus ECDSA P-256 SSH keys that can pair with a desktop and answer
// sign requests. It is used by tests and by cmd/silo-fakephone.
package testphone

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
	"github.com/leros1337/silo/proto/go/sshwire"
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
	ErrUnconfirmed    = errors.New("testphone: desktop pairing not confirmed")
)

// Key is one SSH key held by the phone.
type Key struct {
	Name   string
	Policy string
	// Storage is "" (Secure Enclave) or msg.StorageSoftware.
	Storage string
	priv    *ecdsa.PrivateKey // ecdsa-sha2-nistp256 (Secure Enclave)
	ml      *mldsa.PrivateKey // ssh-mldsa-87 (Secure Enclave)
	soft    crypto.Signer     // software key: ed25519 or ECDSA P-256/384/521 (§8.2)
}

// Blob is the SSH public key blob.
func (k *Key) Blob() []byte {
	if k.soft != nil {
		blob, _ := sshwire.PublicKeyBlobFor(k.soft.Public())
		return blob
	}
	if k.ml != nil {
		return sshwire.MLDSA87PublicKeyBlob(k.ml.PublicKey().Bytes())
	}
	x963, _ := k.priv.PublicKey.Bytes()
	return sshwire.PublicKeyBlob(x963)
}

func (k *Key) sign(data []byte) ([]byte, error) {
	if k.soft != nil {
		return sshwire.SignBlob(k.soft, data)
	}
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
	// Relays is the whole relay list from a relay_update (§6.8), primary
	// first; nil means [Relay]. Use RelayList.
	Relays []string
	// Confirmed is set once the desktop confirmed the pairing (HTTP 200 or
	// pair_ack "paired"); sign requests from unconfirmed desktops are dropped.
	Confirmed bool
	secret    []byte // QR secret, for the SAS while pairing
	// relayUpdatedAt is the ts of the last applied relay_update (§4.6).
	relayUpdatedAt int64
}

// RelayList is the desktop's relays, primary first (§6.8).
func (d *Desktop) RelayList() []string {
	if d.Relays != nil {
		return append([]string(nil), d.Relays...)
	}
	if d.Relay == "" {
		return nil
	}
	return []string{d.Relay}
}

// Phone is a simulated phone.
type Phone struct {
	Identity *proto.Identity
	Name     string
	// APNs / APNsEnv / Topic are the phone's own push registration. They go
	// only to the relay (POST /v1/phones), never to desktops (§3.4).
	APNs    string
	APNsEnv string
	Topic   string
	// NoGrant simulates a phone that could not register with a relay: its
	// pair_confirm / phone_update carry no push grant.
	NoGrant bool
	// Features are the optional protocol features it announces (e.g. msg.FeatureAction).
	Features []string
	Keys     []*Key
	// Decide picks the user's answer (default: Approve).
	Decide func(msg.SignRequest) Decision
	// Now is the clock (default time.Now).
	Now func() time.Time

	mu       sync.Mutex
	desktops map[string]*Desktop
	tombs    map[string]*phoneTombstone // unpaired desktops still to be told
}

// New creates a phone with fresh transport keys and one SSH key.
func New(name string) (*Phone, error) {
	id, err := proto.GenerateIdentity()
	if err != nil {
		return nil, err
	}
	p := &Phone{Identity: id, Name: name, APNs: hex.EncodeToString(proto.RandomSecret()), APNsEnv: "development",
		Topic: DefaultTopic, desktops: map[string]*Desktop{}}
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

// AddSoftwareKey generates a software key (§8.2) of SSH type typ:
// ssh-ed25519 or ecdsa-sha2-nistp256/384/521.
func (p *Phone) AddSoftwareKey(name, policy, typ string) (*Key, error) {
	signer, err := newSoftwareSigner(typ)
	if err != nil {
		return nil, err
	}
	key := &Key{Name: name, Policy: policy, Storage: msg.StorageSoftware, soft: signer}
	p.mu.Lock()
	p.Keys = append(p.Keys, key)
	p.mu.Unlock()
	return key, nil
}

func softwareCurve(typ string) (elliptic.Curve, bool) {
	switch typ {
	case sshwire.KeyAlgorithm:
		return elliptic.P256(), true
	case sshwire.KeyECDSA384:
		return elliptic.P384(), true
	case sshwire.KeyECDSA521:
		return elliptic.P521(), true
	}
	return nil, false
}

func newSoftwareSigner(typ string) (crypto.Signer, error) {
	if typ == sshwire.KeyEd25519 {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	}
	if c, ok := softwareCurve(typ); ok {
		return ecdsa.GenerateKey(c, rand.Reader)
	}
	return nil, fmt.Errorf("testphone: unsupported software key type %q", typ)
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
	return msg.PhoneInfo{ID: p.ID(), Name: p.Name, KEM: p.Identity.KEMPublic(), Sig: p.Identity.SigPublic()}
}

// grant signs a push grant for desktopID, or returns nil with NoGrant.
func (p *Phone) grant(desktopID string) (*msg.Grant, error) {
	if p.NoGrant {
		return nil, nil
	}
	g, err := msg.SignGrant(p.Identity, desktopID, p.now())
	if err != nil {
		return nil, err
	}
	return &g, nil
}

// KeyInfos lists the phone's keys.
func (p *Phone) KeyInfos() []msg.KeyInfo {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]msg.KeyInfo, 0, len(p.Keys))
	for _, k := range p.Keys {
		out = append(out, msg.KeyInfo{Name: k.Name, Blob: k.Blob(), Policy: k.Policy, Storage: k.Storage})
	}
	return out
}

// SetFeatures changes the announced features while the phone is in use.
func (p *Phone) SetFeatures(fs ...string) {
	p.mu.Lock()
	p.Features = fs
	p.mu.Unlock()
}

func (p *Phone) features() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.Features)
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
	g, err := p.grant(peer.ID)
	if err != nil {
		return nil, err
	}
	pt, err := json.Marshal(msg.PairConfirm{Secret: pl.Secret, Phone: p.Info(), Keys: p.KeyInfos(), Grant: g, Features: p.features()})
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
	p.desktops[peer.ID] = &Desktop{ID: peer.ID, Name: pl.Name, Peer: peer, Endpoints: pl.Endpoints, Relay: pl.Relay,
		secret: bytes.Clone(pl.Secret)}
	p.mu.Unlock()
	return env, nil
}

// PhoneUpdate builds a phone_update envelope for a paired desktop.
func (p *Phone) PhoneUpdate(desktopID string) (*proto.Envelope, error) {
	d := p.Desktop(desktopID)
	if d == nil {
		return nil, ErrUnknownDesktop
	}
	g, err := p.grant(desktopID)
	if err != nil {
		return nil, err
	}
	pt, err := json.Marshal(msg.PhoneUpdate{Phone: p.Info(), Keys: p.KeyInfos(), Grant: g, Features: p.features()})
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
	if !p.IsConfirmed(d.ID) {
		return msg.SignRequest{}, nil, ErrUnconfirmed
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
	var relays []string
	if relay != "" {
		relays = []string{relay}
	}
	return DeliverVia(ctx, endpoints, relays, desktopID, useRelay, env)
}

// DeliverVia is Deliver with the desktop's relay list (§6.8): after the
// endpoints, each relay in order.
func DeliverVia(ctx context.Context, endpoints, relays []string, desktopID string, useRelay bool, env *proto.Envelope) (string, int, error) {
	timeout := 5 * time.Second
	if env.Kind == proto.KindPairConfirm {
		timeout = 130 * time.Second // the desktop holds pair_confirm for the human decision (§5)
	}
	direct := &http.Client{Timeout: timeout, Transport: &http.Transport{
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
	if useRelay {
		for _, relay := range relays {
			u := RelayURL(relay, desktopID)
			if try(&http.Client{Timeout: 10 * time.Second}, u, u) {
				return lastVia, lastCode, nil
			}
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

// ForgetDesktop removes a paired desktop (local half of unpairing, §3.4).
func (p *Phone) ForgetDesktop(id string) {
	p.mu.Lock()
	delete(p.desktops, id)
	p.mu.Unlock()
}

// SAS is the 6-digit code this phone shows while pairing with desktopID
// ("Confirm on your computer", §5).
func (p *Phone) SAS(desktopID string) string {
	d := p.Desktop(desktopID)
	if d == nil {
		return ""
	}
	return msg.SAS(desktopID, p.ID(), d.secret)
}

// ConfirmDesktop marks a desktop's pairing as confirmed.
func (p *Phone) ConfirmDesktop(id string) {
	p.mu.Lock()
	if d, ok := p.desktops[id]; ok {
		d.Confirmed, d.secret = true, nil
	}
	p.mu.Unlock()
}

// PairResult applies the HTTP answer to a held pair_confirm (§5 step 6):
// 200 confirms, 403 removes, anything else (408) leaves it unconfirmed.
func (p *Phone) PairResult(desktopID string, code int) {
	switch code {
	case http.StatusOK:
		p.ConfirmDesktop(desktopID)
	case http.StatusForbidden:
		p.ForgetDesktop(desktopID)
	}
}

// HandlePairAck applies a pair_ack from a desktop known to this phone.
func (p *Phone) HandlePairAck(env *proto.Envelope) error {
	if env.Kind != proto.KindPairAck {
		return fmt.Errorf("testphone: unexpected kind %q", env.Kind)
	}
	d := p.Desktop(env.From)
	if d == nil {
		return ErrUnknownDesktop
	}
	pt, err := proto.Open(p.Identity, d.Peer, env, p.now())
	if err != nil {
		return err
	}
	var ack msg.PairAck
	if err := json.Unmarshal(pt, &ack); err != nil {
		return err
	}
	switch ack.Status {
	case msg.PairAckPaired:
		p.ConfirmDesktop(d.ID)
	case msg.PairAckDeclined:
		p.ForgetDesktop(d.ID)
	default:
		return fmt.Errorf("testphone: unknown pair_ack status %q", ack.Status)
	}
	return nil
}

// HandleEnvelope processes a desktop -> phone envelope from a push: a
// sign_request (returns the response, nil for Ignore) or a pair_ack (nil).
func (p *Phone) HandleEnvelope(env *proto.Envelope) (*proto.Envelope, error) {
	switch env.Kind {
	case proto.KindPairAck:
		return nil, p.HandlePairAck(env)
	case proto.KindPairRevoke:
		return nil, p.HandlePairRevoke(env)
	case proto.KindRelayUpdate:
		_, err := p.HandleRelayUpdate(env)
		return nil, err
	case proto.KindSignRequest:
		resp, _, err := p.HandleSignRequest(env)
		return resp, err
	}
	return nil, fmt.Errorf("testphone: unexpected kind %q", env.Kind)
}

// IsConfirmed reports whether a desktop is paired and confirmed.
func (p *Phone) IsConfirmed(id string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	d, ok := p.desktops[id]
	return ok && d.Confirmed
}
