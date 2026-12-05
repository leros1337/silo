package testphone

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/leros1337/silo/agent/internal/msg"
	"github.com/leros1337/silo/agent/internal/proto"
	"github.com/leros1337/silo/agent/internal/sshwire"
)

var now = time.Unix(1764800000, 0)

func desktopPayload(t *testing.T, d *proto.Identity) msg.PairPayload {
	t.Helper()
	return msg.PairPayload{V: 1, ID: d.ID(), Name: "mac", OS: "darwin", KEM: d.KEMPublic(), Sig: d.SigPublic(),
		Endpoints: []string{"http://127.0.0.1:1"}, Relay: "https://relay.example", Secret: []byte("0123456789abcdef0123456789abcdef"), Exp: now.Unix() + 300}
}

func newPhone(t *testing.T) *Phone {
	t.Helper()
	p, err := New("Test iPhone")
	if err != nil {
		t.Fatal(err)
	}
	p.Now = func() time.Time { return now }
	return p
}

func TestPairConfirmOpensOnDesktop(t *testing.T) {
	d, _ := proto.GenerateIdentity()
	p := newPhone(t)
	env, err := p.PairConfirm(desktopPayload(t, d))
	if err != nil {
		t.Fatal(err)
	}
	if env.Kind != proto.KindPairConfirm || env.From != p.ID() || env.To != d.ID() {
		t.Fatalf("envelope %+v", env)
	}
	pt, err := proto.Open(d, p.Identity.Peer(), env, now)
	if err != nil {
		t.Fatal(err)
	}
	var pc msg.PairConfirm
	if err := json.Unmarshal(pt, &pc); err != nil {
		t.Fatal(err)
	}
	if pc.Phone.ID != p.ID() || proto.DeviceID(pc.Phone.Sig) != p.ID() || len(pc.Keys) != 1 || string(pc.Secret) != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("pair confirm %+v", pc)
	}
	if _, err := sshwire.ParsePublicKeyBlob(pc.Keys[0].Blob); err != nil {
		t.Fatal(err)
	}
	if p.Desktop(d.ID()) == nil {
		t.Fatal("desktop not remembered")
	}
}

func TestPairRejectsBadPayload(t *testing.T) {
	d, _ := proto.GenerateIdentity()
	p := newPhone(t)
	bad := desktopPayload(t, d)
	bad.ID = "spoofed"
	if _, err := p.PairConfirm(bad); err == nil {
		t.Fatal("id mismatch must fail")
	}
	exp := desktopPayload(t, d)
	exp.Exp = now.Unix() - 1
	if _, err := p.PairConfirm(exp); err == nil {
		t.Fatal("expired payload must fail")
	}
}

func signRequest(t *testing.T, d *proto.Identity, p *Phone, data []byte, expires int64) *proto.Envelope {
	t.Helper()
	pt, _ := json.Marshal(msg.SignRequest{Key: p.KeyBlob(), Data: data, Expires: expires, Reply: msg.Reply{Endpoints: []string{}}})
	env, err := proto.Seal(d, p.Identity.Peer(), proto.KindSignRequest, proto.RandomID(), now, pt)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func openResponse(t *testing.T, d *proto.Identity, p *Phone, env *proto.Envelope) msg.SignResponse {
	t.Helper()
	pt, err := proto.Open(d, p.Identity.Peer(), env, now)
	if err != nil {
		t.Fatal(err)
	}
	var r msg.SignResponse
	if err := json.Unmarshal(pt, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSignApprove(t *testing.T) {
	d, _ := proto.GenerateIdentity()
	p := newPhone(t)
	if _, err := p.PairConfirm(desktopPayload(t, d)); err != nil {
		t.Fatal(err)
	}
	req := signRequest(t, d, p, []byte("hello"), now.Unix()+60)
	resp, sr, err := p.HandleSignRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if string(sr.Data) != "hello" || resp.ID != req.ID || resp.Kind != proto.KindSignResponse {
		t.Fatalf("resp %+v", resp)
	}
	r := openResponse(t, d, p, resp)
	if r.Status != msg.StatusApproved {
		t.Fatalf("status %q", r.Status)
	}
	if err := sshwire.VerifySignatureBlob(p.KeyBlob(), []byte("hello"), r.Signature); err != nil {
		t.Fatal(err)
	}
}

func TestSignDecisions(t *testing.T) {
	d, _ := proto.GenerateIdentity()
	p := newPhone(t)
	_, _ = p.PairConfirm(desktopPayload(t, d))

	p.Decide = func(msg.SignRequest) Decision { return Deny }
	resp, _, _ := p.HandleSignRequest(signRequest(t, d, p, []byte("x"), now.Unix()+60))
	if r := openResponse(t, d, p, resp); r.Status != msg.StatusDenied {
		t.Fatalf("deny: %+v", r)
	}

	p.Decide = func(msg.SignRequest) Decision { return Fail }
	resp, _, _ = p.HandleSignRequest(signRequest(t, d, p, []byte("x"), now.Unix()+60))
	if r := openResponse(t, d, p, resp); r.Status != msg.StatusError || r.Error == "" {
		t.Fatalf("fail: %+v", r)
	}

	p.Decide = func(msg.SignRequest) Decision { return BadSignature }
	resp, _, _ = p.HandleSignRequest(signRequest(t, d, p, []byte("x"), now.Unix()+60))
	r := openResponse(t, d, p, resp)
	if r.Status != msg.StatusApproved || sshwire.VerifySignatureBlob(p.KeyBlob(), []byte("x"), r.Signature) == nil {
		t.Fatalf("bad signature decision must produce an invalid signature: %+v", r)
	}

	p.Decide = func(msg.SignRequest) Decision { return Ignore }
	resp, _, err := p.HandleSignRequest(signRequest(t, d, p, []byte("x"), now.Unix()+60))
	if resp != nil || err != nil {
		t.Fatalf("ignore: %v %v", resp, err)
	}
}

func TestSignRejectsExpiredAndUnknown(t *testing.T) {
	d, _ := proto.GenerateIdentity()
	p := newPhone(t)
	if _, _, err := p.HandleSignRequest(signRequest(t, d, p, []byte("x"), now.Unix()+60)); err == nil {
		t.Fatal("unpaired desktop must be rejected")
	}
	_, _ = p.PairConfirm(desktopPayload(t, d))
	if _, _, err := p.HandleSignRequest(signRequest(t, d, p, []byte("x"), now.Unix()-1)); !errors.Is(err, ErrRequestExpired) {
		t.Fatalf("expired: %v", err)
	}
}

func TestStateRoundTrip(t *testing.T) {
	d, _ := proto.GenerateIdentity()
	p := newPhone(t)
	_, _ = p.PairConfirm(desktopPayload(t, d))
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var q Phone
	if err := json.Unmarshal(raw, &q); err != nil {
		t.Fatal(err)
	}
	q.Now = p.Now
	if q.ID() != p.ID() || string(q.KeyBlob()) != string(p.KeyBlob()) || q.Desktop(d.ID()) == nil {
		t.Fatal("state lost")
	}
	resp, _, err := q.HandleSignRequest(signRequest(t, d, p, []byte("y"), now.Unix()+60))
	if err != nil {
		t.Fatal(err)
	}
	if r := openResponse(t, d, p, resp); sshwire.VerifySignatureBlob(p.KeyBlob(), []byte("y"), r.Signature) != nil {
		t.Fatal("restored key does not sign")
	}
}

func TestPhoneUpdate(t *testing.T) {
	d, _ := proto.GenerateIdentity()
	p := newPhone(t)
	_, _ = p.PairConfirm(desktopPayload(t, d))
	env, err := p.PhoneUpdate(d.ID())
	if err != nil {
		t.Fatal(err)
	}
	pt, err := proto.Open(d, p.Identity.Peer(), env, now)
	if err != nil {
		t.Fatal(err)
	}
	var u msg.PhoneUpdate
	if err := json.Unmarshal(pt, &u); err != nil || u.Phone.ID != p.ID() {
		t.Fatalf("update %v %+v", err, u)
	}
}

func TestDeliverFallsBackToRelayOn5xxButNot4xx(t *testing.T) {
	busy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer busy.Close()
	gone := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer gone.Close()
	relayed := 0
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		relayed++
		w.WriteHeader(http.StatusAccepted)
	}))
	defer relay.Close()
	env := &proto.Envelope{V: 1, Kind: proto.KindSignResponse, ID: "x"}

	via, code, err := Deliver(context.Background(), []string{busy.URL}, relay.URL, "desk", true, env)
	if err != nil || code != http.StatusAccepted || relayed != 1 || !strings.Contains(via, "/v1/relay/desk") {
		t.Fatalf("5xx must fall back: %s %d %v", via, code, err)
	}
	via, code, err = Deliver(context.Background(), []string{gone.URL}, relay.URL, "desk", true, env)
	if err != nil || code != http.StatusNotFound || relayed != 1 || via != gone.URL {
		t.Fatalf("4xx is final: %s %d %v", via, code, err)
	}
	// 5xx and no relay: report the last answer from the endpoint.
	_, code, err = Deliver(context.Background(), []string{busy.URL}, "", "", false, env)
	if err != nil || code != http.StatusServiceUnavailable {
		t.Fatalf("no relay: %d %v", code, err)
	}
}

func TestMLDSAKeySignsAndPersists(t *testing.T) {
	d, _ := proto.GenerateIdentity()
	p := newPhone(t)
	_, _ = p.PairConfirm(desktopPayload(t, d))
	k, err := p.AddMLDSAKey("PQ", msg.PolicyBiometry)
	if err != nil {
		t.Fatal(err)
	}
	blob := k.Blob()
	if alg, err := sshwire.ValidateKeyBlob(blob); err != nil || alg != sshwire.MLDSA87Algorithm {
		t.Fatalf("blob: %q %v", alg, err)
	}
	if infos := p.KeyInfos(); len(infos) != 2 || string(infos[1].Blob) != string(blob) {
		t.Fatal("key not listed")
	}
	data := sshwire.UserAuthData(make([]byte, 32), "git", false, blob, nil)
	pt, _ := json.Marshal(msg.SignRequest{Key: blob, Data: data, Expires: now.Unix() + 60, Reply: msg.Reply{Endpoints: []string{}}})
	env, _ := proto.Seal(d, p.Identity.Peer(), proto.KindSignRequest, proto.RandomID(), now, pt)
	resp, _, err := p.HandleSignRequest(env)
	if err != nil {
		t.Fatal(err)
	}
	r := openResponse(t, d, p, resp)
	if err := sshwire.VerifySignatureBlob(blob, data, r.Signature); err != nil {
		t.Fatalf("verify: %v", err)
	}
	// BadSignature decision also works for ML-DSA.
	p.Decide = func(msg.SignRequest) Decision { return BadSignature }
	resp, _, _ = p.HandleSignRequest(env)
	if r := openResponse(t, d, p, resp); sshwire.VerifySignatureBlob(blob, data, r.Signature) == nil {
		t.Fatal("forged ML-DSA signature verified")
	}
	// State keeps the ML-DSA key.
	raw, _ := json.Marshal(p)
	var q Phone
	if err := json.Unmarshal(raw, &q); err != nil {
		t.Fatal(err)
	}
	if len(q.Keys) != 2 || string(q.Keys[1].Blob()) != string(blob) {
		t.Fatal("ML-DSA key lost in state round trip")
	}
}

func TestFetchEnvelope(t *testing.T) {
	d, _ := proto.GenerateIdentity()
	p := newPhone(t)
	env := signRequest(t, d, p, []byte("x"), now.Unix()+60)
	raw, _ := json.Marshal(env)
	serve := func(code int, body []byte) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
			_, _ = w.Write(body)
		}))
	}
	var paths []string
	record := func(code int, body []byte) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			paths = append(paths, r.URL.Path)
			w.WriteHeader(code)
			_, _ = w.Write(body)
		}))
	}
	ok := record(http.StatusOK, raw)
	defer ok.Close()
	busy := serve(http.StatusServiceUnavailable, nil)
	defer busy.Close()
	gone := serve(http.StatusNotFound, nil)
	defer gone.Close()
	f := msg.Fetch{V: 1, From: d.ID(), To: p.ID(), ID: env.ID, Relay: true}

	// Endpoint first.
	f.Endpoints = []string{ok.URL}
	got, via, err := FetchEnvelope(context.Background(), f, "")
	if err != nil || got.ID != env.ID || via != ok.URL || paths[0] != "/v1/outbox/"+env.ID {
		t.Fatalf("endpoint: %v %s %v", err, via, paths)
	}
	// 5xx endpoint falls back to the relay stash.
	paths = nil
	f.Endpoints = []string{busy.URL, "http://127.0.0.1:1"}
	got, via, err = FetchEnvelope(context.Background(), f, ok.URL)
	if err != nil || got.ID != env.ID || paths[0] != "/v1/relay/"+d.ID()+"/stash/"+env.ID || !strings.Contains(via, "/stash/") {
		t.Fatalf("relay: %v %s %v", err, via, paths)
	}
	// A 4xx is final: no relay fallback.
	paths = nil
	f.Endpoints = []string{gone.URL}
	if _, _, err := FetchEnvelope(context.Background(), f, ok.URL); err == nil || len(paths) != 0 {
		t.Fatalf("4xx must be final: %v %v", err, paths)
	}
	// relay=false: no stash attempt.
	f.Endpoints, f.Relay = []string{busy.URL}, false
	if _, _, err := FetchEnvelope(context.Background(), f, ok.URL); err == nil || len(paths) != 0 {
		t.Fatal("stash used although relay=false")
	}
	// from/id must match the fetch metadata.
	f.Relay, f.Endpoints = true, []string{ok.URL}
	wrong := f
	wrong.ID = "other"
	if _, _, err := FetchEnvelope(context.Background(), wrong, ""); err == nil {
		t.Fatal("id mismatch accepted")
	}
	wrong = f
	wrong.From = "someone"
	if _, _, err := FetchEnvelope(context.Background(), wrong, ""); err == nil {
		t.Fatal("from mismatch accepted")
	}
}
