package testphone

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
	"github.com/leros1337/silo/proto/go/relayapi"
	"github.com/leros1337/silo/proto/go/sshwire"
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
	pairConfirmed(t, p, d)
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
	pairConfirmed(t, p, d)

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
	pairConfirmed(t, p, d)
	if _, _, err := p.HandleSignRequest(signRequest(t, d, p, []byte("x"), now.Unix()-1)); !errors.Is(err, ErrRequestExpired) {
		t.Fatalf("expired: %v", err)
	}
}

func TestStateRoundTrip(t *testing.T) {
	d, _ := proto.GenerateIdentity()
	p := newPhone(t)
	pairConfirmed(t, p, d)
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
	pairConfirmed(t, p, d)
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
	pairConfirmed(t, p, d)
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

func TestPairConfirmCarriesGrant(t *testing.T) {
	d, _ := proto.GenerateIdentity()
	p := newPhone(t)
	env, err := p.PairConfirm(desktopPayload(t, d))
	if err != nil {
		t.Fatal(err)
	}
	pt, _ := proto.Open(d, p.Identity.Peer(), env, now)
	var pc msg.PairConfirm
	_ = json.Unmarshal(pt, &pc)
	if pc.Grant == nil || pc.Grant.Desktop != d.ID() || pc.Grant.Phone != p.ID() || pc.Grant.IAT != now.Unix() ||
		msg.VerifyGrant(*pc.Grant, p.Identity.SigPublic()) != nil {
		t.Fatalf("grant %+v", pc.Grant)
	}
	if strings.Contains(string(pt), "apns") {
		t.Fatalf("desktop must not learn the push token: %s", pt)
	}
	// Without a relay registration the phone sends no grant.
	p.NoGrant = true
	env, _ = p.PairConfirm(desktopPayload(t, d))
	pt, _ = proto.Open(d, p.Identity.Peer(), env, now)
	if strings.Contains(string(pt), "grant") {
		t.Fatalf("NoGrant still sent a grant: %s", pt)
	}
	// phone_update carries a fresh grant.
	p.NoGrant = false
	p.Now = func() time.Time { return now.Add(time.Hour) }
	up, _ := p.PhoneUpdate(d.ID())
	pt, _ = proto.Open(d, p.Identity.Peer(), up, now.Add(time.Hour))
	var u msg.PhoneUpdate
	_ = json.Unmarshal(pt, &u)
	if u.Grant == nil || u.Grant.IAT != now.Add(time.Hour).Unix() {
		t.Fatalf("update grant %+v", u.Grant)
	}
}

func TestRegisterAndRevoke(t *testing.T) {
	p := newPhone(t)
	var reg relayapi.PhoneRegistration
	var rev relayapi.Revoke
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		dev, _, err := relayapi.Verify(r, body, now)
		if err != nil || dev != p.ID() {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v1/phones":
			_ = json.Unmarshal(body, &reg)
			_, _ = w.Write([]byte(`{"registered":true}`))
		case "/v1/phones/revoke":
			_ = json.Unmarshal(body, &rev)
			_, _ = w.Write([]byte(`{"revoked":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	if err := p.Register(context.Background(), srv.URL); err != nil {
		t.Fatal(err)
	}
	if reg.Token != p.APNs || reg.Env != "development" || reg.Topic != DefaultTopic || len(reg.Token) != 64 {
		t.Fatalf("registration %+v", reg)
	}
	if err := p.Revoke(context.Background(), srv.URL, "desk"); err != nil {
		t.Fatal(err)
	}
	if rev.Desktop != "desk" || rev.Before <= now.Unix() {
		t.Fatalf("revoke %+v (must reject grants issued up to now)", rev)
	}
	fail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"topic"}`, http.StatusUnprocessableEntity)
	}))
	defer fail.Close()
	if err := p.Register(context.Background(), fail.URL); err == nil {
		t.Fatal("422 must be an error")
	}
}

func TestForgetDesktop(t *testing.T) {
	d, _ := proto.GenerateIdentity()
	p := newPhone(t)
	pairConfirmed(t, p, d)
	p.ForgetDesktop(d.ID())
	if p.Desktop(d.ID()) != nil {
		t.Fatal("desktop still known")
	}
	if _, _, err := p.HandleSignRequest(signRequest(t, d, p, []byte("x"), now.Unix()+60)); err == nil {
		t.Fatal("requests from a forgotten desktop must be rejected")
	}
}

func TestSoftwareKeysSignAndPersist(t *testing.T) {
	d, _ := proto.GenerateIdentity()
	p := newPhone(t)
	pairConfirmed(t, p, d)
	for _, typ := range []string{sshwire.KeyEd25519, sshwire.KeyAlgorithm, sshwire.KeyECDSA384, sshwire.KeyECDSA521} {
		k, err := p.AddSoftwareKey("soft "+typ, msg.PolicyUserPresence, typ)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := sshwire.ValidateKeyBlob(k.Blob()); err != nil || got != typ || k.Storage != msg.StorageSoftware {
			t.Fatalf("%s: %q %v storage=%q", typ, got, err, k.Storage)
		}
		data := sshwire.UserAuthData(make([]byte, 32), "git", false, k.Blob(), nil)
		pt, _ := json.Marshal(msg.SignRequest{Key: k.Blob(), Data: data, Expires: now.Unix() + 60, Reply: msg.Reply{Endpoints: []string{}}})
		env, _ := proto.Seal(d, p.Identity.Peer(), proto.KindSignRequest, proto.RandomID(), now, pt)
		resp, _, err := p.HandleSignRequest(env)
		if err != nil {
			t.Fatal(err)
		}
		if r := openResponse(t, d, p, resp); sshwire.VerifySignatureBlob(k.Blob(), data, r.Signature) != nil {
			t.Fatalf("%s: signature does not verify", typ)
		}
	}
	if _, err := p.AddSoftwareKey("rsa", msg.PolicyPresence, "ssh-rsa"); err == nil {
		t.Fatal("unsupported type accepted")
	}
	infos := p.KeyInfos()
	if infos[0].Storage != "" || infos[1].Storage != msg.StorageSoftware {
		t.Fatalf("storage in KeyInfos: %+v", infos)
	}
	raw, _ := json.Marshal(p)
	var q Phone
	if err := json.Unmarshal(raw, &q); err != nil {
		t.Fatal(err)
	}
	for i, k := range q.Keys {
		if string(k.Blob()) != string(p.Keys[i].Blob()) || k.Storage != p.Keys[i].Storage {
			t.Fatalf("key %d lost in state round trip", i)
		}
	}
}

func pairConfirmed(t *testing.T, p *Phone, d *proto.Identity) {
	t.Helper()
	if _, err := p.PairConfirm(desktopPayload(t, d)); err != nil {
		t.Fatal(err)
	}
	p.PairResult(d.ID(), http.StatusOK)
}

func TestPairingNeedsConfirmation(t *testing.T) {
	d, _ := proto.GenerateIdentity()
	p := newPhone(t)
	pl := desktopPayload(t, d)
	if _, err := p.PairConfirm(pl); err != nil {
		t.Fatal(err)
	}
	if got := p.SAS(d.ID()); got != msg.SAS(d.ID(), p.ID(), pl.Secret) || len(got) != 6 {
		t.Fatalf("SAS %q", got)
	}
	if p.Desktop(d.ID()) == nil || p.Desktop(d.ID()).Confirmed {
		t.Fatal("desktop must be stored unconfirmed")
	}
	// Unconfirmed desktops' sign requests are dropped (§4.1).
	if _, _, err := p.HandleSignRequest(signRequest(t, d, p, []byte("x"), now.Unix()+60)); !errors.Is(err, ErrUnconfirmed) {
		t.Fatalf("unconfirmed: %v", err)
	}
	p.PairResult(d.ID(), http.StatusRequestTimeout) // 408: still unconfirmed
	if p.Desktop(d.ID()) == nil || p.Desktop(d.ID()).Confirmed {
		t.Fatal("408 must leave the desktop unconfirmed")
	}
	p.PairResult(d.ID(), http.StatusOK)
	if !p.Desktop(d.ID()).Confirmed {
		t.Fatal("200 confirms")
	}
	if _, _, err := p.HandleSignRequest(signRequest(t, d, p, []byte("x"), now.Unix()+60)); err != nil {
		t.Fatal(err)
	}
	// 403 removes.
	d2, _ := proto.GenerateIdentity()
	_, _ = p.PairConfirm(desktopPayload(t, d2))
	p.PairResult(d2.ID(), http.StatusForbidden)
	if p.Desktop(d2.ID()) != nil {
		t.Fatal("403 must remove the desktop")
	}
}

func TestPairAckHandling(t *testing.T) {
	d, _ := proto.GenerateIdentity()
	p := newPhone(t)
	ack := func(status string) *proto.Envelope {
		pt, _ := json.Marshal(msg.PairAck{Status: status})
		env, _ := proto.Seal(d, p.Identity.Peer(), proto.KindPairAck, proto.RandomID(), now, pt)
		return env
	}
	pairConfirmed(t, p, d)
	if resp, err := p.HandleEnvelope(ack(msg.PairAckPaired)); err != nil || resp != nil {
		t.Fatalf("pair_ack paired: %v %v", resp, err)
	}
	if !p.Desktop(d.ID()).Confirmed {
		t.Fatal("pair_ack paired must confirm")
	}
	d2, _ := proto.GenerateIdentity()
	_, _ = p.PairConfirm(desktopPayload(t, d2))
	pt, _ := json.Marshal(msg.PairAck{Status: msg.PairAckDeclined})
	env, _ := proto.Seal(d2, p.Identity.Peer(), proto.KindPairAck, proto.RandomID(), now, pt)
	if _, err := p.HandleEnvelope(env); err != nil || p.Desktop(d2.ID()) != nil {
		t.Fatalf("pair_ack declined must remove: %v", err)
	}
	// A pair_ack signed by someone else is rejected.
	stranger, _ := proto.GenerateIdentity()
	forged, _ := proto.Seal(stranger, p.Identity.Peer(), proto.KindPairAck, proto.RandomID(), now, pt)
	if _, err := p.HandleEnvelope(forged); err == nil {
		t.Fatal("forged pair_ack accepted")
	}
	// HandleEnvelope also answers sign requests.
	resp, err := p.HandleEnvelope(signRequest(t, d, p, []byte("x"), now.Unix()+60))
	if err != nil || resp == nil || resp.Kind != proto.KindSignResponse {
		t.Fatalf("sign via HandleEnvelope: %v", err)
	}
}

func TestUnpairSendsPairRevokeWithRetry(t *testing.T) {
	d, _ := proto.GenerateIdentity()
	p := newPhone(t)
	var mu sync.Mutex
	status := http.StatusServiceUnavailable
	var got []*proto.Envelope
	desk := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var env proto.Envelope
		_ = json.NewDecoder(r.Body).Decode(&env)
		mu.Lock()
		got = append(got, &env)
		code := status
		mu.Unlock()
		w.WriteHeader(code)
	}))
	defer desk.Close()
	pl := desktopPayload(t, d)
	pl.Endpoints = []string{desk.URL}
	_, _ = p.PairConfirm(pl)
	p.ConfirmDesktop(d.ID())

	delivered, err := p.Unpair(context.Background(), d.ID())
	if err != nil || delivered {
		t.Fatalf("offline desktop: %v %v", delivered, err)
	}
	if p.Desktop(d.ID()) != nil {
		t.Fatal("the phone must forget the desktop immediately")
	}
	if ids := p.Tombstones(); len(ids) != 1 || ids[0] != d.ID() {
		t.Fatalf("tombstones %v", ids)
	}
	mu.Lock()
	status = http.StatusAccepted
	mu.Unlock()
	p.Now = func() time.Time { return now.Add(time.Minute) }
	if n, pending := p.RetryTombstones(context.Background()); n != 1 || pending != 0 {
		t.Fatalf("retry: %d %d", n, pending)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 || got[0].Kind != proto.KindPairRevoke || got[0].ID == got[1].ID || got[1].TS != now.Add(time.Minute).Unix() {
		t.Fatalf("each attempt must be freshly sealed: %d envelopes", len(got))
	}
	pt, err := proto.Open(d, p.Identity.Peer(), got[1], now.Add(time.Minute))
	var rv msg.PairRevoke
	if err != nil || json.Unmarshal(pt, &rv) != nil || rv.Reason != msg.ReasonUnpaired {
		t.Fatalf("payload %+v %v", rv, err)
	}
}

func TestPhoneTombstoneAlreadyUnknownAndExpiry(t *testing.T) {
	d, _ := proto.GenerateIdentity()
	p := newPhone(t)
	unknown := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized) // the desktop already forgot us
	}))
	defer unknown.Close()
	pl := desktopPayload(t, d)
	pl.Endpoints = []string{unknown.URL}
	_, _ = p.PairConfirm(pl)
	if delivered, err := p.Unpair(context.Background(), d.ID()); err != nil || !delivered || len(p.Tombstones()) != 0 {
		t.Fatalf("401 means done: %v %v %v", delivered, err, p.Tombstones())
	}
	// Unreachable desktop: retried until 7 days pass.
	d2, _ := proto.GenerateIdentity()
	pl2 := desktopPayload(t, d2)
	pl2.Endpoints = []string{"http://127.0.0.1:1"}
	_, _ = p.PairConfirm(pl2)
	_, _ = p.Unpair(context.Background(), d2.ID())
	p.Now = func() time.Time { return now.Add(7*24*time.Hour + time.Minute) }
	if n, pending := p.RetryTombstones(context.Background()); n != 0 || pending != 0 || len(p.Tombstones()) != 0 {
		t.Fatalf("expired tombstone kept: %d %d %v", n, pending, p.Tombstones())
	}
}

func TestIncomingPairRevokeRemovesDesktop(t *testing.T) {
	d, _ := proto.GenerateIdentity()
	p := newPhone(t)
	pairConfirmed(t, p, d)
	pt, _ := json.Marshal(msg.PairRevoke{Reason: msg.ReasonUnpaired})
	stranger, _ := proto.GenerateIdentity()
	forged, _ := proto.Seal(stranger, p.Identity.Peer(), proto.KindPairRevoke, proto.RandomID(), now, pt)
	if _, err := p.HandleEnvelope(forged); err == nil || p.Desktop(d.ID()) == nil {
		t.Fatal("a stranger must not unpair us")
	}
	env, _ := proto.Seal(d, p.Identity.Peer(), proto.KindPairRevoke, proto.RandomID(), now, pt)
	if resp, err := p.HandleEnvelope(env); err != nil || resp != nil {
		t.Fatalf("pair_revoke: %v %v", resp, err)
	}
	if p.Desktop(d.ID()) != nil {
		t.Fatal("desktop not removed")
	}
	if _, _, err := p.HandleSignRequest(signRequest(t, d, p, []byte("x"), now.Unix()+60)); err == nil {
		t.Fatal("requests from the unpaired desktop must be dropped")
	}
}
