package inbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/leros1337/silo/agent/internal/broker"
	"github.com/leros1337/silo/agent/internal/msg"
	"github.com/leros1337/silo/agent/internal/pairing"
	"github.com/leros1337/silo/agent/internal/proto"
	"github.com/leros1337/silo/agent/internal/ratelimit"
	"github.com/leros1337/silo/agent/internal/replay"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/agent/internal/testphone"
)

type fakeBroker struct {
	mu        sync.Mutex
	pending   map[string]string // id -> phone id
	delivered []msg.SignResponse
}

func (b *fakeBroker) Deliver(from, id string, resp msg.SignResponse) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	ph, ok := b.pending[id]
	if !ok {
		return broker.ErrNoPending
	}
	if ph != from {
		return broker.ErrWrongPeer
	}
	delete(b.pending, id)
	b.delivered = append(b.delivered, resp)
	return nil
}

type fixture struct {
	t       *testing.T
	desktop *proto.Identity
	phone   *testphone.Phone
	store   *store.Store
	broker  *fakeBroker
	h       *Handler
	srv     *httptest.Server
	now     time.Time
	secret  []byte
	pairing string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, now: time.Unix(1764800000, 0), broker: &fakeBroker{pending: map[string]string{}}}
	f.desktop, _ = proto.GenerateIdentity()
	f.phone, _ = testphone.New("Lain's iPhone")
	f.phone.Now = func() time.Time { return f.now }
	dir := t.TempDir()
	f.store, _ = store.Open(filepath.Join(dir, "phones.json"))
	f.pairing = filepath.Join(dir, "pairing.json")
	secret, s := pairing.NewSession(f.now)
	f.secret = secret
	if err := pairing.WriteSession(f.pairing, s); err != nil {
		t.Fatal(err)
	}
	f.h = &Handler{
		Identity: f.desktop,
		Store:    f.store,
		Replay:   replay.New(replay.DefaultTTL, func() time.Time { return f.now }),
		Broker:   f.broker,
		Pairing:  &pairing.Verifier{Path: f.pairing},
		Now:      func() time.Time { return f.now },
	}
	f.srv = httptest.NewServer(f.h)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fixture) payload() msg.PairPayload {
	return pairing.Payload(f.desktop, "mac", "darwin", []string{f.srv.URL}, "", f.secret, f.now.Add(pairing.TTL).Unix())
}

func (f *fixture) post(env any) int {
	f.t.Helper()
	raw, _ := json.Marshal(env)
	return f.postRaw(raw)
}

func (f *fixture) postRaw(raw []byte) int {
	f.t.Helper()
	resp, err := http.Post(f.srv.URL+"/v1/inbox", "application/json", bytes.NewReader(raw))
	if err != nil {
		f.t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

func (f *fixture) pair() {
	f.t.Helper()
	env, err := f.phone.PairConfirm(f.payload())
	if err != nil {
		f.t.Fatal(err)
	}
	if code := f.post(env); code != http.StatusOK {
		f.t.Fatalf("pair: %d", code)
	}
}

func (f *fixture) sealFromPhone(kind proto.Kind, id string, v any) *proto.Envelope {
	f.t.Helper()
	pt, _ := json.Marshal(v)
	env, err := proto.Seal(f.phone.Identity, f.desktop.Peer(), kind, id, f.now, pt)
	if err != nil {
		f.t.Fatal(err)
	}
	return env
}

func TestHealth(t *testing.T) {
	f := newFixture(t)
	resp, err := http.Get(f.srv.URL + "/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body struct {
		OK bool   `json:"ok"`
		ID string `json:"id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if resp.StatusCode != 200 || !body.OK || body.ID != f.desktop.ID() {
		t.Fatalf("health %d %+v", resp.StatusCode, body)
	}
}

func TestPairConfirmStoresPhone(t *testing.T) {
	f := newFixture(t)
	f.pair()
	p, ok := f.store.Get(f.phone.ID())
	if !ok || p.Name != "Lain's iPhone" || len(p.Keys) != 1 || !bytes.Equal(p.Keys[0].Blob, f.phone.KeyBlob()) ||
		p.APNs != f.phone.APNs || p.PairedAt.Unix() != f.now.Unix() {
		t.Fatalf("stored %+v", p)
	}
	s, _ := pairing.ReadSession(f.pairing)
	if !s.Used || s.PhoneID != f.phone.ID() {
		t.Fatalf("session %+v", s)
	}
	// Same secret again with a fresh envelope: single use.
	env, _ := f.phone.PairConfirm(f.payload())
	if code := f.post(env); code != http.StatusUnauthorized {
		t.Fatalf("reuse: %d", code)
	}
}

func TestPairConfirmRejections(t *testing.T) {
	cases := map[string]struct {
		build func(f *fixture) *proto.Envelope
		want  int
	}{
		"wrong secret": {func(f *fixture) *proto.Envelope {
			pl := f.payload()
			pl.Secret = bytes.Repeat([]byte{1}, 32)
			env, _ := f.phone.PairConfirm(pl)
			return env
		}, http.StatusUnauthorized},
		"phone id mismatch": {func(f *fixture) *proto.Envelope {
			info := f.phone.Info()
			info.ID = "AAAAAAAAAAAAAAAAAAAAAA"
			return f.sealFromPhone(proto.KindPairConfirm, proto.RandomID(), msg.PairConfirm{Secret: f.secret, Phone: info, Keys: f.phone.KeyInfos()})
		}, http.StatusUnauthorized},
		"sig key not the sender": {func(f *fixture) *proto.Envelope {
			other, _ := proto.GenerateIdentity()
			info := f.phone.Info()
			info.Sig = other.SigPublic()
			info.ID = other.ID()
			return f.sealFromPhone(proto.KindPairConfirm, proto.RandomID(), msg.PairConfirm{Secret: f.secret, Phone: info, Keys: f.phone.KeyInfos()})
		}, http.StatusUnauthorized},
		"bad key blob": {func(f *fixture) *proto.Envelope {
			return f.sealFromPhone(proto.KindPairConfirm, proto.RandomID(), msg.PairConfirm{Secret: f.secret, Phone: f.phone.Info(),
				Keys: []msg.KeyInfo{{Name: "x", Blob: []byte("junk"), Policy: "presence"}}})
		}, http.StatusBadRequest},
		"bad policy": {func(f *fixture) *proto.Envelope {
			keys := f.phone.KeyInfos()
			keys[0].Policy = "whatever"
			return f.sealFromPhone(proto.KindPairConfirm, proto.RandomID(), msg.PairConfirm{Secret: f.secret, Phone: f.phone.Info(), Keys: keys})
		}, http.StatusBadRequest},
		"expired session": {func(f *fixture) *proto.Envelope {
			env, _ := f.phone.PairConfirm(f.payload())
			f.now = f.now.Add(pairing.TTL + time.Second)
			// keep the envelope fresh relative to the new clock
			env2, _ := proto.Seal(f.phone.Identity, f.desktop.Peer(), proto.KindPairConfirm, proto.RandomID(), f.now, mustOpen(f, env))
			return env2
		}, http.StatusUnauthorized},
		"stale envelope": {func(f *fixture) *proto.Envelope {
			env, _ := f.phone.PairConfirm(f.payload())
			env2, _ := proto.Seal(f.phone.Identity, f.desktop.Peer(), proto.KindPairConfirm, env.ID, f.now.Add(-601*time.Second), mustOpen(f, env))
			return env2
		}, http.StatusGone},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			env := c.build(f)
			if code := f.post(env); code != c.want {
				t.Fatalf("got %d, want %d", code, c.want)
			}
			if _, ok := f.store.Get(f.phone.ID()); ok {
				t.Fatal("phone must not be stored")
			}
		})
	}
}

func TestPairConfirmWithoutSessionIsNotDecrypted(t *testing.T) {
	f := newFixture(t)
	env, _ := f.phone.PairConfirm(f.payload())
	f.h.Pairing = &pairing.Verifier{Path: filepath.Join(t.TempDir(), "absent.json")}
	env.CT = []byte("garbage that would fail decryption with 400")
	if code := f.post(env); code != http.StatusUnauthorized {
		t.Fatalf("got %d", code)
	}
}

func mustOpen(f *fixture, env *proto.Envelope) []byte {
	pt, err := proto.Decrypt(f.desktop, env)
	if err != nil {
		f.t.Fatal(err)
	}
	return pt
}

func TestSignResponse(t *testing.T) {
	f := newFixture(t)
	f.pair()
	id := proto.RandomID()
	f.broker.pending[id] = f.phone.ID()
	env := f.sealFromPhone(proto.KindSignResponse, id, msg.SignResponse{Status: msg.StatusDenied})
	if code := f.post(env); code != http.StatusAccepted {
		t.Fatalf("accept: %d", code)
	}
	if len(f.broker.delivered) != 1 || f.broker.delivered[0].Status != "denied" {
		t.Fatalf("delivered %+v", f.broker.delivered)
	}
	if code := f.post(env); code != http.StatusConflict {
		t.Fatalf("replay: %d", code)
	}
	other := f.sealFromPhone(proto.KindSignResponse, proto.RandomID(), msg.SignResponse{Status: msg.StatusDenied})
	if code := f.post(other); code != http.StatusNotFound {
		t.Fatalf("no pending: %d", code)
	}
}

func TestEnvelopeRejections(t *testing.T) {
	cases := map[string]struct {
		build func(f *fixture) []byte
		want  int
	}{
		"not json":    {func(f *fixture) []byte { return []byte("{") }, http.StatusBadRequest},
		"bad version": {func(f *fixture) []byte { e := f.resp(); e.V = 2; return j(e) }, http.StatusBadRequest},
		"bad kind":    {func(f *fixture) []byte { e := f.resp(); e.Kind = "nope"; return j(e) }, http.StatusBadRequest},
		"wrong to":    {func(f *fixture) []byte { e := f.resp(); e.To = "someone"; return j(e) }, http.StatusBadRequest},
		"unknown peer": {func(f *fixture) []byte {
			stranger, _ := proto.GenerateIdentity()
			e, _ := proto.Seal(stranger, f.desktop.Peer(), proto.KindSignResponse, "x", f.now, []byte("{}"))
			return j(e)
		}, http.StatusUnauthorized},
		"bad signature": {func(f *fixture) []byte { e := f.resp(); e.Sig[3] ^= 1; return j(e) }, http.StatusUnauthorized},
		"tampered ct":   {func(f *fixture) []byte { e := f.resp(); e.CT[0] ^= 1; return j(e) }, http.StatusUnauthorized},
		"too old": {func(f *fixture) []byte {
			pt, _ := json.Marshal(msg.SignResponse{Status: "denied"})
			e, _ := proto.Seal(f.phone.Identity, f.desktop.Peer(), proto.KindSignResponse, "x", f.now.Add(-121*time.Second), pt)
			return j(e)
		}, http.StatusGone},
		"sign_request to desktop": {func(f *fixture) []byte {
			return j(f.sealFromPhone(proto.KindSignRequest, "x", msg.SignRequest{}))
		}, http.StatusBadRequest},
		"bad plaintext": {func(f *fixture) []byte {
			e, _ := proto.Seal(f.phone.Identity, f.desktop.Peer(), proto.KindSignResponse, "x", f.now, []byte("not json"))
			return j(e)
		}, http.StatusBadRequest},
		"too large": {func(f *fixture) []byte {
			return []byte(`{"pad":"` + strings.Repeat("a", MaxBody) + `"}`)
		}, http.StatusRequestEntityTooLarge},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.pair()
			if code := f.postRaw(c.build(f)); code != c.want {
				t.Fatalf("got %d, want %d", code, c.want)
			}
		})
	}
}

func (f *fixture) resp() *proto.Envelope {
	return f.sealFromPhone(proto.KindSignResponse, proto.RandomID(), msg.SignResponse{Status: msg.StatusDenied})
}

func j(v any) []byte { b, _ := json.Marshal(v); return b }

func TestMethodNotAllowed(t *testing.T) {
	f := newFixture(t)
	resp, err := http.Get(f.srv.URL + "/v1/inbox")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("got %d", resp.StatusCode)
	}
}

func TestPhoneUpdate(t *testing.T) {
	f := newFixture(t)
	f.pair()
	before, _ := f.store.Get(f.phone.ID())
	f.now = f.now.Add(time.Hour)
	if _, err := f.phone.AddKey("second", msg.PolicyBiometry); err != nil {
		t.Fatal(err)
	}
	f.phone.APNs = "newtoken"
	env, err := f.phone.PhoneUpdate(f.desktop.ID())
	if err != nil {
		t.Fatal(err)
	}
	if code := f.post(env); code != http.StatusAccepted {
		t.Fatalf("update: %d", code)
	}
	p, _ := f.store.Get(f.phone.ID())
	if len(p.Keys) != 2 || p.APNs != "newtoken" || !p.PairedAt.Equal(before.PairedAt) {
		t.Fatalf("after update %+v", p)
	}
	// An update claiming another phone id is rejected.
	info := f.phone.Info()
	info.ID = "AAAAAAAAAAAAAAAAAAAAAA"
	bad := f.sealFromPhone(proto.KindPhoneUpdate, proto.RandomID(), msg.PhoneUpdate{Phone: info, Keys: f.phone.KeyInfos()})
	if code := f.post(bad); code != http.StatusUnauthorized {
		t.Fatalf("spoofed update: %d", code)
	}
}

func TestProcessIsTransportIndependent(t *testing.T) {
	f := newFixture(t)
	env, _ := f.phone.PairConfirm(f.payload())
	code, err := f.h.Process(context.Background(), j(env))
	if code != http.StatusOK || err != nil {
		t.Fatalf("Process: %d %v", code, err)
	}
}

type brokenPairer struct{}

func (brokenPairer) Status(time.Time) error { return errors.New("disk on fire") }
func (brokenPairer) Consume([]byte, string, time.Time, func() error) error {
	return errors.New("disk on fire")
}

// Transient failures must be 5xx so the phone falls back to the relay.
func TestTransientPairingFailureIs5xx(t *testing.T) {
	f := newFixture(t)
	env, _ := f.phone.PairConfirm(f.payload())
	f.h.Pairing = brokenPairer{}
	if code := f.post(env); code < 500 {
		t.Fatalf("got %d", code)
	}
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

func postRawResp(t *testing.T, url string, body []byte) *http.Response {
	t.Helper()
	resp, err := http.Post(url+"/v1/inbox", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp
}

func TestPerIPRateLimitIs503WithRetryAfter(t *testing.T) {
	f := newFixture(t)
	c := &clock{t: f.now}
	f.h.Limiter = ratelimit.NewLimiter(ratelimit.Config{Rate: 10, Burst: 20, Now: c.now})
	f.pair()
	for i := range 19 { // pair used one token
		if r := postRawResp(t, f.srv.URL, j(f.resp())); r.StatusCode == http.StatusServiceUnavailable {
			t.Fatalf("throttled too early at %d", i)
		}
	}
	r := postRawResp(t, f.srv.URL, j(f.resp()))
	if r.StatusCode != http.StatusServiceUnavailable || r.Header.Get("Retry-After") != "1" {
		t.Fatalf("got %d Retry-After=%q", r.StatusCode, r.Header.Get("Retry-After"))
	}
	c.add(time.Second)
	if r := postRawResp(t, f.srv.URL, j(f.resp())); r.StatusCode == http.StatusServiceUnavailable {
		t.Fatal("bucket should have refilled")
	}
}

func TestAuthFailureLockout(t *testing.T) {
	f := newFixture(t)
	c := &clock{t: f.now}
	f.h.Limiter = ratelimit.NewLimiter(ratelimit.Config{Rate: 1000, Burst: 1000, Now: c.now})
	f.pair()
	stranger, _ := proto.GenerateIdentity()
	for i := range 10 {
		e, _ := proto.Seal(stranger, f.desktop.Peer(), proto.KindSignResponse, proto.RandomID(), f.now, []byte("{}"))
		if r := postRawResp(t, f.srv.URL, j(e)); r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i, r.StatusCode)
		}
	}
	// Locked out: even a valid envelope gets 503 (so a real phone would fall back to the relay).
	r := postRawResp(t, f.srv.URL, j(f.resp()))
	if r.StatusCode != http.StatusServiceUnavailable || r.Header.Get("Retry-After") != "300" {
		t.Fatalf("lockout: %d %q", r.StatusCode, r.Header.Get("Retry-After"))
	}
	c.add(5*time.Minute + time.Second)
	if r := postRawResp(t, f.srv.URL, j(f.resp())); r.StatusCode != http.StatusNotFound {
		t.Fatalf("after lockout expiry: %d", r.StatusCode)
	}
}

type blockingDeliverer struct{ release chan struct{} }

func (b *blockingDeliverer) Deliver(string, string, msg.SignResponse) error {
	<-b.release
	return broker.ErrNoPending
}

func TestInFlightCap(t *testing.T) {
	f := newFixture(t)
	f.pair()
	bd := &blockingDeliverer{release: make(chan struct{})}
	f.h.Broker = bd
	f.h.MaxInFlight = 1
	first := make(chan int, 1)
	go func() { first <- postRawResp(t, f.srv.URL, j(f.resp())).StatusCode }()
	deadline := time.Now().Add(5 * time.Second)
	for f.h.InFlight() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("first request never started")
		}
		time.Sleep(time.Millisecond)
	}
	r := postRawResp(t, f.srv.URL, j(f.resp()))
	if r.StatusCode != http.StatusServiceUnavailable || r.Header.Get("Retry-After") == "" {
		t.Fatalf("second: %d", r.StatusCode)
	}
	close(bd.release)
	if code := <-first; code != http.StatusNotFound {
		t.Fatalf("first: %d", code)
	}
}

func TestPairConfirmWithMLDSAKey(t *testing.T) {
	f := newFixture(t)
	k, err := f.phone.AddMLDSAKey("PQ", msg.PolicyBiometry)
	if err != nil {
		t.Fatal(err)
	}
	f.pair()
	p, _ := f.store.Get(f.phone.ID())
	if len(p.Keys) != 2 || !bytes.Equal(p.Keys[1].Blob, k.Blob()) {
		t.Fatalf("stored keys %d", len(p.Keys))
	}
}

func TestOutbox(t *testing.T) {
	f := newFixture(t)
	stored := f.resp() // any sealed envelope will do
	f.h.Outbox = func(id string) (*proto.Envelope, bool) {
		if id == stored.ID {
			return stored, true
		}
		return nil, false
	}
	get := func(path string) *http.Response {
		resp, err := http.Get(f.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	resp := get("/v1/outbox/" + stored.ID)
	var env proto.Envelope
	err := json.NewDecoder(resp.Body).Decode(&env)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || err != nil || env.ID != stored.ID || !bytes.Equal(env.CT, stored.CT) {
		t.Fatalf("outbox hit: %d %v", resp.StatusCode, err)
	}
	for _, p := range []string{"/v1/outbox/unknown", "/v1/outbox/", "/v1/outbox/a/b"} {
		r := get(p)
		r.Body.Close()
		if r.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: %d", p, r.StatusCode)
		}
	}
	pr, _ := http.Post(f.srv.URL+"/v1/outbox/"+stored.ID, "application/json", nil)
	pr.Body.Close()
	if pr.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST outbox: %d", pr.StatusCode)
	}
	// Same per-IP limits as the inbox.
	c := &clock{t: f.now}
	f.h.Limiter = ratelimit.NewLimiter(ratelimit.Config{Rate: 1, Burst: 1, Now: c.now})
	get("/v1/outbox/" + stored.ID).Body.Close()
	if r := get("/v1/outbox/" + stored.ID); r.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("outbox not rate limited: %d", r.StatusCode)
	}
}
