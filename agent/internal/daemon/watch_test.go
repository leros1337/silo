package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/leros1337/silo/agent/internal/broker"
	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/pairing"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/agent/internal/tailnet"
	"github.com/leros1337/silo/agent/internal/testphone"
	"github.com/leros1337/silo/agent/internal/tombstone"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
	"github.com/leros1337/silo/proto/go/relayapi"
)

// fakeNet is a tailnet whose addresses change on demand. Binding an address
// actually listens on 127.0.0.1:0, so servers are real and observable.
type fakeNet struct {
	mu       sync.Mutex
	info     tailnet.Info
	bound    map[string]net.Listener // requested addr -> real listener
	failBind map[string]bool
}

func newFakeNet() *fakeNet {
	return &fakeNet{bound: map[string]net.Listener{}, failBind: map[string]bool{}}
}

func (f *fakeNet) set(dns string, ips ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.info = tailnet.Info{DNSName: dns}
	for _, s := range ips {
		f.info.IPs = append(f.info.IPs, netip.MustParseAddr(s))
	}
}

func (f *fakeNet) discover(context.Context) (tailnet.Info, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.info.IPs) == 0 {
		return tailnet.Info{}, tailnet.ErrNoTailnet
	}
	return f.info, nil
}

func (f *fakeNet) listen(network, addr string) (net.Listener, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failBind[addr] {
		return nil, fmt.Errorf("bind %s: address not available", addr)
	}
	l, err := net.Listen(network, "127.0.0.1:0")
	if err == nil {
		f.bound[addr] = l
	}
	return l, err
}

// serving reports whether the real listener behind a fake address answers.
func (f *fakeNet) serving(addr string) bool {
	f.mu.Lock()
	l := f.bound[addr]
	f.mu.Unlock()
	if l == nil {
		return false
	}
	// A fresh connection every time: a pooled keep-alive connection would
	// still reach a server whose listener is already closed.
	c := http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := c.Get("http://" + l.Addr().String() + "/v1/health")
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "silow")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func newWatched(t *testing.T, fn *fakeNet, relayURL string, tick <-chan time.Time) (*Daemon, string) {
	t.Helper()
	dir := shortDir(t)
	id, _, _ := config.LoadOrCreateIdentity(filepath.Join(dir, "identity.json"))
	cfg := config.Defaults()
	cfg.SocketPath, cfg.PipeName = filepath.Join(dir, "a.sock"), testPipe(t)
	cfg.RelayURL = relayURL
	d, err := New(Options{Dir: dir, Config: cfg, Identity: id, Discover: fn.discover, Listen: fn.listen, Tick: tick,
		Pusher: broker.PusherFunc(func(context.Context, store.Phone, *proto.Envelope) error { return nil })})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	return d, dir
}

func addrs(d *Daemon) []string { a := d.InboxAddrs(); sort.Strings(a); return a }

func TestInboxFollowsTailscale(t *testing.T) {
	fn := newFakeNet()
	d, _ := newWatched(t, fn, "", nil)
	ctx := context.Background()

	// 1. No Tailscale yet: the daemon starts anyway, with no endpoints.
	if len(d.InboxAddrs()) != 0 || len(d.Endpoints()) != 0 {
		t.Fatalf("start: %v %v", d.InboxAddrs(), d.Endpoints())
	}

	// 2. Tailscale comes up.
	fn.set("mac.tail.ts.net.", "100.64.0.1")
	d.Refresh(ctx)
	if !reflect.DeepEqual(addrs(d), []string{"100.64.0.1:7465"}) ||
		!reflect.DeepEqual(d.Endpoints(), []string{"http://100.64.0.1:7465", "http://mac.tail.ts.net:7465"}) {
		t.Fatalf("up: %v %v", d.InboxAddrs(), d.Endpoints())
	}
	if !fn.serving("100.64.0.1:7465") {
		t.Fatal("new listener is not serving")
	}

	// 3. The IP changes: old listener closed, new one bound.
	fn.set("mac.tail.ts.net.", "100.64.0.2")
	d.Refresh(ctx)
	if !reflect.DeepEqual(addrs(d), []string{"100.64.0.2:7465"}) || d.Endpoints()[0] != "http://100.64.0.2:7465" {
		t.Fatalf("changed: %v %v", d.InboxAddrs(), d.Endpoints())
	}
	if fn.serving("100.64.0.1:7465") || !fn.serving("100.64.0.2:7465") {
		t.Fatal("listeners not swapped")
	}

	// 4. Tailscale goes away.
	fn.set("")
	d.Refresh(ctx)
	if len(d.InboxAddrs()) != 0 || len(d.Endpoints()) != 0 || fn.serving("100.64.0.2:7465") {
		t.Fatalf("down: %v %v", d.InboxAddrs(), d.Endpoints())
	}
}

func TestBindFailureIsRetried(t *testing.T) {
	fn := newFakeNet()
	fn.failBind["100.64.0.9:7465"] = true
	fn.set("", "100.64.0.1", "100.64.0.9")
	d, _ := newWatched(t, fn, "", nil)
	if !reflect.DeepEqual(addrs(d), []string{"100.64.0.1:7465"}) || !reflect.DeepEqual(d.Endpoints(), []string{"http://100.64.0.1:7465"}) {
		t.Fatalf("partial bind: %v %v", d.InboxAddrs(), d.Endpoints())
	}
	fn.mu.Lock()
	delete(fn.failBind, "100.64.0.9:7465")
	fn.mu.Unlock()
	d.Refresh(context.Background())
	if !reflect.DeepEqual(addrs(d), []string{"100.64.0.1:7465", "100.64.0.9:7465"}) {
		t.Fatalf("retry: %v", d.InboxAddrs())
	}
}

func TestWatcherTicks(t *testing.T) {
	fn := newFakeNet()
	tick := make(chan time.Time)
	d, dir := newWatched(t, fn, "", tick)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	defer func() { cancel(); <-done }()

	fn.set("", "100.64.0.5")
	tick <- time.Now()
	deadline := time.Now().Add(5 * time.Second)
	for len(d.Endpoints()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("tick did not trigger a refresh")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// status reads the live endpoints from the state file.
	for {
		st, err := ReadState(config.Paths{Dir: dir}.State())
		if err == nil && reflect.DeepEqual(st.Endpoints, []string{"http://100.64.0.5:7465"}) && st.PID == os.Getpid() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("state file: %+v %v", st, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestSignWithoutAnyReplyPathFails(t *testing.T) {
	fn := newFakeNet()
	d, _ := newWatched(t, fn, "", nil) // no Tailscale, no relay
	p, _ := testphone.New("p")
	keys := []store.Key{}
	for _, k := range p.KeyInfos() {
		keys = append(keys, store.Key{Name: k.Name, Blob: k.Blob, Policy: k.Policy})
	}
	_ = d.store.Put(store.Phone{ID: p.ID(), Name: "p", KEM: p.Identity.KEMPublic(), Sig: p.Identity.SigPublic(), Keys: keys})
	if _, err := d.broker.Sign(context.Background(), p.KeyBlob(), []byte("x"), 0, nil); !errors.Is(err, broker.ErrNoReplyPath) {
		t.Fatalf("got %v", err)
	}
}

func TestExplicitListenAddrStillFailsFast(t *testing.T) {
	busy, _ := net.Listen("tcp", "127.0.0.1:0")
	defer busy.Close()
	dir := shortDir(t)
	id, _, _ := config.LoadOrCreateIdentity(filepath.Join(dir, "identity.json"))
	cfg := config.Defaults()
	cfg.SocketPath, cfg.PipeName = filepath.Join(dir, "a.sock"), testPipe(t)
	cfg.ListenAddr, cfg.Port = "127.0.0.1", busy.Addr().(*net.TCPAddr).Port
	if _, err := New(Options{Dir: dir, Config: cfg, Identity: id}); err == nil {
		t.Fatal("explicit listen_addr bind failure must be fatal")
	}
}

func TestStateFileShape(t *testing.T) {
	raw, _ := json.Marshal(State{PID: 1, Endpoints: []string{"http://x:1"}})
	if string(raw) != `{"pid":1,"endpoints":["http://x:1"],"updated":"0001-01-01T00:00:00Z"}` {
		t.Fatalf("%s", raw)
	}
}

func TestRelayEnvelopePerSenderLimits(t *testing.T) {
	fn := newFakeNet()
	d, _ := newWatched(t, fn, "", nil)
	now := time.Unix(1764800000, 0)
	d.relayNow = func() time.Time { return now }
	phone, _ := testphone.New("p")
	keys := []store.Key{}
	for _, k := range phone.KeyInfos() {
		keys = append(keys, store.Key{Name: k.Name, Blob: k.Blob, Policy: k.Policy})
	}
	_ = d.store.Put(store.Phone{ID: phone.ID(), Name: "p", KEM: phone.Identity.KEMPublic(), Sig: phone.Identity.SigPublic(), Keys: keys})
	stranger, _ := proto.GenerateIdentity()
	frame := func(from *proto.Identity, kind proto.Kind) []byte {
		env, _ := proto.Seal(from, d.Identity().Peer(), kind, proto.RandomID(), now, []byte("{}"))
		raw, _ := json.Marshal(env)
		return raw
	}
	accepted := func(n int, f func() []byte) int {
		ok := 0
		for range n {
			if d.acceptRelayEnvelope(f()) {
				ok++
			}
		}
		return ok
	}
	// Unknown senders share a small bucket (burst 10).
	if got := accepted(50, func() []byte { return frame(stranger, proto.KindSignResponse) }); got != relayUnknownBurst {
		t.Fatalf("unknown sender: %d accepted", got)
	}
	// Junk, a forged signature in the paired phone's name and pair_confirm all
	// count as unknown, so they are dropped now.
	forged := frame(stranger, proto.KindSignResponse)
	var fe proto.Envelope
	_ = json.Unmarshal(forged, &fe)
	fe.From = phone.ID()
	forgedRaw, _ := json.Marshal(fe)
	for _, f := range [][]byte{[]byte("not json"), forgedRaw, frame(phone.Identity, proto.KindPairConfirm)} {
		if d.acceptRelayEnvelope(f) {
			t.Fatalf("should use the exhausted unknown bucket: %.40s", f)
		}
	}
	// The paired phone has its own bucket (burst 40) despite the flood.
	if got := accepted(60, func() []byte { return frame(phone.Identity, proto.KindSignResponse) }); got != relayPhoneBurst {
		t.Fatalf("paired phone: %d accepted", got)
	}
	// Refill: 1/20 s gives the phone one more token.
	now = now.Add(time.Second / relayPhoneRate)
	if !d.acceptRelayEnvelope(frame(phone.Identity, proto.KindSignResponse)) {
		t.Fatal("phone bucket did not refill")
	}
}

func TestPairAckPushedAfterDecision(t *testing.T) {
	fn := newFakeNet()
	var mu sync.Mutex
	var pushed []*proto.Envelope
	dir := shortDir(t)
	id, _, _ := config.LoadOrCreateIdentity(filepath.Join(dir, "identity.json"))
	cfg := config.Defaults()
	cfg.SocketPath, cfg.PipeName = filepath.Join(dir, "a.sock"), testPipe(t)
	d, err := New(Options{Dir: dir, Config: cfg, Identity: id, Discover: fn.discover, Listen: fn.listen,
		Pusher: broker.PusherFunc(func(_ context.Context, p store.Phone, env *proto.Envelope) error {
			mu.Lock()
			pushed = append(pushed, env)
			mu.Unlock()
			return nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	phone, _ := testphone.New("p")
	g, _ := msg.SignGrant(phone.Identity, id.ID(), time.Now())
	rec := store.Phone{ID: phone.ID(), Name: "p", KEM: phone.Identity.KEMPublic(), Sig: phone.Identity.SigPublic(), Grant: &g}
	for _, tc := range []struct {
		o    string
		want string
	}{{"paired", msg.PairAckPaired}, {"declined", msg.PairAckDeclined}, {"expired", msg.PairAckDeclined}} {
		mu.Lock()
		pushed = nil
		mu.Unlock()
		d.pairDecided(rec, pairingOutcome(tc.o))
		mu.Lock()
		got := pushed
		mu.Unlock()
		if len(got) != 1 || got[0].Kind != proto.KindPairAck || got[0].To != phone.ID() {
			t.Fatalf("%s: pushed %v", tc.o, got)
		}
		pt, err := proto.Open(phone.Identity, id.Peer(), got[0], time.Now())
		var ack msg.PairAck
		if err != nil || json.Unmarshal(pt, &ack) != nil || ack.Status != tc.want {
			t.Fatalf("%s: ack %+v %v", tc.o, ack, err)
		}
	}
	// No grant: nothing to push through.
	rec.Grant = nil
	mu.Lock()
	pushed = nil
	mu.Unlock()
	d.pairDecided(rec, pairingOutcome("paired"))
	if len(pushed) != 0 {
		t.Fatal("pair_ack pushed without a grant")
	}
}

func TestRelay413FallsBackToFetch(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var pb map[string]json.RawMessage
		_ = json.Unmarshal(body, &pb)
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && pb["envelope"] != nil:
			calls = append(calls, "inline")
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		case r.Method == http.MethodPost && pb["fetch"] != nil:
			calls = append(calls, "fetch")
			_, _ = w.Write([]byte(`{"apns_id":"x"}`))
		case r.Method == http.MethodPut:
			calls = append(calls, "stash")
			w.WriteHeader(http.StatusCreated)
		}
	}))
	defer srv.Close()
	fn := newFakeNet()
	dir := shortDir(t)
	id, _, _ := config.LoadOrCreateIdentity(filepath.Join(dir, "identity.json"))
	cfg := config.Defaults()
	cfg.SocketPath, cfg.PipeName = filepath.Join(dir, "a.sock"), testPipe(t)
	cfg.RelayURL = srv.URL
	d, err := New(Options{Dir: dir, Config: cfg, Identity: id, Discover: fn.discover, Listen: fn.listen})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	phone, _ := proto.GenerateIdentity()
	env, _ := proto.Seal(id, phone.Peer(), proto.KindSignRequest, proto.RandomID(), time.Now(), []byte("{}"))
	g, _ := msg.SignGrant(phone, id.ID(), time.Now())
	if err := d.relayPush(context.Background(), store.Phone{ID: phone.ID(), Name: "p", Grant: &g}, env); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(calls, []string{"inline", "stash", "fetch"}) {
		t.Fatalf("calls %v", calls)
	}
}

// relayRecorder is a relay that serves a configurable /v1/info and records
// which kind of request it gets.
type relayRecorder struct {
	mu    sync.Mutex
	push  string
	calls []string
	srv   *httptest.Server
}

func newRelayRecorder(t *testing.T, push string) *relayRecorder {
	r := &relayRecorder{push: push}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		var pb map[string]json.RawMessage
		_ = json.Unmarshal(body, &pb)
		r.mu.Lock()
		defer r.mu.Unlock()
		switch {
		case req.URL.Path == "/v1/info":
			_, _ = w.Write([]byte(`{"v":1,"impl":"t","version":"0","mode":"public","push":"` + r.push + `","apns_topics":["pro.neechan.silo"],"stash_ttl":120}`))
		case req.Method == http.MethodPost && pb["envelope"] != nil:
			r.calls = append(r.calls, "inline")
			_, _ = w.Write([]byte(`{"apns_id":"x"}`))
		case req.Method == http.MethodPost && pb["fetch"] != nil:
			r.calls = append(r.calls, "fetch")
			_, _ = w.Write([]byte(`{"apns_id":"x"}`))
		case req.Method == http.MethodPut:
			r.calls = append(r.calls, "stash")
			w.WriteHeader(http.StatusCreated)
		}
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func newRelayDaemon(t *testing.T, relayURL string) (*Daemon, *proto.Identity) {
	t.Helper()
	fn := newFakeNet()
	dir := shortDir(t)
	id, _, _ := config.LoadOrCreateIdentity(filepath.Join(dir, "identity.json"))
	cfg := config.Defaults()
	cfg.SocketPath, cfg.PipeName = filepath.Join(dir, "a.sock"), testPipe(t)
	cfg.RelayURL = relayURL
	d, err := New(Options{Dir: dir, Config: cfg, Identity: id, Discover: fn.discover, Listen: fn.listen})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	return d, id
}

func TestPushWithoutGrantFailsFast(t *testing.T) {
	rr := newRelayRecorder(t, relayapi.PushDirect)
	d, id := newRelayDaemon(t, rr.srv.URL)
	phone, _ := proto.GenerateIdentity()
	env, _ := proto.Seal(id, phone.Peer(), proto.KindSignRequest, proto.RandomID(), time.Now(), []byte("{}"))
	err := d.relayPush(context.Background(), store.Phone{ID: phone.ID(), Name: "Alice's iPhone"}, env)
	if !errors.Is(err, ErrNoGrant) || !strings.Contains(err.Error(), "open Silo on the phone") || !strings.Contains(err.Error(), "Alice's iPhone") {
		t.Fatalf("got %v", err)
	}
	if len(rr.calls) != 0 {
		t.Fatal("no request may reach the relay without a grant")
	}
}

func TestRelayInfoDrivesPushMode(t *testing.T) {
	for _, tc := range []struct {
		push string
		want []string
	}{
		{relayapi.PushDirect, []string{"inline"}},
		{relayapi.PushUpstream, []string{"stash", "fetch"}}, // §6.4: never ciphertext to the upstream
	} {
		rr := newRelayRecorder(t, tc.push)
		d, id := newRelayDaemon(t, rr.srv.URL)
		if err := d.refreshRelayInfo(context.Background()); err != nil {
			t.Fatal(err)
		}
		if info, ok := d.RelayInfo(); !ok || info.Push != tc.push {
			t.Fatalf("cached info %+v %v", info, ok)
		}
		phone, _ := proto.GenerateIdentity()
		g, _ := msg.SignGrant(phone, id.ID(), time.Now())
		env, _ := proto.Seal(id, phone.Peer(), proto.KindSignRequest, proto.RandomID(), time.Now(), []byte("{}"))
		if err := d.relayPush(context.Background(), store.Phone{ID: phone.ID(), Name: "p", Grant: &g}, env); err != nil {
			t.Fatal(err)
		}
		rr.mu.Lock()
		got := rr.calls
		rr.mu.Unlock()
		if !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("push=%s: calls %v, want %v", tc.push, got, tc.want)
		}
	}
}

func TestRelayInfoUnavailableIsNotFatal(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "x", 500) }))
	defer bad.Close()
	d, _ := newRelayDaemon(t, bad.URL)
	if err := d.refreshRelayInfo(context.Background()); err == nil {
		t.Fatal("expected an error")
	}
	if _, ok := d.RelayInfo(); ok {
		t.Fatal("no info should be cached")
	}
}

func pairingOutcome(s string) pairing.Outcome { return pairing.Outcome(s) }

func TestTombstonesRetriedOnStart(t *testing.T) {
	fn := newFakeNet()
	var mu sync.Mutex
	var pushed []*proto.Envelope
	dir := shortDir(t)
	id, _, _ := config.LoadOrCreateIdentity(filepath.Join(dir, "identity.json"))
	phone, _ := testphone.New("p")
	g, _ := msg.SignGrant(phone.Identity, id.ID(), time.Now())
	ts := &tombstone.Store{Path: config.Paths{Dir: dir}.Tombstones()}
	_ = ts.Put(tombstone.Tombstone{PhoneID: phone.ID(), Name: "p", KEM: phone.Identity.KEMPublic(), Sig: phone.Identity.SigPublic(),
		Grant: &g, Created: time.Now()})
	cfg := config.Defaults()
	cfg.SocketPath, cfg.PipeName = filepath.Join(dir, "a.sock"), testPipe(t)
	d, err := New(Options{Dir: dir, Config: cfg, Identity: id, Discover: fn.discover, Listen: fn.listen,
		Pusher: broker.PusherFunc(func(_ context.Context, p store.Phone, env *proto.Envelope) error {
			mu.Lock()
			pushed = append(pushed, env)
			mu.Unlock()
			return nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		l, _ := ts.List()
		mu.Lock()
		n := len(pushed)
		mu.Unlock()
		if len(l) == 0 && n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("tombstones %v pushes %d", l, n)
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if pushed[0].Kind != proto.KindPairRevoke || pushed[0].To != phone.ID() {
		t.Fatalf("pushed %+v", pushed[0])
	}
}

func TestTombstoneExpiresAfterSevenDaysOnTheDaemonClock(t *testing.T) {
	fn := newFakeNet()
	clock := time.Unix(1764800000, 0)
	var mu sync.Mutex
	pushes := 0
	dir := shortDir(t)
	id, _, _ := config.LoadOrCreateIdentity(filepath.Join(dir, "identity.json"))
	phone, _ := testphone.New("p")
	g, _ := msg.SignGrant(phone.Identity, id.ID(), clock)
	ts := &tombstone.Store{Path: config.Paths{Dir: dir}.Tombstones()}
	_ = ts.Put(tombstone.Tombstone{PhoneID: phone.ID(), Name: "p", KEM: phone.Identity.KEMPublic(), Sig: phone.Identity.SigPublic(),
		Grant: &g, Created: clock.Add(-tombstone.MaxAge - time.Hour)})
	cfg := config.Defaults()
	cfg.SocketPath, cfg.PipeName = filepath.Join(dir, "a.sock"), testPipe(t)
	d, err := New(Options{Dir: dir, Config: cfg, Identity: id, Discover: fn.discover, Listen: fn.listen,
		Now: func() time.Time { return clock },
		Pusher: broker.PusherFunc(func(context.Context, store.Phone, *proto.Envelope) error {
			mu.Lock()
			pushes++
			mu.Unlock()
			return nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.retryTombstones(context.Background())
	if l, _ := ts.List(); len(l) != 0 {
		t.Fatalf("expired tombstone kept: %v", l)
	}
	mu.Lock()
	defer mu.Unlock()
	if pushes != 0 {
		t.Fatal("an expired tombstone must not be pushed")
	}
}

func TestPhoneRemovedByAnotherProcessFailsPendingSigns(t *testing.T) {
	fn := newFakeNet()
	dir := shortDir(t)
	id, _, _ := config.LoadOrCreateIdentity(filepath.Join(dir, "identity.json"))
	phone, _ := testphone.New("p")
	g, _ := msg.SignGrant(phone.Identity, id.ID(), time.Now())
	keys := []store.Key{}
	for _, k := range phone.KeyInfos() {
		keys = append(keys, store.Key{Name: k.Name, Blob: k.Blob, Policy: k.Policy})
	}
	cfg := config.Defaults()
	cfg.SocketPath, cfg.PipeName = filepath.Join(dir, "a.sock"), testPipe(t)
	cfg.RelayURL = "http://127.0.0.1:1" // a reply path exists; the push itself is faked
	d, err := New(Options{Dir: dir, Config: cfg, Identity: id, Discover: fn.discover, Listen: fn.listen,
		StoreWatchInterval: 20 * time.Millisecond,
		Pusher:             broker.PusherFunc(func(context.Context, store.Phone, *proto.Envelope) error { return nil }), // never answered
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = d.store.Put(store.Phone{ID: phone.ID(), Name: "p", KEM: phone.Identity.KEMPublic(), Sig: phone.Identity.SigPublic(), Grant: &g, Keys: keys})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	defer func() { cancel(); <-done }()

	signErr := make(chan error, 1)
	go func() {
		_, err := d.broker.Sign(context.Background(), phone.KeyBlob(), []byte("x"), 0, nil)
		signErr <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for d.Pending() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("never pending")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// `silo-agent unpair` runs in another process with its own store handle.
	other, _ := store.Open(config.Paths{Dir: dir}.Phones())
	start := time.Now()
	if ok, err := other.Remove(phone.ID()); !ok || err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-signErr:
		if !errors.Is(err, broker.ErrPhoneUnpaired) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("pending sign not failed after the phone was removed")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("too slow")
	}
}
