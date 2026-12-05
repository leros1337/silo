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
	"sync"
	"testing"
	"time"

	"github.com/leros1337/silo/agent/internal/broker"
	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/proto"
	"github.com/leros1337/silo/agent/internal/ratelimit"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/agent/internal/tailnet"
	"github.com/leros1337/silo/agent/internal/testphone"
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
	c := http.Client{Timeout: time.Second}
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
	cfg.SocketPath = filepath.Join(dir, "a.sock")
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
	_ = d.store.Put(store.Phone{ID: p.ID(), Name: "p", KEM: p.Identity.KEMPublic(), Sig: p.Identity.SigPublic(), APNs: "t",
		APNsEnv: "development", Keys: keys})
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
	cfg.SocketPath = filepath.Join(dir, "a.sock")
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

func TestRelayEnvelopeRateLimit(t *testing.T) {
	fn := newFakeNet()
	d, _ := newWatched(t, fn, "", nil)
	now := time.Unix(1764800000, 0)
	d.relayNow = func() time.Time { return now }
	d.relayBucket = ratelimit.NewBucket(relayEnvelopeRate, relayEnvelopeBurst, now)
	for i := range relayEnvelopeBurst {
		if !d.acceptRelayEnvelope() {
			t.Fatalf("envelope %d dropped", i)
		}
	}
	if d.acceptRelayEnvelope() {
		t.Fatal("over the limit must be dropped")
	}
	now = now.Add(time.Second / relayEnvelopeRate)
	if !d.acceptRelayEnvelope() || d.acceptRelayEnvelope() {
		t.Fatal("exactly one token should have refilled")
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
	cfg.SocketPath = filepath.Join(dir, "a.sock")
	cfg.RelayURL = srv.URL
	d, err := New(Options{Dir: dir, Config: cfg, Identity: id, Discover: fn.discover, Listen: fn.listen})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	phone, _ := proto.GenerateIdentity()
	env, _ := proto.Seal(id, phone.Peer(), proto.KindSignRequest, proto.RandomID(), time.Now(), []byte("{}"))
	if err := d.relayPush(context.Background(), store.Phone{Name: "p", APNs: "t", APNsEnv: "development"}, env); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(calls, []string{"inline", "stash", "fetch"}) {
		t.Fatalf("calls %v", calls)
	}
}
