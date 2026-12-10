package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/relay"
	"github.com/leros1337/silo/agent/internal/relaymove"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
)

// scriptedRelay answers push, stash and info with configurable statuses
// and records the calls ("inline", "fetch", "stash").
type scriptedRelay struct {
	mu      sync.Mutex
	inline  int // status for inline pushes
	fetch   int // status for fetch pushes
	stash   int // status for stash PUTs
	calls   []string
	notices []msg.Fetch
	srv     *httptest.Server
}

func newScriptedRelay(t *testing.T, inline, fetch, stash int) *scriptedRelay {
	t.Helper()
	r := &scriptedRelay{inline: inline, fetch: fetch, stash: stash}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		var pb struct {
			Envelope json.RawMessage `json:"envelope"`
			Fetch    *msg.Fetch      `json:"fetch"`
		}
		_ = json.Unmarshal(body, &pb)
		r.mu.Lock()
		defer r.mu.Unlock()
		code := http.StatusNotFound
		switch {
		case req.URL.Path == "/v1/info":
			_, _ = w.Write([]byte(`{"v":1,"impl":"t","version":"0","mode":"public","push":"direct","apns_topics":["pro.neechan.silo"],"stash_ttl":120}`))
			return
		case req.Method == http.MethodPost && pb.Fetch != nil:
			r.calls = append(r.calls, "fetch")
			r.notices = append(r.notices, *pb.Fetch)
			code = r.fetch
		case req.Method == http.MethodPost && pb.Envelope != nil:
			r.calls = append(r.calls, "inline")
			code = r.inline
		case req.Method == http.MethodPut:
			r.calls = append(r.calls, "stash")
			code = r.stash
		}
		w.WriteHeader(code)
		_, _ = w.Write([]byte(`{"apns_id":"x","error":"scripted"}`))
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *scriptedRelay) got() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.calls...)
}

func newMultiRelayDaemon(t *testing.T, urls ...string) (*Daemon, *proto.Identity) {
	t.Helper()
	fn := newFakeNet()
	dir := shortDir(t)
	id, _, _ := config.LoadOrCreateIdentity(filepath.Join(dir, "identity.json"))
	cfg := config.Defaults()
	cfg.SocketPath, cfg.PipeName = filepath.Join(dir, "a.sock"), testPipe(t)
	cfg.SetRelays(urls)
	d, err := New(Options{Dir: dir, Config: cfg, Identity: id, Discover: fn.discover, Listen: fn.listen})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	return d, id
}

func grantedPhone(t *testing.T, desktop *proto.Identity) (*proto.Identity, store.Phone) {
	t.Helper()
	phone, _ := proto.GenerateIdentity()
	g, _ := msg.SignGrant(phone, desktop.ID(), time.Now())
	return phone, store.Phone{ID: phone.ID(), Name: "p", KEM: phone.KEMPublic(), Sig: phone.SigPublic(), Grant: &g}
}

func signRequest(t *testing.T, desktop, phone *proto.Identity, size int) *proto.Envelope {
	t.Helper()
	env, err := proto.Seal(desktop, phone.Peer(), proto.KindSignRequest, proto.RandomID(), time.Now(), []byte(`{"pad":"`+strings.Repeat("x", size)+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// §6.8: 5xx, 429, 401, 403, 404 and 410 at one relay move the push on to
// the next (401: a private relay that does not list this desktop).
func TestPushFailsOverToTheBackup(t *testing.T) {
	for _, code := range []int{500, 502, 503, 429, 401, 403, 404, 410} {
		a := newScriptedRelay(t, code, 200, 201)
		b := newScriptedRelay(t, 200, 200, 201)
		d, id := newMultiRelayDaemon(t, a.srv.URL, b.srv.URL)
		phone, p := grantedPhone(t, id)
		if err := d.relayPush(context.Background(), p, signRequest(t, id, phone, 10)); err != nil {
			t.Fatalf("%d: %v", code, err)
		}
		if !reflect.DeepEqual(a.got(), []string{"inline"}) || !reflect.DeepEqual(b.got(), []string{"inline"}) {
			t.Fatalf("%d: a %v b %v", code, a.got(), b.got())
		}
	}
}

func TestPushFailsOverWhenThePrimaryIsDown(t *testing.T) {
	down := httptest.NewServer(http.NotFoundHandler())
	down.Close()
	b := newScriptedRelay(t, 200, 200, 201)
	d, id := newMultiRelayDaemon(t, down.URL, b.srv.URL)
	phone, p := grantedPhone(t, id)
	ack, _ := proto.Seal(id, phone.Peer(), proto.KindPairAck, proto.RandomID(), time.Now(), []byte(`{"status":"paired"}`))
	if err := d.relayPush(context.Background(), p, ack); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(b.got(), []string{"inline"}) {
		t.Fatalf("backup %v", b.got())
	}
}

// 2xx stops; 400 is not retried elsewhere; when every relay fails the error
// is the first relay's.
func TestPushFailoverStopsAndReportsTheFirstError(t *testing.T) {
	a := newScriptedRelay(t, 200, 200, 201)
	b := newScriptedRelay(t, 200, 200, 201)
	d, id := newMultiRelayDaemon(t, a.srv.URL, b.srv.URL)
	phone, p := grantedPhone(t, id)
	if err := d.relayPush(context.Background(), p, signRequest(t, id, phone, 10)); err != nil || len(b.got()) != 0 {
		t.Fatalf("%v, backup %v", err, b.got())
	}

	for _, code := range []int{400, 409, 422} { // any other 4xx
		a = newScriptedRelay(t, code, 200, 201)
		b = newScriptedRelay(t, 200, 200, 201)
		d, id = newMultiRelayDaemon(t, a.srv.URL, b.srv.URL)
		phone, p = grantedPhone(t, id)
		if err := d.relayPush(context.Background(), p, signRequest(t, id, phone, 10)); err == nil || len(b.got()) != 0 {
			t.Fatalf("%d: %v, backup %v", code, err, b.got())
		}
	}

	a = newScriptedRelay(t, 503, 200, 201)
	b = newScriptedRelay(t, 404, 200, 201)
	c := newScriptedRelay(t, 410, 200, 201)
	d, id = newMultiRelayDaemon(t, a.srv.URL, b.srv.URL, c.srv.URL)
	phone, p = grantedPhone(t, id)
	err := d.relayPush(context.Background(), p, signRequest(t, id, phone, 10))
	var he *relay.HTTPError
	if !errors.As(err, &he) || he.Code != 503 || len(c.got()) != 1 {
		t.Fatalf("all fail: %v (c %v)", err, c.got())
	}
}

// Fetch path (§6.3, §6.8): stash at the relay about to be pushed through,
// and on failover the next relay gets its own stash first.
func TestFetchPathStashesAtEachRelayTried(t *testing.T) {
	a := newScriptedRelay(t, 200, 404, 201)
	b := newScriptedRelay(t, 200, 200, 201)
	d, id := newMultiRelayDaemon(t, a.srv.URL, b.srv.URL)
	phone, p := grantedPhone(t, id)
	big := signRequest(t, id, phone, 5000)
	if err := d.relayPush(context.Background(), p, big); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a.got(), []string{"stash", "fetch"}) || !reflect.DeepEqual(b.got(), []string{"stash", "fetch"}) {
		t.Fatalf("a %v b %v", a.got(), b.got())
	}
	if n := b.notices[0]; !n.Relay || len(n.Endpoints) != 0 || n.ID != big.ID {
		t.Fatalf("notice %+v", n)
	}
}

// 413 is not retried elsewhere inline: the same relay switches to the fetch
// path, and a failover after that stays on the fetch path.
func TestTooLargeSwitchesToFetchNotToTheNextRelay(t *testing.T) {
	a := newScriptedRelay(t, 413, 200, 201)
	b := newScriptedRelay(t, 200, 200, 201)
	d, id := newMultiRelayDaemon(t, a.srv.URL, b.srv.URL)
	phone, p := grantedPhone(t, id)
	if err := d.relayPush(context.Background(), p, signRequest(t, id, phone, 10)); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a.got(), []string{"inline", "stash", "fetch"}) || len(b.got()) != 0 {
		t.Fatalf("a %v b %v", a.got(), b.got())
	}

	a = newScriptedRelay(t, 413, 503, 201)
	b = newScriptedRelay(t, 200, 200, 201)
	d, id = newMultiRelayDaemon(t, a.srv.URL, b.srv.URL)
	phone, p = grantedPhone(t, id)
	if err := d.relayPush(context.Background(), p, signRequest(t, id, phone, 10)); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(b.got(), []string{"stash", "fetch"}) {
		t.Fatalf("after 413 + failover: b %v", b.got())
	}
}

// A stash that fails with nowhere else to fetch from counts as that relay
// failing: the next relay is tried.
func TestFailedStashMovesOnWithoutEndpoints(t *testing.T) {
	a := newScriptedRelay(t, 200, 200, 503)
	b := newScriptedRelay(t, 200, 200, 201)
	d, id := newMultiRelayDaemon(t, a.srv.URL, b.srv.URL) // fake net: no Tailscale endpoints
	phone, p := grantedPhone(t, id)
	if err := d.relayPush(context.Background(), p, signRequest(t, id, phone, 5000)); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a.got(), []string{"stash"}) || !reflect.DeepEqual(b.got(), []string{"stash", "fetch"}) {
		t.Fatalf("a %v b %v", a.got(), b.got())
	}
}

func TestRelayListAndReplyFlag(t *testing.T) {
	a := newScriptedRelay(t, 200, 200, 201)
	b := newScriptedRelay(t, 200, 200, 201)
	d, _ := newMultiRelayDaemon(t, a.srv.URL, b.srv.URL)
	if got := d.RelayURLs(); len(got) != 2 || got[1] != b.srv.URL || d.RelayURL() != a.srv.URL {
		t.Fatalf("%v", got)
	}
	if st := d.RelayStates(); len(st) != 2 || st[0].Connected || st[1].URL != b.srv.URL {
		t.Fatalf("%+v", st)
	}
}

// A private primary that does not allowlist this desktop (401) must not
// block the backup (§6.8).
func TestPrivatePrimaryUnauthorizedFallsBackToBackup(t *testing.T) {
	a := newScriptedRelay(t, http.StatusUnauthorized, 200, 201)
	b := newScriptedRelay(t, 200, 200, 201)
	d, id := newMultiRelayDaemon(t, a.srv.URL, b.srv.URL)
	phone, p := grantedPhone(t, id)
	ack, _ := proto.Seal(id, phone.Peer(), proto.KindPairAck, proto.RandomID(), time.Now(), []byte(`{"status":"paired"}`))
	if err := d.relayPush(context.Background(), p, ack); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a.got(), []string{"inline"}) || !reflect.DeepEqual(b.got(), []string{"inline"}) {
		t.Fatalf("a %v b %v", a.got(), b.got())
	}
}

// A large request whose stash a private primary refuses (401) still reaches
// the phone through the backup's stash.
func TestStashUnauthorizedAtPrimaryMovesOn(t *testing.T) {
	a := newScriptedRelay(t, 200, 200, http.StatusUnauthorized)
	b := newScriptedRelay(t, 200, 200, 201)
	d, id := newMultiRelayDaemon(t, a.srv.URL, b.srv.URL) // no Tailscale endpoints
	phone, p := grantedPhone(t, id)
	if err := d.relayPush(context.Background(), p, signRequest(t, id, phone, 5000)); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a.got(), []string{"stash"}) || !reflect.DeepEqual(b.got(), []string{"stash", "fetch"}) {
		t.Fatalf("a %v b %v", a.got(), b.got())
	}
}

// Each retried move or tombstone has its own time budget: a relay that hangs
// on the first one must not starve the ones after it.
func TestRetriesGiveEachItemItsOwnBudget(t *testing.T) {
	var mu sync.Mutex
	hits := 0
	stop := make(chan struct{})
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		select {
		case <-r.Context().Done():
		case <-stop:
		}
	}))
	t.Cleanup(hang.Close)
	t.Cleanup(func() { close(stop) }) // runs first: release the handlers
	d, id := newMultiRelayDaemon(t, hang.URL)
	d.retryItemTimeout = 200 * time.Millisecond
	for _, name := range []string{"a", "b", "c"} {
		phone, p := grantedPhone(t, id)
		_ = d.moves.Put(relaymove.Move{PhoneID: p.ID, Name: name, KEM: phone.KEMPublic(), Sig: phone.SigPublic(), Grant: p.Grant,
			Via: hang.URL, To: "https://new.example", Created: time.Now()})
	}
	done := make(chan struct{})
	go func() {
		d.retryMoves(context.Background())
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("retries are not bounded per item")
	}
	mu.Lock()
	defer mu.Unlock()
	if hits != 3 {
		t.Fatalf("relay saw %d of 3 moves", hits)
	}
}
