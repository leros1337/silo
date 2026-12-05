package fakerelay

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/leros1337/silo/agent/internal/msg"
	"github.com/leros1337/silo/agent/internal/proto"
	"github.com/leros1337/silo/agent/internal/relay"
)

func setup(t *testing.T) (*Relay, *httptest.Server, *proto.Identity, *relay.Client) {
	t.Helper()
	fr := New(Options{})
	srv := httptest.NewServer(fr)
	t.Cleanup(srv.Close)
	id, _ := proto.GenerateIdentity()
	return fr, srv, id, &relay.Client{BaseURL: srv.URL, Identity: id, MinBackoff: 5 * time.Millisecond, MaxBackoff: 20 * time.Millisecond}
}

func envelope(t *testing.T, size int) *proto.Envelope {
	a, _ := proto.GenerateIdentity()
	b, _ := proto.GenerateIdentity()
	e, err := proto.Seal(a, b.Peer(), proto.KindSignRequest, proto.RandomID(), time.Now(), bytes.Repeat([]byte("x"), size))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestPushRequiresKnownDesktop(t *testing.T) {
	fr, _, id, c := setup(t)
	var got *proto.Envelope
	fr.OnPush = func(token, env string, e *proto.Envelope) error { got = e; return nil }
	if _, err := c.Push(context.Background(), "tok", "development", envelope(t, 10)); err == nil {
		t.Fatal("unknown desktop accepted")
	}
	fr.AddDesktop(id.Peer())
	e := envelope(t, 10)
	apnsID, err := c.Push(context.Background(), "tok", "development", e)
	if err != nil || apnsID == "" || got == nil || got.ID != e.ID || fr.Pushes() != 1 {
		t.Fatalf("push: %q %v %v", apnsID, err, got)
	}
	if _, err := c.Push(context.Background(), "tok", "development", envelope(t, 4000)); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversized push: %v", err)
	}
	fr.OnPush = func(string, string, *proto.Envelope) error { return ErrTokenGone }
	if _, err := c.Push(context.Background(), "tok", "development", envelope(t, 10)); err != relay.ErrTokenInvalid {
		t.Fatalf("gone: %v", err)
	}
}

func TestForwardToWebSocket(t *testing.T) {
	fr, srv, id, c := setup(t)
	fr.AddDesktop(id.Peer())
	e := envelope(t, 10)
	raw, _ := json.Marshal(e)
	post := func() int {
		resp, err := http.Post(srv.URL+"/v1/relay/"+id.ID(), "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := post(); code != http.StatusServiceUnavailable {
		t.Fatalf("not connected: %d", code)
	}
	ctx, cancel := context.WithCancel(context.Background())
	frames := make(chan []byte, 1)
	done := make(chan error, 1)
	go func() { done <- c.RunWebSocket(ctx, func(_ context.Context, f []byte) { frames <- f }) }()
	wctx, wcancel := context.WithTimeout(ctx, 5*time.Second)
	defer wcancel()
	if err := fr.WaitConnected(wctx, id.ID()); err != nil {
		t.Fatal(err)
	}
	if code := post(); code != http.StatusAccepted {
		t.Fatalf("connected: %d", code)
	}
	select {
	case f := <-frames:
		if !bytes.Equal(f, raw) {
			t.Fatalf("frame %s", f)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no frame")
	}
	cancel()
	<-done
}

func TestWebSocketAuth(t *testing.T) {
	fr, srv, id, _ := setup(t)
	fr.AddDesktop(id.Peer())
	// Unsigned upgrade is rejected.
	_, resp, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(srv.URL, "http")+"/v1/relay/"+id.ID()+"/ws", nil)
	if err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unsigned: %v %v", err, resp)
	}
	// Signed by one desktop, path names another.
	other, _ := proto.GenerateIdentity()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/relay/"+other.ID()+"/ws", nil)
	_ = relay.SignRequest(req, id, nil, time.Now())
	_, resp, err = websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(srv.URL, "http")+"/v1/relay/"+other.ID()+"/ws",
		&websocket.DialOptions{HTTPHeader: req.Header})
	if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("mismatch: %v %v", err, resp)
	}
}

func TestStashPutGetExpiryAndCap(t *testing.T) {
	now := time.Now()
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	fr := New(Options{Now: clock})
	srv := httptest.NewServer(fr)
	defer srv.Close()
	id, _ := proto.GenerateIdentity()
	phone, _ := proto.GenerateIdentity()
	c := &relay.Client{BaseURL: srv.URL, Identity: id, Now: clock}
	seal := func() *proto.Envelope {
		e, _ := proto.Seal(id, phone.Peer(), proto.KindSignRequest, proto.RandomID(), clock(), []byte("{}"))
		return e
	}
	get := func(eid string) int {
		resp, err := http.Get(srv.URL + "/v1/relay/" + id.ID() + "/stash/" + eid)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	e := seal()
	if err := c.Stash(context.Background(), e); err == nil {
		t.Fatal("unknown desktop could stash")
	}
	fr.AddDesktop(id.Peer())
	if err := c.Stash(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	if code := get(e.ID); code != http.StatusOK {
		t.Fatalf("get: %d", code)
	}
	if code := get(e.ID); code != http.StatusOK {
		t.Fatal("entries must survive a read")
	}
	if code := get("missing"); code != http.StatusNotFound {
		t.Fatalf("missing: %d", code)
	}

	// The envelope must match the URL id and come from the authenticated desktop.
	other := seal()
	body, _ := json.Marshal(other)
	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/v1/relay/"+id.ID()+"/stash/not-"+other.ID, bytes.NewReader(body))
	_ = relay.SignRequest(req, id, body, clock())
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("id mismatch: %d", resp.StatusCode)
	}

	// 120 s lifetime.
	mu.Lock()
	now = now.Add(121 * time.Second)
	mu.Unlock()
	if code := get(e.ID); code != http.StatusNotFound {
		t.Fatalf("expired entry served: %d", code)
	}

	// At most 16 entries per desktop; the oldest goes first.
	var ids []string
	for range 17 {
		e := seal()
		if err := c.Stash(context.Background(), e); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, e.ID)
	}
	if get(ids[0]) != http.StatusNotFound || get(ids[1]) != http.StatusOK || get(ids[16]) != http.StatusOK {
		t.Fatal("cap / eviction order wrong")
	}
}

func TestFetchPush(t *testing.T) {
	fr, _, id, c := setup(t)
	fr.AddDesktop(id.Peer())
	var got msg.Fetch
	fr.OnFetch = func(token, apnsEnv string, f msg.Fetch) error { got = f; return nil }
	f := msg.Fetch{V: 1, From: id.ID(), To: "p", ID: "rid", Endpoints: []string{}, Relay: true}
	if _, err := c.PushFetch(context.Background(), "tok", "development", f); err != nil {
		t.Fatal(err)
	}
	if got.ID != "rid" || got.From != id.ID() || fr.Pushes() != 1 {
		t.Fatalf("fetch push %+v", got)
	}
}
