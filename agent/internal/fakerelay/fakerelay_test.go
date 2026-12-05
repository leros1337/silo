package fakerelay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/leros1337/silo/agent/internal/relay"
	"github.com/leros1337/silo/agent/internal/testphone"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
	"github.com/leros1337/silo/proto/go/relayapi"
)

type rig struct {
	fr      *Relay
	srv     *httptest.Server
	desktop *proto.Identity
	client  *relay.Client
	phone   *testphone.Phone
}

func newRig(t *testing.T, o Options) *rig {
	t.Helper()
	r := &rig{fr: New(o)}
	r.srv = httptest.NewServer(r.fr)
	t.Cleanup(r.srv.Close)
	r.desktop, _ = proto.GenerateIdentity()
	r.client = &relay.Client{BaseURL: r.srv.URL, Identity: r.desktop, MinBackoff: 5 * time.Millisecond, MaxBackoff: 20 * time.Millisecond}
	r.phone, _ = testphone.New("phone")
	return r
}

func (r *rig) grant(t *testing.T, iat time.Time) msg.Grant {
	t.Helper()
	g, err := msg.SignGrant(r.phone.Identity, r.desktop.ID(), iat)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func (r *rig) envelope(t *testing.T, size int) *proto.Envelope {
	t.Helper()
	e, err := proto.Seal(r.desktop, r.phone.Identity.Peer(), proto.KindSignRequest, proto.RandomID(), time.Now(), bytes.Repeat([]byte("x"), size))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestInfo(t *testing.T) {
	r := newRig(t, Options{})
	info, err := r.client.Info(context.Background())
	if err != nil || info.Mode != relayapi.ModePublic || info.Push != relayapi.PushDirect || info.APNsTopics[0] != testphone.DefaultTopic ||
		info.StashTTL != 120 || info.Upstream != "" {
		t.Fatalf("%+v %v", info, err)
	}
	r2 := newRig(t, Options{Mode: relayapi.ModePrivate, Push: relayapi.PushUpstream})
	info, _ = r2.client.Info(context.Background())
	if info.Mode != relayapi.ModePrivate || info.Push != relayapi.PushUpstream || info.Upstream == "" {
		t.Fatalf("%+v", info)
	}
}

func TestRegistrationRules(t *testing.T) {
	r := newRig(t, Options{})
	ctx := context.Background()
	if err := r.phone.Register(ctx, r.srv.URL); err != nil {
		t.Fatal(err)
	}
	if !r.fr.Registered(r.phone.ID()) {
		t.Fatal("not registered")
	}
	other, _ := testphone.New("other")
	other.APNs = r.phone.APNs // token already held by another phone
	if err := other.Register(ctx, r.srv.URL); err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatalf("token clash: %v", err)
	}
	other.APNs = strings.Repeat("ab", 32)
	other.Topic = "com.example.someone-else"
	if err := other.Register(ctx, r.srv.URL); err == nil || !strings.Contains(err.Error(), "422") {
		t.Fatalf("topic: %v", err)
	}
	// Unauthenticated registration.
	resp, _ := http.Post(r.srv.URL+"/v1/phones", "application/json", strings.NewReader(`{"token":"aa","env":"production","topic":"`+testphone.DefaultTopic+`"}`))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated: %d", resp.StatusCode)
	}
	if err := r.phone.Unregister(ctx, r.srv.URL); err != nil || r.fr.Registered(r.phone.ID()) {
		t.Fatalf("unregister: %v", err)
	}
}

func TestPushGrantChecks(t *testing.T) {
	r := newRig(t, Options{})
	ctx := context.Background()
	var gotToken string
	r.fr.OnPush = func(token, _ string, _ *proto.Envelope) error { gotToken = token; return nil }
	g := r.grant(t, time.Now())

	if _, err := r.client.Push(ctx, r.phone.ID(), g, r.envelope(t, 10)); !errors.Is(err, relay.ErrNotRegistered) {
		t.Fatalf("unregistered: %v", err)
	}
	_ = r.phone.Register(ctx, r.srv.URL)
	if _, err := r.client.Push(ctx, r.phone.ID(), g, r.envelope(t, 10)); err != nil || gotToken != r.phone.APNs {
		t.Fatalf("valid push: %v token=%q", err, gotToken)
	}

	stranger, _ := proto.GenerateIdentity()
	forOther, _ := msg.SignGrant(r.phone.Identity, stranger.ID(), time.Now())
	if _, err := r.client.Push(ctx, r.phone.ID(), forOther, r.envelope(t, 10)); !errors.Is(err, relay.ErrGrantRejected) {
		t.Fatalf("grant for another desktop: %v", err)
	}
	forged, _ := msg.SignGrant(stranger, r.desktop.ID(), time.Now())
	forged.Phone = r.phone.ID()
	if _, err := r.client.Push(ctx, r.phone.ID(), forged, r.envelope(t, 10)); !errors.Is(err, relay.ErrGrantRejected) {
		t.Fatalf("forged grant: %v", err)
	}
	notMine, _ := proto.Seal(stranger, r.phone.Identity.Peer(), proto.KindSignRequest, proto.RandomID(), time.Now(), []byte("{}"))
	if _, err := r.client.Push(ctx, r.phone.ID(), g, notMine); !errors.Is(err, relay.ErrGrantRejected) {
		t.Fatalf("envelope.from != desktop: %v", err)
	}
	if _, err := r.client.Push(ctx, r.phone.ID(), g, r.envelope(t, 4000)); !errors.Is(err, relay.ErrTooLarge) {
		t.Fatalf("oversized: %v", err)
	}

	// Revocation rejects grants issued before it; a newer grant works again.
	if err := r.phone.Revoke(ctx, r.srv.URL, r.desktop.ID()); err != nil {
		t.Fatal(err)
	}
	if _, err := r.client.Push(ctx, r.phone.ID(), g, r.envelope(t, 10)); !errors.Is(err, relay.ErrGrantRejected) {
		t.Fatalf("revoked: %v", err)
	}
	fresh := r.grant(t, time.Now().Add(2*time.Second))
	if _, err := r.client.Push(ctx, r.phone.ID(), fresh, r.envelope(t, 10)); err != nil {
		t.Fatalf("re-granted: %v", err)
	}

	// APNs says the token is gone: 410 and the registration is dropped.
	r.fr.OnPush = func(string, string, *proto.Envelope) error { return ErrTokenGone }
	if _, err := r.client.Push(ctx, r.phone.ID(), fresh, r.envelope(t, 10)); !errors.Is(err, relay.ErrTokenInvalid) {
		t.Fatalf("gone: %v", err)
	}
	if r.fr.Registered(r.phone.ID()) {
		t.Fatal("registration kept after 410")
	}
}

func TestFetchPush(t *testing.T) {
	r := newRig(t, Options{})
	_ = r.phone.Register(context.Background(), r.srv.URL)
	var got msg.Fetch
	r.fr.OnFetch = func(_, _ string, f msg.Fetch) error { got = f; return nil }
	f := msg.Fetch{V: 1, From: r.desktop.ID(), To: r.phone.ID(), ID: "rid", Endpoints: []string{}, Relay: true}
	if _, err := r.client.PushFetch(context.Background(), r.phone.ID(), r.grant(t, time.Now()), f); err != nil {
		t.Fatal(err)
	}
	if got.ID != "rid" || r.fr.Pushes() != 1 {
		t.Fatalf("%+v", got)
	}
	f.From = "someone-else"
	if _, err := r.client.PushFetch(context.Background(), r.phone.ID(), r.grant(t, time.Now()), f); !errors.Is(err, relay.ErrGrantRejected) {
		t.Fatalf("fetch.from != desktop: %v", err)
	}
}

func TestPrivateModeAllowlist(t *testing.T) {
	r := newRig(t, Options{Mode: relayapi.ModePrivate})
	ctx := context.Background()
	_ = r.phone.Register(ctx, r.srv.URL) // phones may always register
	if !r.fr.Registered(r.phone.ID()) {
		t.Fatal("phone registration refused in private mode")
	}
	g := r.grant(t, time.Now())
	if _, err := r.client.Push(ctx, r.phone.ID(), g, r.envelope(t, 10)); !errors.Is(err, relay.ErrUnauthorized) {
		t.Fatalf("not allowlisted push: %v", err)
	}
	if err := r.client.Stash(ctx, r.envelope(t, 10)); err == nil {
		t.Fatal("not allowlisted stash accepted")
	}
	r.fr.Allow(r.desktop.ID())
	if _, err := r.client.Push(ctx, r.phone.ID(), g, r.envelope(t, 10)); err != nil {
		t.Fatalf("allowlisted push: %v", err)
	}
}

func TestStashPutGetExpiryAndCap(t *testing.T) {
	now := time.Now()
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	r := newRig(t, Options{Now: clock})
	r.client.Now = clock
	seal := func() *proto.Envelope {
		e, _ := proto.Seal(r.desktop, r.phone.Identity.Peer(), proto.KindSignRequest, proto.RandomID(), clock(), []byte("{}"))
		return e
	}
	get := func(eid string) int {
		resp, err := http.Get(r.srv.URL + "/v1/relay/" + r.desktop.ID() + "/stash/" + eid)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	e := seal()
	if err := r.client.Stash(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	if get(e.ID) != http.StatusOK {
		t.Fatal("stashed entry not served")
	}
	if second := get(e.ID); second != http.StatusOK {
		t.Fatal("entries must survive a read")
	}
	if get("missing") != http.StatusNotFound {
		t.Fatal("missing entry served")
	}
	other := seal()
	body, _ := json.Marshal(other)
	req, _ := http.NewRequest(http.MethodPut, r.srv.URL+"/v1/relay/"+r.desktop.ID()+"/stash/not-"+other.ID, bytes.NewReader(body))
	_ = relayapi.Sign(req, r.desktop, body, clock())
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("id mismatch: %d", resp.StatusCode)
	}
	mu.Lock()
	now = now.Add(121 * time.Second)
	mu.Unlock()
	if get(e.ID) != http.StatusNotFound {
		t.Fatal("expired entry served")
	}
	var ids []string
	for range 17 {
		e := seal()
		if err := r.client.Stash(context.Background(), e); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, e.ID)
	}
	if get(ids[0]) != http.StatusNotFound || get(ids[1]) != http.StatusOK || get(ids[16]) != http.StatusOK {
		t.Fatal("cap / eviction order wrong")
	}
}

func TestForwardToWebSocket(t *testing.T) {
	r := newRig(t, Options{})
	e, _ := proto.Seal(r.phone.Identity, r.desktop.Peer(), proto.KindSignResponse, proto.RandomID(), time.Now(), []byte("{}"))
	raw, _ := json.Marshal(e)
	post := func(to string, body []byte) int {
		resp, err := http.Post(r.srv.URL+"/v1/relay/"+to, "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := post(r.desktop.ID(), raw); code != http.StatusServiceUnavailable {
		t.Fatalf("not connected: %d", code)
	}
	ctx, cancel := context.WithCancel(context.Background())
	frames := make(chan []byte, 1)
	done := make(chan error, 1)
	go func() { done <- r.client.RunWebSocket(ctx, func(_ context.Context, f []byte) { frames <- f }) }()
	wctx, wcancel := context.WithTimeout(ctx, 5*time.Second)
	defer wcancel()
	if err := r.fr.WaitConnected(wctx, r.desktop.ID()); err != nil {
		t.Fatal(err)
	}
	stranger, _ := proto.GenerateIdentity()
	if code := post(stranger.ID(), raw); code != http.StatusBadRequest {
		t.Fatalf("to != desktopId: %d", code)
	}
	if code := post(r.desktop.ID(), raw); code != http.StatusAccepted {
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
	r := newRig(t, Options{})
	wsBase := "ws" + strings.TrimPrefix(r.srv.URL, "http")
	_, resp, err := websocket.Dial(context.Background(), wsBase+"/v1/relay/"+r.desktop.ID()+"/ws", nil)
	if err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unsigned: %v %v", err, resp)
	}
	other, _ := proto.GenerateIdentity()
	req, _ := http.NewRequest(http.MethodGet, r.srv.URL+"/v1/relay/"+other.ID()+"/ws", nil)
	_ = relayapi.Sign(req, r.desktop, nil, time.Now())
	_, resp, err = websocket.Dial(context.Background(), wsBase+"/v1/relay/"+other.ID()+"/ws", &websocket.DialOptions{HTTPHeader: req.Header})
	if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("mismatch: %v %v", err, resp)
	}
}

func TestSetOffline(t *testing.T) {
	r := newRig(t, Options{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = r.client.RunWebSocket(ctx, func(context.Context, []byte) {}) }()
	wctx, wcancel := context.WithTimeout(ctx, 5*time.Second)
	defer wcancel()
	if err := r.fr.WaitConnected(wctx, r.desktop.ID()); err != nil {
		t.Fatal(err)
	}
	e, _ := proto.Seal(r.phone.Identity, r.desktop.Peer(), proto.KindSignResponse, proto.RandomID(), time.Now(), []byte("{}"))
	raw, _ := json.Marshal(e)
	post := func() int {
		resp, err := http.Post(r.srv.URL+"/v1/relay/"+r.desktop.ID(), "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	r.fr.SetOffline(r.desktop.ID(), true)
	if code := post(); code != http.StatusServiceUnavailable {
		t.Fatalf("offline: %d", code)
	}
	r.fr.SetOffline(r.desktop.ID(), false)
	if err := r.fr.WaitConnected(wctx, r.desktop.ID()); err != nil {
		t.Fatal("desktop did not reconnect")
	}
	if code := post(); code != http.StatusAccepted {
		t.Fatalf("back online: %d", code)
	}
}
