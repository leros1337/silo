package relay

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
	"github.com/leros1337/silo/proto/go/relayapi"
)

var b64u = base64.RawURLEncoding

// checkSigned re-implements the relay's check straight from PROTOCOL.md §6.2.
func checkSigned(t *testing.T, r *http.Request, body []byte, desktop *proto.Identity, now time.Time) error {
	t.Helper()
	dev := r.Header.Get("X-Silo-Device")
	ts := r.Header.Get("X-Silo-Timestamp")
	key, err := b64u.DecodeString(r.Header.Get("X-Silo-Key"))
	if err != nil || len(key) != 65 || proto.DeviceID(key) != dev {
		return errors.New("bad X-Silo-Key")
	}
	sig, err := b64u.DecodeString(r.Header.Get("X-Silo-Signature"))
	if err != nil || len(sig) != 64 {
		return errors.New("bad signature encoding")
	}
	if dev != desktop.ID() {
		return errors.New("unexpected device")
	}
	n, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || n < now.Unix()-60 || n > now.Unix()+60 {
		return errors.New("bad timestamp")
	}
	h := sha256.Sum256(body)
	input := "silo/v1/req\n" + r.Method + "\n" + r.URL.Path + "\n" + dev + "\n" + ts + "\n" + b64u.EncodeToString(h[:])
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), key)
	if err != nil {
		return err
	}
	if !proto.VerifyRaw(pub, []byte(input), sig) {
		return errors.New("signature mismatch")
	}
	return nil
}

func fixedNow() time.Time { return time.Unix(1764800000, 0) }

func newClient(t *testing.T, url string) (*Client, *proto.Identity) {
	t.Helper()
	id, _ := proto.GenerateIdentity()
	return &Client{BaseURL: url, Identity: id, Now: fixedNow}, id
}

func testEnvelope(t *testing.T) *proto.Envelope {
	a, _ := proto.GenerateIdentity()
	b, _ := proto.GenerateIdentity()
	env, err := proto.Seal(a, b.Peer(), proto.KindSignRequest, proto.RandomID(), fixedNow(), []byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func testGrant(t *testing.T, desktop *proto.Identity) (*proto.Identity, msg.Grant) {
	t.Helper()
	phone, _ := proto.GenerateIdentity()
	g, err := msg.SignGrant(phone, desktop.ID(), fixedNow())
	if err != nil {
		t.Fatal(err)
	}
	return phone, g
}

func TestPushSignsRequestAndParsesResponse(t *testing.T) {
	var desktop *proto.Identity
	var got relayapi.Push
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || r.URL.Path != "/v1/push" {
			http.Error(w, "route", http.StatusNotFound)
			return
		}
		if err := checkSigned(t, r, body, desktop, fixedNow()); err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		// Server side uses the shared verifier too.
		if dev, _, err := relayapi.Verify(r, body, fixedNow()); err != nil || dev != desktop.ID() {
			http.Error(w, "relayapi.Verify", http.StatusUnauthorized)
			return
		}
		if err := json.Unmarshal(body, &got); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"apns_id":"abc-123"}`))
	}))
	defer srv.Close()
	c, id := newClient(t, srv.URL)
	desktop = id
	phone, grant := testGrant(t, id)
	env := testEnvelope(t)
	apnsID, err := c.Push(context.Background(), phone.ID(), grant, env)
	if err != nil {
		t.Fatal(err)
	}
	if apnsID != "abc-123" || got.Phone != phone.ID() || got.Envelope == nil || got.Envelope.ID != env.ID || got.Fetch != nil ||
		msg.VerifyGrant(got.Grant, phone.SigPublic()) != nil {
		t.Fatalf("apns=%q body=%+v", apnsID, got)
	}
}

func TestPushErrorMapping(t *testing.T) {
	for code, want := range map[int]error{
		403: ErrGrantRejected, 404: ErrNotRegistered, 410: ErrTokenInvalid, 413: ErrTooLarge,
		429: ErrRateLimited, 401: ErrUnauthorized, 502: ErrRejected,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if code == 429 {
				w.Header().Set("Retry-After", "42")
			}
			w.WriteHeader(code)
			_, _ = w.Write([]byte(`{"error":"nope"}`))
		}))
		c, id := newClient(t, srv.URL)
		phone, g := testGrant(t, id)
		_, err := c.Push(context.Background(), phone.ID(), g, testEnvelope(t))
		srv.Close()
		if !errors.Is(err, want) {
			t.Fatalf("%d: got %v, want %v", code, err, want)
		}
		if code == 429 {
			var rl *RateLimitError
			if !errors.As(err, &rl) || rl.RetryAfter != 42*time.Second {
				t.Fatalf("429 retry-after: %v", err)
			}
		}
	}
}

func TestInfo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/info" || r.Header.Get("X-Silo-Device") != "" {
			http.Error(w, "route", http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"v":1,"impl":"silo-relayd","version":"0.3.0","mode":"private","push":"upstream",` +
			`"upstream":"https://silo-relay.neechan.pro","apns_topics":["com.leros1337.silo"],"stash_ttl":120}`))
	}))
	defer srv.Close()
	c, _ := newClient(t, srv.URL)
	info, err := c.Info(context.Background())
	if err != nil || info.Mode != relayapi.ModePrivate || info.Push != relayapi.PushUpstream || info.APNsTopics[0] != "com.leros1337.silo" {
		t.Fatalf("%+v %v", info, err)
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "x", 500) }))
	defer bad.Close()
	c2, _ := newClient(t, bad.URL)
	if _, err := c2.Info(context.Background()); err == nil {
		t.Fatal("expected error")
	}
}

func TestWebSocketReconnectsAndDeliversFrames(t *testing.T) {
	var desktop *proto.Identity
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if r.URL.Path != "/v1/relay/"+desktop.ID()+"/ws" {
			http.Error(w, "route", 404)
			return
		}
		if err := checkSigned(t, r, nil, desktop, time.Now()); err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		if n < 3 {
			http.Error(w, "warming up", http.StatusServiceUnavailable)
			return
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		ctx := r.Context()
		_ = c.Write(ctx, websocket.MessageBinary, []byte("ignored"))
		_ = c.Write(ctx, websocket.MessageText, []byte(`frame-1`))
		_ = c.Write(ctx, websocket.MessageText, []byte(`frame-2`))
		if n == 3 {
			c.Close(websocket.StatusGoingAway, "bye") // force a reconnect
			return
		}
		_, _, _ = c.Read(ctx) // hold open until client leaves
	}))
	defer srv.Close()

	c, id := newClient(t, srv.URL)
	c.Now = time.Now
	desktop = id
	c.MinBackoff, c.MaxBackoff = 5*time.Millisecond, 20*time.Millisecond
	var connects atomic.Int32
	c.OnConnect = func() { connects.Add(1) }

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var mu sync.Mutex
	var frames []string
	err := c.RunWebSocket(ctx, func(_ context.Context, frame []byte) {
		mu.Lock()
		defer mu.Unlock()
		frames = append(frames, string(frame))
		if len(frames) == 4 {
			cancel()
		}
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("RunWebSocket: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(frames) != 4 || frames[0] != "frame-1" || frames[3] != "frame-2" {
		t.Fatalf("frames %v", frames)
	}
	if attempts.Load() < 4 {
		t.Fatalf("attempts %d", attempts.Load())
	}
	if connects.Load() < 2 {
		t.Fatalf("OnConnect called %d times, want a call per successful (re)connect", connects.Load())
	}
}

func TestBackoff(t *testing.T) {
	c := &Client{MinBackoff: 100 * time.Millisecond, MaxBackoff: time.Second}
	for i := range 10 {
		d := c.backoff(i)
		ceil := min(c.MaxBackoff, c.MinBackoff<<i)
		if d < ceil/2 || d > ceil {
			t.Fatalf("attempt %d: %v outside [%v,%v]", i, d, ceil/2, ceil)
		}
	}
}

func TestWSURL(t *testing.T) {
	c := &Client{BaseURL: "https://relay.example/", Identity: mustID(t)}
	u, err := c.wsURL()
	if err != nil || u != "wss://relay.example/v1/relay/"+c.Identity.ID()+"/ws" {
		t.Fatalf("%q %v", u, err)
	}
	c.BaseURL = "http://127.0.0.1:8787"
	if u, _ := c.wsURL(); u != "ws://127.0.0.1:8787/v1/relay/"+c.Identity.ID()+"/ws" {
		t.Fatalf("%q", u)
	}
}

func mustID(t *testing.T) *proto.Identity {
	id, err := proto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestPushFetchAndStash(t *testing.T) {
	var desktop *proto.Identity
	var gotPush map[string]json.RawMessage
	var stashPath string
	var stashBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if err := checkSigned(t, r, body, desktop, fixedNow()); err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/push":
			_ = json.Unmarshal(body, &gotPush)
			_, _ = w.Write([]byte(`{"apns_id":"f-1"}`))
		case r.Method == http.MethodPut:
			stashPath, stashBody = r.URL.Path, body
			w.WriteHeader(http.StatusCreated)
		default:
			http.Error(w, "route", http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c, id := newClient(t, srv.URL)
	desktop = id

	f := msg.Fetch{V: 1, From: id.ID(), To: "phone", ID: "req-1", Endpoints: []string{"http://100.1.2.3:7465"}, Relay: true}
	phone, grant := testGrant(t, id)
	apnsID, err := c.PushFetch(context.Background(), phone.ID(), grant, f)
	if err != nil || apnsID != "f-1" {
		t.Fatalf("push fetch: %q %v", apnsID, err)
	}
	if string(gotPush["phone"]) != `"`+phone.ID()+`"` || gotPush["grant"] == nil {
		t.Fatalf("push body %v", gotPush)
	}
	if _, ok := gotPush["envelope"]; ok {
		t.Fatal("fetch push must not carry an envelope")
	}
	var back msg.Fetch
	if err := json.Unmarshal(gotPush["fetch"], &back); err != nil || back.ID != "req-1" || !back.Relay || back.From != id.ID() {
		t.Fatalf("fetch body %s %v", gotPush["fetch"], err)
	}

	env := testEnvelope(t)
	if err := c.Stash(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	if stashPath != "/v1/relay/"+id.ID()+"/stash/"+env.ID {
		t.Fatalf("stash path %s", stashPath)
	}
	var stashed proto.Envelope
	if err := json.Unmarshal(stashBody, &stashed); err != nil || stashed.ID != env.ID {
		t.Fatalf("stash body: %v", err)
	}
}

func TestAPNSPayloadSize(t *testing.T) {
	small := testEnvelope(t)
	if n := APNSPayloadSize(small); n <= 0 || n > MaxInlinePayload {
		t.Fatalf("small envelope payload %d", n)
	}
	a, _ := proto.GenerateIdentity()
	b, _ := proto.GenerateIdentity()
	big, _ := proto.Seal(a, b.Peer(), proto.KindSignRequest, proto.RandomID(), fixedNow(), make([]byte, 3000))
	if n := APNSPayloadSize(big); n <= MaxInlinePayload {
		t.Fatalf("3 KB plaintext should not fit inline: %d", n)
	}
	// Same shape the Worker sends (PROTOCOL.md §6.2).
	var m map[string]json.RawMessage
	if err := json.Unmarshal(APNSPayload("silo", small), &m); err != nil || m["aps"] == nil || m["silo"] == nil {
		t.Fatalf("payload shape: %v", err)
	}
}
