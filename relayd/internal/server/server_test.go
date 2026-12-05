package server

import (
	"bytes"
	"context"
	"encoding/json"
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
	"github.com/leros1337/silo/relayd/internal/config"
	"github.com/leros1337/silo/relayd/internal/store"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newClock() *clock { return &clock{t: time.Unix(1_800_000_000, 0)} }

func signed(t *testing.T, id *proto.Identity, method, url string, body []byte, now time.Time) *http.Request {
	t.Helper()
	r, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if err := relayapi.Sign(r, id, body, now); err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	return r
}

func do(t *testing.T, r *http.Request) (int, http.Header, []byte) {
	t.Helper()
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, b
}

type upstreamReq struct {
	method, path string
	header       http.Header
	body         []byte
}

type fakeUpstream struct {
	*httptest.Server
	mu     sync.Mutex
	reqs   []upstreamReq
	status int
	body   string
}

func newFakeUpstream(t *testing.T) *fakeUpstream {
	u := &fakeUpstream{status: 200, body: `{"apns_id":"up-1"}`}
	u.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/info" {
			_ = json.NewEncoder(w).Encode(relayapi.Info{V: 1, Impl: "upstream", Mode: "public", Push: "direct", APNsTopics: []string{"com.leros1337.silo"}, StashTTL: 120})
			return
		}
		b, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.reqs = append(u.reqs, upstreamReq{r.Method, r.URL.Path, r.Header.Clone(), b})
		st, body := u.status, u.body
		u.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(st)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(u.Close)
	return u
}

func (u *fakeUpstream) count() int { u.mu.Lock(); defer u.mu.Unlock(); return len(u.reqs) }
func (u *fakeUpstream) last() upstreamReq {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.reqs[len(u.reqs)-1]
}

func newTestServer(t *testing.T, o Options) (*Server, *httptest.Server) {
	t.Helper()
	if o.Store == nil {
		o.Store = store.NewMemory()
	}
	if o.Mode == "" {
		o.Mode = "public"
	}
	if o.Limits.MaxBody == 0 {
		o.Limits = config.Limits{MaxBody: 64 << 10}
	}
	s, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s)
	t.Cleanup(func() { ts.Close(); s.Close() })
	return s, ts
}

func TestUpstreamForwardsVerbatim(t *testing.T) {
	up := newFakeUpstream(t)
	clk := newClock()
	_, ts := newTestServer(t, Options{Push: "upstream", UpstreamURL: up.URL, Now: clk.Now})
	phone := mustIdentity(t)

	body := []byte(`{"token":"ab","env":"production","topic":"x"}`)
	up.status, up.body = http.StatusConflict, `{"error":"token belongs to another phone","extra":1}`
	r := signed(t, phone, "POST", ts.URL+"/v1/phones", body, clk.Now())
	r.Header.Set("X-Silo-Future", "kept")
	st, hdr, got := do(t, r)
	if st != http.StatusConflict || string(got) != up.body {
		t.Fatalf("status %d body %s", st, got)
	}
	if hdr.Get("Retry-After") != "7" {
		t.Fatalf("Retry-After not passed through: %v", hdr)
	}
	fwd := up.last()
	if fwd.method != "POST" || fwd.path != "/v1/phones" || !bytes.Equal(fwd.body, body) {
		t.Fatalf("forwarded %+v", fwd)
	}
	for _, h := range []string{relayapi.HeaderDevice, relayapi.HeaderKey, relayapi.HeaderTimestamp, relayapi.HeaderSignature, "X-Silo-Future"} {
		if fwd.header.Get(h) != r.Header.Get(h) || fwd.header.Get(h) == "" {
			t.Errorf("header %s not forwarded", h)
		}
	}
	// The forwarded request still verifies upstream.
	fr := httptest.NewRequest(fwd.method, fwd.path, nil)
	fr.Header = fwd.header
	if _, _, err := relayapi.Verify(fr, fwd.body, clk.Now()); err != nil {
		t.Fatalf("forwarded request does not verify: %v", err)
	}

	up.status, up.body = 200, `{"ok":true}`
	for _, c := range []struct{ method, path string }{{"DELETE", "/v1/phones"}, {"POST", "/v1/phones/revoke"}} {
		b := []byte(`{"desktop":"AAAAAAAAAAAAAAAAAAAAAA","before":5}`)
		if c.method == "DELETE" {
			b = nil
		}
		st, _, _ := do(t, signed(t, phone, c.method, ts.URL+c.path, b, clk.Now()))
		if st != 200 || up.last().method != c.method || up.last().path != c.path {
			t.Fatalf("%s %s: status %d, forwarded %+v", c.method, c.path, st, up.last())
		}
	}
}

func TestUpstreamPushLocalAuthAndLimits(t *testing.T) {
	up := newFakeUpstream(t)
	clk := newClock()
	lim := config.Limits{MaxBody: 64 << 10, PushPerDesktop: config.Rule{Rate: 1, Per: config.Duration(time.Hour), Burst: 2}}
	_, ts := newTestServer(t, Options{Push: "upstream", UpstreamURL: up.URL, Now: clk.Now, Limits: lim})
	desktop := mustIdentity(t)
	phone := mustIdentity(t)
	g, _ := msg.SignGrant(phone, desktop.ID(), clk.Now())
	push, _ := json.Marshal(relayapi.Push{Phone: phone.ID(), Grant: g, Fetch: &msg.Fetch{V: 1, From: desktop.ID(), To: phone.ID(), ID: proto.RandomID(), Endpoints: []string{}, Relay: true}})

	// Bad signature: rejected locally.
	r := signed(t, desktop, "POST", ts.URL+"/v1/push", push, clk.Now())
	r.Header.Set(relayapi.HeaderTimestamp, "1")
	if st, _, b := do(t, r); st != 401 || strings.TrimSpace(string(b)) != `{"error":"unauthorized"}` {
		t.Fatalf("bad auth: %d %s", st, b)
	}
	if up.count() != 0 {
		t.Fatal("unauthenticated push reached upstream")
	}
	for i := 0; i < 2; i++ {
		if st, _, b := do(t, signed(t, desktop, "POST", ts.URL+"/v1/push", push, clk.Now())); st != 200 || string(b) != `{"apns_id":"up-1"}` {
			t.Fatalf("push %d: %d %s", i, st, b)
		}
	}
	st, hdr, _ := do(t, signed(t, desktop, "POST", ts.URL+"/v1/push", push, clk.Now()))
	if st != http.StatusTooManyRequests || hdr.Get("Retry-After") == "" {
		t.Fatalf("over limit: %d %v", st, hdr)
	}
	if up.count() != 2 {
		t.Fatalf("upstream saw %d pushes, want 2", up.count())
	}
}

func TestUpstreamUnreachable(t *testing.T) {
	up := newFakeUpstream(t)
	url := up.URL
	up.Close()
	clk := newClock()
	_, ts := newTestServer(t, Options{Push: "upstream", UpstreamURL: url, Now: clk.Now})
	phone := mustIdentity(t)
	st, _, b := do(t, signed(t, phone, "POST", ts.URL+"/v1/phones", []byte(`{}`), clk.Now()))
	if st != http.StatusBadGateway || !strings.Contains(string(b), `"error"`) {
		t.Fatalf("%d %s", st, b)
	}
}

func TestUpstreamInfoReportsUpstreamTopics(t *testing.T) {
	up := newFakeUpstream(t)
	_, ts := newTestServer(t, Options{Push: "upstream", UpstreamURL: up.URL})
	resp, err := http.Get(ts.URL + "/v1/info")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var info relayapi.Info
	_ = json.NewDecoder(resp.Body).Decode(&info)
	if info.Push != "upstream" || info.Upstream != up.URL || len(info.APNsTopics) != 1 || info.APNsTopics[0] != "com.leros1337.silo" {
		t.Fatalf("info %+v", info)
	}
}

func TestSweepDeletesStaleRegistrations(t *testing.T) {
	clk := newClock()
	st := store.NewMemory()
	s, _ := newTestServer(t, Options{Store: st, Now: clk.Now, SweepInterval: 10 * time.Millisecond})
	_, _ = st.Register(store.Phone{ID: "old", SigPub: []byte{1}, Token: "aa", Updated: clk.Now()})
	clk.Add(179 * 24 * time.Hour)
	_, _ = st.Register(store.Phone{ID: "fresh", SigPub: []byte{2}, Token: "bb", Updated: clk.Now()})
	clk.Add(2 * 24 * time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := st.Phone("old"); err == store.ErrNotFound {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("stale registration not swept")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if _, err := st.Phone("fresh"); err != nil {
		t.Fatal("fresh registration swept")
	}
}

func TestBodyCapAndJSONErrors(t *testing.T) {
	clk := newClock()
	_, ts := newTestServer(t, Options{Now: clk.Now})
	big := bytes.Repeat([]byte("a"), 64<<10+1)
	resp, err := http.Post(ts.URL+"/v1/relay/AAAAAAAAAAAAAAAAAAAAAA", "application/json", bytes.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 413 || resp.Header.Get("Content-Type") != "application/json" || !strings.Contains(string(b), `"error"`) {
		t.Fatalf("%d %q %s", resp.StatusCode, resp.Header.Get("Content-Type"), b)
	}
	resp, _ = http.Get(ts.URL + "/nope")
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 404 || strings.TrimSpace(string(b)) != `{"error":"not found"}` {
		t.Fatalf("404: %d %s", resp.StatusCode, b)
	}
}
