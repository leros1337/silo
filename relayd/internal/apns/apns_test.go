package apns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func testKey(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return k, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

type seen struct {
	proto   int
	path    string
	header  http.Header
	payload []byte
}

type apnsServer struct {
	*httptest.Server
	mu     sync.Mutex
	reqs   []seen
	status int
	reason string
}

func newServer(t *testing.T) *apnsServer {
	s := &apnsServer{status: 200}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.reqs = append(s.reqs, seen{proto: r.ProtoMajor, path: r.URL.Path, header: r.Header.Clone(), payload: body})
		st, reason := s.status, s.reason
		s.mu.Unlock()
		w.Header().Set("apns-id", "11111111-2222-3333-4444-555555555555")
		if st != 200 {
			w.WriteHeader(st)
			_ = json.NewEncoder(w).Encode(map[string]string{"reason": reason})
		}
	}))
	s.EnableHTTP2 = true
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func (s *apnsServer) set(status int, reason string) {
	s.mu.Lock()
	s.status, s.reason = status, reason
	s.mu.Unlock()
}

func (s *apnsServer) last() seen {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reqs[len(s.reqs)-1]
}

func newClient(t *testing.T, s *apnsServer, keyPEM []byte, clk *fakeClock) *Client {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	c, err := New(Config{KeyPEM: keyPEM, KeyID: "KEYID12345", TeamID: "TEAM123456", BaseURL: s.URL, RootCAs: pool, Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func verifyJWT(t *testing.T, pub *ecdsa.PublicKey, auth string) (hdr, claims map[string]any) {
	t.Helper()
	tok, ok := strings.CutPrefix(auth, "bearer ")
	if !ok {
		t.Fatalf("authorization = %q", auth)
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("jwt parts = %d", len(parts))
	}
	dec := func(s string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	_ = json.Unmarshal(dec(parts[0]), &hdr)
	_ = json.Unmarshal(dec(parts[1]), &claims)
	sig := dec(parts[2])
	if len(sig) != 64 {
		t.Fatalf("sig len %d", len(sig))
	}
	h := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("jwt signature does not verify")
	}
	return hdr, claims
}

func note() Notification {
	return Notification{Token: "abcdef0123", Env: "production", Topic: "com.leros1337.silo", CollapseID: "req-1", Payload: []byte(`{"aps":{}}`)}
}

func TestSendHTTP2HeadersAndJWT(t *testing.T) {
	key, keyPEM := testKey(t)
	s := newServer(t)
	clk := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	c := newClient(t, s, keyPEM, clk)
	res, err := c.Send(context.Background(), note())
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != 200 || res.APNsID != "11111111-2222-3333-4444-555555555555" || res.Outcome() != OK {
		t.Fatalf("result %+v", res)
	}
	r := s.last()
	if r.proto != 2 {
		t.Fatalf("request used HTTP/%d, want HTTP/2", r.proto)
	}
	if r.path != "/3/device/abcdef0123" {
		t.Fatalf("path %q", r.path)
	}
	want := map[string]string{
		"apns-topic": "com.leros1337.silo", "apns-push-type": "alert", "apns-priority": "10",
		"apns-expiration": "1800000060", "apns-collapse-id": "req-1", "content-type": "application/json",
	}
	for k, v := range want {
		if got := r.header.Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	if string(r.payload) != `{"aps":{}}` {
		t.Fatalf("payload %q", r.payload)
	}
	hdr, claims := verifyJWT(t, &key.PublicKey, r.header.Get("authorization"))
	if hdr["alg"] != "ES256" || hdr["kid"] != "KEYID12345" {
		t.Fatalf("jwt header %v", hdr)
	}
	if claims["iss"] != "TEAM123456" || claims["iat"] != float64(1_800_000_000) {
		t.Fatalf("jwt claims %v", claims)
	}
}

func TestJWTCachedAndRefreshed(t *testing.T) {
	_, keyPEM := testKey(t)
	s := newServer(t)
	clk := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	c := newClient(t, s, keyPEM, clk)
	send := func() string {
		if _, err := c.Send(context.Background(), note()); err != nil {
			t.Fatal(err)
		}
		return s.last().header.Get("authorization")
	}
	a := send()
	clk.Add(49 * time.Minute)
	if b := send(); b != a {
		t.Fatal("JWT not cached for 49 minutes")
	}
	clk.Add(2 * time.Minute)
	if c := send(); c == a {
		t.Fatal("JWT not refreshed after 51 minutes")
	}
}

func TestProviderTokenErrorResetsCache(t *testing.T) {
	_, keyPEM := testKey(t)
	s := newServer(t)
	clk := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	c := newClient(t, s, keyPEM, clk)
	s.set(403, "ExpiredProviderToken")
	res, err := c.Send(context.Background(), note())
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome() != Failed || res.Reason != "ExpiredProviderToken" {
		t.Fatalf("result %+v", res)
	}
	a := s.last().header.Get("authorization")
	s.set(200, "")
	_, _ = c.Send(context.Background(), note())
	if s.last().header.Get("authorization") == a {
		t.Fatal("JWT reused after ExpiredProviderToken")
	}
}

func TestStatusMapping(t *testing.T) {
	_, keyPEM := testKey(t)
	s := newServer(t)
	clk := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	c := newClient(t, s, keyPEM, clk)
	cases := []struct {
		status int
		reason string
		want   Outcome
	}{
		{410, "Unregistered", TokenGone},
		{400, "BadDeviceToken", TokenGone},
		{400, "DeviceTokenNotForTopic", Failed},
		{413, "PayloadTooLarge", TooLarge},
		{429, "TooManyRequests", Failed},
		{500, "InternalServerError", Failed},
		{503, "ServiceUnavailable", Failed},
	}
	for _, tc := range cases {
		s.set(tc.status, tc.reason)
		res, err := c.Send(context.Background(), note())
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != tc.status || res.Reason != tc.reason || res.Outcome() != tc.want {
			t.Errorf("%d %s: got %+v outcome %v, want %v", tc.status, tc.reason, res, res.Outcome(), tc.want)
		}
	}
}

func TestTransportError(t *testing.T) {
	_, keyPEM := testKey(t)
	s := newServer(t)
	clk := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	c := newClient(t, s, keyPEM, clk)
	s.Close()
	if _, err := c.Send(context.Background(), note()); err == nil {
		t.Fatal("expected transport error")
	}
}

func TestBaseURLByEnvironment(t *testing.T) {
	_, keyPEM := testKey(t)
	c, err := New(Config{KeyPEM: keyPEM, KeyID: "k", TeamID: "t"})
	if err != nil {
		t.Fatal(err)
	}
	if got := c.base("production"); got != "https://api.push.apple.com" {
		t.Fatalf("production base %q", got)
	}
	if got := c.base("development"); got != "https://api.sandbox.push.apple.com" {
		t.Fatalf("development base %q", got)
	}
	c2, _ := New(Config{KeyPEM: keyPEM, KeyID: "k", TeamID: "t", BaseURL: "http://127.0.0.1:9/"})
	if got := c2.base("development"); got != "http://127.0.0.1:9" {
		t.Fatalf("override base %q", got)
	}
}

func TestNewRejectsBadKey(t *testing.T) {
	if _, err := New(Config{KeyPEM: []byte("nope"), KeyID: "k", TeamID: "t"}); err == nil {
		t.Fatal("accepted garbage key")
	}
	_, keyPEM := testKey(t)
	if _, err := New(Config{KeyPEM: keyPEM, TeamID: "t"}); err == nil {
		t.Fatal("accepted missing key id")
	}
	// Escaped newlines (as in env vars) are accepted.
	esc := strings.ReplaceAll(string(keyPEM), "\n", `\n`)
	if _, err := New(Config{KeyPEM: []byte(esc), KeyID: "k", TeamID: "t"}); err != nil {
		t.Fatalf("escaped PEM: %v", err)
	}
}

func TestBuildPayload(t *testing.T) {
	got, err := BuildPayload("silo", json.RawMessage(`{"v":1,"id":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"aps":{"alert":{"title":"Silo","body":"Signature request — tap to review"},"mutable-content":1,"interruption-level":"time-sensitive","sound":"default","thread-id":"silo"},"silo":{"v":1,"id":"x"}}`
	if string(got) != want {
		t.Fatalf("payload\n got %s\nwant %s", got, want)
	}
	got, _ = BuildPayload("silo_fetch", map[string]int{"v": 1})
	if !strings.HasSuffix(string(got), `"silo_fetch":{"v":1}}`) {
		t.Fatalf("fetch payload %s", got)
	}
}

func TestBackgroundPush(t *testing.T) {
	_, keyPEM := testKey(t)
	s := newServer(t)
	clk := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	c := newClient(t, s, keyPEM, clk)
	n := note()
	n.PushType, n.Priority, n.Expiration, n.CollapseID = "background", 5, 120*time.Second, ""
	if _, err := c.Send(context.Background(), n); err != nil {
		t.Fatal(err)
	}
	h := s.last().header
	if h.Get("apns-push-type") != "background" || h.Get("apns-priority") != "5" || h.Get("apns-expiration") != "1800000120" {
		t.Fatalf("headers %v", h)
	}
	if _, ok := h["Apns-Collapse-Id"]; ok {
		t.Fatal("collapse id sent for empty CollapseID")
	}
}

func TestClaimPayload(t *testing.T) {
	got := string(ClaimPayload("AAAAAAAAAAAAAAAAAAAAAA"))
	want := `{"aps":{"content-available":1},"silo_claim":{"nonce":"AAAAAAAAAAAAAAAAAAAAAA"}}`
	if got != want {
		t.Fatalf("got %s", got)
	}
}
