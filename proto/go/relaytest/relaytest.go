// Package relaytest is the black-box conformance suite for Silo relays
// (PROTOCOL.md §6.2–§6.7). Both implementations, the Cloudflare Worker
// (relay/) and relayd (relayd/), must pass it.
//
// # Harness contract
//
// Run starts a mock APNs server first, then calls Target.Start with a Setup
// describing it. The harness must make the relay under test:
//
//   - send every APNs request (both development and production tokens) to
//     Setup.APNsURL + "/3/device/" + token, trusting Setup.APNsRootCAs when
//     the mock serves TLS (Target.APNsTLS);
//   - sign provider JWTs with Setup.APNsKeyPEM / APNsKeyID / APNsTeamID
//     (the mock verifies them);
//   - accept Setup.Topic as an APNs topic (push = direct);
//   - in private mode, allowlist Setup.AllowedDesktops;
//   - use limits that the suite's traffic does not hit by accident (see
//     Limits), or report low ones in Target.Limits so they are probed.
//
// Start returns the relay's base URL. For an in-process relay, Start builds
// it from Setup (see relayd/internal/server/conformance_test.go). For a
// relay started elsewhere all fixtures are deterministic: configure the
// relay before the run (cmd/relaytest-env prints the values), point its
// APNs URL at a fixed address, and let Start just return the URL.
// TestExternal does exactly that from environment variables. For the
// Worker (from proto/go):
//
//	go run ./relaytest/cmd/relaytest-env -format worker -apns-addr 127.0.0.1:8444 > ../../relay/.dev.vars
//	(cd ../../relay && bunx wrangler dev --local --ip 127.0.0.1 --port 8787 --persist-to .wrangler/conformance) &
//	SILO_CONFORMANCE_URL=http://127.0.0.1:8787 SILO_CONFORMANCE_APNS_ADDR=127.0.0.1:8444 \
//	    go test ./relaytest -run External -v
//
// The .dev.vars it writes set APNS_HOST=http://127.0.0.1:8444, the fixture
// APNs signing key, the topic pro.neechan.silo, and LIMIT_UNAUTH_IP=off,
// LIMIT_REGISTER_IP=off. Add -private (and SILO_CONFORMANCE_MODE=private)
// for the allowlist. With --persist-to, delete the directory between runs
// so registrations from a previous run don't linger.
package relaytest

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
	"github.com/leros1337/silo/proto/go/relayapi"
)

// Target describes the relay under test and its capabilities.
type Target struct {
	// Start configures / starts the relay so that it uses the suite's
	// fixtures (see the package documentation) and returns its base URL,
	// e.g. "http://127.0.0.1:8787". It is called once per Run, after the
	// mock APNs server is listening. Use t.Cleanup to stop the relay.
	Start func(t testing.TB, s Setup) (baseURL string)

	// Mode and Push are what the relay is configured with; the suite
	// checks them against GET /v1/info and picks the subtests.
	Mode string // relayapi.ModePublic | relayapi.ModePrivate
	Push string // relayapi.PushDirect | PushUpstream | PushNone

	// APNsTLS serves the mock APNs over TLS with HTTP/2 (the relay must
	// trust Setup.APNsRootCAs). Otherwise it is plain HTTP/1.1.
	APNsTLS bool
	// APNsAddr is the mock APNs listen address (default "127.0.0.1:0").
	// Set it when the relay was configured before the run.
	APNsAddr string

	// Now is the relay's clock, used to sign requests. Default time.Now.
	Now func() time.Time
	// Advance, if set, moves the relay's clock forward. It enables the
	// stash TTL and claim expiry subtests.
	Advance func(time.Duration)

	// Limits names the configured limits the suite should probe.
	Limits Limits

	// Client is used for all requests (default: 15 s timeout).
	Client *http.Client
}

// Setup is what the suite hands to Target.Start.
type Setup struct {
	// APNsURL is the mock APNs base URL (no trailing slash).
	APNsURL string
	// APNsRootCAs trusts the mock's certificate; nil when it is plain HTTP.
	APNsRootCAs *x509.CertPool
	// The provider key: APNsKeyPEM(), APNsKeyID, APNsTeamID.
	APNsKeyPEM []byte
	APNsKeyID  string
	APNsTeamID string
	// Topic must be accepted by a direct-mode relay (DefaultTopic).
	Topic string
	// AllowedDesktops must be allowlisted in private mode
	// (AllowedDesktopIDs()).
	AllowedDesktops []string
}

// Limits are the bursts of the target's §6.6 limits that the suite should
// probe for a 429 with Retry-After. Zero skips a probe. A probe sends up to
// 2*burst+5 requests from fresh identities, after all other subtests, with
// the per-IP probes last.
//
// The functional subtests themselves need, from one client IP: about 60
// phone registrations / revocations / deletions / claims, and up to a few
// hundred unauthenticated relay POST / stash GET requests (the WebSocket
// subtests poll); per desktop up to 17 stash PUTs, 3 WebSocket connects and
// 25 pushes; per phone 3 claims. Configure at least that much (or turn the
// per-IP limits off), or the probes' bursts, whichever is higher.
type Limits struct {
	PushPerDesktop       int
	StashPerDesktop      int
	WSPerDesktop         int
	ClaimsPerPhone       int
	StatusPerDevice      int
	RegistrationsPerIP   int
	UnauthenticatedPerIP int
}

// Run runs the conformance suite against target.
func Run(t *testing.T, target Target) {
	if target.Start == nil {
		t.Fatal("relaytest: Target.Start is required")
	}
	if target.Now == nil {
		target.Now = time.Now
	}
	if target.Client == nil {
		target.Client = &http.Client{Timeout: 15 * time.Second}
	}
	addr := target.APNsAddr
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	mock, err := NewMockAPNs(addr, target.APNsTLS, target.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mock.Close)
	setup := Setup{
		APNsURL: mock.URL(), APNsRootCAs: mock.RootCAs(), APNsKeyPEM: APNsKeyPEM(),
		APNsKeyID: APNsKeyID, APNsTeamID: APNsTeamID, Topic: DefaultTopic,
	}
	if target.Mode == relayapi.ModePrivate {
		setup.AllowedDesktops = AllowedDesktopIDs()
	}
	base := strings.TrimRight(target.Start(t, setup), "/")
	s := &suite{tg: target, base: base, apns: mock, client: target.Client}

	t.Run("health", s.testHealth)
	if !t.Run("info", s.testInfo) {
		t.Fatal("relaytest: /v1/info does not match the target description; stopping")
	}
	t.Run("auth", s.testAuth)
	t.Run("registration", s.testRegistration)
	t.Run("claim", s.testClaim)
	t.Run("push", s.testPush)
	t.Run("private", s.testPrivate)
	t.Run("websocket", s.testWebSocket)
	t.Run("stash", s.testStash)
	t.Run("status", s.testStatus)
	t.Run("ratelimits", s.testRateLimits)
}

type suite struct {
	tg     Target
	base   string
	apns   *MockAPNs
	client *http.Client
	info   relayapi.Info
	topic  string

	mu          sync.Mutex
	nextDesktop int
}

func (s *suite) now() time.Time { return s.tg.Now() }

func (s *suite) pushes() bool {
	return s.tg.Push == relayapi.PushDirect || s.tg.Push == relayapi.PushUpstream
}

func newIdentity(t testing.TB) *proto.Identity {
	t.Helper()
	id, err := proto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// desktop returns an identity the relay accepts as a desktop: allowlisted
// fixtures in private mode, fresh random ones otherwise.
func (s *suite) desktop(t testing.TB) *proto.Identity {
	t.Helper()
	if s.tg.Mode != relayapi.ModePrivate {
		return newIdentity(t)
	}
	s.mu.Lock()
	i := s.nextDesktop
	s.nextDesktop++
	s.mu.Unlock()
	if i >= AllowedDesktopCount {
		t.Fatal("relaytest: ran out of allowlisted desktop identities")
	}
	return AllowedDesktop(i)
}

func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

type response struct {
	status int
	header http.Header
	body   []byte
}

func (r response) decode(t testing.TB, v any) {
	t.Helper()
	if err := json.Unmarshal(r.body, v); err != nil {
		t.Fatalf("response body is not the expected JSON: %v: %s", err, truncate(r.body))
	}
}

func truncate(b []byte) string {
	if len(b) > 300 {
		return string(b[:300]) + "…"
	}
	return string(b)
}

func signedHeaders(t testing.TB, id *proto.Identity, method, path string, body []byte, at time.Time) http.Header {
	t.Helper()
	r, err := http.NewRequest(method, "http://relay"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := relayapi.Sign(r, id, body, at); err != nil {
		t.Fatal(err)
	}
	return r.Header
}

// send performs a request with hdr (may be nil).
func (s *suite) send(t testing.TB, method, path string, body []byte, hdr http.Header) response {
	t.Helper()
	req, err := http.NewRequest(method, s.base+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return response{status: resp.StatusCode, header: resp.Header, body: b}
}

// do sends a request signed by id (unsigned if id is nil).
func (s *suite) do(t testing.TB, id *proto.Identity, method, path string, body []byte) response {
	t.Helper()
	var hdr http.Header
	if id != nil {
		hdr = signedHeaders(t, id, method, path, body, s.now())
	}
	return s.send(t, method, path, body, hdr)
}

// expect asserts the status; every non-2xx answer must be a JSON object
// with a string "error".
func expect(t testing.TB, r response, want int, what string) {
	t.Helper()
	if r.status != want {
		t.Fatalf("%s: status %d, want %d (body %s)", what, r.status, want, truncate(r.body))
	}
	if want >= 300 {
		checkErrorBody(t, r, what)
	}
}

func checkErrorBody(t testing.TB, r response, what string) {
	t.Helper()
	var e map[string]any
	if json.Unmarshal(r.body, &e) != nil {
		t.Fatalf("%s: error body is not a JSON object: %s", what, truncate(r.body))
	}
	if msg, ok := e["error"].(string); !ok || msg == "" {
		t.Fatalf(`%s: error body lacks a string "error": %s`, what, truncate(r.body))
	}
}

// expectBody asserts the status and that the JSON body has key == val.
func expectBody(t testing.TB, r response, want int, key string, val any, what string) {
	t.Helper()
	expect(t, r, want, what)
	var m map[string]any
	if json.Unmarshal(r.body, &m) != nil || m[key] != val {
		t.Fatalf("%s: body %s, want %q = %v", what, truncate(r.body), key, val)
	}
}

func expectUnauthorized(t testing.TB, r response, what string) {
	t.Helper()
	if r.status != http.StatusUnauthorized {
		t.Fatalf("%s: status %d, want 401 (body %s)", what, r.status, truncate(r.body))
	}
	var e map[string]any
	if json.Unmarshal(r.body, &e) != nil || len(e) != 1 || e["error"] != "unauthorized" {
		t.Fatalf(`%s: body %s, want exactly {"error":"unauthorized"}`, what, truncate(r.body))
	}
}

func expectRetryAfter(t testing.TB, r response, what string) {
	t.Helper()
	n, err := strconv.Atoi(r.header.Get("Retry-After"))
	if err != nil || n < 1 {
		t.Fatalf("%s: 429 without a Retry-After of whole seconds >= 1 (got %q)", what, r.header.Get("Retry-After"))
	}
}

func mustJSON(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// envelope builds a structurally valid (not decryptable) envelope.
func (s *suite) envelope(kind proto.Kind, from, to string, ctLen int) (proto.Envelope, []byte) {
	ct := make([]byte, ctLen)
	enc := make([]byte, 65)
	sig := make([]byte, 64)
	_, _ = rand.Read(ct)
	_, _ = rand.Read(enc)
	_, _ = rand.Read(sig)
	e := proto.Envelope{V: 1, Kind: kind, From: from, To: to, ID: proto.RandomID(), TS: s.now().Unix(), Enc: enc, CT: ct, Sig: sig}
	b, _ := json.Marshal(e)
	return e, b
}

func registration(token, topic string) relayapi.PhoneRegistration {
	return relayapi.PhoneRegistration{Token: token, Env: "production", Topic: topic}
}

// register registers phone with token and asserts 200.
func (s *suite) register(t testing.TB, phone *proto.Identity, token string) {
	t.Helper()
	r := s.do(t, phone, "POST", "/v1/phones", mustJSON(t, registration(token, s.topic)))
	expect(t, r, http.StatusOK, "register phone")
	var out map[string]any
	r.decode(t, &out)
	if out["registered"] != true {
		t.Fatalf(`register phone: body %s, want {"registered":true}`, r.body)
	}
}

func grant(t testing.TB, phone *proto.Identity, desktop string, iat time.Time) msg.Grant {
	t.Helper()
	g, err := msg.SignGrant(phone, desktop, iat)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// pushBody renders POST /v1/push with a raw envelope and/or fetch.
func pushBody(t testing.TB, phone string, g msg.Grant, env []byte, fetch *msg.Fetch) []byte {
	t.Helper()
	m := map[string]any{"phone": phone, "grant": g}
	if env != nil {
		m["envelope"] = json.RawMessage(env)
	}
	if fetch != nil {
		m["fetch"] = fetch
	}
	return mustJSON(t, m)
}

func ctx(t testing.TB) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return c
}

func eventually(t testing.TB, what string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !fn() {
		if time.Now().After(deadline) {
			t.Fatalf("%s: timed out", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
