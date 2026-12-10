package relaytest

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/leros1337/silo/proto/go/proto"
	"github.com/leros1337/silo/proto/go/relayapi"
)

func (s *suite) testHealth(t *testing.T) {
	r := s.do(t, nil, "GET", "/v1/health", nil)
	expect(t, r, http.StatusOK, "GET /v1/health")
	var h map[string]any
	r.decode(t, &h)
	if h["ok"] != true {
		t.Fatalf(`health body %s, want {"ok":true}`, r.body)
	}
	expect(t, s.do(t, nil, "GET", "/v1/no-such-endpoint", nil), http.StatusNotFound, "unknown path")
}

func (s *suite) testInfo(t *testing.T) {
	r := s.do(t, nil, "GET", "/v1/info", nil)
	expect(t, r, http.StatusOK, "GET /v1/info")
	var raw map[string]json.RawMessage
	r.decode(t, &raw)
	if string(raw["apns_topics"]) == "" || string(raw["apns_topics"])[0] != '[' {
		t.Fatalf("apns_topics must be a JSON array, got %s", raw["apns_topics"])
	}
	var in relayapi.Info
	r.decode(t, &in)
	if in.V != 1 || in.Impl == "" || in.Version == "" {
		t.Fatalf("info v/impl/version: %+v", in)
	}
	if in.Mode != s.tg.Mode || in.Push != s.tg.Push {
		t.Fatalf("info mode=%q push=%q, target says mode=%q push=%q", in.Mode, in.Push, s.tg.Mode, s.tg.Push)
	}
	if (in.Push == relayapi.PushUpstream) != (in.Upstream != "") {
		t.Fatalf("info upstream=%q must be set exactly when push = upstream", in.Upstream)
	}
	if in.StashTTL != 120 {
		t.Fatalf("stash_ttl = %d, want 120", in.StashTTL)
	}
	if s.pushes() && len(in.APNsTopics) == 0 {
		t.Fatal("a relay that pushes must report apns_topics")
	}
	s.info = in
	if len(in.APNsTopics) > 0 {
		s.topic = in.APNsTopics[0]
	} else {
		s.topic = DefaultTopic
	}
}

type authCase struct {
	name   string
	method string
	path   string
	body   []byte
	signer *proto.Identity
}

func (s *suite) authEndpoints(t *testing.T) []authCase {
	phone := newIdentity(t)
	desktop := s.desktop(t)
	stashID := proto.RandomID()
	_, env := s.envelope(proto.KindSignRequest, desktop.ID(), phone.ID(), 64)
	push := pushBody(t, phone.ID(), grant(t, phone, desktop.ID(), s.now()), env, nil)
	reg := mustJSON(t, registration(randomToken(), s.topic))
	return []authCase{
		{"register", "POST", "/v1/phones", reg, phone},
		{"delete phone", "DELETE", "/v1/phones", nil, phone},
		{"revoke", "POST", "/v1/phones/revoke", mustJSON(t, relayapi.Revoke{Desktop: desktop.ID(), Before: s.now().Unix()}), phone},
		{"claim", "POST", "/v1/phones/claim", reg, phone},
		{"claim confirm", "POST", "/v1/phones/claim/confirm", []byte(`{"nonce":"AAAAAAAAAAAAAAAAAAAAAA"}`), phone},
		{"push", "POST", "/v1/push", push, desktop},
		{"stash put", "PUT", "/v1/relay/" + desktop.ID() + "/stash/" + stashID, env, desktop},
		{"websocket", "GET", "/v1/relay/" + desktop.ID() + "/ws", nil, desktop},
		{"status", "GET", "/v1/relay/" + desktop.ID() + "/status", nil, phone},
	}
}

// testAuth: every authentication failure is the same 401
// {"error":"unauthorized"} (§6.2).
func (s *suite) testAuth(t *testing.T) {
	other := newIdentity(t)
	for _, ep := range s.authEndpoints(t) {
		t.Run(ep.name, func(t *testing.T) {
			now := s.now()
			good := func() httpHeader { return httpHeader(signedHeaders(t, ep.signer, ep.method, ep.path, ep.body, now)) }
			altMethod := "POST"
			if ep.method == "POST" {
				altMethod = "PUT"
			}
			variants := map[string]httpHeader{
				"no headers":            nil,
				"missing signature":     good().without(relayapi.HeaderSignature),
				"missing key":           good().without(relayapi.HeaderKey),
				"missing timestamp":     good().without(relayapi.HeaderTimestamp),
				"signed other body":     httpHeader(signedHeaders(t, ep.signer, ep.method, ep.path, []byte(`{"x":1}`), now)),
				"signed other path":     httpHeader(signedHeaders(t, ep.signer, ep.method, ep.path+"x", ep.body, now)),
				"signed other method":   httpHeader(signedHeaders(t, ep.signer, altMethod, ep.path, ep.body, now)),
				"stale timestamp":       httpHeader(signedHeaders(t, ep.signer, ep.method, ep.path, ep.body, now.Add(-2*time.Minute))),
				"future timestamp":      httpHeader(signedHeaders(t, ep.signer, ep.method, ep.path, ep.body, now.Add(2*time.Minute))),
				"key of another device": good().with(relayapi.HeaderKey, proto.EncodeB64(other.SigPublic())),
				"device of another key": good().with(relayapi.HeaderDevice, other.ID()),
				"garbage signature":     good().with(relayapi.HeaderSignature, "!!not-base64!!"),
				"short signature":       good().with(relayapi.HeaderSignature, proto.EncodeB64(make([]byte, 32))),
				"zero signature":        good().with(relayapi.HeaderSignature, proto.EncodeB64(make([]byte, 64))),
				"non-numeric timestamp": good().with(relayapi.HeaderTimestamp, "soon"),
			}
			for name, hdr := range variants {
				expectUnauthorized(t, s.send(t, ep.method, ep.path, ep.body, http.Header(hdr)), name)
			}
		})
	}
}

type httpHeader http.Header

func (h httpHeader) without(k string) httpHeader { http.Header(h).Del(k); return h }
func (h httpHeader) with(k, v string) httpHeader { http.Header(h).Set(k, v); return h }

func (s *suite) testRegistration(t *testing.T) {
	if !s.pushes() {
		r := s.do(t, newIdentity(t), "POST", "/v1/phones", mustJSON(t, registration(randomToken(), DefaultTopic)))
		expect(t, r, http.StatusUnprocessableEntity, "register on a push = none relay (no topics)")
		return
	}
	p1, p2, p3 := newIdentity(t), newIdentity(t), newIdentity(t)
	t1, t2 := randomToken(), randomToken()

	s.register(t, p1, t1)
	// Refresh with a new token and environment (TOFU: same key, same id).
	reg := registration(t2, s.topic)
	reg.Env = "development"
	expect(t, s.do(t, p1, "POST", "/v1/phones", mustJSON(t, reg)), http.StatusOK, "refresh with new token")
	expect(t, s.do(t, p1, "POST", "/v1/phones", mustJSON(t, reg)), http.StatusOK, "idempotent refresh")

	expect(t, s.do(t, p2, "POST", "/v1/phones", mustJSON(t, registration(t2, s.topic))), http.StatusConflict,
		"token held by another phone")
	s.register(t, p2, t1) // released by p1's refresh

	expect(t, s.do(t, p3, "POST", "/v1/phones", mustJSON(t, registration(randomToken(), UnknownTopic))),
		http.StatusUnprocessableEntity, "unknown topic")

	bad := map[string]relayapi.PhoneRegistration{
		"non-hex token": {Token: "zz" + randomToken()[2:], Env: "production", Topic: s.topic},
		"short token":   {Token: "abcd", Env: "production", Topic: s.topic},
		"bad env":       {Token: randomToken(), Env: "staging", Topic: s.topic},
	}
	for name, b := range bad {
		expect(t, s.do(t, p3, "POST", "/v1/phones", mustJSON(t, b)), http.StatusBadRequest, name)
	}
	expect(t, s.do(t, p3, "POST", "/v1/phones", []byte(`{"token":`)), http.StatusBadRequest, "malformed JSON")

	// Revocation and deletion need a registration (§6.2: 404 otherwise).
	rv := mustJSON(t, relayapi.Revoke{Desktop: newIdentity(t).ID(), Before: s.now().Unix() + 1})
	expect(t, s.do(t, p3, "POST", "/v1/phones/revoke", rv), http.StatusNotFound, "revoke from unregistered phone")
	expect(t, s.do(t, p3, "DELETE", "/v1/phones", nil), http.StatusNotFound, "delete unregistered phone")
	expectBody(t, s.do(t, p2, "POST", "/v1/phones/revoke", rv), http.StatusOK, "revoked", true, "revoke")
	expect(t, s.do(t, p2, "POST", "/v1/phones/revoke", []byte(`{"desktop":"x","before":1}`)), http.StatusBadRequest, "malformed revoke")
	expectBody(t, s.do(t, p2, "DELETE", "/v1/phones", nil), http.StatusOK, "deleted", true, "delete phone")
	expect(t, s.do(t, p2, "DELETE", "/v1/phones", nil), http.StatusNotFound, "delete again")
	s.register(t, p3, t1) // the deleted phone's token is free
}

func (s *suite) lastAPNs(t testing.TB, token string) APNsRequest {
	t.Helper()
	reqs := s.apns.Requests(token)
	if len(reqs) == 0 {
		t.Fatalf("mock APNs received nothing for token %s…", token[:8])
	}
	return reqs[len(reqs)-1]
}

func (s *suite) checkAPNsCommon(t testing.TB, r APNsRequest, pushType, priority string) {
	t.Helper()
	if r.JWTError != "" {
		t.Fatalf("provider JWT: %s", r.JWTError)
	}
	if s.tg.APNsTLS && r.Proto != 2 {
		t.Fatalf("APNs request used HTTP/%d, want HTTP/2", r.Proto)
	}
	if got := r.Header.Get("apns-topic"); got != s.topic {
		t.Fatalf("apns-topic = %q, want %q", got, s.topic)
	}
	if got := r.Header.Get("apns-push-type"); got != pushType {
		t.Fatalf("apns-push-type = %q, want %q", got, pushType)
	}
	if got := r.Header.Get("apns-priority"); got != priority {
		t.Fatalf("apns-priority = %q, want %q", got, priority)
	}
}

// testClaim covers §6.5 "Reclaiming a token".
func (s *suite) testClaim(t *testing.T) {
	if !s.pushes() {
		t.Skip("push = none")
	}
	holder, claimer, stranger := newIdentity(t), newIdentity(t), newIdentity(t)
	token := randomToken()
	s.register(t, holder, token)
	body := mustJSON(t, registration(token, s.topic))
	expect(t, s.do(t, claimer, "POST", "/v1/phones", body), http.StatusConflict, "register held token")

	expect(t, s.do(t, claimer, "POST", "/v1/phones/claim", mustJSON(t, registration(token, UnknownTopic))),
		http.StatusUnprocessableEntity, "claim with unknown topic")
	expect(t, s.do(t, claimer, "POST", "/v1/phones/claim", mustJSON(t, registration("xyz", s.topic))),
		http.StatusBadRequest, "claim with malformed token")

	before := len(s.apns.Requests(token))
	expectBody(t, s.do(t, claimer, "POST", "/v1/phones/claim", body), http.StatusAccepted, "claim", "sent", "claim")
	if n := len(s.apns.Requests(token)); n != before+1 {
		t.Fatalf("claim sent %d APNs requests, want 1", n-before)
	}
	r := s.lastAPNs(t, token)
	s.checkAPNsCommon(t, r, "background", "5")
	var payload struct {
		APS       map[string]any    `json:"aps"`
		SiloClaim map[string]string `json:"silo_claim"`
	}
	if err := json.Unmarshal(r.Payload, &payload); err != nil {
		t.Fatalf("claim payload: %v", err)
	}
	if len(payload.APS) != 1 || payload.APS["content-available"] != float64(1) {
		t.Fatalf(`claim aps = %v, want {"content-available":1}`, payload.APS)
	}
	nonce := payload.SiloClaim["nonce"]
	if raw, err := proto.DecodeB64(nonce); err != nil || len(raw) != 16 {
		t.Fatalf("silo_claim.nonce %q is not b64u of 16 bytes", nonce)
	}

	confirm := func(n string) []byte { return mustJSON(t, map[string]string{"nonce": n}) }
	expect(t, s.do(t, claimer, "POST", "/v1/phones/claim/confirm", confirm(proto.RandomID())), http.StatusForbidden, "wrong nonce")
	expect(t, s.do(t, stranger, "POST", "/v1/phones/claim/confirm", confirm(nonce)), http.StatusForbidden, "foreign phone")
	expectBody(t, s.do(t, claimer, "POST", "/v1/phones/claim/confirm", confirm(nonce)), http.StatusOK, "registered", true, "confirm")

	// The token moved: the old holder's registration is gone.
	expect(t, s.do(t, holder, "POST", "/v1/phones", body), http.StatusConflict, "old holder re-registering")
	expect(t, s.do(t, holder, "DELETE", "/v1/phones", nil), http.StatusNotFound, "old holder registration")
	s.register(t, claimer, token)
	if s.tg.Push == relayapi.PushDirect || s.tg.Push == relayapi.PushUpstream {
		desktop := s.desktop(t)
		_, env := s.envelope(proto.KindSignRequest, desktop.ID(), claimer.ID(), 64)
		expect(t, s.do(t, desktop, "POST", "/v1/push", pushBody(t, claimer.ID(), grant(t, claimer, desktop.ID(), s.now()), env, nil)),
			http.StatusOK, "push to the claimed token")
		if got := s.lastAPNs(t, token).Header.Get("apns-push-type"); got != "alert" {
			t.Fatalf("push after claim went out as %q", got)
		}
	}

	t.Run("free or own token registers directly", func(t *testing.T) {
		p := newIdentity(t)
		free := randomToken()
		n := len(s.apns.Requests(free))
		expectBody(t, s.do(t, p, "POST", "/v1/phones/claim", mustJSON(t, registration(free, s.topic))), http.StatusOK,
			"registered", true, "claim of a free token")
		expectBody(t, s.do(t, p, "POST", "/v1/phones/claim", mustJSON(t, registration(free, s.topic))), http.StatusOK,
			"registered", true, "claim of own token")
		if len(s.apns.Requests(free)) != n {
			t.Fatal("claim of a free / own token sent a push")
		}
		expect(t, s.do(t, newIdentity(t), "POST", "/v1/phones", mustJSON(t, registration(free, s.topic))), http.StatusConflict,
			"token registered by the claim")
	})

	t.Run("apns 410 unregisters stale holder", func(t *testing.T) {
		stale, fresh := newIdentity(t), newIdentity(t)
		dead := randomToken()
		s.register(t, stale, dead)
		s.apns.Respond(dead, http.StatusGone, "Unregistered")
		expect(t, s.do(t, fresh, "POST", "/v1/phones/claim", mustJSON(t, registration(dead, s.topic))), http.StatusGone,
			"claim push answered 410")
		s.apns.Respond(dead, http.StatusOK, "")
		expect(t, s.do(t, stale, "DELETE", "/v1/phones", nil), http.StatusNotFound, "stale holder after 410")
		s.register(t, fresh, dead)
	})

	t.Run("expired", func(t *testing.T) {
		if s.tg.Advance == nil {
			t.Skip("target cannot fast-forward time")
		}
		late := newIdentity(t)
		expectBody(t, s.do(t, late, "POST", "/v1/phones/claim", body), http.StatusAccepted, "claim", "sent", "claim")
		var p struct {
			SiloClaim map[string]string `json:"silo_claim"`
		}
		_ = json.Unmarshal(s.lastAPNs(t, token).Payload, &p)
		s.tg.Advance(121 * time.Second)
		expect(t, s.do(t, late, "POST", "/v1/phones/claim/confirm", confirm(p.SiloClaim["nonce"])), http.StatusForbidden, "expired nonce")
		expect(t, s.do(t, late, "POST", "/v1/phones", body), http.StatusConflict, "token still held after failed claim")
	})
}
