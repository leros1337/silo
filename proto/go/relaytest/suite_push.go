package relaytest

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
	"github.com/leros1337/silo/proto/go/relayapi"
)

var wantAPS = map[string]any{
	"alert":              map[string]any{"title": "Silo", "body": "Signature request — tap to review"},
	"mutable-content":    float64(1),
	"interruption-level": "time-sensitive",
	"sound":              "default",
	"thread-id":          "silo",
}

func jsonValue(t testing.TB, raw []byte) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("not JSON: %v: %s", err, truncate(raw))
	}
	return v
}

// checkAlertPush verifies the §6.2 APNs request for a push.
func (s *suite) checkAlertPush(t testing.TB, r APNsRequest, key string, value []byte, collapseID string) {
	t.Helper()
	s.checkAPNsCommon(t, r, "alert", "10")
	if got := r.Header.Get("apns-collapse-id"); got != collapseID {
		t.Fatalf("apns-collapse-id = %q, want %q", got, collapseID)
	}
	exp, err := strconv.ParseInt(r.Header.Get("apns-expiration"), 10, 64)
	now := s.now().Unix()
	if err != nil || exp < now+30 || exp > now+90 {
		t.Fatalf("apns-expiration = %q, want about now+60 (%d)", r.Header.Get("apns-expiration"), now+60)
	}
	if len(r.Payload) > relayapi.MaxAPNsPayload {
		t.Fatalf("APNs payload is %d bytes", len(r.Payload))
	}
	var p map[string]json.RawMessage
	if err := json.Unmarshal(r.Payload, &p); err != nil {
		t.Fatalf("APNs payload: %v", err)
	}
	if len(p) != 2 {
		t.Fatalf("APNs payload keys: want aps and %s only, got %s", key, truncate(r.Payload))
	}
	if got := jsonValue(t, p["aps"]); !reflect.DeepEqual(got, wantAPS) {
		t.Fatalf("aps = %v, want %v", got, wantAPS)
	}
	if got, want := jsonValue(t, p[key]), jsonValue(t, value); !reflect.DeepEqual(got, want) {
		t.Fatalf("payload %s = %v, want %v", key, got, want)
	}
}

func (s *suite) testPush(t *testing.T) {
	desktop := s.desktop(t)
	if !s.pushes() {
		phone := newIdentity(t)
		_, env := s.envelope(proto.KindSignRequest, desktop.ID(), phone.ID(), 64)
		expect(t, s.do(t, desktop, "POST", "/v1/push", pushBody(t, phone.ID(), grant(t, phone, desktop.ID(), s.now()), env, nil)),
			http.StatusServiceUnavailable, "push on a push = none relay")
		return
	}
	phone := newIdentity(t)
	token := randomToken()
	s.register(t, phone, token)
	g := grant(t, phone, desktop.ID(), s.now().Add(-time.Minute))
	post := func(id *proto.Identity, body []byte) response { return s.do(t, id, "POST", "/v1/push", body) }

	t.Run("inline envelope", func(t *testing.T) {
		e, env := s.envelope(proto.KindSignRequest, desktop.ID(), phone.ID(), 512)
		r := post(desktop, pushBody(t, phone.ID(), g, env, nil))
		expect(t, r, http.StatusOK, "push")
		var res relayapi.PushResult
		r.decode(t, &res)
		last := s.lastAPNs(t, token)
		if res.APNsID == "" || res.APNsID != last.APNsID {
			t.Fatalf("apns_id = %q, want the APNs answer %q", res.APNsID, last.APNsID)
		}
		s.checkAlertPush(t, last, "silo", env, e.ID)
	})

	t.Run("fetch notice", func(t *testing.T) {
		f := msg.Fetch{V: 1, From: desktop.ID(), To: phone.ID(), ID: proto.RandomID(), Endpoints: []string{"http://100.101.102.103:7465"}, Relay: true}
		expect(t, post(desktop, pushBody(t, phone.ID(), g, nil, &f)), http.StatusOK, "fetch push")
		s.checkAlertPush(t, s.lastAPNs(t, token), "silo_fetch", mustJSON(t, f), f.ID)
	})

	// Every envelope kind a desktop sends to a phone (§3) must be pushable:
	// relays must not lag behind the protocol's kind list.
	t.Run("all desktop-to-phone kinds", func(t *testing.T) {
		for _, kind := range []proto.Kind{proto.KindSignRequest, proto.KindPairAck, proto.KindPairRevoke, proto.KindRelayUpdate} {
			e, env := s.envelope(kind, desktop.ID(), phone.ID(), 128)
			expect(t, post(desktop, pushBody(t, phone.ID(), g, env, nil)), http.StatusOK, "push "+string(kind))
			s.checkAlertPush(t, s.lastAPNs(t, token), "silo", env, e.ID)
		}
	})

	// Every rejection below must not reach APNs.
	n := len(s.apns.Requests(token))
	t.Run("rejections", func(t *testing.T) {
		other := newIdentity(t)
		otherDesktop := s.desktop(t)
		_, env := s.envelope(proto.KindSignRequest, desktop.ID(), phone.ID(), 64)
		_, foreignEnv := s.envelope(proto.KindSignRequest, otherDesktop.ID(), phone.ID(), 64)
		forged := grant(t, other, desktop.ID(), s.now())
		forged.Phone = phone.ID()
		tampered := g
		tampered.IAT++
		badFetch := msg.Fetch{V: 1, From: otherDesktop.ID(), To: phone.ID(), ID: proto.RandomID(), Endpoints: []string{}, Relay: true}
		goodFetch := msg.Fetch{V: 1, From: desktop.ID(), To: phone.ID(), ID: proto.RandomID(), Endpoints: []string{}, Relay: true}
		unregistered := newIdentity(t)
		_, bigEnv := s.envelope(proto.KindSignRequest, desktop.ID(), phone.ID(), 3500)

		cases := []struct {
			name string
			body []byte
			want int
		}{
			{"grant for another desktop", pushBody(t, phone.ID(), grant(t, phone, otherDesktop.ID(), s.now()), env, nil), http.StatusForbidden},
			{"grant for another phone", pushBody(t, phone.ID(), grant(t, other, desktop.ID(), s.now()), env, nil), http.StatusForbidden},
			{"forged grant signature", pushBody(t, phone.ID(), forged, env, nil), http.StatusForbidden},
			{"tampered grant", pushBody(t, phone.ID(), tampered, env, nil), http.StatusForbidden},
			{"envelope from another desktop", pushBody(t, phone.ID(), g, foreignEnv, nil), http.StatusForbidden},
			{"fetch from another desktop", pushBody(t, phone.ID(), g, nil, &badFetch), http.StatusForbidden},
			{"unregistered phone", pushBody(t, unregistered.ID(), grant(t, unregistered, desktop.ID(), s.now()), env, nil), http.StatusNotFound},
			{"envelope and fetch", pushBody(t, phone.ID(), g, env, &goodFetch), http.StatusBadRequest},
			{"neither envelope nor fetch", pushBody(t, phone.ID(), g, nil, nil), http.StatusBadRequest},
			{"malformed JSON", []byte(`{"phone":`), http.StatusBadRequest},
			{"malformed envelope", pushBody(t, phone.ID(), g, []byte(`{"v":1}`), nil), http.StatusBadRequest},
			{"payload over 4096 bytes", pushBody(t, phone.ID(), g, bigEnv, nil), http.StatusRequestEntityTooLarge},
		}
		for _, c := range cases {
			expect(t, post(desktop, c.body), c.want, c.name)
		}
		if got := len(s.apns.Requests(token)); got != n {
			t.Fatalf("rejected pushes reached APNs %d times", got-n)
		}
	})

	t.Run("revocation", func(t *testing.T) {
		before := s.now().Unix() + 1 // what phones send
		expect(t, s.do(t, phone, "POST", "/v1/phones/revoke", mustJSON(t, relayapi.Revoke{Desktop: desktop.ID(), Before: before})),
			http.StatusOK, "revoke")
		_, env := s.envelope(proto.KindSignRequest, desktop.ID(), phone.ID(), 64)
		expect(t, post(desktop, pushBody(t, phone.ID(), g, env, nil)), http.StatusForbidden, "revoked grant")
		expect(t, post(desktop, pushBody(t, phone.ID(), grant(t, phone, desktop.ID(), time.Unix(before-1, 0)), env, nil)),
			http.StatusForbidden, "grant with iat = before - 1")
		// Strict comparison: iat == before is not revoked (re-pairing).
		expect(t, post(desktop, pushBody(t, phone.ID(), grant(t, phone, desktop.ID(), time.Unix(before, 0)), env, nil)),
			http.StatusOK, "grant with iat = before")
		// Revoking one desktop leaves others alone.
		d2 := s.desktop(t)
		_, env2 := s.envelope(proto.KindSignRequest, d2.ID(), phone.ID(), 64)
		expect(t, post(d2, pushBody(t, phone.ID(), grant(t, phone, d2.ID(), s.now().Add(-time.Hour)), env2, nil)),
			http.StatusOK, "other desktop's grant")
	})

	t.Run("apns errors", func(t *testing.T) {
		gonePhone := newIdentity(t)
		goneToken := randomToken()
		s.register(t, gonePhone, goneToken)
		gg := grant(t, gonePhone, desktop.ID(), s.now())
		_, env := s.envelope(proto.KindSignRequest, desktop.ID(), gonePhone.ID(), 64)
		body := pushBody(t, gonePhone.ID(), gg, env, nil)

		s.apns.Respond(goneToken, http.StatusInternalServerError, "InternalServerError")
		expect(t, post(desktop, body), http.StatusBadGateway, "APNs 500")

		s.apns.Respond(goneToken, http.StatusGone, "Unregistered")
		expect(t, post(desktop, body), http.StatusGone, "APNs 410")
		s.apns.Respond(goneToken, http.StatusOK, "")
		expect(t, post(desktop, body), http.StatusNotFound, "push after APNs 410 (registration deleted)")
		s.register(t, gonePhone, goneToken)
		expect(t, post(desktop, body), http.StatusOK, "push after re-registration")
	})

	t.Run("deleted phone", func(t *testing.T) {
		expect(t, s.do(t, phone, "DELETE", "/v1/phones", nil), http.StatusOK, "delete phone")
		_, env := s.envelope(proto.KindSignRequest, desktop.ID(), phone.ID(), 64)
		expect(t, post(desktop, pushBody(t, phone.ID(), g, env, nil)), http.StatusNotFound, "push to deleted phone")
	})
}

// testPrivate: in private mode desktop-authenticated endpoints need the
// allowlist (uniform 401); phones may always register.
func (s *suite) testPrivate(t *testing.T) {
	if s.tg.Mode != relayapi.ModePrivate {
		t.Skip("public relay")
	}
	outsider := newIdentity(t)
	phone := newIdentity(t)
	if s.pushes() {
		s.register(t, phone, randomToken())
	}
	_, env := s.envelope(proto.KindSignRequest, outsider.ID(), phone.ID(), 64)
	expectUnauthorized(t, s.do(t, outsider, "POST", "/v1/push", pushBody(t, phone.ID(), grant(t, phone, outsider.ID(), s.now()), env, nil)),
		"push from a desktop not on the allowlist")
	expectUnauthorized(t, s.do(t, outsider, "PUT", "/v1/relay/"+outsider.ID()+"/stash/"+proto.RandomID(), env),
		"stash from a desktop not on the allowlist")
	expectUnauthorized(t, s.do(t, outsider, "GET", "/v1/relay/"+outsider.ID()+"/ws", nil),
		"websocket from a desktop not on the allowlist")
}
