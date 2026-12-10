package relaytest

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
	"github.com/leros1337/silo/proto/go/relayapi"
)

func (s *suite) dial(t testing.TB, id *proto.Identity) (*websocket.Conn, response) {
	t.Helper()
	path := "/v1/relay/" + id.ID() + "/ws"
	u := "ws" + strings.TrimPrefix(s.base, "http") + path
	c, resp, err := websocket.Dial(ctx(t), u, &websocket.DialOptions{
		HTTPClient: s.client,
		HTTPHeader: signedHeaders(t, id, "GET", path, nil, s.now()),
	})
	if err != nil {
		r := response{}
		if resp != nil {
			r.status, r.header = resp.StatusCode, resp.Header
		}
		return nil, r
	}
	t.Cleanup(func() { _ = c.CloseNow() })
	return c, response{status: http.StatusSwitchingProtocols}
}

func (s *suite) mustDial(t testing.TB, id *proto.Identity) *websocket.Conn {
	t.Helper()
	c, r := s.dial(t, id)
	if c == nil {
		t.Fatalf("websocket dial: status %d", r.status)
	}
	return c
}

// deliver POSTs body to desktop and waits for 202 (a fresh WebSocket may
// need a moment to be registered).
func (s *suite) deliver(t testing.TB, desktop string, body []byte) {
	t.Helper()
	var r response
	eventually(t, "relay POST delivered", func() bool {
		r = s.send(t, "POST", "/v1/relay/"+desktop, body, nil)
		return r.status != http.StatusServiceUnavailable
	})
	expectBody(t, r, http.StatusAccepted, "ok", true, "relay POST")
}

func readMessage(t testing.TB, c *websocket.Conn) []byte {
	t.Helper()
	typ, b, err := c.Read(ctx(t))
	if err != nil {
		t.Fatalf("websocket read: %v", err)
	}
	if typ != websocket.MessageText {
		t.Fatalf("websocket message type %v, want text", typ)
	}
	return b
}

func (s *suite) testWebSocket(t *testing.T) {
	desktop := s.desktop(t)
	phone := newIdentity(t)
	_, env := s.envelope(proto.KindSignResponse, phone.ID(), desktop.ID(), 256)
	path := "/v1/relay/" + desktop.ID()

	expect(t, s.send(t, "POST", path, env, nil), http.StatusServiceUnavailable, "relay POST to a desktop without WebSocket")

	other := s.desktop(t)
	expect(t, s.do(t, desktop, "GET", "/v1/relay/"+other.ID()+"/ws", nil), http.StatusForbidden, "WebSocket for another desktop's id")

	ws1 := s.mustDial(t, desktop)
	s.deliver(t, desktop.ID(), env)
	if got := readMessage(t, ws1); !bytes.Equal(got, env) {
		t.Fatalf("WebSocket got %s, want the posted envelope verbatim", truncate(got))
	}

	_, wrongTo := s.envelope(proto.KindSignResponse, phone.ID(), other.ID(), 64)
	expect(t, s.send(t, "POST", path, wrongTo, nil), http.StatusBadRequest, "envelope.to != desktop id")
	expect(t, s.send(t, "POST", path, []byte(`{"v":1,"kind":"sign_response"}`), nil), http.StatusBadRequest, "malformed envelope")
	expect(t, s.send(t, "POST", path, []byte(`not json`), nil), http.StatusBadRequest, "not JSON")
	_, huge := s.envelope(proto.KindSignResponse, phone.ID(), desktop.ID(), 64<<10)
	expect(t, s.send(t, "POST", path, huge, nil), http.StatusRequestEntityTooLarge, "envelope over 64 KiB")

	// A newer connection replaces the old one with close code 1012.
	ws2 := s.mustDial(t, desktop)
	_, _, err := ws1.Read(ctx(t))
	if code := websocket.CloseStatus(err); code != websocket.StatusServiceRestart {
		t.Fatalf("replaced WebSocket closed with %v (%v), want 1012", code, err)
	}
	_, env2 := s.envelope(proto.KindSignResponse, phone.ID(), desktop.ID(), 64)
	s.deliver(t, desktop.ID(), env2)
	if got := readMessage(t, ws2); !bytes.Equal(got, env2) {
		t.Fatal("replacement WebSocket did not receive the envelope")
	}

	_ = ws2.Close(websocket.StatusNormalClosure, "bye")
	eventually(t, "503 after the desktop disconnected", func() bool {
		return s.send(t, "POST", path, env2, nil).status == http.StatusServiceUnavailable
	})
}

func (s *suite) stashPath(desktop, id string) string {
	return "/v1/relay/" + desktop + "/stash/" + id
}

func (s *suite) putStash(t testing.TB, d *proto.Identity, to string, kb int) (proto.Envelope, []byte) {
	t.Helper()
	e, env := s.envelope(proto.KindSignRequest, d.ID(), to, kb)
	expectBody(t, s.do(t, d, "PUT", s.stashPath(d.ID(), e.ID), env), http.StatusCreated, "ok", true, "stash PUT")
	return e, env
}

func (s *suite) testStash(t *testing.T) {
	desktop := s.desktop(t)
	other := s.desktop(t)
	phone := newIdentity(t)

	e, env := s.putStash(t, desktop, phone.ID(), 3000)
	for i := 0; i < 2; i++ { // not deleted on read
		r := s.send(t, "GET", s.stashPath(desktop.ID(), e.ID), nil, nil)
		expect(t, r, http.StatusOK, "stash GET")
		if !bytes.Equal(r.body, env) {
			t.Fatal("stash GET did not return the stored envelope verbatim")
		}
		if !strings.HasPrefix(r.header.Get("Content-Type"), "application/json") {
			t.Fatalf("stash GET content-type %q", r.header.Get("Content-Type"))
		}
	}
	expect(t, s.send(t, "GET", s.stashPath(desktop.ID(), proto.RandomID()), nil, nil), http.StatusNotFound, "unknown stash id")
	expect(t, s.send(t, "GET", s.stashPath(other.ID(), e.ID), nil, nil), http.StatusNotFound, "stash id under another desktop")

	// Ownership: only the desktop itself may stash under its id.
	e2, env2 := s.envelope(proto.KindSignRequest, desktop.ID(), phone.ID(), 64)
	expect(t, s.do(t, other, "PUT", s.stashPath(desktop.ID(), e2.ID), env2), http.StatusForbidden, "stash PUT into another desktop")
	expect(t, s.do(t, desktop, "PUT", s.stashPath(desktop.ID(), proto.RandomID()), env2), http.StatusBadRequest, "stash id != envelope.id")
	e3, foreign := s.envelope(proto.KindSignRequest, other.ID(), phone.ID(), 64)
	expect(t, s.do(t, desktop, "PUT", s.stashPath(desktop.ID(), e3.ID), foreign), http.StatusBadRequest, "envelope.from != desktop")
	e4, huge := s.envelope(proto.KindSignRequest, desktop.ID(), phone.ID(), 64<<10)
	expect(t, s.do(t, desktop, "PUT", s.stashPath(desktop.ID(), e4.ID), huge), http.StatusRequestEntityTooLarge, "stash over 64 KiB")

	t.Run("eviction", func(t *testing.T) {
		d := s.desktop(t)
		var ids []string
		for i := 0; i < relayapi.StashMaxPerDesktop+1; i++ {
			e, _ := s.putStash(t, d, phone.ID(), 64)
			ids = append(ids, e.ID)
		}
		expect(t, s.send(t, "GET", s.stashPath(d.ID(), ids[0]), nil, nil), http.StatusNotFound, "oldest entry after 17 PUTs")
		for _, id := range []string{ids[1], ids[len(ids)-1]} {
			expect(t, s.send(t, "GET", s.stashPath(d.ID(), id), nil, nil), http.StatusOK, "kept entry")
		}
	})

	t.Run("ttl", func(t *testing.T) {
		if s.tg.Advance == nil {
			t.Skip("target cannot fast-forward time")
		}
		d := s.desktop(t)
		e, _ := s.putStash(t, d, phone.ID(), 64)
		s.tg.Advance(119 * time.Second)
		expect(t, s.send(t, "GET", s.stashPath(d.ID(), e.ID), nil, nil), http.StatusOK, "entry at 119 s")
		s.tg.Advance(2 * time.Second)
		expect(t, s.send(t, "GET", s.stashPath(d.ID(), e.ID), nil, nil), http.StatusNotFound, "entry at 121 s")
	})
}

// probe sends up to 2*burst+5 requests and requires a 429 with Retry-After;
// every other answer must be ok.
func probe(t *testing.T, name string, burst int, ok int, send func(i int) response) {
	t.Run(name, func(t *testing.T) {
		if burst <= 0 {
			t.Skip("limit not configured for probing")
		}
		for i := 0; i < 2*burst+5; i++ {
			r := send(i)
			if r.status == http.StatusTooManyRequests {
				checkErrorBody(t, r, name)
				expectRetryAfter(t, r, name)
				return
			}
			if r.status != ok {
				t.Fatalf("request %d: status %d, want %d until the limit (body %s)", i, r.status, ok, truncate(r.body))
			}
		}
		t.Fatalf("no 429 after %d requests (configured burst %d)", 2*burst+5, burst)
	})
}

func (s *suite) testRateLimits(t *testing.T) {
	l := s.tg.Limits
	if s.pushes() {
		d := s.desktop(t)
		phone := newIdentity(t)
		s.register(t, phone, randomToken())
		g := grant(t, phone, d.ID(), s.now())
		probe(t, "push per desktop", l.PushPerDesktop, http.StatusOK, func(int) response {
			f := msg.Fetch{V: 1, From: d.ID(), To: phone.ID(), ID: proto.RandomID(), Endpoints: []string{}, Relay: true}
			return s.do(t, d, "POST", "/v1/push", pushBody(t, phone.ID(), g, nil, &f))
		})
		holder, claimer := newIdentity(t), newIdentity(t)
		held := randomToken()
		s.register(t, holder, held)
		probe(t, "claims per phone", l.ClaimsPerPhone, http.StatusAccepted, func(int) response {
			return s.do(t, claimer, "POST", "/v1/phones/claim", mustJSON(t, registration(held, s.topic)))
		})
	}
	sd := s.desktop(t)
	sp := newIdentity(t)
	probe(t, "stash PUT per desktop", l.StashPerDesktop, http.StatusCreated, func(int) response {
		e, env := s.envelope(proto.KindSignRequest, sd.ID(), sd.ID(), 64)
		return s.do(t, sd, "PUT", s.stashPath(sd.ID(), e.ID), env)
	})
	wd := s.desktop(t)
	probe(t, "WebSocket connects per desktop", l.WSPerDesktop, http.StatusSwitchingProtocols, func(int) response {
		c, r := s.dial(t, wd)
		if c != nil {
			_ = c.CloseNow()
		}
		if r.status == http.StatusTooManyRequests && r.body == nil {
			r.body = []byte(`{"error":"rate limited"}`) // the dialer drops the body
		}
		return r
	})
	probe(t, "status checks per device", l.StatusPerDevice, http.StatusOK, func(int) response {
		return s.do(t, sp, "GET", s.statusPath(sd.ID()), nil)
	})
	// Per-IP probes last: they exhaust the client's own budget.
	topic := s.topic
	wantReg := http.StatusOK
	if !s.pushes() {
		wantReg = http.StatusUnprocessableEntity
	}
	probe(t, "registrations per IP", l.RegistrationsPerIP, wantReg, func(int) response {
		return s.do(t, newIdentity(t), "POST", "/v1/phones", mustJSON(t, registration(randomToken(), topic)))
	})
	probe(t, "unauthenticated requests per IP", l.UnauthenticatedPerIP, http.StatusNotFound, func(int) response {
		return s.send(t, "GET", s.stashPath(sd.ID(), proto.RandomID()), nil, nil)
	})
}

func (s *suite) statusPath(desktop string) string { return "/v1/relay/" + desktop + "/status" }

// connected asserts a 200 whose body is exactly {"connected": want}.
func (s *suite) connected(t testing.TB, id *proto.Identity, desktop string, want bool, what string) {
	t.Helper()
	r := s.do(t, id, "GET", s.statusPath(desktop), nil)
	expect(t, r, http.StatusOK, what)
	var m map[string]any
	r.decode(t, &m)
	if len(m) != 1 || m["connected"] != want {
		t.Fatalf(`%s: body %s, want exactly {"connected":%v}`, what, truncate(r.body), want)
	}
}

// testStatus covers GET /v1/relay/{desktopId}/status (§6.2, v1.1).
func (s *suite) testStatus(t *testing.T) {
	desktop := s.desktop(t)
	phone := newIdentity(t)
	path := s.statusPath(desktop.ID())

	expectUnauthorized(t, s.send(t, "GET", path, nil, nil), "status without auth")
	s.connected(t, phone, desktop.ID(), false, "status, no desktop connected")
	// Any authenticated device may ask, a desktop included (also in private mode).
	s.connected(t, desktop, desktop.ID(), false, "status asked by a desktop")

	ws := s.mustDial(t, desktop)
	eventually(t, "status reports the attached WebSocket", func() bool {
		r := s.do(t, phone, "GET", path, nil)
		return r.status == http.StatusOK && bytes.Contains(r.body, []byte("true"))
	})
	s.connected(t, phone, desktop.ID(), true, "status, desktop connected")

	// Asking must not disturb the WebSocket.
	_, env := s.envelope(proto.KindSignResponse, phone.ID(), desktop.ID(), 64)
	s.deliver(t, desktop.ID(), env)
	if got := readMessage(t, ws); !bytes.Equal(got, env) {
		t.Fatal("WebSocket did not receive the envelope after a status check")
	}

	// Another desktop id is independent.
	other := s.desktop(t)
	s.connected(t, phone, other.ID(), false, "status of another desktop")

	_ = ws.Close(websocket.StatusNormalClosure, "bye")
	eventually(t, "status false after the desktop disconnected", func() bool {
		r := s.do(t, phone, "GET", path, nil)
		return r.status == http.StatusOK && bytes.Contains(r.body, []byte("false"))
	})
	s.connected(t, phone, desktop.ID(), false, "status after disconnect")

	// A malformed desktop id is a 404, like the other /v1/relay/{desktopId} routes.
	bad := "/v1/relay/not-a-device-id/status"
	expect(t, s.do(t, phone, "GET", bad, nil), http.StatusNotFound, "status for a malformed id")
	expect(t, s.do(t, phone, "POST", "/v1/relay/not-a-device-id", []byte(`{}`)), http.StatusNotFound, "relay POST for a malformed id")
	expect(t, s.do(t, nil, "GET", bad, nil), http.StatusNotFound, "status for a malformed id, no auth")

	// Wrong methods are not routed.
	expect(t, s.do(t, phone, "POST", path, nil), http.StatusNotFound, "POST status")
	expect(t, s.do(t, phone, "DELETE", path, nil), http.StatusNotFound, "DELETE status")
}
