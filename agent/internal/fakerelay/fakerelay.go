// Package fakerelay is an in-memory stand-in for the Silo relay (PROTOCOL.md
// §6.2–§6.6) for tests and the local dev loop (silo-fakephone). It enforces
// the real authentication, registration and grant rules via relayapi / msg;
// "APNs" is a callback. Upstream push mode is only reported in /v1/info
// (pushes are still delivered locally).
package fakerelay

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/leros1337/silo/agent/internal/relay"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
	"github.com/leros1337/silo/proto/go/relayapi"
)

// ErrTokenGone makes /v1/push answer 410 (APNs BadDeviceToken); the relay
// then deletes the registration.
var ErrTokenGone = errors.New("fakerelay: device token gone")

// DefaultTopic is the official app's bundle id.
const DefaultTopic = "pro.neechan.silo"

// Options configures a Relay.
type Options struct {
	Now    func() time.Time
	Log    *slog.Logger
	Mode   string   // relayapi.ModePublic (default) | ModePrivate
	Push   string   // relayapi.PushDirect (default) | PushUpstream | PushNone
	Topics []string // default [DefaultTopic]
}

type registration struct {
	sigPub  []byte
	token   string
	env     string
	topic   string
	revoked map[string]int64 // desktop -> reject grants with iat < this
}

type stashEntry struct {
	id      string
	body    []byte
	expires time.Time
}

// Relay implements the relay HTTP API.
type Relay struct {
	// OnPush receives every accepted inline push (the "APNs delivery").
	OnPush func(token, apnsEnv string, env *proto.Envelope) error
	// OnFetch receives every accepted fetch push (§6.3).
	OnFetch func(token, apnsEnv string, f msg.Fetch) error

	opts Options
	now  func() time.Time
	log  *slog.Logger
	mux  *http.ServeMux

	mu        sync.Mutex
	allow     map[string]bool // private-mode desktop allowlist
	phones    map[string]*registration
	tokens    map[string]string // APNs token -> phone id
	conns     map[string]*websocket.Conn
	changed   chan struct{} // closed and replaced on every connection change
	pushes    int
	stash     map[string][]stashEntry // desktop id -> entries, oldest first
	offline   map[string]bool         // desktops simulated as unreachable
	stashFail bool                    // stash PUTs answer 503 (SetStashFailure)
	pushErr   func(kind proto.Kind) error
}

// New creates a relay.
func New(o Options) *Relay {
	if o.Mode == "" {
		o.Mode = relayapi.ModePublic
	}
	if o.Push == "" {
		o.Push = relayapi.PushDirect
	}
	if len(o.Topics) == 0 {
		o.Topics = []string{DefaultTopic}
	}
	r := &Relay{opts: o, now: o.Now, log: o.Log, allow: map[string]bool{}, phones: map[string]*registration{},
		tokens: map[string]string{}, conns: map[string]*websocket.Conn{}, stash: map[string][]stashEntry{}, offline: map[string]bool{},
		changed: make(chan struct{})}
	if r.now == nil {
		r.now = time.Now
	}
	if r.log == nil {
		r.log = slog.New(slog.DiscardHandler)
	}
	r.mux = http.NewServeMux()
	r.mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, map[string]bool{"ok": true}) })
	r.mux.HandleFunc("GET /v1/info", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, r.Info()) })
	r.mux.HandleFunc("POST /v1/phones", r.register)
	r.mux.HandleFunc("DELETE /v1/phones", r.unregister)
	r.mux.HandleFunc("POST /v1/phones/revoke", r.revoke)
	r.mux.HandleFunc("POST /v1/push", r.push)
	r.mux.HandleFunc("GET /v1/relay/{id}/ws", r.ws)
	r.mux.HandleFunc("POST /v1/relay/{id}", r.forward)
	r.mux.HandleFunc("PUT /v1/relay/{id}/stash/{eid}", r.stashPut)
	r.mux.HandleFunc("GET /v1/relay/{id}/stash/{eid}", r.stashGet)
	return r
}

func (r *Relay) ServeHTTP(w http.ResponseWriter, req *http.Request) { r.mux.ServeHTTP(w, req) }

// Info is the GET /v1/info body.
func (r *Relay) Info() relayapi.Info {
	info := relayapi.Info{V: 1, Impl: "silo-fakerelay", Version: "test", Mode: r.opts.Mode, Push: r.opts.Push,
		APNsTopics: slices.Clone(r.opts.Topics), StashTTL: int(relayapi.StashTTL / time.Second)}
	if info.Push == relayapi.PushUpstream {
		info.Upstream = "https://upstream.invalid"
	}
	return info
}

// Allow puts a desktop on the private-mode allowlist.
func (r *Relay) Allow(desktopID string) {
	r.mu.Lock()
	r.allow[desktopID] = true
	r.mu.Unlock()
}

// SetPushError makes /v1/push fail with 502 when f returns an error for the
// pushed envelope kind ("" for fetch pushes); nil clears it.
func (r *Relay) SetPushError(f func(kind proto.Kind) error) {
	r.mu.Lock()
	r.pushErr = f
	r.mu.Unlock()
}

// SetOffline simulates a desktop that can't reach the relay: its WebSocket
// is closed and refused, and relay POSTs to it answer 503.
func (r *Relay) SetOffline(desktopID string, offline bool) {
	r.mu.Lock()
	r.offline[desktopID] = offline
	c := r.conns[desktopID]
	r.mu.Unlock()
	if offline && c != nil {
		_ = c.Close(websocket.StatusGoingAway, "offline")
	}
}

// SetStashFailure makes stash PUTs fail with 503 (true) or work again (false).
func (r *Relay) SetStashFailure(fail bool) {
	r.mu.Lock()
	r.stashFail = fail
	r.mu.Unlock()
}

// Registered reports whether a phone has a registration.
func (r *Relay) Registered(phoneID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.phones[phoneID]
	return ok
}

// Pushes counts accepted pushes.
func (r *Relay) Pushes() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pushes
}

// WaitConnected blocks until the desktop's WebSocket is connected.
func (r *Relay) WaitConnected(ctx context.Context, id string) error {
	for {
		r.mu.Lock()
		_, ok := r.conns[id]
		ch := r.changed
		r.mu.Unlock()
		if ok {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ch:
		}
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, relayapi.Error{Error: msg})
}

// auth reads the body and authenticates the device. desktop=true applies the
// private-mode allowlist.
func (r *Relay) auth(w http.ResponseWriter, req *http.Request, limit int64, desktop bool) (string, []byte, []byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, limit))
	if err != nil {
		fail(w, http.StatusRequestEntityTooLarge, "too large")
		return "", nil, nil, false
	}
	dev, pub, err := relayapi.Verify(req, body, r.now())
	if err != nil {
		fail(w, http.StatusUnauthorized, "unauthorized")
		return "", nil, nil, false
	}
	if desktop && r.opts.Mode == relayapi.ModePrivate {
		r.mu.Lock()
		ok := r.allow[dev]
		r.mu.Unlock()
		if !ok {
			fail(w, http.StatusUnauthorized, "unauthorized")
			return "", nil, nil, false
		}
	}
	return dev, pub, body, true
}

func (r *Relay) register(w http.ResponseWriter, req *http.Request) {
	dev, pub, body, ok := r.auth(w, req, 16<<10, false)
	if !ok {
		return
	}
	var p relayapi.PhoneRegistration
	if err := json.Unmarshal(body, &p); err != nil || p.Token == "" || (p.Env != "development" && p.Env != "production") {
		fail(w, http.StatusBadRequest, "malformed registration")
		return
	}
	if !slices.Contains(r.opts.Topics, p.Topic) {
		fail(w, http.StatusUnprocessableEntity, "this relay cannot push to topic "+p.Topic)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if owner, ok := r.tokens[p.Token]; ok && owner != dev {
		fail(w, http.StatusConflict, "token registered to another phone")
		return
	}
	reg, ok := r.phones[dev]
	if !ok {
		reg = &registration{sigPub: pub, revoked: map[string]int64{}}
		r.phones[dev] = reg
	}
	if reg.token != "" && reg.token != p.Token {
		delete(r.tokens, reg.token)
	}
	reg.token, reg.env, reg.topic = p.Token, p.Env, p.Topic
	r.tokens[p.Token] = dev
	writeJSON(w, http.StatusOK, map[string]bool{"registered": true})
}

func (r *Relay) unregister(w http.ResponseWriter, req *http.Request) {
	dev, _, _, ok := r.auth(w, req, 16<<10, false)
	if !ok {
		return
	}
	r.mu.Lock()
	if reg, ok := r.phones[dev]; ok {
		delete(r.tokens, reg.token)
		delete(r.phones, dev)
	}
	r.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (r *Relay) revoke(w http.ResponseWriter, req *http.Request) {
	dev, _, body, ok := r.auth(w, req, 16<<10, false)
	if !ok {
		return
	}
	var rv relayapi.Revoke
	if err := json.Unmarshal(body, &rv); err != nil || rv.Desktop == "" || rv.Before <= 0 {
		fail(w, http.StatusBadRequest, "malformed revocation")
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	reg, ok := r.phones[dev]
	if !ok {
		fail(w, http.StatusNotFound, "phone not registered")
		return
	}
	reg.revoked[rv.Desktop] = max(reg.revoked[rv.Desktop], rv.Before)
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

func (r *Relay) push(w http.ResponseWriter, req *http.Request) {
	dev, _, body, ok := r.auth(w, req, 2*relayapi.MaxEnvelopeBody, true)
	if !ok {
		return
	}
	var p relayapi.Push
	if err := json.Unmarshal(body, &p); err != nil || p.Phone == "" || (p.Envelope == nil) == (p.Fetch == nil) {
		fail(w, http.StatusBadRequest, "malformed push")
		return
	}
	from, id := "", ""
	if p.Envelope != nil {
		from, id = p.Envelope.From, p.Envelope.ID
	} else {
		from, id = p.Fetch.From, p.Fetch.ID
	}
	if from != dev || p.Grant.Phone != p.Phone || p.Grant.Desktop != dev {
		fail(w, http.StatusForbidden, "grant invalid")
		return
	}
	r.mu.Lock()
	reg, registered := r.phones[p.Phone]
	var token, env string
	var revokedBefore int64
	var sigPub []byte
	if registered {
		token, env, revokedBefore, sigPub = reg.token, reg.env, reg.revoked[dev], reg.sigPub
	}
	r.mu.Unlock()
	if !registered {
		fail(w, http.StatusNotFound, "phone not registered")
		return
	}
	if msg.VerifyGrant(p.Grant, sigPub) != nil || p.Grant.IAT < revokedBefore {
		fail(w, http.StatusForbidden, "grant invalid or revoked")
		return
	}
	r.mu.Lock()
	pushErr := r.pushErr
	r.mu.Unlock()
	if pushErr != nil {
		var kind proto.Kind
		if p.Envelope != nil {
			kind = p.Envelope.Kind
		}
		if err := pushErr(kind); err != nil {
			fail(w, http.StatusBadGateway, err.Error())
			return
		}
	}
	if r.opts.Push == relayapi.PushNone {
		fail(w, http.StatusServiceUnavailable, "this relay does not send notifications")
		return
	}
	var apns []byte
	if p.Fetch != nil {
		apns = relay.APNSPayload("silo_fetch", p.Fetch)
	} else {
		apns = relay.APNSPayload("silo", p.Envelope)
	}
	if len(apns) > relayapi.MaxAPNsPayload {
		fail(w, http.StatusRequestEntityTooLarge, "payload too large")
		return
	}
	var err error
	switch {
	case p.Fetch != nil && r.OnFetch != nil:
		err = r.OnFetch(token, env, *p.Fetch)
	case p.Envelope != nil && r.OnPush != nil:
		err = r.OnPush(token, env, p.Envelope)
	}
	if errors.Is(err, ErrTokenGone) {
		r.mu.Lock()
		delete(r.tokens, token)
		delete(r.phones, p.Phone)
		r.mu.Unlock()
		fail(w, http.StatusGone, "token gone")
		return
	}
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	r.mu.Lock()
	r.pushes++
	r.mu.Unlock()
	r.log.Info("push", "desktop", dev, "phone", p.Phone, "id", id, "fetch", p.Fetch != nil)
	writeJSON(w, http.StatusOK, relayapi.PushResult{APNsID: proto.RandomID()})
}

func (r *Relay) ws(w http.ResponseWriter, req *http.Request) {
	dev, _, _, ok := r.auth(w, req, 1, true)
	if !ok {
		return
	}
	if dev != req.PathValue("id") {
		fail(w, http.StatusForbidden, "forbidden")
		return
	}
	r.mu.Lock()
	off := r.offline[dev]
	r.mu.Unlock()
	if off {
		fail(w, http.StatusServiceUnavailable, "offline (test)")
		return
	}
	c, err := websocket.Accept(w, req, nil)
	if err != nil {
		return
	}
	r.setConn(dev, c)
	defer r.dropConn(dev, c)
	r.log.Info("desktop connected", "id", dev)
	for { // hold open; desktops do not send data frames
		if _, _, err := c.Read(req.Context()); err != nil {
			return
		}
	}
}

func (r *Relay) setConn(id string, c *websocket.Conn) {
	r.mu.Lock()
	if old, ok := r.conns[id]; ok {
		_ = old.Close(websocket.StatusServiceRestart, "replaced") // 1012
	}
	r.conns[id] = c
	close(r.changed)
	r.changed = make(chan struct{})
	r.mu.Unlock()
}

func (r *Relay) dropConn(id string, c *websocket.Conn) {
	r.mu.Lock()
	if r.conns[id] == c {
		delete(r.conns, id)
		close(r.changed)
		r.changed = make(chan struct{})
	}
	r.mu.Unlock()
	_ = c.CloseNow()
}

func (r *Relay) forward(w http.ResponseWriter, req *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, relayapi.MaxEnvelopeBody))
	if err != nil {
		fail(w, http.StatusRequestEntityTooLarge, "too large")
		return
	}
	var env proto.Envelope
	if err := json.Unmarshal(body, &env); err != nil || env.To != req.PathValue("id") {
		fail(w, http.StatusBadRequest, "envelope not addressed to this desktop")
		return
	}
	r.mu.Lock()
	c, ok := r.conns[req.PathValue("id")]
	if r.offline[req.PathValue("id")] {
		ok = false
	}
	r.mu.Unlock()
	if !ok {
		fail(w, http.StatusServiceUnavailable, "desktop not connected")
		return
	}
	ctx, cancel := context.WithTimeout(req.Context(), 5*time.Second)
	defer cancel()
	if err := c.Write(ctx, websocket.MessageText, body); err != nil {
		fail(w, http.StatusServiceUnavailable, "desktop not connected")
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (r *Relay) stashPut(w http.ResponseWriter, req *http.Request) {
	dev, _, body, ok := r.auth(w, req, relayapi.MaxEnvelopeBody, true)
	if !ok {
		return
	}
	if dev != req.PathValue("id") {
		fail(w, http.StatusForbidden, "forbidden")
		return
	}
	r.mu.Lock()
	failing := r.stashFail
	r.mu.Unlock()
	if failing {
		fail(w, http.StatusServiceUnavailable, "stash unavailable")
		return
	}
	var env proto.Envelope
	if err := json.Unmarshal(body, &env); err != nil || env.ID != req.PathValue("eid") || env.From != dev {
		fail(w, http.StatusBadRequest, "envelope does not match")
		return
	}
	now := r.now()
	r.mu.Lock()
	list := append(r.liveStashLocked(dev, now), stashEntry{id: env.ID, body: body, expires: now.Add(relayapi.StashTTL)})
	if len(list) > relayapi.StashMaxPerDesktop {
		list = list[len(list)-relayapi.StashMaxPerDesktop:]
	}
	r.stash[dev] = list
	r.mu.Unlock()
	w.WriteHeader(http.StatusCreated)
}

func (r *Relay) stashGet(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	var body []byte
	for _, e := range r.liveStashLocked(req.PathValue("id"), r.now()) {
		if e.id == req.PathValue("eid") {
			body = e.body
		}
	}
	r.mu.Unlock()
	if body == nil {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func (r *Relay) liveStashLocked(dev string, now time.Time) []stashEntry {
	var live []stashEntry
	for _, e := range r.stash[dev] {
		if now.Before(e.expires) {
			live = append(live, e)
		}
	}
	r.stash[dev] = live
	return live
}
