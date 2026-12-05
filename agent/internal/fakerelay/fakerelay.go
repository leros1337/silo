// Package fakerelay is an in-memory stand-in for the Cloudflare relay Worker
// (PROTOCOL.md §6.2), for tests and the local dev loop (silo-fakephone).
// It enforces the same request authentication, but "APNs" is a callback.
package fakerelay

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/leros1337/silo/agent/internal/msg"
	"github.com/leros1337/silo/agent/internal/proto"
	"github.com/leros1337/silo/agent/internal/relay"
)

// ErrTokenGone makes /v1/push answer 410, like APNs BadDeviceToken.
var ErrTokenGone = errors.New("fakerelay: device token gone")

const (
	maxEnvelope = 64 << 10
	maxAPNs     = 4096
)

// Options configures a Relay.
type Options struct {
	Now func() time.Time
	Log *slog.Logger
	// Lookup, if set, authorizes desktops not added with AddDesktop.
	Lookup func(id string) (*proto.Peer, bool)
}

// Relay implements the Worker HTTP API.
type Relay struct {
	// OnPush receives every authenticated push (the "APNs delivery").
	OnPush func(token, apnsEnv string, env *proto.Envelope) error
	// OnFetch receives pushes that carry §6.3 fetch metadata.
	OnFetch func(token, apnsEnv string, f msg.Fetch) error

	now      func() time.Time
	log      *slog.Logger
	mux      *http.ServeMux
	fallback func(id string) (*proto.Peer, bool)

	mu       sync.Mutex
	desktops map[string]*proto.Peer
	conns    map[string]*websocket.Conn
	changed  chan struct{} // closed and replaced on every connection change
	pushes   int
	stash    map[string][]stashEntry // desktop id -> entries, oldest first
}

type stashEntry struct {
	id      string
	body    []byte
	expires time.Time
}

const (
	stashTTL = 120 * time.Second
	stashCap = 16
)

// New creates a relay with no known desktops.
func New(o Options) *Relay {
	r := &Relay{now: o.Now, log: o.Log, fallback: o.Lookup, desktops: map[string]*proto.Peer{}, conns: map[string]*websocket.Conn{}, stash: map[string][]stashEntry{},
		changed: make(chan struct{})}
	if r.now == nil {
		r.now = time.Now
	}
	if r.log == nil {
		r.log = slog.New(slog.DiscardHandler)
	}
	r.mux = http.NewServeMux()
	r.mux.HandleFunc("POST /v1/push", r.push)
	r.mux.HandleFunc("GET /v1/relay/{id}/ws", r.ws)
	r.mux.HandleFunc("POST /v1/relay/{id}", r.forward)
	r.mux.HandleFunc("PUT /v1/relay/{id}/stash/{eid}", r.stashPut)
	r.mux.HandleFunc("GET /v1/relay/{id}/stash/{eid}", r.stashGet)
	return r
}

// AddDesktop is the DESKTOPS secret: it authorizes a desktop signing key.
func (r *Relay) AddDesktop(p *proto.Peer) {
	r.mu.Lock()
	r.desktops[p.ID] = p
	r.mu.Unlock()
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

func (r *Relay) ServeHTTP(w http.ResponseWriter, req *http.Request) { r.mux.ServeHTTP(w, req) }

func (r *Relay) lookup(id string) (*proto.Peer, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.desktops[id]
	if !ok && r.fallback != nil {
		return r.fallback(id)
	}
	return p, ok
}

func (r *Relay) push(w http.ResponseWriter, req *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, maxEnvelope*2))
	if err != nil {
		http.Error(w, "body", http.StatusRequestEntityTooLarge)
		return
	}
	if _, err := relay.VerifyRequest(req, body, r.lookup, r.now()); err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var p struct {
		Token    string          `json:"token"`
		Env      string          `json:"env"`
		Envelope *proto.Envelope `json:"envelope"`
		Fetch    *msg.Fetch      `json:"fetch"`
	}
	if err := json.Unmarshal(body, &p); err != nil || (p.Envelope == nil) == (p.Fetch == nil) || p.Token == "" ||
		(p.Env != "development" && p.Env != "production") {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var apns []byte
	if p.Fetch != nil {
		apns = relay.APNSPayload("silo_fetch", p.Fetch)
	} else {
		apns = relay.APNSPayload("silo", p.Envelope)
	}
	if len(apns) > maxAPNs {
		http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
		return
	}
	deliver := func() error {
		if p.Fetch != nil {
			if r.OnFetch != nil {
				return r.OnFetch(p.Token, p.Env, *p.Fetch)
			}
			return nil
		}
		if r.OnPush != nil {
			return r.OnPush(p.Token, p.Env, p.Envelope)
		}
		return nil
	}
	if err := deliver(); err != nil {
		if errors.Is(err, ErrTokenGone) {
			http.Error(w, "gone", http.StatusGone)
			return
		}
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	r.mu.Lock()
	r.pushes++
	r.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"apns_id": proto.RandomID()})
}

func (r *Relay) stashPut(w http.ResponseWriter, req *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, maxEnvelope))
	if err != nil {
		http.Error(w, "too large", http.StatusRequestEntityTooLarge)
		return
	}
	dev, err := relay.VerifyRequest(req, body, r.lookup, r.now())
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if dev != req.PathValue("id") {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var env proto.Envelope
	if err := json.Unmarshal(body, &env); err != nil || env.ID != req.PathValue("eid") || env.From != dev {
		http.Error(w, "envelope does not match", http.StatusBadRequest)
		return
	}
	now := r.now()
	r.mu.Lock()
	list := r.liveStashLocked(dev, now)
	list = append(list, stashEntry{id: env.ID, body: body, expires: now.Add(stashTTL)})
	if len(list) > stashCap {
		list = list[len(list)-stashCap:]
	}
	r.stash[dev] = list
	r.mu.Unlock()
	w.WriteHeader(http.StatusCreated)
}

func (r *Relay) stashGet(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	list := r.liveStashLocked(req.PathValue("id"), r.now())
	var body []byte
	for _, e := range list {
		if e.id == req.PathValue("eid") {
			body = e.body
		}
	}
	r.mu.Unlock()
	if body == nil {
		http.Error(w, "not found", http.StatusNotFound)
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

func (r *Relay) ws(w http.ResponseWriter, req *http.Request) {
	dev, err := relay.VerifyRequest(req, nil, r.lookup, r.now())
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if dev != req.PathValue("id") {
		http.Error(w, "forbidden", http.StatusForbidden)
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
		_ = old.Close(websocket.StatusPolicyViolation, "replaced")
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
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, maxEnvelope))
	if err != nil {
		http.Error(w, "too large", http.StatusRequestEntityTooLarge)
		return
	}
	r.mu.Lock()
	c, ok := r.conns[req.PathValue("id")]
	r.mu.Unlock()
	if !ok {
		http.Error(w, "desktop not connected", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(req.Context(), 5*time.Second)
	defer cancel()
	if err := c.Write(ctx, websocket.MessageText, body); err != nil {
		http.Error(w, "desktop not connected", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}
