package server

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/leros1337/silo/relayd/internal/config"
)

// ---------- envelope shape ----------

// envelopeKinds is every kind in PROTOCOL.md §3 (keep in sync; the conformance suite checks it).
var envelopeKinds = map[string]bool{"sign_request": true, "sign_response": true, "pair_confirm": true,
	"pair_ack": true, "phone_update": true, "pair_revoke": true, "relay_update": true}

// envelopeMeta is the structural view of an envelope. The relay never opens
// or verifies envelopes; it only checks their shape and routing fields.
type envelopeMeta struct {
	V    int    `json:"v"`
	Kind string `json:"kind"`
	From string `json:"from"`
	To   string `json:"to"`
	ID   string `json:"id"`
	TS   int64  `json:"ts"`
	Enc  string `json:"enc"`
	CT   string `json:"ct"`
	Sig  string `json:"sig"`
}

func parseEnvelope(raw []byte) (envelopeMeta, *httpError) {
	var e envelopeMeta
	var probe map[string]json.RawMessage
	if json.Unmarshal(raw, &probe) != nil || probe == nil {
		return e, errf(http.StatusBadRequest, "envelope must be a JSON object")
	}
	if _, ok := probe["ts"]; !ok {
		return e, errf(http.StatusBadRequest, "envelope.ts must be an integer")
	}
	if err := json.Unmarshal(raw, &e); err != nil {
		return e, errf(http.StatusBadRequest, "malformed envelope")
	}
	if e.V != 1 {
		return e, errf(http.StatusBadRequest, "unsupported envelope version")
	}
	for _, f := range []string{e.Kind, e.From, e.To, e.ID, e.Enc, e.CT, e.Sig} {
		if f == "" {
			return e, errf(http.StatusBadRequest, "envelope fields must be non-empty strings")
		}
	}
	if !envelopeKinds[e.Kind] {
		return e, errf(http.StatusBadRequest, "unknown envelope kind")
	}
	if e.TS < 0 {
		return e, errf(http.StatusBadRequest, "envelope.ts must be an integer")
	}
	return e, nil
}

// ---------- WebSocket hub ----------

// hub holds at most one WebSocket per desktop.
type hub struct {
	mu    sync.Mutex
	conns map[string]*websocket.Conn
}

func newHub() *hub { return &hub{conns: map[string]*websocket.Conn{}} }

// attach registers c for desktop and closes the previous connection with
// 1012 (service restart: "replaced by a newer connection").
func (h *hub) attach(desktop string, c *websocket.Conn) {
	h.mu.Lock()
	old := h.conns[desktop]
	h.conns[desktop] = c
	h.mu.Unlock()
	if old != nil {
		go func() { _ = old.Close(websocket.StatusServiceRestart, "replaced by newer connection") }()
	}
}

func (h *hub) detach(desktop string, c *websocket.Conn) {
	h.mu.Lock()
	if h.conns[desktop] == c {
		delete(h.conns, desktop)
	}
	h.mu.Unlock()
}

func (h *hub) deliver(ctx context.Context, desktop string, body []byte) bool {
	h.mu.Lock()
	c := h.conns[desktop]
	h.mu.Unlock()
	if c == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return c.Write(ctx, websocket.MessageText, body) == nil
}

func (h *hub) connected(desktop string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.conns[desktop] != nil
}

func (h *hub) closeAll() {
	h.mu.Lock()
	conns := h.conns
	h.conns = map[string]*websocket.Conn{}
	h.mu.Unlock()
	var wg sync.WaitGroup
	for _, c := range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = c.Close(websocket.StatusGoingAway, "relay shutting down")
		}()
	}
	wg.Wait()
}

const (
	wsPingEvery   = 30 * time.Second
	wsPingTimeout = 15 * time.Second
)

// ws is GET /v1/relay/{desktop}/ws.
func (s *Server) ws(w http.ResponseWriter, r *http.Request) {
	desktop := r.PathValue("desktop")
	if !config.IsDeviceID(desktop) {
		writeErr(w, errf(http.StatusNotFound, "not found"))
		return
	}
	dev, _, herr := s.authenticate(r, nil)
	if herr == nil {
		herr = s.desktopAllowed(dev)
	}
	if herr == nil && dev != desktop {
		herr = errf(http.StatusForbidden, "desktop id mismatch")
	}
	if herr == nil {
		herr = s.take(s.lim.ws, dev)
	}
	if herr != nil {
		writeErr(w, herr)
		return
	}
	// The server's read/write timeouts must not apply to the long-lived
	// connection after the upgrade.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return // Accept has written the error response
	}
	c.SetReadLimit(4096)
	s.hub.attach(dev, c)
	s.log.Info("desktop connected", "device", dev)
	defer func() {
		s.hub.detach(dev, c)
		_ = c.CloseNow()
		s.log.Info("desktop disconnected", "device", dev)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		t := time.NewTicker(wsPingEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				pctx, pcancel := context.WithTimeout(ctx, wsPingTimeout)
				err := c.Ping(pctx)
				pcancel()
				if err != nil {
					_ = c.CloseNow()
					return
				}
			}
		}
	}()
	// Desktops send no application data; answer the Worker-compatible text
	// "ping" with "pong" and drop everything else.
	for {
		typ, data, err := c.Read(ctx)
		if err != nil {
			return
		}
		if typ == websocket.MessageText && string(data) == "ping" {
			wctx, wcancel := context.WithTimeout(ctx, 5*time.Second)
			_ = c.Write(wctx, websocket.MessageText, []byte("pong"))
			wcancel()
		}
	}
}

// relayPost is POST /v1/relay/{desktop}: phone -> desktop, unauthenticated
// (the envelope is E2E-authenticated).
func (s *Server) relayPost(w http.ResponseWriter, r *http.Request) {
	if herr := s.take(s.lim.unauth, s.ip(r)); herr != nil {
		writeErr(w, herr)
		return
	}
	desktop := r.PathValue("desktop")
	if !config.IsDeviceID(desktop) {
		writeErr(w, errf(http.StatusNotFound, "not found"))
		return
	}
	body, herr := s.readBody(w, r)
	if herr != nil {
		writeErr(w, herr)
		return
	}
	e, herr := parseEnvelope(body)
	if herr != nil {
		writeErr(w, herr)
		return
	}
	if e.To != desktop {
		writeErr(w, errf(http.StatusBadRequest, "envelope.to does not match desktop id"))
		return
	}
	setDevice(r, desktop)
	if !s.hub.deliver(r.Context(), desktop, body) {
		writeErr(w, errf(http.StatusServiceUnavailable, "desktop not connected"))
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}

// relayStatus is GET /v1/relay/{desktop}/status: whether the desktop's
// WebSocket is attached. Any authenticated device may ask. Always answered
// locally, whatever the push mode.
func (s *Server) relayStatus(w http.ResponseWriter, r *http.Request) {
	desktop := r.PathValue("desktop")
	if !config.IsDeviceID(desktop) {
		writeErr(w, errf(http.StatusNotFound, "not found"))
		return
	}
	dev, _, herr := s.authenticate(r, nil)
	if herr == nil {
		herr = s.take(s.lim.status, dev)
	}
	if herr != nil {
		writeErr(w, herr)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"connected": s.hub.connected(desktop)})
}

// stashPut is PUT /v1/relay/{desktop}/stash/{id}.
func (s *Server) stashPut(w http.ResponseWriter, r *http.Request) {
	desktop, id := r.PathValue("desktop"), r.PathValue("id")
	if !config.IsDeviceID(desktop) {
		writeErr(w, errf(http.StatusNotFound, "not found"))
		return
	}
	body, herr := s.readBody(w, r)
	if herr != nil {
		writeErr(w, herr)
		return
	}
	dev, _, herr := s.authenticate(r, body)
	if herr == nil {
		herr = s.desktopAllowed(dev)
	}
	if herr == nil && dev != desktop {
		herr = errf(http.StatusForbidden, "desktop id mismatch")
	}
	if herr == nil && !config.IsDeviceID(id) {
		herr = errf(http.StatusBadRequest, "malformed stash id")
	}
	if herr == nil {
		herr = s.take(s.lim.stash, dev)
	}
	if herr != nil {
		writeErr(w, herr)
		return
	}
	e, herr := parseEnvelope(body)
	if herr != nil {
		writeErr(w, herr)
		return
	}
	if e.ID != id {
		writeErr(w, errf(http.StatusBadRequest, "envelope.id does not match stash id"))
		return
	}
	if e.From != desktop {
		writeErr(w, errf(http.StatusBadRequest, "envelope.from does not match desktop id"))
		return
	}
	if !s.stash.put(desktop, id, body, s.now()) {
		writeErr(w, errf(http.StatusServiceUnavailable, "stash full"))
		return
	}
	writeJSON(w, http.StatusCreated, map[string]bool{"ok": true})
}

// stashGet is GET /v1/relay/{desktop}/stash/{id}, unauthenticated.
func (s *Server) stashGet(w http.ResponseWriter, r *http.Request) {
	if herr := s.take(s.lim.unauth, s.ip(r)); herr != nil {
		writeErr(w, herr)
		return
	}
	desktop := r.PathValue("desktop")
	if !config.IsDeviceID(desktop) {
		writeErr(w, errf(http.StatusNotFound, "not found"))
		return
	}
	body, ok := s.stash.get(desktop, r.PathValue("id"), s.now())
	if !ok {
		writeErr(w, errf(http.StatusNotFound, "not found"))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}
