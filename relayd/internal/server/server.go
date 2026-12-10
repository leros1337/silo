// Package server implements the Silo relay HTTP API (PROTOCOL.md §6.2–§6.7).
package server

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/leros1337/silo/proto/go/relayapi"
	"github.com/leros1337/silo/relayd/internal/apns"
	"github.com/leros1337/silo/relayd/internal/config"
	"github.com/leros1337/silo/relayd/internal/limit"
	"github.com/leros1337/silo/relayd/internal/store"
)

// Version is reported by GET /v1/info; set with -ldflags -X.
var Version = "0.1.0-dev"

const (
	// RegistrationTTL: registrations not refreshed for this long are deleted.
	RegistrationTTL = 180 * 24 * time.Hour
	// maxStashBytes bounds all stashed envelopes together.
	maxStashBytes = 256 << 20
)

// Pusher sends APNs notifications (apns.Client in production).
type Pusher interface {
	Send(ctx context.Context, n apns.Notification) (apns.Result, error)
}

// Options configures a Server.
type Options struct {
	Mode            string // public | private
	AllowedDesktops []string
	Push            string   // direct | upstream | none
	Topics          []string // direct: APNs topics we may push to
	UpstreamURL     string
	TrustedProxies  []netip.Prefix
	Limits          config.Limits
	Store           store.Store
	APNs            Pusher       // direct
	HTTPClient      *http.Client // upstream; default has a 15 s timeout
	Now             func() time.Time
	Log             *slog.Logger
	// SweepInterval is how often expired registrations, stash entries and
	// idle rate-limit buckets are removed (default 1 h for registrations,
	// 1 min for the rest; set lower in tests).
	SweepInterval time.Duration
}

// FromConfig derives Options from a validated config.
func FromConfig(c config.Config) (Options, error) {
	nets, err := c.ProxyNets()
	if err != nil {
		return Options{}, err
	}
	return Options{
		Mode: c.Mode, AllowedDesktops: c.AllowedDesktops, Push: c.Push, Topics: c.APNs.Topics,
		UpstreamURL: c.Upstream.URL, TrustedProxies: nets, Limits: c.Limits,
	}, nil
}

type limiters struct {
	pushDesktop, pushPhone, register, ws, stash, unauth, claim, status *limit.Limiter
}

func (l *limiters) all() []*limit.Limiter {
	return []*limit.Limiter{l.pushDesktop, l.pushPhone, l.register, l.ws, l.stash, l.unauth, l.claim, l.status}
}

// Server is the relay. It implements http.Handler.
type Server struct {
	o       Options
	now     func() time.Time
	log     *slog.Logger
	mux     *http.ServeMux
	allowed map[string]bool
	topics  map[string]bool
	lim     limiters
	hub     *hub
	stash   *stash
	claims  *claimBook
	client  *http.Client

	upMu      sync.Mutex
	upTopics  []string
	upFetched time.Time
}

func rule(r config.Rule) limit.Rule {
	return limit.Rule{Rate: r.Rate, Per: r.Per.D(), Burst: r.Burst}
}

// New builds a server.
func New(o Options) (*Server, error) {
	if o.Store == nil {
		return nil, errors.New("server: store is required")
	}
	switch o.Push {
	case "", relayapi.PushNone:
		o.Push = relayapi.PushNone
	case relayapi.PushDirect:
		if o.APNs == nil || len(o.Topics) == 0 {
			return nil, errors.New("server: push = direct needs an APNs client and topics")
		}
	case relayapi.PushUpstream:
		if o.UpstreamURL == "" {
			return nil, errors.New("server: push = upstream needs an upstream URL")
		}
		o.UpstreamURL = strings.TrimRight(o.UpstreamURL, "/")
	default:
		return nil, fmt.Errorf("server: unknown push mode %q", o.Push)
	}
	if o.Mode == "" {
		o.Mode = relayapi.ModePublic
	}
	if o.Mode != relayapi.ModePublic && o.Mode != relayapi.ModePrivate {
		return nil, fmt.Errorf("server: unknown mode %q", o.Mode)
	}
	if o.Limits.MaxBody <= 0 {
		o.Limits.MaxBody = relayapi.MaxEnvelopeBody
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.HTTPClient == nil {
		o.HTTPClient = &http.Client{Timeout: 15 * time.Second}
	}
	s := &Server{
		o: o, now: o.Now, log: o.Log, allowed: map[string]bool{}, topics: map[string]bool{},
		hub: newHub(), stash: newStash(maxStashBytes), claims: newClaimBook(), client: o.HTTPClient,
	}
	for _, d := range o.AllowedDesktops {
		s.allowed[d] = true
	}
	if o.Push == relayapi.PushDirect {
		for _, t := range o.Topics {
			s.topics[t] = true
		}
	}
	l := o.Limits
	s.lim = limiters{
		pushDesktop: limit.New(rule(l.PushPerDesktop), o.Now),
		pushPhone:   limit.New(rule(l.PushPerPhone), o.Now),
		register:    limit.New(rule(l.RegistrationsPerIP), o.Now),
		ws:          limit.New(rule(l.WSPerDesktop), o.Now),
		stash:       limit.New(rule(l.StashPerDesktop), o.Now),
		unauth:      limit.New(rule(l.UnauthPerIP), o.Now),
		claim:       limit.New(rule(l.ClaimsPerPhone), o.Now),
		status:      limit.New(rule(l.StatusPerDevice), o.Now),
	}
	m := http.NewServeMux()
	m.HandleFunc("GET /v1/health", s.health)
	m.HandleFunc("GET /v1/info", s.info)
	m.HandleFunc("POST /v1/phones", s.phoneRegister)
	m.HandleFunc("DELETE /v1/phones", s.phoneDelete)
	m.HandleFunc("POST /v1/phones/revoke", s.phoneRevoke)
	m.HandleFunc("POST /v1/phones/claim", s.phoneClaim)
	m.HandleFunc("POST /v1/phones/claim/confirm", s.phoneClaimConfirm)
	m.HandleFunc("POST /v1/push", s.push)
	m.HandleFunc("GET /v1/relay/{desktop}/ws", s.ws)
	m.HandleFunc("POST /v1/relay/{desktop}", s.relayPost)
	m.HandleFunc("GET /v1/relay/{desktop}/status", s.relayStatus)
	m.HandleFunc("PUT /v1/relay/{desktop}/stash/{id}", s.stashPut)
	m.HandleFunc("GET /v1/relay/{desktop}/stash/{id}", s.stashGet)
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, errf(http.StatusNotFound, "not found"))
	})
	s.mux = m
	return s, nil
}

// ServeHTTP logs (at debug level) the route pattern, status and the
// device id when known: never paths' secrets, bodies, tokens or signatures.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	info := &reqInfo{}
	rw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	r = r.WithContext(context.WithValue(r.Context(), reqInfoKey{}, info))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	s.mux.ServeHTTP(rw, r)
	if s.log.Enabled(r.Context(), slog.LevelDebug) {
		attrs := []any{"method", r.Method, "route", r.Pattern, "status", rw.status, "ms", time.Since(start).Milliseconds()}
		if info.device != "" {
			attrs = append(attrs, "device", info.device)
		}
		s.log.Debug("request", attrs...)
	}
}

// Run performs periodic maintenance until ctx is done: the 180-day
// registration sweep, stash expiry and rate-limit bucket GC.
func (s *Server) Run(ctx context.Context) {
	sweepEvery, gcEvery := time.Hour, time.Minute
	if s.o.SweepInterval > 0 {
		sweepEvery, gcEvery = s.o.SweepInterval, s.o.SweepInterval
	}
	s.Sweep()
	sweep := time.NewTicker(sweepEvery)
	gc := time.NewTicker(gcEvery)
	defer sweep.Stop()
	defer gc.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-sweep.C:
			s.Sweep()
		case <-gc.C:
			s.stash.gc(s.now())
			s.claims.gc(s.now())
			for _, l := range s.lim.all() {
				l.GC()
			}
		}
	}
}

// Sweep deletes registrations not refreshed for RegistrationTTL.
func (s *Server) Sweep() {
	n, err := s.o.Store.Sweep(s.now().Add(-RegistrationTTL))
	if err != nil {
		s.log.Error("registration sweep failed", "err", err)
		return
	}
	if n > 0 {
		s.log.Info("swept stale registrations", "count", n)
	}
}

// Close drops all WebSockets with 1001 (going away). Call on shutdown:
// http.Server.Shutdown does not track hijacked connections.
func (s *Server) Close() { s.hub.closeAll() }

// ---------- plumbing ----------

type reqInfoKey struct{}

type reqInfo struct{ device string }

func setDevice(r *http.Request, id string) {
	if info, ok := r.Context().Value(reqInfoKey{}).(*reqInfo); ok {
		info.device = id
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (w *statusWriter) WriteHeader(code int) {
	if !w.wrote {
		w.status, w.wrote = code, true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	w.wrote = true
	return w.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController (and the WebSocket upgrade) reach
// the underlying writer's Hijack, Flush and deadline methods.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.status = http.StatusSwitchingProtocols
	return http.NewResponseController(w.ResponseWriter).Hijack()
}

type httpError struct {
	status     int
	msg        string
	retryAfter time.Duration
	err        error // internal cause, logged, never sent
}

func (e *httpError) Error() string { return strconv.Itoa(e.status) + " " + e.msg }

func errf(status int, msg string) *httpError { return &httpError{status: status, msg: msg} }

func internalError(err error) *httpError {
	return &httpError{status: http.StatusInternalServerError, msg: "internal error", err: err}
}

var errUnauthorized = errf(http.StatusUnauthorized, "unauthorized")

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, e *httpError) {
	if e.retryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(e.retryAfter/time.Second)))
	}
	writeJSON(w, e.status, relayapi.Error{Error: e.msg})
}

func (s *Server) fail(w http.ResponseWriter, e *httpError) {
	if e.err != nil {
		s.log.Error("internal error", "status", e.status, "err", e.err)
	}
	writeErr(w, e)
}

// readBody reads at most MaxBody bytes.
func (s *Server) readBody(w http.ResponseWriter, r *http.Request) ([]byte, *httpError) {
	max := int64(s.o.Limits.MaxBody)
	if r.ContentLength > max {
		return nil, errf(http.StatusRequestEntityTooLarge, "body too large")
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, max))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, errf(http.StatusRequestEntityTooLarge, "body too large")
		}
		return nil, errf(http.StatusBadRequest, "unreadable body")
	}
	return b, nil
}

// authenticate verifies the X-Silo-* headers (uniform 401).
func (s *Server) authenticate(r *http.Request, body []byte) (string, []byte, *httpError) {
	dev, pub, err := relayapi.Verify(r, body, s.now())
	if err != nil {
		return "", nil, errUnauthorized
	}
	setDevice(r, dev)
	return dev, pub, nil
}

// desktopAllowed applies the private-mode allowlist. A desktop that is not
// on it gets the same 401 as a bad signature.
func (s *Server) desktopAllowed(id string) *httpError {
	if s.o.Mode == relayapi.ModePrivate && !s.allowed[id] {
		return errUnauthorized
	}
	return nil
}

func (s *Server) take(l *limit.Limiter, key string) *httpError {
	if ok, retry := l.Allow(key); !ok {
		return &httpError{status: http.StatusTooManyRequests, msg: "rate limited", retryAfter: retry}
	}
	return nil
}

func (s *Server) ip(r *http.Request) string { return clientIP(r, s.o.TrustedProxies) }

// ---------- health / info ----------

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) info(w http.ResponseWriter, r *http.Request) {
	in := relayapi.Info{
		V: 1, Impl: "silo-relayd", Version: Version, Mode: s.o.Mode, Push: s.o.Push,
		APNsTopics: []string{}, StashTTL: int(relayapi.StashTTL / time.Second),
	}
	switch s.o.Push {
	case relayapi.PushDirect:
		in.APNsTopics = append(in.APNsTopics, s.o.Topics...)
	case relayapi.PushUpstream:
		in.Upstream = s.o.UpstreamURL
		in.APNsTopics = append(in.APNsTopics, s.upstreamTopics(r.Context())...)
	}
	writeJSON(w, http.StatusOK, in)
}
