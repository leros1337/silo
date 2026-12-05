// Package inbox receives envelopes from phones (PROTOCOL.md §6.1): over HTTP on
// the Tailscale address, or as frames from the relay WebSocket. Both paths use
// Handler.Process.
package inbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/leros1337/silo/agent/internal/broker"
	"github.com/leros1337/silo/agent/internal/msg"
	"github.com/leros1337/silo/agent/internal/pairing"
	"github.com/leros1337/silo/agent/internal/proto"
	"github.com/leros1337/silo/agent/internal/ratelimit"
	"github.com/leros1337/silo/agent/internal/replay"
	"github.com/leros1337/silo/agent/internal/sshwire"
	"github.com/leros1337/silo/agent/internal/store"
)

// MaxBody is the largest accepted envelope.
const MaxBody = 64 << 10

// Deliverer receives decrypted sign responses (the broker).
type Deliverer interface {
	Deliver(from, id string, resp msg.SignResponse) error
}

// Pairer is the pairing session consumer.
type Pairer interface {
	Status(now time.Time) error
	Consume(secret []byte, phoneID string, now time.Time, commit func() error) error
}

// Handler processes inbound envelopes.
type Handler struct {
	Identity *proto.Identity
	Store    *store.Store
	Replay   *replay.Cache
	Broker   Deliverer
	Pairing  Pairer
	Now      func() time.Time
	Log      *slog.Logger

	// Limiter throttles HTTP requests per remote IP and locks out IPs that
	// keep sending bad envelopes. nil = no limit. Checked before the body is
	// read or any crypto runs.
	Limiter *ratelimit.Limiter
	// MaxInFlight caps concurrent HTTP requests (0 = no cap).
	MaxInFlight int
	// Outbox serves sealed sign_requests that are still pending at
	// GET /v1/outbox/{id} (fetch path, PROTOCOL.md §6.3). nil = always 404.
	Outbox func(id string) (*proto.Envelope, bool)

	inFlight atomic.Int64
}

// InFlight is the number of HTTP requests being served.
func (h *Handler) InFlight() int { return int(h.inFlight.Load()) }

// tooBusy answers 503 + Retry-After. Not 429: any 4xx is final for the phone,
// while a 5xx makes it fall back to the relay (PROTOCOL.md §6.2).
func tooBusy(w http.ResponseWriter, retry time.Duration) {
	secs := int64(math.Ceil(retry.Seconds()))
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.FormatInt(secs, 10))
	writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "busy, retry later"})
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// countsAsFailure: statuses that suggest a misbehaving or hostile sender.
func countsAsFailure(code int) bool {
	switch code {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusConflict, http.StatusGone:
		return true
	}
	return false
}

// Error carries the HTTP status for a rejected envelope.
type Error struct {
	Status int
	Err    error
}

func (e *Error) Error() string { return e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

func reject(status int, err error) (int, error) { return status, &Error{Status: status, Err: err} }

var (
	errUnknownPeer = errors.New("unknown peer")
	errReplay      = errors.New("replayed envelope")
	errBadPayload  = errors.New("malformed payload")
	errUnexpected  = errors.New("unexpected envelope kind")
	errNoSession   = errors.New("no pairing session")
	errIDMismatch  = errors.New("device id mismatch")
)

func (h *Handler) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

func (h *Handler) log() *slog.Logger {
	if h.Log != nil {
		return h.Log
	}
	return slog.New(slog.DiscardHandler)
}

// ServeHTTP serves POST /v1/inbox and GET /v1/health.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip := remoteIP(r)
	if h.Limiter != nil {
		if ok, retry := h.Limiter.Allow(ip); !ok {
			tooBusy(w, retry)
			return
		}
	}
	if n := h.inFlight.Add(1); h.MaxInFlight > 0 && n > int64(h.MaxInFlight) {
		h.inFlight.Add(-1)
		tooBusy(w, time.Second)
		return
	}
	defer h.inFlight.Add(-1)

	if id, ok := strings.CutPrefix(r.URL.Path, "/v1/outbox/"); ok {
		h.serveOutbox(w, r, id)
		return
	}

	switch r.URL.Path {
	case "/v1/health":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": h.Identity.ID()})
	case "/v1/inbox":
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBody))
		if err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "envelope too large"})
				return
			}
			if h.Limiter != nil {
				h.Limiter.Fail(ip)
			}
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "read error"})
			return
		}
		code, err := h.Process(r.Context(), raw)
		if h.Limiter != nil && countsAsFailure(code) {
			h.Limiter.Fail(ip)
		}
		if err != nil {
			writeJSON(w, code, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, code, map[string]any{"ok": true})
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
	}
}

func (h *Handler) serveOutbox(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if id == "" || strings.Contains(id, "/") || h.Outbox == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "no such pending request"})
		return
	}
	env, ok := h.Outbox(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "no such pending request"})
		return
	}
	h.log().Info("outbox fetch", "id", id, "remote", remoteIP(r))
	writeJSON(w, http.StatusOK, env)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// Process handles one raw envelope and returns the §6.1 status code
// (200 paired, 202 accepted) or an error carrying the rejection status.
func (h *Handler) Process(ctx context.Context, raw []byte) (int, error) {
	if len(raw) > MaxBody {
		return reject(http.StatusRequestEntityTooLarge, errors.New("envelope too large"))
	}
	var env proto.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return reject(http.StatusBadRequest, proto.ErrMalformed)
	}
	code, err := h.process(&env)
	l := h.log().With("kind", env.Kind, "from", env.From, "id", env.ID, "status", code)
	if err != nil {
		l.Warn("inbox rejected envelope", "err", err)
	} else {
		l.Info("inbox accepted envelope")
	}
	return code, err
}

func (h *Handler) process(env *proto.Envelope) (int, error) {
	if err := proto.Precheck(h.Identity, env); err != nil {
		return reject(http.StatusBadRequest, err)
	}
	switch env.Kind {
	case proto.KindPairConfirm:
		return h.pairConfirm(env)
	case proto.KindSignResponse, proto.KindPhoneUpdate:
	default:
		return reject(http.StatusBadRequest, errUnexpected)
	}

	phone, ok := h.Store.Get(env.From)
	if !ok {
		return reject(http.StatusUnauthorized, errUnknownPeer)
	}
	peer, err := phone.Peer()
	if err != nil {
		return reject(http.StatusUnauthorized, errUnknownPeer)
	}
	pt, code, err := h.open(env, peer)
	if err != nil {
		return code, err
	}

	switch env.Kind {
	case proto.KindSignResponse:
		var resp msg.SignResponse
		if err := json.Unmarshal(pt, &resp); err != nil || resp.Status == "" {
			return reject(http.StatusBadRequest, errBadPayload)
		}
		if err := h.Broker.Deliver(env.From, env.ID, resp); err != nil {
			if errors.Is(err, broker.ErrNoPending) || errors.Is(err, broker.ErrWrongPeer) {
				return reject(http.StatusNotFound, broker.ErrNoPending)
			}
			return reject(http.StatusInternalServerError, err)
		}
		return http.StatusAccepted, nil
	default: // phone_update
		var u msg.PhoneUpdate
		if err := json.Unmarshal(pt, &u); err != nil {
			return reject(http.StatusBadRequest, errBadPayload)
		}
		next, code, err := phoneRecord(env.From, u.Phone, u.Keys)
		if err != nil {
			return code, err
		}
		next.PairedAt = phone.PairedAt
		if err := h.Store.Put(next); err != nil {
			return reject(http.StatusInternalServerError, err)
		}
		return http.StatusAccepted, nil
	}
}

// open runs §3.3 steps 2–5 for a known peer: verify, clock, replay, decrypt.
func (h *Handler) open(env *proto.Envelope, peer *proto.Peer) ([]byte, int, error) {
	if err := proto.VerifySignature(peer, env); err != nil {
		code, err := reject(http.StatusUnauthorized, err)
		return nil, code, err
	}
	if err := proto.CheckClock(env, h.now()); err != nil {
		code, err := reject(http.StatusGone, err)
		return nil, code, err
	}
	if !h.Replay.Check(env.From, string(env.Kind), env.ID) {
		code, err := reject(http.StatusConflict, errReplay)
		return nil, code, err
	}
	pt, err := proto.Decrypt(h.Identity, env)
	if err != nil {
		code, err := reject(http.StatusBadRequest, err)
		return nil, code, err
	}
	return pt, 0, nil
}

// pairConfirm implements §5 step 3. The sender's key is inside the
// ciphertext, so decryption necessarily precedes signature verification; we
// only decrypt while a pairing session is active.
func (h *Handler) pairConfirm(env *proto.Envelope) (int, error) {
	now := h.now()
	if h.Pairing == nil {
		return reject(http.StatusUnauthorized, errNoSession)
	}
	// No unexpired, unused session: 401 without decrypting.
	if err := h.Pairing.Status(now); err != nil {
		if errors.Is(err, pairing.ErrNoSession) || errors.Is(err, pairing.ErrExpired) || errors.Is(err, pairing.ErrUsed) {
			return reject(http.StatusUnauthorized, err)
		}
		return reject(http.StatusServiceUnavailable, err) // unreadable session file: transient
	}
	if err := proto.CheckClock(env, now); err != nil {
		return reject(http.StatusGone, err)
	}
	pt, err := proto.Decrypt(h.Identity, env)
	if err != nil {
		return reject(http.StatusUnauthorized, err)
	}
	var pc msg.PairConfirm
	if err := json.Unmarshal(pt, &pc); err != nil {
		return reject(http.StatusUnauthorized, errBadPayload) // unauthenticated until the signature verifies
	}
	// env.from == phone.id == DeviceID(phone.sig), then the envelope signature
	// with phone.sig, before anything else in the payload is trusted.
	peer, err := proto.NewPeer(pc.Phone.KEM, pc.Phone.Sig)
	if err != nil {
		return reject(http.StatusUnauthorized, fmt.Errorf("%w: %v", errBadPayload, err))
	}
	if env.From != pc.Phone.ID || pc.Phone.ID != peer.ID {
		return reject(http.StatusUnauthorized, errIDMismatch)
	}
	if err := proto.VerifySignature(peer, env); err != nil {
		return reject(http.StatusUnauthorized, err)
	}
	if !h.Replay.Check(env.From, string(env.Kind), env.ID) {
		return reject(http.StatusConflict, errReplay)
	}
	rec, code, err := phoneRecord(env.From, pc.Phone, pc.Keys)
	if err != nil {
		return code, err
	}
	rec.PairedAt = now.UTC()
	err = h.Pairing.Consume(pc.Secret, rec.ID, now, func() error { return h.Store.Put(rec) })
	switch {
	case err == nil:
		h.log().Info("paired phone", "phone", rec.Name, "id", rec.ID, "keys", len(rec.Keys))
		return http.StatusOK, nil
	case errors.Is(err, pairing.ErrExpired):
		return reject(http.StatusGone, err)
	case errors.Is(err, pairing.ErrBadSecret), errors.Is(err, pairing.ErrNoSession), errors.Is(err, pairing.ErrUsed):
		return reject(http.StatusUnauthorized, err)
	default:
		return reject(http.StatusInternalServerError, err)
	}
}

// phoneRecord validates a phone description from pair_confirm / phone_update
// and converts it to a store record.
func phoneRecord(from string, info msg.PhoneInfo, keys []msg.KeyInfo) (store.Phone, int, error) {
	peer, err := proto.NewPeer(info.KEM, info.Sig)
	if err != nil {
		code, err := reject(http.StatusBadRequest, fmt.Errorf("%w: %v", errBadPayload, err))
		return store.Phone{}, code, err
	}
	if info.ID != peer.ID || from != info.ID {
		code, err := reject(http.StatusUnauthorized, errIDMismatch)
		return store.Phone{}, code, err
	}
	if info.APNsEnv != "development" && info.APNsEnv != "production" {
		code, err := reject(http.StatusBadRequest, fmt.Errorf("%w: apns_env %q", errBadPayload, info.APNsEnv))
		return store.Phone{}, code, err
	}
	rec := store.Phone{ID: info.ID, Name: info.Name, KEM: info.KEM, Sig: info.Sig, APNs: info.APNs, APNsEnv: info.APNsEnv,
		Keys: make([]store.Key, 0, len(keys))}
	for _, k := range keys {
		if _, err := sshwire.ValidateKeyBlob(k.Blob); err != nil {
			code, err := reject(http.StatusBadRequest, fmt.Errorf("%w: key %q: %v", errBadPayload, k.Name, err))
			return store.Phone{}, code, err
		}
		if k.Policy != msg.PolicyBiometry && k.Policy != msg.PolicyPresence {
			code, err := reject(http.StatusBadRequest, fmt.Errorf("%w: key %q policy %q", errBadPayload, k.Name, k.Policy))
			return store.Phone{}, code, err
		}
		rec.Keys = append(rec.Keys, store.Key{Name: k.Name, Blob: k.Blob, Policy: k.Policy})
	}
	return rec, 0, nil
}
