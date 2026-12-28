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
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/leros1337/silo/agent/internal/broker"
	"github.com/leros1337/silo/agent/internal/pairing"
	"github.com/leros1337/silo/agent/internal/ratelimit"
	"github.com/leros1337/silo/agent/internal/replay"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
	"github.com/leros1337/silo/proto/go/sshwire"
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
	// Propose records a verified pair_confirm (the session then awaits the
	// human decision) and returns the outcome wait.
	Propose(secret []byte, rec store.Phone, now time.Time) (*pairing.Wait, error)
}

// Defaults for held pair_confirm requests (§5 step 6).
const (
	DefaultPairHold     = pairing.HoldTimeout
	DefaultMaxHeldPairs = 4
)

// procOut carries extra results of processing one envelope.
type procOut struct {
	pairWait *pairing.Wait // set for an accepted pair_confirm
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
	// OnPhoneRevoked runs after a phone unpaired this desktop (pair_revoke)
	// and was removed from the store; the daemon fails its pending requests.
	OnPhoneRevoked func(phone store.Phone)
	// OnPhoneUpdated runs after a phone_update was stored (relay moves, §4.6,
	// backup relays, §6.8) with the record before and after.
	OnPhoneUpdated func(prev, next store.Phone)
	// PairHold bounds how long a direct pair_confirm request is held open
	// for the decision (default DefaultPairHold).
	PairHold time.Duration
	// MaxHeldPairs caps held pair_confirm requests (default 4). Held
	// requests do not count against MaxInFlight.
	MaxHeldPairs int
	heldPairs    atomic.Int64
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

// countsAsFailure: statuses that suggest a misbehaving or hostile sender. Not
// 409: the phone may send one envelope directly and through the relay (§6.2). A
// repeat needs a valid signature to get that far, and does nothing.
func countsAsFailure(code int) bool {
	switch code {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusGone:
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
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { h.inFlight.Add(-1) }) }
	defer release()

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
		var out procOut
		code, err := h.processRaw(raw, &out)
		if h.Limiter != nil && countsAsFailure(code) {
			h.Limiter.Fail(ip)
		}
		if err != nil {
			writeJSON(w, code, map[string]any{"error": err.Error()})
			return
		}
		if out.pairWait != nil {
			release() // a held pairing must not block other inbox traffic
			h.holdPair(w, r, out.pairWait)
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
// Over the relay WebSocket a pair_confirm only moves the pairing state
// (202); the phone learns the outcome from pair_ack.
func (h *Handler) Process(ctx context.Context, raw []byte) (int, error) {
	return h.processRaw(raw, &procOut{})
}

// holdPair keeps a direct pair_confirm open until the human decision (§5
// step 6): 200 paired, 403 declined, 408 not confirmed in time.
func (h *Handler) holdPair(w http.ResponseWriter, r *http.Request, wait *pairing.Wait) {
	maxHeld := h.MaxHeldPairs
	if maxHeld <= 0 {
		maxHeld = DefaultMaxHeldPairs
	}
	if n := h.heldPairs.Add(1); n > int64(maxHeld) {
		h.heldPairs.Add(-1)
		// The pairing still proceeds; the phone learns the result from pair_ack.
		writeJSON(w, http.StatusAccepted, map[string]any{"status": "awaiting confirmation"})
		return
	}
	defer h.heldPairs.Add(-1)
	hold := h.PairHold
	if hold <= 0 {
		hold = DefaultPairHold
	}
	// The server's WriteTimeout (10 s) would cut the response; extend it for
	// this request only.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(hold + 5*time.Second))
	timer := time.NewTimer(hold)
	defer timer.Stop()
	select {
	case <-wait.Done():
		switch wait.Outcome() {
		case pairing.OutcomePaired:
			writeJSON(w, http.StatusOK, map[string]any{"paired": true})
		case pairing.OutcomeDeclined:
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "declined"})
		default:
			writeJSON(w, http.StatusRequestTimeout, map[string]any{"error": "not confirmed in time"})
		}
	case <-timer.C:
		writeJSON(w, http.StatusRequestTimeout, map[string]any{"error": "not confirmed in time"})
	case <-r.Context().Done():
		// The phone went away; the pairing continues and pair_ack reports it.
	}
}

// HeldPairs is the number of pair_confirm requests being held open.
func (h *Handler) HeldPairs() int { return int(h.heldPairs.Load()) }

func (h *Handler) processRaw(raw []byte, out *procOut) (int, error) {
	if len(raw) > MaxBody {
		return reject(http.StatusRequestEntityTooLarge, errors.New("envelope too large"))
	}
	var env proto.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return reject(http.StatusBadRequest, proto.ErrMalformed)
	}
	code, err := h.process(&env, out)
	l := h.log().With("kind", env.Kind, "from", env.From, "id", env.ID, "status", code)
	switch {
	case errors.Is(err, errReplay):
		l.Info("inbox ignored a repeated envelope")
	case err != nil:
		l.Warn("inbox rejected envelope", "err", err)
	default:
		l.Info("inbox accepted envelope")
	}
	return code, err
}

func (h *Handler) process(env *proto.Envelope, out *procOut) (int, error) {
	if err := proto.Precheck(h.Identity, env); err != nil {
		return reject(http.StatusBadRequest, err)
	}
	switch env.Kind {
	case proto.KindPairConfirm:
		return h.pairConfirm(env, out)
	case proto.KindSignResponse, proto.KindPhoneUpdate, proto.KindPairRevoke:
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
	case proto.KindPairRevoke:
		// §4.5: the phone unpaired this desktop. Forget it (keys and grant
		// go with the record) and fail its pending requests.
		var rv msg.PairRevoke
		if err := json.Unmarshal(pt, &rv); err != nil {
			return reject(http.StatusBadRequest, errBadPayload)
		}
		if _, err := h.Store.Remove(env.From); err != nil {
			return reject(http.StatusInternalServerError, err)
		}
		h.log().Info("the phone unpaired this desktop", "phone", phone.Name, "id", phone.ID,
			"fingerprint", msg.Fingerprint(phone.Sig), "reason", rv.Reason)
		if h.OnPhoneRevoked != nil {
			h.OnPhoneRevoked(phone)
		}
		return http.StatusAccepted, nil
	default: // phone_update
		var u msg.PhoneUpdate
		if err := json.Unmarshal(pt, &u); err != nil {
			return reject(http.StatusBadRequest, errBadPayload)
		}
		next, code, err := h.phoneRecord(env.From, u.Phone, u.Keys, u.Grant, u.Features)
		if err != nil {
			return code, err
		}
		next.PairedAt = phone.PairedAt
		if err := h.Store.Put(next); err != nil {
			return reject(http.StatusInternalServerError, err)
		}
		if h.OnPhoneUpdated != nil {
			h.OnPhoneUpdated(phone, next)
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
func (h *Handler) pairConfirm(env *proto.Envelope, out *procOut) (int, error) {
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
	rec, code, err := h.phoneRecord(env.From, pc.Phone, pc.Keys, pc.Grant, pc.Features)
	if err != nil {
		return code, err
	}
	wait, err := h.Pairing.Propose(pc.Secret, rec, now)
	switch {
	case err == nil:
		h.log().Info("pairing awaits confirmation on the desktop", "phone", rec.Name, "id", rec.ID,
			"fingerprint", msg.Fingerprint(rec.Sig), "keys", len(rec.Keys))
		out.pairWait = wait
		return http.StatusAccepted, nil
	case errors.Is(err, pairing.ErrExpired):
		return reject(http.StatusGone, err)
	case errors.Is(err, pairing.ErrBadSecret), errors.Is(err, pairing.ErrNoSession), errors.Is(err, pairing.ErrUsed):
		return reject(http.StatusUnauthorized, err)
	default:
		return reject(http.StatusInternalServerError, err)
	}
}

// phoneRecord validates a phone description from pair_confirm / phone_update
// (including its optional push grant) and converts it to a store record.
func (h *Handler) phoneRecord(from string, info msg.PhoneInfo, keys []msg.KeyInfo, grant *msg.Grant, features []string) (store.Phone, int, error) {
	peer, err := proto.NewPeer(info.KEM, info.Sig)
	if err != nil {
		code, err := reject(http.StatusBadRequest, fmt.Errorf("%w: %v", errBadPayload, err))
		return store.Phone{}, code, err
	}
	if info.ID != peer.ID || from != info.ID {
		code, err := reject(http.StatusUnauthorized, errIDMismatch)
		return store.Phone{}, code, err
	}
	if grant != nil {
		// §6.5: signed by this phone, for this desktop. A missing grant is
		// fine (no push path); a bad one is a malformed message.
		if err := msg.VerifyGrant(*grant, info.Sig); err != nil || grant.Phone != info.ID || grant.Desktop != h.Identity.ID() {
			code, err := reject(http.StatusBadRequest, fmt.Errorf("%w: invalid push grant", errBadPayload))
			return store.Phone{}, code, err
		}
	}
	rec := store.Phone{ID: info.ID, Name: info.Name, KEM: info.KEM, Sig: info.Sig, Grant: grant,
		Keys: make([]store.Key, 0, len(keys)), Features: storedFeatures(features)}
	for _, k := range keys {
		if _, err := sshwire.ValidateKeyBlob(k.Blob); err != nil {
			code, err := reject(http.StatusBadRequest, fmt.Errorf("%w: key %q: %v", errBadPayload, k.Name, err))
			return store.Phone{}, code, err
		}
		if !msg.ValidPolicy(k.Policy) {
			code, err := reject(http.StatusBadRequest, fmt.Errorf("%w: key %q policy %q", errBadPayload, k.Name, k.Policy))
			return store.Phone{}, code, err
		}
		if !msg.ValidStorage(k.Storage) {
			code, err := reject(http.StatusBadRequest, fmt.Errorf("%w: key %q storage %q", errBadPayload, k.Name, k.Storage))
			return store.Phone{}, code, err
		}
		storage := k.Storage
		if storage == msg.StorageSecureEnclave {
			storage = "" // the default is stored as absent
		}
		rec.Keys = append(rec.Keys, store.Key{Name: k.Name, Blob: k.Blob, Policy: k.Policy,
			Timed: k.Timed && k.Policy == msg.PolicyPresence, Storage: storage})
	}
	return rec, 0, nil
}

// maxFeatures caps how many feature names a phone can store (§4.1.1).
const maxFeatures = 16

// storedFeatures keeps the features a phone announced, known or not: a later
// agent that understands one then knows it without waiting for the phone to
// announce again (§4.1.1). Names are 1–32 characters of a-z 0-9 . _ -;
// malformed names and duplicates are dropped, and at most maxFeatures kept.
func storedFeatures(fs []string) []string {
	var out []string
	for _, f := range fs {
		if len(out) == maxFeatures {
			break
		}
		if validFeature(f) && !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}

func validFeature(f string) bool {
	if f == "" || len(f) > 32 {
		return false
	}
	for _, c := range []byte(f) {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}
