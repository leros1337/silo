package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/leros1337/silo/proto/go/proto"
	"github.com/leros1337/silo/proto/go/relayapi"
	"github.com/leros1337/silo/relayd/internal/apns"
	"github.com/leros1337/silo/relayd/internal/store"
)

// ClaimTTL is how long a claim nonce stays valid (§6.5).
const ClaimTTL = 120 * time.Second

type pendingClaim struct {
	nonce   string
	phone   store.Phone
	expires time.Time
}

// claimBook holds at most one pending claim per phone id, in memory only.
type claimBook struct {
	mu sync.Mutex
	m  map[string]pendingClaim
}

func newClaimBook() *claimBook { return &claimBook{m: map[string]pendingClaim{}} }

func (b *claimBook) put(nonce string, p store.Phone, now time.Time) {
	b.mu.Lock()
	b.m[p.ID] = pendingClaim{nonce: nonce, phone: p, expires: now.Add(ClaimTTL)}
	b.mu.Unlock()
}

// confirm consumes phoneID's pending claim if nonce matches and it has not
// expired.
func (b *claimBook) confirm(phoneID, nonce string, now time.Time) (store.Phone, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, ok := b.m[phoneID]
	if !ok || !now.Before(c.expires) || subtle.ConstantTimeCompare([]byte(c.nonce), []byte(nonce)) != 1 {
		return store.Phone{}, false
	}
	delete(b.m, phoneID)
	return c.phone, true
}

func (b *claimBook) gc(now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, c := range b.m {
		if !now.Before(c.expires) {
			delete(b.m, id)
		}
	}
}

func (b *claimBook) len() int { b.mu.Lock(); defer b.mu.Unlock(); return len(b.m) }

// parseRegistration validates a registration / claim body (400, 422).
func (s *Server) parseRegistration(body []byte) (relayapi.PhoneRegistration, *httpError) {
	var reg relayapi.PhoneRegistration
	if err := json.Unmarshal(body, &reg); err != nil {
		return reg, errf(http.StatusBadRequest, "malformed registration")
	}
	if !hexToken.MatchString(reg.Token) {
		return reg, errf(http.StatusBadRequest, "token must be hex")
	}
	if reg.Env != "development" && reg.Env != "production" {
		return reg, errf(http.StatusBadRequest, "env must be development or production")
	}
	if reg.Topic == "" || len(reg.Topic) > 255 {
		return reg, errf(http.StatusBadRequest, "topic is required")
	}
	if !s.topics[reg.Topic] {
		return reg, errf(http.StatusUnprocessableEntity, "this relay cannot push to that topic")
	}
	reg.Token = strings.ToLower(reg.Token)
	return reg, nil
}

// phoneClaim is POST /v1/phones/claim: prove control of a token held by
// another phone id by receiving a background push with a nonce.
func (s *Server) phoneClaim(w http.ResponseWriter, r *http.Request) {
	body, herr := s.readBody(w, r)
	if herr != nil {
		writeErr(w, herr)
		return
	}
	dev, pub, herr := s.authenticate(r, body)
	if herr == nil {
		herr = s.take(s.lim.register, s.ip(r))
	}
	if herr != nil {
		writeErr(w, herr)
		return
	}
	if s.o.Push == relayapi.PushUpstream {
		if herr := s.take(s.lim.claim, dev); herr != nil {
			writeErr(w, herr)
			return
		}
		s.forward(w, r, body)
		return
	}
	reg, herr := s.parseRegistration(body)
	if herr == nil {
		herr = s.take(s.lim.claim, dev)
	}
	if herr != nil {
		writeErr(w, herr)
		return
	}
	claimant := store.Phone{ID: dev, SigPub: pub, Token: reg.Token, Env: reg.Env, Topic: reg.Topic}
	owner, err := s.o.Store.TokenOwner(reg.Token)
	if err != nil {
		s.fail(w, internalError(err))
		return
	}
	if owner == "" || owner == dev {
		// Free, already ours, or a stale index entry: just register.
		s.takeToken(w, claimant)
		return
	}
	nonce := proto.RandomID()
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	res, err := s.o.APNs.Send(ctx, apns.Notification{
		Token: reg.Token, Env: reg.Env, Topic: reg.Topic, Payload: apns.ClaimPayload(nonce),
		PushType: "background", Priority: 5, Expiration: ClaimTTL,
	})
	if err != nil {
		writeErr(w, errf(http.StatusBadGateway, "apns unreachable"))
		return
	}
	switch res.Outcome() {
	case apns.OK:
	case apns.TokenGone:
		// The stale holder's token is dead: unregister it so the claimant
		// can simply register.
		if _, err := s.o.Store.DeletePhoneIfToken(owner, reg.Token); err != nil {
			s.log.Error("delete registration after apns 410", "phone", owner, "err", err)
		}
		writeErr(w, errf(http.StatusGone, "device token is no longer valid"))
		return
	case apns.TooLarge:
		writeErr(w, errf(http.StatusRequestEntityTooLarge, "push payload too large"))
		return
	default:
		s.log.Warn("apns error on claim", "phone", dev, "apns_status", res.Status, "reason", res.Reason)
		writeErr(w, errf(http.StatusBadGateway, "apns error: "+res.Reason))
		return
	}
	s.claims.put(nonce, claimant, s.now())
	writeJSON(w, http.StatusAccepted, map[string]string{"claim": "sent"})
}

// takeToken registers p, removing any other holder of its token.
func (s *Server) takeToken(w http.ResponseWriter, p store.Phone) {
	p.Updated = s.now()
	_, err := s.o.Store.TakeToken(p)
	switch {
	case errors.Is(err, store.ErrKeyMismatch):
		s.fail(w, errUnauthorized)
	case err != nil:
		s.fail(w, internalError(err))
	default:
		writeJSON(w, http.StatusOK, map[string]bool{"registered": true})
	}
}

// phoneClaimConfirm is POST /v1/phones/claim/confirm {"nonce":"…"}.
func (s *Server) phoneClaimConfirm(w http.ResponseWriter, r *http.Request) {
	dev, _, body, ok := s.phoneRequest(w, r)
	if !ok {
		return
	}
	var c struct {
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal(body, &c); err != nil || c.Nonce == "" {
		writeErr(w, errf(http.StatusBadRequest, "malformed confirmation"))
		return
	}
	p, ok := s.claims.confirm(dev, c.Nonce, s.now())
	if !ok {
		writeErr(w, errf(http.StatusForbidden, "invalid or expired claim"))
		return
	}
	s.log.Info("token claimed", "phone", dev)
	s.takeToken(w, p)
}
