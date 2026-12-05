package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/relayapi"
	"github.com/leros1337/silo/relayd/internal/apns"
	"github.com/leros1337/silo/relayd/internal/config"
)

// pushBody is POST /v1/push with the envelope / fetch kept raw, so the
// envelope goes to APNs exactly as the desktop sent it.
type pushBody struct {
	Phone    string          `json:"phone"`
	Grant    msg.Grant       `json:"grant"`
	Envelope json.RawMessage `json:"envelope"`
	Fetch    json.RawMessage `json:"fetch"`
}

// fetchHint mirrors msg.Fetch with presence tracking for validation.
type fetchHint struct {
	V         int       `json:"v"`
	From      string    `json:"from"`
	To        string    `json:"to"`
	ID        string    `json:"id"`
	Endpoints *[]string `json:"endpoints"`
	Relay     *bool     `json:"relay"`
}

func parseFetch(raw []byte, desktop string) (msg.Fetch, *httpError) {
	var f fetchHint
	if json.Unmarshal(raw, &f) != nil || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return msg.Fetch{}, errf(http.StatusBadRequest, "fetch must be an object")
	}
	if f.V != 1 {
		return msg.Fetch{}, errf(http.StatusBadRequest, "unsupported fetch version")
	}
	if f.From != desktop {
		return msg.Fetch{}, errf(http.StatusForbidden, "fetch.from does not match authenticated device")
	}
	if !config.IsDeviceID(f.To) {
		return msg.Fetch{}, errf(http.StatusBadRequest, "fetch.to malformed")
	}
	if !config.IsDeviceID(f.ID) {
		return msg.Fetch{}, errf(http.StatusBadRequest, "fetch.id malformed")
	}
	if f.Endpoints == nil || len(*f.Endpoints) > 8 {
		return msg.Fetch{}, errf(http.StatusBadRequest, "fetch.endpoints must be an array of at most 8")
	}
	for _, e := range *f.Endpoints {
		if len(e) > 256 || !(strings.HasPrefix(e, "http://") || strings.HasPrefix(e, "https://")) {
			return msg.Fetch{}, errf(http.StatusBadRequest, "fetch.endpoints entry invalid")
		}
	}
	if f.Relay == nil {
		return msg.Fetch{}, errf(http.StatusBadRequest, "fetch.relay must be a boolean")
	}
	return msg.Fetch{V: 1, From: f.From, To: f.To, ID: f.ID, Endpoints: *f.Endpoints, Relay: *f.Relay}, nil
}

// push is POST /v1/push (§6.2, §6.5).
func (s *Server) push(w http.ResponseWriter, r *http.Request) {
	body, herr := s.readBody(w, r)
	if herr != nil {
		writeErr(w, herr)
		return
	}
	dev, _, herr := s.authenticate(r, body)
	if herr == nil {
		herr = s.desktopAllowed(dev)
	}
	if herr == nil {
		herr = s.take(s.lim.pushDesktop, dev)
	}
	if herr != nil {
		writeErr(w, herr)
		return
	}
	var p pushBody
	if err := json.Unmarshal(body, &p); err != nil {
		writeErr(w, errf(http.StatusBadRequest, "malformed push"))
		return
	}
	if !config.IsDeviceID(p.Phone) {
		writeErr(w, errf(http.StatusBadRequest, "phone must be a device id"))
		return
	}
	if s.o.Push == relayapi.PushUpstream {
		// The upstream verifies the signature, grant and shape itself, and
		// applies the per-phone limit after its grant check: counting it here
		// would let any desktop drain a phone's budget.
		s.forward(w, r, body)
		return
	}
	if s.o.Push == relayapi.PushNone {
		writeErr(w, errf(http.StatusServiceUnavailable, "push notifications are disabled on this relay"))
		return
	}
	if (p.Envelope == nil) == (p.Fetch == nil) {
		writeErr(w, errf(http.StatusBadRequest, "exactly one of envelope or fetch is required"))
		return
	}
	var key, collapse string
	var value any
	if p.Fetch != nil {
		f, herr := parseFetch(p.Fetch, dev)
		if herr != nil {
			writeErr(w, herr)
			return
		}
		key, collapse, value = "silo_fetch", f.ID, f
	} else {
		e, herr := parseEnvelope(p.Envelope)
		if herr != nil {
			writeErr(w, herr)
			return
		}
		if e.From != dev {
			writeErr(w, errf(http.StatusForbidden, "envelope.from does not match authenticated device"))
			return
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, p.Envelope); err != nil {
			writeErr(w, errf(http.StatusBadRequest, "malformed envelope"))
			return
		}
		key, collapse, value = "silo", e.ID, json.RawMessage(compact.Bytes())
	}
	phone, herr := checkGrant(s.o.Store, dev, p.Phone, p.Grant)
	if herr == nil {
		// Only desktops holding a valid grant count against the phone.
		herr = s.take(s.lim.pushPhone, p.Phone)
	}
	if herr != nil {
		s.fail(w, herr)
		return
	}
	payload, err := apns.BuildPayload(key, value)
	if err != nil {
		s.fail(w, internalError(err))
		return
	}
	if len(payload) > relayapi.MaxAPNsPayload {
		writeErr(w, errf(http.StatusRequestEntityTooLarge, "push payload exceeds 4096 bytes"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	res, err := s.o.APNs.Send(ctx, apns.Notification{
		Token: phone.Token, Env: phone.Env, Topic: phone.Topic, CollapseID: collapse, Payload: payload,
	})
	if err != nil {
		s.log.Warn("apns unreachable", "phone", phone.ID)
		writeErr(w, errf(http.StatusBadGateway, "apns unreachable"))
		return
	}
	switch res.Outcome() {
	case apns.OK:
		writeJSON(w, http.StatusOK, relayapi.PushResult{APNsID: res.APNsID})
	case apns.TokenGone:
		if _, err := s.o.Store.DeletePhoneIfToken(phone.ID, phone.Token); err != nil {
			s.log.Error("delete registration after apns 410", "phone", phone.ID, "err", err)
		}
		s.log.Info("apns token gone, registration deleted", "phone", phone.ID, "apns_status", res.Status)
		writeErr(w, errf(http.StatusGone, "device token is no longer valid"))
	case apns.TooLarge:
		writeErr(w, errf(http.StatusRequestEntityTooLarge, "push payload too large"))
	default:
		s.log.Warn("apns error", "phone", phone.ID, "apns_status", res.Status, "reason", res.Reason)
		writeErr(w, errf(http.StatusBadGateway, "apns error: "+res.Reason))
	}
}
