package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"

	"github.com/leros1337/silo/proto/go/relayapi"
	"github.com/leros1337/silo/relayd/internal/config"
	"github.com/leros1337/silo/relayd/internal/store"
)

// APNs device tokens are 32 bytes today; accept up to 100 like the Worker.
var hexToken = regexp.MustCompile(`^(?:[0-9a-fA-F]{2}){32,100}$`)

// phoneRequest is the common prologue of the phone endpoints: body cap,
// device authentication and the per-IP limit. In upstream mode the request
// is then forwarded verbatim.
func (s *Server) phoneRequest(w http.ResponseWriter, r *http.Request) (string, []byte, []byte, bool) {
	body, herr := s.readBody(w, r)
	if herr != nil {
		writeErr(w, herr)
		return "", nil, nil, false
	}
	dev, pub, herr := s.authenticate(r, body)
	if herr == nil {
		herr = s.take(s.lim.register, s.ip(r))
	}
	if herr != nil {
		writeErr(w, herr)
		return "", nil, nil, false
	}
	if s.o.Push == relayapi.PushUpstream {
		s.forward(w, r, body)
		return "", nil, nil, false
	}
	return dev, pub, body, true
}

// phoneRegister is POST /v1/phones (§6.5).
func (s *Server) phoneRegister(w http.ResponseWriter, r *http.Request) {
	dev, pub, body, ok := s.phoneRequest(w, r)
	if !ok {
		return
	}
	reg, herr := s.parseRegistration(body)
	if herr != nil {
		s.fail(w, herr)
		return
	}
	_, err := s.o.Store.Register(store.Phone{
		ID: dev, SigPub: pub, Token: reg.Token, Env: reg.Env, Topic: reg.Topic, Updated: s.now(),
	})
	switch {
	case errors.Is(err, store.ErrTokenTaken):
		s.fail(w, errf(http.StatusConflict, "token is registered to another phone"))
	case errors.Is(err, store.ErrKeyMismatch):
		s.fail(w, errUnauthorized)
	case err != nil:
		s.fail(w, internalError(err))
	default:
		writeJSON(w, http.StatusOK, map[string]bool{"registered": true})
	}
}

// phoneDelete is DELETE /v1/phones: registration and revocations.
func (s *Server) phoneDelete(w http.ResponseWriter, r *http.Request) {
	dev, _, _, ok := s.phoneRequest(w, r)
	if !ok {
		return
	}
	_, err := s.o.Store.Phone(dev)
	registered := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.fail(w, internalError(err))
		return
	}
	// Leftover revocations are dropped either way.
	if err := s.o.Store.DeletePhone(dev); err != nil {
		s.fail(w, internalError(err))
		return
	}
	if !registered {
		writeErr(w, errf(http.StatusNotFound, "phone not registered"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

// phoneRevoke is POST /v1/phones/revoke. An unregistered phone gets 404
// (§6.2). Revocations outlive an APNs 410 deletion of the registration and
// are only swept 180 days after the phone stopped being registered.
func (s *Server) phoneRevoke(w http.ResponseWriter, r *http.Request) {
	dev, _, body, ok := s.phoneRequest(w, r)
	if !ok {
		return
	}
	var rv relayapi.Revoke
	if err := json.Unmarshal(body, &rv); err != nil || !config.IsDeviceID(rv.Desktop) || rv.Before <= 0 {
		s.fail(w, errf(http.StatusBadRequest, "malformed revocation"))
		return
	}
	if _, err := s.o.Store.Phone(dev); errors.Is(err, store.ErrNotFound) {
		s.fail(w, errf(http.StatusNotFound, "phone not registered"))
		return
	} else if err != nil {
		s.fail(w, internalError(err))
		return
	}
	if err := s.o.Store.Revoke(dev, rv.Desktop, rv.Before, s.now()); err != nil {
		s.fail(w, internalError(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}
