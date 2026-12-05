package server

import (
	"errors"
	"net/http"

	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/relayd/internal/store"
)

type grantStore interface {
	Phone(id string) (store.Phone, error)
	RevokedBefore(phone, desktop string) (int64, error)
}

// checkGrant applies PROTOCOL.md §6.5 to a push from the authenticated
// desktop for phoneID, in the order the spec lists the checks.
func checkGrant(st grantStore, desktop, phoneID string, g msg.Grant) (store.Phone, *httpError) {
	if g.Phone != phoneID {
		return store.Phone{}, errf(http.StatusForbidden, "grant is for another phone")
	}
	if g.Desktop != desktop {
		return store.Phone{}, errf(http.StatusForbidden, "grant is for another desktop")
	}
	p, err := st.Phone(phoneID)
	if errors.Is(err, store.ErrNotFound) {
		return store.Phone{}, errf(http.StatusNotFound, "phone not registered")
	}
	if err != nil {
		return store.Phone{}, internalError(err)
	}
	if msg.VerifyGrant(g, p.SigPub) != nil {
		return store.Phone{}, errf(http.StatusForbidden, "grant invalid")
	}
	before, err := st.RevokedBefore(phoneID, desktop)
	if err != nil {
		return store.Phone{}, internalError(err)
	}
	if g.IAT < before {
		return store.Phone{}, errf(http.StatusForbidden, "grant revoked")
	}
	return p, nil
}
