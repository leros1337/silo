package msg

import (
	"errors"
	"strconv"
	"time"

	"github.com/leros1337/silo/proto/go/proto"
)

// Grant is a phone-signed authorisation for one desktop to wake the phone
// through a relay (PROTOCOL.md §6.5).
type Grant struct {
	V       int       `json:"v"`
	Phone   string    `json:"phone"`
	Desktop string    `json:"desktop"`
	IAT     int64     `json:"iat"`
	Sig     proto.B64 `json:"sig"`
}

var ErrBadGrant = errors.New("silo: invalid push grant")

// GrantSigningString is the exact string the phone signs.
func GrantSigningString(phone, desktop string, iat int64) string {
	return "silo/v1/grant\n" + phone + "\n" + desktop + "\n" + strconv.FormatInt(iat, 10)
}

// SignGrant issues a grant from phone to desktopID.
func SignGrant(phone *proto.Identity, desktopID string, iat time.Time) (Grant, error) {
	g := Grant{V: 1, Phone: phone.ID(), Desktop: desktopID, IAT: iat.Unix()}
	sig, err := phone.SignRaw([]byte(GrantSigningString(g.Phone, g.Desktop, g.IAT)))
	if err != nil {
		return Grant{}, err
	}
	g.Sig = sig
	return g, nil
}

// VerifyGrant checks the grant's shape and signature against the phone's
// signing public key (x963). Callers additionally check the desktop, the
// registration and revocations.
func VerifyGrant(g Grant, phoneSigPub []byte) error {
	if g.V != 1 || g.Phone == "" || g.Desktop == "" || g.IAT <= 0 || len(g.Sig) != 64 {
		return ErrBadGrant
	}
	if proto.DeviceID(phoneSigPub) != g.Phone {
		return ErrBadGrant
	}
	if !proto.VerifyRawX963(phoneSigPub, []byte(GrantSigningString(g.Phone, g.Desktop, g.IAT)), g.Sig) {
		return ErrBadGrant
	}
	return nil
}
